package security

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/store/sqlite"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

var t0 = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

// clock is a settable clock shared by the store and the service.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func openStore(t *testing.T, c *clock) *sqlite.Store {
	t.Helper()
	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "w.db"), sqlite.WithClock(c.Now))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

const testToken = "enforcer-SECRET-token"

// fakeEnforcer is an enforcer plugin that records what it is asked.
type fakeEnforcer struct {
	mu       sync.Mutex
	enforced []plugin.EnforceRequest
	revoked  []plugin.RevokeRequest
	failNext bool
	healthy  bool
}

func (f *fakeEnforcer) Status(context.Context) (plugin.EnforcerStatusResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return plugin.EnforcerStatusResponse{Healthy: f.healthy, Scopes: []string{"ip", "cidr"}, Actions: []string{"block", "challenge"}, ActiveCount: len(f.enforced) - len(f.revoked), Description: "fake firewall (block)"}, nil
}

func (f *fakeEnforcer) Enforce(_ context.Context, r plugin.EnforceRequest) (plugin.EnforceResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext {
		return plugin.EnforceResponse{}, context.DeadlineExceeded
	}
	f.enforced = append(f.enforced, r)
	return plugin.EnforceResponse{Applied: !r.DryRun, DryRun: r.DryRun, ExternalID: "ext-" + r.DecisionID}, nil
}

func (f *fakeEnforcer) Revoke(_ context.Context, r plugin.RevokeRequest) (plugin.RevokeResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext {
		return plugin.RevokeResponse{}, context.DeadlineExceeded
	}
	f.revoked = append(f.revoked, r)
	return plugin.RevokeResponse{Revoked: true}, nil
}

func (f *fakeEnforcer) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.enforced), len(f.revoked)
}

func (f *fakeEnforcer) fail(v bool) { f.mu.Lock(); f.failNext = v; f.mu.Unlock() }

func startEnforcer(t *testing.T, f *fakeEnforcer) *httptest.Server {
	t.Helper()
	f.healthy = true
	srv := httptest.NewServer(&pluginsdk.EnforcerHandler{Enforcer: f, Token: pluginsdk.NewToken(testToken)})
	t.Cleanup(srv.Close)
	return srv
}

func connector(url, mode string, extra map[string]string) config.Connector {
	c := config.Connector{Enabled: true, Settings: map[string]string{"url": url, "mode": mode},
		Secrets: map[string]config.Secret{"bearer_token": config.NewSecret(testToken)}}
	for k, v := range extra {
		c.Settings[k] = v
	}
	return c
}

func newEnforcer(t *testing.T, name string, c config.Connector) *Enforcer {
	t.Helper()
	e, err := NewEnforcer(name, c, EnforcerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

type rig struct {
	svc   *Service
	st    *sqlite.Store
	clk   *clock
	enf   *fakeEnforcer
	disp  *Dispatcher
	srv   *httptest.Server
	cfg   config.Security
	enfrs []*Enforcer
}

// newRig builds a Service over a real store. mode "" registers no enforcer.
func newRig(t *testing.T, cfg config.Security, mode string) *rig {
	t.Helper()
	clk := &clock{t: t0}
	st := openStore(t, clk)
	r := &rig{st: st, clk: clk, cfg: cfg}
	var disp *Dispatcher
	if mode != "" {
		r.enf = &fakeEnforcer{}
		r.srv = startEnforcer(t, r.enf)
		e := newEnforcer(t, "fw", connector(r.srv.URL, mode, nil))
		r.enfrs = []*Enforcer{e}
		disp = &Dispatcher{Enforcers: r.enfrs}
	}
	r.disp = disp
	svc, err := New(Options{Store: st, Config: cfg, Dispatcher: disp, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	r.svc = svc
	if err := svc.Seed(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r
}

func enabledCfg() config.Security {
	return config.Security{Enabled: true, Interval: time.Minute, DefaultTTL: time.Hour, MaxAutoBlocks: 20, BreakerWindow: 10 * time.Minute}
}

func (r *rig) setMode(t *testing.T, id, mode string) {
	t.Helper()
	rule, err := r.st.GetSecurityRule(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	rule.Mode = mode
	if err := r.st.UpdateSecurityRule(context.Background(), rule); err != nil {
		t.Fatal(err)
	}
}

// scan writes n probe requests from ip across the given hosts, just before now.
func (r *rig) scan(t *testing.T, ip string, hosts []string, n int) {
	t.Helper()
	var evs []plugin.HttpEvent
	for i := 0; i < n; i++ {
		evs = append(evs, plugin.HttpEvent{Time: r.clk.Now().Add(-time.Duration(i+1) * time.Second), Observer: "edge", Side: "edge",
			Host: hosts[i%len(hosts)], Method: "GET", Path: "/.env", Status: 404, ClientIP: ip})
	}
	if err := r.st.WriteHTTP(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
}

var _ http.Handler = (*pluginsdk.EnforcerHandler)(nil)

type netipPrefix = netip.Prefix

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }
