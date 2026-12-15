package external

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/store/sqlite"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const pluginSecret = "webhook-SECRET-zzzz"

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }

func newStore(t *testing.T) *sqlite.Store {
	t.Helper()
	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func conn(settings map[string]string) config.Connector {
	return config.Connector{Enabled: true, Settings: settings,
		Secrets: map[string]config.Secret{"bearer_token": config.NewSecret(pluginSecret)}}
}

func newRunner(t *testing.T, url string, extra map[string]string, clk *clock, logs *syncBuf) *Runner {
	t.Helper()
	s := map[string]string{"type": "webhook", "url": url}
	for k, v := range extra {
		s[k] = v
	}
	o := Options{Logger: slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	if clk != nil {
		o.Now = clk.Now
	}
	r, err := New("hr-cmdb", conn(s), o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// enricherServer is an EnricherHandler-backed plugin that records what it saw.
func enricherServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var enrichCalls atomic.Int32
	h := &pluginsdk.EnricherHandler{
		Token: pluginsdk.NewToken(pluginSecret),
		Syncer: pluginsdk.SyncFunc(func(context.Context) (plugin.Topology, error) {
			return plugin.Topology{Entities: []plugin.Entity{
				{ID: "host:db-1", Kind: "host", Name: "db-1", Labels: map[string]string{"ip": "10.0.0.5", "annotation.smuggled": "x"}},
			}}, nil
		}),
		Enricher: pluginsdk.EnrichFunc(func(_ context.Context, es []plugin.Entity) ([]pluginsdk.Enrichment, error) {
			enrichCalls.Add(1)
			var out []pluginsdk.Enrichment
			for _, e := range es {
				out = append(out, pluginsdk.Enrichment{
					EntityID:    e.ID,
					Annotations: map[string]string{"owner": "team-db", "bad key!": "dropped"},
					Links: []pluginsdk.Link{
						{Label: "runbook", URL: "https://wiki.example.test/runbooks/" + e.Name},
						{Label: "evil", URL: "javascript:alert(1)"},
						{Label: "data", URL: "data:text/html,hi"},
					},
				})
			}
			return out, nil
		}),
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, &enrichCalls
}

func TestSyncAndEnrichMergesLabels(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	// A core entity from another connector, also enriched.
	if err := st.UpsertEntities(ctx, []plugin.Entity{{ID: "domain:app.example.test", Kind: "domain", Name: "app.example.test",
		Labels: map[string]string{"zone": "edge"}, Source: "cloudflare"}}); err != nil {
		t.Fatal(err)
	}
	srv, calls := enricherServer(t)
	logs := &syncBuf{}
	r := newRunner(t, srv.URL, nil, nil, logs)
	if err := r.Tick(ctx, st); err != nil {
		t.Fatal(err)
	}
	es, err := st.ListEntities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]plugin.Entity{}
	for _, e := range es {
		byID[e.ID] = e
	}
	db, ok := byID["host:db-1"]
	if !ok {
		t.Fatalf("synced entity missing: %+v", es)
	}
	if db.Source != "hr-cmdb" || db.Labels["ip"] != "10.0.0.5" {
		t.Fatalf("sync did not keep core fields: %+v", db)
	}
	if _, ok := db.Labels["annotation.smuggled"]; ok {
		t.Fatal("annotation smuggled through /sync was kept")
	}
	dom := byID["domain:app.example.test"]
	for _, e := range []plugin.Entity{db, dom} {
		if e.Labels["annotation.owner"] != "team-db" {
			t.Fatalf("%s: annotation not merged: %v", e.ID, e.Labels)
		}
		if !strings.HasPrefix(e.Labels["link.runbook"], "https://wiki.example.test/runbooks/") {
			t.Fatalf("%s: link not merged: %v", e.ID, e.Labels)
		}
		for _, k := range []string{"link.evil", "link.data", "annotation.bad key!"} {
			if _, ok := e.Labels[k]; ok {
				t.Fatalf("%s: unsafe label %q kept", e.ID, k)
			}
		}
	}
	if dom.Labels["zone"] != "edge" || dom.Source != "cloudflare" || dom.Kind != "domain" || dom.Name != "app.example.test" {
		t.Fatalf("core fields overwritten: %+v", dom)
	}
	ps, err := st.ListPlugins(ctx)
	if err != nil || len(ps) != 1 || ps[0].ID != "hr-cmdb" {
		t.Fatalf("plugin not touched: %+v %v", ps, err)
	}

	// Unchanged entities are not sent again; re-synced ones are.
	before := calls.Load()
	if err := r.Tick(ctx, st); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != before+1 {
		t.Fatalf("enrich calls = %d, want %d (only the re-synced entity)", calls.Load(), before+1)
	}
	if strings.Contains(logs.String(), pluginSecret) {
		t.Fatal("bearer token logged")
	}
}

func TestEnricherRejectsMissingToken(t *testing.T) {
	srv, _ := enricherServer(t)
	logs := &syncBuf{}
	r := newRunner(t, srv.URL, nil, nil, logs)
	r.token = config.Secret{}
	err := r.Tick(context.Background(), newStore(t))
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusUnauthorized {
		t.Fatalf("err = %v, want 401", err)
	}
}

func TestCircuitBreakerIsolatesAndRecovers(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	var healthy atomic.Bool
	var hits atomic.Int32
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if healthy.Load() {
			_ = json.NewEncoder(w).Encode(plugin.Topology{Entities: []plugin.Entity{{ID: "host:back", Kind: "host", Name: "back"}}})
			return
		}
		// Hang until the runner's timeout cancels the request.
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(broken.Close)
	sibling, _ := enricherServer(t)

	clk := &clock{t: time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)}
	logs := &syncBuf{}
	bad := newRunner(t, broken.URL, map[string]string{"capabilities": "topology", "timeout": "50ms", "failure_threshold": "2", "cooldown": "1m"}, clk, logs)
	good := newRunner(t, sibling.URL, nil, clk, logs)

	// Run both like runConnectors does: each in its own goroutine.
	var wg sync.WaitGroup
	var badErrs [2]error
	wg.Go(func() {
		for i := range badErrs {
			badErrs[i] = bad.Tick(ctx, st)
		}
	})
	var goodErr error
	wg.Go(func() { goodErr = good.Tick(ctx, st) })
	wg.Wait()
	if goodErr != nil {
		t.Fatalf("healthy sibling failed: %v", goodErr)
	}
	for _, err := range badErrs {
		if err == nil || !strings.Contains(err.Error(), "GET /sync") {
			t.Fatalf("broken plugin err = %v", err)
		}
	}
	if !bad.Open() {
		t.Fatal("breaker did not open after 2 failures")
	}
	n := hits.Load()
	if err := bad.Tick(ctx, st); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("open breaker err = %v", err)
	}
	if hits.Load() != n {
		t.Fatal("open breaker still called the plugin")
	}
	if _, err := st.ListEntities(ctx); err != nil {
		t.Fatal(err)
	}
	if err := good.Tick(ctx, st); err != nil {
		t.Fatalf("sibling blocked by open breaker: %v", err)
	}

	// After the cooldown, a trial round goes out and closes the breaker.
	healthy.Store(true)
	clk.Advance(time.Minute)
	if err := bad.Tick(ctx, st); err != nil {
		t.Fatalf("trial round: %v", err)
	}
	if bad.Open() || hits.Load() != n+1 {
		t.Fatalf("breaker did not recover: open=%v hits=%d", bad.Open(), hits.Load())
	}
	for _, s := range []string{logs.String(), errString(badErrs[:])} {
		if strings.Contains(s, pluginSecret) {
			t.Fatal("bearer token leaked")
		}
	}
}

func errString(errs []error) string {
	var b strings.Builder
	for _, e := range errs {
		if e != nil {
			b.WriteString(e.Error())
		}
	}
	return b.String()
}

func TestSecretNeverInErrors(t *testing.T) {
	// The plugin echoes the secret in its error body; errors must not carry
	// response bodies or URLs.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, pluginSecret, http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	logs := &syncBuf{}
	r := newRunner(t, srv.URL, map[string]string{"failure_threshold": "1"}, nil, logs)
	err := r.Tick(context.Background(), newStore(t))
	if err == nil || strings.Contains(err.Error(), pluginSecret) || strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx, newStore(t)); close(done) }()
	cancel()
	<-done
	if strings.Contains(logs.String(), pluginSecret) {
		t.Fatalf("secret logged: %s", logs.String())
	}
	for _, d := range []string{r.token.String(), r.token.GoString()} {
		if strings.Contains(d, pluginSecret) {
			t.Fatal("secret printed")
		}
	}
}

func TestNewValidatesConfig(t *testing.T) {
	cases := map[string]map[string]string{
		"missing url":     {},
		"bad scheme":      {"url": "javascript:alert(1)"},
		"ftp":             {"url": "ftp://plugin.example.test"},
		"plain http":      {"url": "http://plugin.example.test"},
		"credentials":     {"url": "https://u:p@plugin.example.test"},
		"bad capability":  {"url": "https://plugin.example.test", "capabilities": "topology,write"},
		"bad timeout":     {"url": "https://plugin.example.test", "timeout": "-1s"},
		"bad insecure":    {"url": "http://plugin.example.test", "allow_insecure_http": "maybe"},
		"bad batch":       {"url": "https://plugin.example.test", "batch_size": "0"},
		"no capabilities": {"url": "https://plugin.example.test", "capabilities": ","},
	}
	for name, s := range cases {
		if _, err := New("p", conn(s), Options{}); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), pluginSecret) {
			t.Errorf("%s: secret in error", name)
		}
	}
	ok := []map[string]string{
		{"url": "https://plugin.example.test/base/"},
		{"url": "http://127.0.0.1:9000"},
		{"url": "http://localhost:9000"},
		{"url": "http://plugin.svc.cluster.local", "allow_insecure_http": "true"},
	}
	for _, s := range ok {
		if _, err := New("p", conn(s), Options{}); err != nil {
			t.Errorf("%v: %v", s, err)
		}
	}
}

func TestMergeKeepsCoreLabels(t *testing.T) {
	e := plugin.Entity{ID: "e", Kind: "host", Name: "n", Labels: map[string]string{"ip": "10.0.0.1"}}
	got, changed := Merge(e, pluginsdk.Enrichment{EntityID: "e",
		Annotations: map[string]string{"ip": "1.2.3.4"},
		Links:       []pluginsdk.Link{{Label: "x", URL: "vbscript:x"}, {Label: "ok", URL: "http://a.example.test/p"}}})
	if !changed || got.Labels["ip"] != "10.0.0.1" || got.Labels["annotation.ip"] != "1.2.3.4" ||
		got.Labels["link.ok"] != "http://a.example.test/p" || got.Labels["link.x"] != "" {
		t.Fatalf("merge = %v", got.Labels)
	}
	if e.Labels["annotation.ip"] != "" {
		t.Fatal("merge mutated its input")
	}
	if _, changed := Merge(got, pluginsdk.Enrichment{Annotations: map[string]string{"ip": "1.2.3.4"}}); changed {
		t.Fatal("identical enrichment reported a change")
	}
}
