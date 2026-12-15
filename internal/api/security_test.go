package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/security"
	"github.com/TheDancingDeveloper-org/wayline/internal/store/sqlite"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const enforcerToken = "enforcer-SECRET-cccc"

type apiEnforcer struct {
	mu      sync.Mutex
	enforce []plugin.EnforceRequest
	revoke  []plugin.RevokeRequest
}

func (e *apiEnforcer) Status(context.Context) (plugin.EnforcerStatusResponse, error) {
	return plugin.EnforcerStatusResponse{Healthy: true, Scopes: []string{"ip"}, Actions: []string{"block"}}, nil
}

func (e *apiEnforcer) Enforce(_ context.Context, r plugin.EnforceRequest) (plugin.EnforceResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.enforce = append(e.enforce, r)
	return plugin.EnforceResponse{Applied: true, ExternalID: "x-" + r.DecisionID}, nil
}

func (e *apiEnforcer) Revoke(_ context.Context, r plugin.RevokeRequest) (plugin.RevokeResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.revoke = append(e.revoke, r)
	return plugin.RevokeResponse{Revoked: true}, nil
}

type secFixture struct {
	*fixture
	enf *apiEnforcer
	svc *security.Service
}

func newSecFixture(t *testing.T, withEnforcer bool) *secFixture {
	t.Helper()
	cfg, err := config.Loader{}.Parse([]byte("auth:\n  operator_token: " + operatorToken + "\nsecurity:\n  enabled: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "w.db"), sqlite.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logs := &syncBuf{}
	log := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f := &secFixture{enf: &apiEnforcer{}}
	var disp *security.Dispatcher
	if withEnforcer {
		srv := httptest.NewServer(&pluginsdk.EnforcerHandler{Enforcer: f.enf, Token: pluginsdk.NewToken(enforcerToken)})
		t.Cleanup(srv.Close)
		e, err := security.NewEnforcer("fw", config.Connector{Enabled: true,
			Settings: map[string]string{"url": srv.URL, "mode": "enforce"},
			Secrets:  map[string]config.Secret{"bearer_token": config.NewSecret(enforcerToken)}}, security.EnforcerOptions{})
		if err != nil {
			t.Fatal(err)
		}
		disp = &security.Dispatcher{Enforcers: []*security.Enforcer{e}}
	}
	svc, err := security.New(security.Options{Store: st, Config: cfg.Security, Dispatcher: disp, Logger: log, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Seed(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := New(Options{Config: cfg, Store: st, Logger: log, Now: func() time.Time { return now }, Security: svc,
		UI: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ui") })})
	plug, _, err := st.CreateToken(context.Background(), plugin.TokenPlugin, "intel-feed")
	if err != nil {
		t.Fatal(err)
	}
	agent, _, _ := st.CreateToken(context.Background(), plugin.TokenAgent, "host-1")
	f.fixture = &fixture{h: s.Handler(), store: st, logs: logs, agent: agent, plugin: plug}
	f.svc = svc
	return f
}

func jsonOf(t *testing.T, r *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body.Bytes(), v); err != nil {
		t.Fatalf("body %q: %v", r.Body.String(), err)
	}
}

func (f *secFixture) block(t *testing.T, body string) plugin.SecurityDecision {
	t.Helper()
	r := f.do("POST", "/api/v1/security/decisions", operatorToken, body)
	if r.Code != http.StatusCreated {
		t.Fatalf("block %s: %d %s", body, r.Code, r.Body.String())
	}
	var d plugin.SecurityDecision
	jsonOf(t, r, &d)
	return d
}

var securityGETs = []string{"/api/v1/security/overview", "/api/v1/security/incidents", "/api/v1/security/decisions",
	"/api/v1/security/rules", "/api/v1/security/allowlist", "/api/v1/security/enforcers"}

func TestSecurityAuth(t *testing.T) {
	f := newSecFixture(t, true)
	for _, p := range securityGETs {
		for _, tok := range []string{"", "nope", "wl_plug_forged"} {
			if r := f.do("GET", p, tok, ""); r.Code != 401 {
				t.Errorf("GET %s with %q: %d; want 401", p, tok, r.Code)
			}
		}
		for _, tok := range []string{f.agent, f.plugin} {
			if r := f.do("GET", p, tok, ""); r.Code != 403 {
				t.Errorf("GET %s with scoped token: %d; want 403", p, r.Code)
			}
		}
		if r := f.do("GET", p, operatorToken, ""); r.Code != 200 {
			t.Errorf("GET %s: %d %s", p, r.Code, r.Body.String())
		}
	}
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/v1/security/decisions", `{"target":"8.8.8.8"}`},
		{"DELETE", "/api/v1/security/decisions/x", ""},
		{"POST", "/api/v1/security/incidents/x/action", `{"action":"dismiss"}`},
		{"PATCH", "/api/v1/security/rules/x", `{}`},
		{"POST", "/api/v1/security/allowlist", `{"cidr":"8.8.8.8"}`},
		{"DELETE", "/api/v1/security/allowlist/x", ""},
	} {
		for _, tok := range []string{"", f.plugin, f.agent} {
			if r := f.do(c.method, c.path, tok, c.body); r.Code != 401 && r.Code != 403 {
				t.Errorf("%s %s with %q: %d", c.method, c.path, tok, r.Code)
			}
		}
	}
	// Operators cannot use the plugin ingest route, agents cannot either.
	for _, tok := range []string{operatorToken, f.agent} {
		if r := f.do("POST", "/api/v1/ingest/decisions", tok, `{"decisions":[]}`); r.Code != 403 {
			t.Errorf("ingest decisions with non-plugin token: %d", r.Code)
		}
	}
	if r := f.do("POST", "/api/v1/ingest/decisions", "", `{"decisions":[]}`); r.Code != 401 {
		t.Errorf("unauthenticated ingest: %d", r.Code)
	}
}

func TestSecurityRulesDefaultToObserveAndPatch(t *testing.T) {
	f := newSecFixture(t, true)
	r := f.do("GET", "/api/v1/security/rules", operatorToken, "")
	var out struct {
		Rules           []plugin.SecurityRule `json:"rules"`
		DetectorEnabled bool                  `json:"detector_enabled"`
	}
	jsonOf(t, r, &out)
	if len(out.Rules) != 4 || !out.DetectorEnabled {
		t.Fatalf("rules = %+v", out)
	}
	for _, rl := range out.Rules {
		if rl.Mode != plugin.ModeObserve {
			t.Errorf("%s default mode %s", rl.ID, rl.Mode)
		}
	}
	p := f.do("PATCH", "/api/v1/security/rules/http-4xx-spray", operatorToken, `{"mode":"approve","threshold":50,"enabled":false,"ttl_sec":600}`)
	var rl plugin.SecurityRule
	jsonOf(t, p, &rl)
	if p.Code != 200 || rl.Mode != "approve" || rl.Threshold != 50 || rl.Enabled || rl.TTLSec != 600 {
		t.Fatalf("patch = %d %+v", p.Code, rl)
	}
	for name, body := range map[string]string{
		"bad mode": `{"mode":"yolo"}`, "bad action": `{"action":"watch"}`, "bad window": `{"window_sec":1}`,
		"bad threshold": `{"threshold":0}`, "bad ttl": `{"ttl_sec":-5}`, "unknown field": `{"id":"other"}`, "not json": `x`,
	} {
		if r := f.do("PATCH", "/api/v1/security/rules/http-4xx-spray", operatorToken, body); r.Code != 400 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body.String())
		}
	}
	if r := f.do("PATCH", "/api/v1/security/rules/nope", operatorToken, `{"mode":"observe"}`); r.Code != 404 {
		t.Errorf("unknown rule: %d", r.Code)
	}
}

func TestSecurityManualBlockRevokeAndSafetyGate(t *testing.T) {
	f := newSecFixture(t, true)
	d := f.block(t, `{"target":"203.0.113.9","ttl_sec":600,"reason":"abuse","category":"scanner"}`)
	if d.Status != "active" || d.Source != "operator" || d.Simulated || len(d.Receipts) != 1 || d.Receipts[0].Enforcer != "fw" ||
		d.ExpiresAt.Sub(d.CreatedAt) != 10*time.Minute {
		t.Fatalf("decision = %+v", d)
	}
	var list struct {
		Decisions []plugin.SecurityDecision `json:"decisions"`
	}
	jsonOf(t, f.do("GET", "/api/v1/security/decisions?status=active&target=203.0.113.9/32", operatorToken, ""), &list)
	if len(list.Decisions) != 1 || list.Decisions[0].ID != d.ID {
		t.Fatalf("list = %+v", list)
	}
	var ov plugin.SecurityOverview
	jsonOf(t, f.do("GET", "/api/v1/security/overview", operatorToken, ""), &ov)
	if ov.ActiveDecisions != 1 || ov.EnforcersTotal != 1 || ov.BreakerTripped == nil {
		t.Fatalf("overview = %+v", ov)
	}

	// The safety gate: 409 with a reason, and nothing reaches the enforcer.
	for _, target := range []string{"10.0.0.5", "192.168.1.1", "100.64.9.9", "127.0.0.1", "169.254.1.1", "224.0.0.1", "fd00::1", "104.16.1.1", "0.0.0.0/0"} {
		r := f.do("POST", "/api/v1/security/decisions", operatorToken, `{"target":"`+target+`"}`)
		var e struct {
			Error   string `json:"error"`
			Code    string `json:"code"`
			Refused bool   `json:"refused"`
		}
		jsonOf(t, r, &e)
		if r.Code != 409 || e.Error == "" || e.Code == "" || !e.Refused {
			t.Errorf("block %s: %d %s", target, r.Code, r.Body.String())
		}
	}
	// Bad input is 400, not 409.
	for name, body := range map[string]string{
		"junk": `{"target":"junk"}`, "empty": `{}`, "ttl": `{"target":"8.8.8.8","ttl_sec":-1}`, "ttl huge": `{"target":"8.8.8.8","ttl_sec":99999999}`,
		"action": `{"target":"8.8.8.8","action":"nuke"}`, "unknown": `{"target":"8.8.8.8","x":1}`, "cidr": `{"target":"8.8.8.0/99"}`,
	} {
		if r := f.do("POST", "/api/v1/security/decisions", operatorToken, body); r.Code != 400 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body.String())
		}
	}
	if len(f.enf.enforce) != 1 {
		t.Fatalf("enforcer saw %d requests", len(f.enf.enforce))
	}

	// A bound estate address is protected.
	ctx := context.Background()
	_ = f.store.UpsertEntities(ctx, []plugin.Entity{{ID: "host:web", Kind: "host", Name: "web", UpdatedAt: now}})
	_ = f.store.UpsertBindings(ctx, []plugin.AddressBinding{{EntityID: "host:web", IP: "203.0.113.50", Source: "static", Priority: 50, FirstSeen: now, LastSeen: now}})
	if r := f.do("POST", "/api/v1/security/decisions", operatorToken, `{"target":"203.0.113.50"}`); r.Code != 409 || !strings.Contains(r.Body.String(), "host:web") {
		t.Errorf("estate address: %d %s", r.Code, r.Body.String())
	}

	// Revoke propagates to the enforcer; a second revoke is a conflict.
	if r := f.do("DELETE", "/api/v1/security/decisions/"+d.ID, operatorToken, ""); r.Code != 200 {
		t.Fatalf("revoke: %d %s", r.Code, r.Body.String())
	}
	if len(f.enf.revoke) != 1 || f.enf.revoke[0].DecisionID != d.ID {
		t.Fatalf("enforcer revokes = %+v", f.enf.revoke)
	}
	if r := f.do("DELETE", "/api/v1/security/decisions/"+d.ID, operatorToken, ""); r.Code != 409 {
		t.Errorf("double revoke: %d", r.Code)
	}
	if r := f.do("DELETE", "/api/v1/security/decisions/nope", operatorToken, ""); r.Code != 404 {
		t.Errorf("unknown revoke: %d", r.Code)
	}
	if r := f.do("GET", "/api/v1/security/decisions?status=bogus", operatorToken, ""); r.Code != 400 {
		t.Errorf("bad status filter: %d", r.Code)
	}
	if r := f.do("GET", "/api/v1/security/decisions?target=junk", operatorToken, ""); r.Code != 400 {
		t.Errorf("bad target filter: %d", r.Code)
	}
	// Tokens never reach logs or responses.
	if strings.Contains(f.logs.String(), enforcerToken) || strings.Contains(f.logs.String(), operatorToken) {
		t.Fatal("a token was logged")
	}
}

func TestSecurityIncidentActions(t *testing.T) {
	f := newSecFixture(t, true)
	ctx := context.Background()
	mk := func(ip string) string {
		i, _, err := f.store.UpsertIncident(ctx, plugin.SecurityIncident{RuleID: "multi-domain-scanner", Category: "scanner", Severity: "medium",
			Source: "wayline-detector", Target: ip, Summary: "probing", LastSeen: now}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return i.ID
	}
	var list struct {
		Incidents []plugin.SecurityIncident `json:"incidents"`
	}
	a, b, c := mk("203.0.113.1"), mk("203.0.113.2"), mk("203.0.113.3")
	jsonOf(t, f.do("GET", "/api/v1/security/incidents?status=open", operatorToken, ""), &list)
	if len(list.Incidents) != 3 {
		t.Fatalf("open = %+v", list)
	}
	r := f.do("POST", "/api/v1/security/incidents/"+a+"/action", operatorToken, `{"action":"approve"}`)
	var out struct {
		Incident plugin.SecurityIncident  `json:"incident"`
		Decision *plugin.SecurityDecision `json:"decision"`
	}
	jsonOf(t, r, &out)
	if r.Code != 200 || out.Incident.Status != "approved" || out.Decision == nil || out.Decision.IncidentID != a || len(f.enf.enforce) != 1 {
		t.Fatalf("approve = %d %s", r.Code, r.Body.String())
	}
	if r := f.do("POST", "/api/v1/security/incidents/"+a+"/action", operatorToken, `{"action":"approve"}`); r.Code != 409 {
		t.Errorf("re-approve: %d", r.Code)
	}
	if r := f.do("POST", "/api/v1/security/incidents/"+b+"/action", operatorToken, `{"action":"dismiss"}`); r.Code != 200 {
		t.Errorf("dismiss: %d", r.Code)
	}
	if r := f.do("POST", "/api/v1/security/incidents/"+a+"/action", operatorToken, `{"action":"allowlist"}`); r.Code != 200 || len(f.enf.revoke) != 1 {
		t.Errorf("allowlist: %d, revokes %d", r.Code, len(f.enf.revoke))
	}
	if r := f.do("POST", "/api/v1/security/incidents/"+c+"/action", operatorToken, `{"action":"explode"}`); r.Code != 400 {
		t.Errorf("bad action: %d", r.Code)
	}
	if r := f.do("POST", "/api/v1/security/incidents/nope/action", operatorToken, `{"action":"dismiss"}`); r.Code != 404 {
		t.Errorf("unknown incident: %d", r.Code)
	}
	if r := f.do("GET", "/api/v1/security/incidents?status=bogus", operatorToken, ""); r.Code != 400 {
		t.Errorf("bad status: %d", r.Code)
	}
	// The allowlisted target now refuses a manual block, and the allowlist lists it.
	if r := f.do("POST", "/api/v1/security/decisions", operatorToken, `{"target":"203.0.113.1"}`); r.Code != 409 {
		t.Errorf("block allowlisted: %d", r.Code)
	}
}

func TestSecurityAllowlistCRUD(t *testing.T) {
	f := newSecFixture(t, false)
	r := f.do("POST", "/api/v1/security/allowlist", operatorToken, `{"cidr":"203.0.113.77/24","comment":"office"}`)
	var e plugin.AllowlistEntry
	jsonOf(t, r, &e)
	if r.Code != 201 || e.CIDR != "203.0.113.0/24" || e.Source != "operator" || e.Comment != "office" {
		t.Fatalf("add = %d %+v", r.Code, e)
	}
	for _, body := range []string{`{"cidr":"junk"}`, `{}`, `{"cidr":"8.8.8.8","x":1}`, `{"cidr":"8.8.8.8","comment":"` + strings.Repeat("x", 600) + `"}`} {
		if r := f.do("POST", "/api/v1/security/allowlist", operatorToken, body); r.Code != 400 {
			t.Errorf("%.40s: %d", body, r.Code)
		}
	}
	var list struct {
		Allowlist []plugin.AllowlistEntry `json:"allowlist"`
	}
	jsonOf(t, f.do("GET", "/api/v1/security/allowlist", operatorToken, ""), &list)
	if len(list.Allowlist) != 1 {
		t.Fatalf("list = %+v", list)
	}
	if r := f.do("DELETE", "/api/v1/security/allowlist/"+e.ID, operatorToken, ""); r.Code != 200 {
		t.Errorf("delete: %d", r.Code)
	}
	if r := f.do("DELETE", "/api/v1/security/allowlist/"+e.ID, operatorToken, ""); r.Code != 404 {
		t.Errorf("delete again: %d", r.Code)
	}
}

func TestSecurityEnforcersEndpoint(t *testing.T) {
	f := newSecFixture(t, true)
	f.svc.Tick(context.Background()) // polls status
	var out struct {
		Enforcers []plugin.EnforcerStatus `json:"enforcers"`
	}
	jsonOf(t, f.do("GET", "/api/v1/security/enforcers", operatorToken, ""), &out)
	if len(out.Enforcers) != 1 || out.Enforcers[0].Name != "fw" || !out.Enforcers[0].Healthy || out.Enforcers[0].Mode != "enforce" {
		t.Fatalf("enforcers = %+v", out)
	}
	if strings.Contains(f.do("GET", "/api/v1/security/enforcers", operatorToken, "").Body.String(), enforcerToken) {
		t.Fatal("enforcer token in response")
	}
	none := newSecFixture(t, false)
	var o2 struct {
		Enforcers []plugin.EnforcerStatus `json:"enforcers"`
	}
	jsonOf(t, none.do("GET", "/api/v1/security/enforcers", operatorToken, ""), &o2)
	if o2.Enforcers == nil || len(o2.Enforcers) != 0 {
		t.Fatalf("no enforcers = %+v", o2)
	}
	// Without an enforcer a manual decision is only a record.
	if d := none.block(t, `{"target":"203.0.113.9"}`); !d.Simulated || len(d.Receipts) != 0 {
		t.Fatalf("decision without enforcer = %+v", d)
	}
}

func TestIngestDecisionsFromPlugin(t *testing.T) {
	f := newSecFixture(t, true)
	body := `{"decisions":[{"target":"203.0.113.9","scope":"ip","action":"block","reason":"intel","category":"bot","expires_at":"2026-03-10T14:00:00Z","external_url":"https://intel.example/x"},
		{"target":"198.51.100.0/24","action":"watch","source":"intel-feed"}]}`
	r := f.do("POST", "/api/v1/ingest/decisions", f.plugin, body)
	if r.Code != 202 || !strings.Contains(r.Body.String(), `"accepted":2`) {
		t.Fatalf("ingest = %d %s", r.Code, r.Body.String())
	}
	var list struct {
		Decisions []plugin.SecurityDecision `json:"decisions"`
	}
	jsonOf(t, f.do("GET", "/api/v1/security/decisions", operatorToken, ""), &list)
	if len(list.Decisions) != 2 {
		t.Fatalf("decisions = %+v", list)
	}
	for _, d := range list.Decisions {
		if d.Source != "intel-feed" {
			t.Errorf("source = %q; want the token identity", d.Source)
		}
	}
	if len(f.enf.enforce) != 0 {
		t.Fatal("ingested decision was enforced")
	}
	// The plugin shows up as recently active.
	if ps, _ := f.store.ListPlugins(context.Background()); len(ps) != 1 || ps[0].ID != "intel-feed" {
		t.Fatalf("plugins = %+v", ps)
	}
	for name, bad := range map[string]string{
		"spoofed source": `{"decisions":[{"target":"8.8.8.8","action":"block","source":"operator"}]}`,
		"bad target":     `{"decisions":[{"target":"junk","action":"block"}]}`,
		"bad action":     `{"decisions":[{"target":"8.8.8.8","action":"nuke"}]}`,
		"js url":         `{"decisions":[{"target":"8.8.8.8","action":"block","external_url":"javascript:alert(1)"}]}`,
		"cred url":       `{"decisions":[{"target":"8.8.8.8","action":"block","external_url":"https://a:b@x.example"}]}`,
		"unknown field":  `{"decisions":[{"target":"8.8.8.8","action":"block","evil":1}]}`,
		"unknown top":    `{"decisions":[],"x":1}`,
		"not json":       `nope`,
	} {
		if r := f.do("POST", "/api/v1/ingest/decisions", f.plugin, bad); r.Code != 400 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body.String())
		}
	}
	// A token named like a built-in source is refused.
	reserved, _, _ := f.store.CreateToken(context.Background(), plugin.TokenPlugin, "Operator")
	if r := f.do("POST", "/api/v1/ingest/decisions", reserved, `{"decisions":[]}`); r.Code != 403 {
		t.Errorf("reserved token name: %d", r.Code)
	}
	// Size limits.
	var sb strings.Builder
	sb.WriteString(`{"decisions":[`)
	for i := 0; i < 1001; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`{"target":"8.8.8.8","action":"block"}`)
	}
	sb.WriteString(`]}`)
	if r := f.do("POST", "/api/v1/ingest/decisions", f.plugin, sb.String()); r.Code != 413 {
		t.Errorf("batch too large: %d", r.Code)
	}
	if r := f.do("POST", "/api/v1/ingest/decisions", f.plugin, `{"decisions":[],"pad":"`+strings.Repeat("x", 9<<20)+`"}`); r.Code != 413 && r.Code != 400 {
		t.Errorf("body too large: %d", r.Code)
	}
}

func TestSecurityRoutesWorkWithoutConfiguredSecurity(t *testing.T) {
	// The default fixture has no security block and no explicit service: the
	// read-only endpoints still answer, and the detector is reported as off.
	f := newFixture(t, "")
	for _, p := range securityGETs {
		if r := f.do("GET", p, operatorToken, ""); r.Code != 200 {
			t.Errorf("GET %s: %d %s", p, r.Code, r.Body.String())
		}
	}
	var out struct {
		Rules           []plugin.SecurityRule `json:"rules"`
		DetectorEnabled bool                  `json:"detector_enabled"`
	}
	jsonOf(t, f.do("GET", "/api/v1/security/rules", operatorToken, ""), &out)
	if out.DetectorEnabled || len(out.Rules) != 0 {
		t.Fatalf("rules = %+v", out)
	}
}

var _ = pluginsdk.APIVersion

func TestSecurityPermanentDecisionsAndRuleTTLZero(t *testing.T) {
	f := newSecFixture(t, true)
	// ttl_sec 0 on a rule means permanent decisions.
	p := f.do("PATCH", "/api/v1/security/rules/http-4xx-spray", operatorToken, `{"ttl_sec":0}`)
	var rl plugin.SecurityRule
	jsonOf(t, p, &rl)
	if p.Code != 200 || rl.TTLSec != 0 {
		t.Fatalf("patch ttl 0 = %d %s", p.Code, p.Body.String())
	}
	// The overview reports that decisions auto-unblock by default.
	var ov plugin.SecurityOverview
	jsonOf(t, f.do("GET", "/api/v1/security/overview", operatorToken, ""), &ov)
	if !ov.AutoUnblock {
		t.Fatalf("overview = %+v", ov)
	}
	// A timed decision carries expires_at; the JSON of a permanent one omits it.
	d := f.block(t, `{"target":"203.0.113.9","ttl_sec":600}`)
	if d.Permanent() {
		t.Fatalf("timed decision is permanent: %+v", d)
	}
	perm := plugin.SecurityDecision{ID: "x", Target: "203.0.113.1"}
	b, _ := json.Marshal(perm)
	if strings.Contains(string(b), "expires_at") {
		t.Fatalf("permanent decision json = %s", b)
	}
}

func TestSecurityPolicyEndpoints(t *testing.T) {
	f := newSecFixture(t, false)
	var p plugin.SecurityPolicy
	jsonOf(t, f.do("GET", "/api/v1/security/policy", operatorToken, ""), &p)
	if p.AutoBlockMinSeverity != "medium" || !p.AutoUnblock {
		t.Fatalf("default = %+v", p)
	}
	for _, body := range []string{`{"auto_block_min_severity":"urgent"}`, `{}`, `{"auto_block_min_severity":""}`} {
		if r := f.do("PATCH", "/api/v1/security/policy", operatorToken, body); r.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d", body, r.Code)
		}
	}
	r := f.do("PATCH", "/api/v1/security/policy", operatorToken, `{"auto_block_min_severity":"high","auto_unblock":false}`)
	jsonOf(t, r, &p)
	if r.Code != 200 || p.AutoBlockMinSeverity != "high" || p.AutoUnblock {
		t.Fatalf("patch = %d %+v", r.Code, p)
	}
	var ov plugin.SecurityOverview
	jsonOf(t, f.do("GET", "/api/v1/security/overview", operatorToken, ""), &ov)
	if ov.AutoBlockMinSeverity != "high" || ov.AutoUnblock {
		t.Fatalf("overview = %+v", ov)
	}
	if r := f.do("PATCH", "/api/v1/security/policy", "", `{"auto_block_min_severity":"off"}`); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated = %d", r.Code)
	}
}

func TestPluginRulesReplaceAtomicallyPerSource(t *testing.T) {
	f := newSecFixture(t, false)
	post := func(tok, body string) int { return f.do("POST", "/api/v1/plugins/rules", tok, body).Code }
	if c := post("", `{"rules":[]}`); c != 401 {
		t.Fatalf("unauthenticated: %d", c)
	}
	for _, tok := range []string{operatorToken, f.agent} {
		if c := post(tok, `{"rules":[]}`); c != 403 {
			t.Fatalf("non-plugin token: %d", c)
		}
	}
	if c := post(f.plugin, `{"source":"someone-else","rules":[]}`); c != 400 {
		t.Fatalf("foreign source: %d", c)
	}
	if c := post(f.plugin, `{"rules":[{"id":""}]}`); c != 400 {
		t.Fatalf("empty id: %d", c)
	}
	if c := post(f.plugin, `{"rules":[{"id":"a"},{"id":"a"}]}`); c != 400 {
		t.Fatalf("duplicate id: %d", c)
	}
	if c := post(f.plugin, `{"source":"intel-feed","rules":[{"id":"r1","collection":"c1","name":"One","enabled":true,"read_only":false},{"id":"r2","collection":"c1","enabled":true}]}`); c != 200 {
		t.Fatalf("push: %d", c)
	}
	// A second source must survive the first source's replacement.
	other, _, _ := f.store.CreateToken(context.Background(), plugin.TokenPlugin, "other-ids")
	if c := post(other, `{"rules":[{"id":"x","collection":"k","enabled":true}]}`); c != 200 {
		t.Fatalf("other push: %d", c)
	}
	list := func() []plugin.ExternalSecurityRule {
		var out struct {
			Rules    []plugin.SecurityRule         `json:"rules"`
			External []plugin.ExternalSecurityRule `json:"external_rules"`
		}
		jsonOf(t, f.do("GET", "/api/v1/security/rules", operatorToken, ""), &out)
		if len(out.Rules) == 0 {
			t.Fatal("built-in rules missing")
		}
		return out.External
	}
	ext := list()
	if len(ext) != 3 {
		t.Fatalf("external = %+v", ext)
	}
	for _, e := range ext {
		if !e.ReadOnly || e.Source == "" {
			t.Fatalf("rule not read-only / sourced: %+v", e)
		}
	}
	if c := post(f.plugin, `{"rules":[{"id":"r2","collection":"c1","enabled":true}]}`); c != 200 {
		t.Fatalf("replace: %d", c)
	}
	ext = list()
	if len(ext) != 2 {
		t.Fatalf("after replace = %+v", ext)
	}
	for _, e := range ext {
		if e.ID == "r1" {
			t.Fatalf("removed rule survived: %+v", e)
		}
	}
	if c := post(f.plugin, `{"rules":[]}`); c != 200 {
		t.Fatalf("clear: %d", c)
	}
	if ext = list(); len(ext) != 1 || ext[0].Source != "other-ids" {
		t.Fatalf("after clear = %+v", ext)
	}
}

func TestPluginRulesCapAndPatchGuard(t *testing.T) {
	f := newSecFixture(t, false)
	var b strings.Builder
	b.WriteString(`{"rules":[`)
	for i := 0; i <= plugin.MaxExternalRules; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"id":"r%d"}`, i)
	}
	b.WriteString("]}")
	if r := f.do("POST", "/api/v1/plugins/rules", f.plugin, b.String()); r.Code != 413 {
		t.Fatalf("over cap: %d", r.Code)
	}
	if r := f.do("POST", "/api/v1/plugins/rules", f.plugin, `{"rules":[{"id":"ext-1","enabled":true}]}`); r.Code != 200 {
		t.Fatalf("push: %d", r.Code)
	}
	r := f.do("PATCH", "/api/v1/security/rules/ext-1", operatorToken, `{"enabled":false}`)
	if r.Code != 403 || !strings.Contains(r.Body.String(), "read-only") {
		t.Fatalf("patch external: %d %s", r.Code, r.Body.String())
	}
	if r := f.do("PATCH", "/api/v1/security/rules/nope", operatorToken, `{"mode":"observe"}`); r.Code != 404 {
		t.Fatalf("unknown rule: %d", r.Code)
	}
}

func TestPluginReadsFlowsAndEntities(t *testing.T) {
	f := newSecFixture(t, false)
	for _, p := range []string{"/api/v1/flows", "/api/v1/entities"} {
		if r := f.do("GET", p, f.plugin, ""); r.Code != 200 {
			t.Errorf("GET %s with plugin token: %d", p, r.Code)
		}
		if r := f.do("GET", p, operatorToken, ""); r.Code != 200 {
			t.Errorf("GET %s with operator token: %d", p, r.Code)
		}
		if r := f.do("GET", p, f.agent, ""); r.Code != 403 {
			t.Errorf("GET %s with agent token: %d; want 403", p, r.Code)
		}
		for _, tok := range []string{"", "nope", "wl_plug_forged"} {
			if r := f.do("GET", p, tok, ""); r.Code != 401 {
				t.Errorf("GET %s with %q: %d; want 401", p, tok, r.Code)
			}
		}
	}
	// Other read routes stay operator-only.
	if r := f.do("GET", "/api/v1/overview", f.plugin, ""); r.Code != 403 {
		t.Errorf("overview with plugin token: %d; want 403", r.Code)
	}
}

func TestIngestIncidentsFromPlugin(t *testing.T) {
	f := newSecFixture(t, true)
	body := `{"incidents":[{"rule_id":"net:metadata","category":"network-rule","severity":"High","target":"169.254.169.254","summary":"container reached metadata","hosts":["pod-a"],"source":"intel-feed","status":"dismissed","decision_id":"x"}]}`
	r := f.do("POST", "/api/v1/ingest/incidents", f.plugin, body)
	if r.Code != 202 || !strings.Contains(r.Body.String(), `"accepted":1`) || !strings.Contains(r.Body.String(), `"created":1`) {
		t.Fatalf("ingest = %d %s", r.Code, r.Body.String())
	}
	// A repeat inside the cooldown merges instead of creating.
	r = f.do("POST", "/api/v1/ingest/incidents", f.plugin, body)
	if r.Code != 202 || !strings.Contains(r.Body.String(), `"created":0`) {
		t.Fatalf("repeat = %d %s", r.Code, r.Body.String())
	}
	var list struct {
		Incidents []plugin.SecurityIncident `json:"incidents"`
	}
	jsonOf(t, f.do("GET", "/api/v1/security/incidents", operatorToken, ""), &list)
	if len(list.Incidents) != 1 {
		t.Fatalf("incidents = %+v", list.Incidents)
	}
	if i := list.Incidents[0]; i.Source != "intel-feed" || i.Severity != "high" || i.Status != plugin.IncidentOpen || i.DecisionID != "" {
		t.Errorf("incident = %+v", i)
	}
	if len(f.enf.enforce) != 0 {
		t.Fatal("ingested incident was enforced")
	}
	long := strings.Repeat("x", 2000)
	for name, bad := range map[string]string{
		"spoofed source": `{"incidents":[{"rule_id":"r","severity":"low","target":"8.8.8.8","summary":"s","source":"operator"}]}`,
		"no rule":        `{"incidents":[{"severity":"low","target":"8.8.8.8","summary":"s"}]}`,
		"bad target":     `{"incidents":[{"rule_id":"r","severity":"low","target":"junk","summary":"s"}]}`,
		"bad severity":   `{"incidents":[{"rule_id":"r","severity":"urgent","target":"8.8.8.8","summary":"s"}]}`,
		"no summary":     `{"incidents":[{"rule_id":"r","severity":"low","target":"8.8.8.8","summary":" "}]}`,
		"long summary":   `{"incidents":[{"rule_id":"r","severity":"low","target":"8.8.8.8","summary":"` + long + `"}]}`,
		"long category":  `{"incidents":[{"rule_id":"r","severity":"low","target":"8.8.8.8","summary":"s","category":"` + long + `"}]}`,
		"long host":      `{"incidents":[{"rule_id":"r","severity":"low","target":"8.8.8.8","summary":"s","hosts":["` + long + `"]}]}`,
		"unknown field":  `{"incidents":[{"rule_id":"r","evil":1}]}`,
	} {
		if r := f.do("POST", "/api/v1/ingest/incidents", f.plugin, bad); r.Code != 400 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body.String())
		}
	}
	for _, name := range []string{"Operator", "wayline", "wayline-detector", "config"} {
		reserved, _, _ := f.store.CreateToken(context.Background(), plugin.TokenPlugin, name)
		if r := f.do("POST", "/api/v1/ingest/incidents", reserved, `{"incidents":[]}`); r.Code != 403 {
			t.Errorf("reserved token %q: %d", name, r.Code)
		}
	}
	for _, tok := range []string{f.agent, operatorToken} {
		if r := f.do("POST", "/api/v1/ingest/incidents", tok, `{"incidents":[]}`); r.Code != 403 {
			t.Errorf("non-plugin token: %d; want 403", r.Code)
		}
	}
	for _, tok := range []string{"", "nope", "wl_plug_forged"} {
		if r := f.do("POST", "/api/v1/ingest/incidents", tok, `{"incidents":[]}`); r.Code != 401 {
			t.Errorf("token %q: %d; want 401", tok, r.Code)
		}
	}
	var sb strings.Builder
	sb.WriteString(`{"incidents":[`)
	for i := 0; i < 501; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`{"rule_id":"r","severity":"low","target":"8.8.8.8","summary":"s"}`)
	}
	sb.WriteString(`]}`)
	if r := f.do("POST", "/api/v1/ingest/incidents", f.plugin, sb.String()); r.Code != 413 {
		t.Errorf("oversize batch: %d; want 413", r.Code)
	}
}
