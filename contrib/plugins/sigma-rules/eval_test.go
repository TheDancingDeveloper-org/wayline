package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/TheDancingDeveloper-org/wayline/internal/api"
	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/security"
	"github.com/TheDancingDeveloper-org/wayline/internal/store/sqlite"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

func testSet(t *testing.T, bodies ...string) *RuleSet {
	t.Helper()
	var files []SourceFile
	for i, b := range bodies {
		files = append(files, SourceFile{Collection: "c", Name: string(rune('a'+i)) + ".yml", Data: []byte(b)})
	}
	set, errs := BuildRuleSet(files)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	return set
}

func defaults() EvalConfig {
	return EvalConfig{MinLevel: "low", DisabledIDs: map[string]bool{}, Cooldown: 10 * time.Minute}
}

func TestSeverityMapping(t *testing.T) {
	for in, want := range map[string]string{"critical": "critical", "HIGH": "high", "medium": "medium", "low": "low",
		"informational": "low", "": "medium", "weird": "medium"} {
		if got := severity(in); got != want {
			t.Errorf("severity(%q) = %q; want %q", in, got, want)
		}
	}
}

func TestEvaluateWebAndFlows(t *testing.T) {
	set := testSet(t, ruleWebTraversal, ruleWebShell, ruleFirewallCleartext, ruleWindows)
	ev := &Evaluator{Cfg: defaults()}
	tel := Telemetry{
		HTTP: []plugin.HttpEvent{
			{Time: t0, Host: "a.test", Method: "GET", Path: "/a/../b?secret=1", Status: 200, ClientIP: "203.0.113.5"},
			{Time: t0.Add(time.Second), Host: "a.test", Method: "GET", Path: "/c/../d", Status: 200, ClientIP: "203.0.113.5"},
			{Time: t0, Host: "a.test", Method: "POST", Path: "/x/c99.php", Status: 200, ClientIP: "203.0.113.6"},
			{Time: t0, Host: "a.test", Method: "GET", Path: "/a/../b", Status: 200, ClientIP: "not-an-ip"},
		},
		Flows: []plugin.FlowEvent{{Time: t0, SrcIP: "198.51.100.2", DstIP: "192.0.2.4", Protocol: "tcp", DstPort: 23}},
	}
	incs := ev.Evaluate(set, tel)
	if len(incs) != 3 {
		t.Fatalf("incidents = %+v", incs)
	}
	byRule := map[string]plugin.SecurityIncident{}
	for _, i := range incs {
		byRule[i.RuleID+"|"+i.Target] = i
	}
	tr := byRule["sigma:0c0a0e0a-0001-4a9d-9a3c-111111111111|203.0.113.5"]
	if tr.HitCount != 2 || tr.Severity != "high" || tr.Category != "web-rule" || len(tr.SamplePaths) != 2 || tr.SamplePaths[0] != "/a/../b" ||
		strings.Contains(tr.Summary, "secret") || len(tr.Domains) != 1 || !tr.LastSeen.After(tr.FirstSeen) {
		t.Errorf("traversal incident = %+v", tr)
	}
	if sh := byRule["sigma:0c0a0e0a-0002-4a9d-9a3c-222222222222|203.0.113.6"]; sh.Severity != "critical" {
		t.Errorf("webshell = %+v", sh)
	}
	if fw := byRule["sigma:0c0a0e0a-0005-4a9d-9a3c-555555555555|198.51.100.2"]; fw.Category != "network-rule" || fw.Severity != "low" || fw.Target != "198.51.100.2" {
		t.Errorf("firewall = %+v", fw)
	}
}

func TestEvaluateFilters(t *testing.T) {
	set := testSet(t, ruleWebTraversal, ruleWebShell, ruleFirewallCleartext)
	tel := Telemetry{
		HTTP: []plugin.HttpEvent{
			{Time: t0, Host: "a", Method: "GET", Path: "/a/../b", Status: 200, ClientIP: "203.0.113.5"},
			{Time: t0, Host: "a", Method: "POST", Path: "/c99.php", Status: 200, ClientIP: "203.0.113.6"},
		},
		Flows: []plugin.FlowEvent{{Time: t0, SrcIP: "198.51.100.2", DstIP: "192.0.2.4", Protocol: "tcp", DstPort: 23}},
	}
	for name, mutate := range map[string]func(*EvalConfig){
		"min level high":  func(c *EvalConfig) { c.MinLevel = "high" },
		"min critical":    func(c *EvalConfig) { c.MinLevel = "critical" },
		"allow ip":        func(c *EvalConfig) { c.AllowIPs = []netip.Addr{netip.MustParseAddr("203.0.113.5")} },
		"allow cidr":      func(c *EvalConfig) { c.AllowCIDRs = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")} },
		"disabled id":     func(c *EvalConfig) { c.DisabledIDs["0c0a0e0a-0001-4a9d-9a3c-111111111111"] = true },
		"disabled ruleid": func(c *EvalConfig) { c.DisabledIDs["sigma:0c0a0e0a-0001-4a9d-9a3c-111111111111"] = true },
	} {
		cfg := defaults()
		mutate(&cfg)
		got := len((&Evaluator{Cfg: cfg}).Evaluate(set, tel))
		want := map[string]int{"min level high": 2, "min critical": 1, "allow ip": 2, "allow cidr": 1, "disabled id": 2, "disabled ruleid": 2}[name]
		if got != want {
			t.Errorf("%s: %d incidents; want %d", name, got, want)
		}
	}
	// A flow whose destination is allowlisted is skipped too.
	cfg := defaults()
	cfg.AllowIPs = []netip.Addr{netip.MustParseAddr("192.0.2.4")}
	if n := len((&Evaluator{Cfg: cfg}).Evaluate(set, Telemetry{Flows: tel.Flows})); n != 0 {
		t.Errorf("allowlisted destination fired: %d", n)
	}
}

func TestFreshCooldown(t *testing.T) {
	now := t0
	ev := &Evaluator{Cfg: defaults(), Now: func() time.Time { return now }}
	in := []plugin.SecurityIncident{{RuleID: "r", Target: "1.1.1.1"}, {RuleID: "r", Target: "2.2.2.2"}}
	if got := ev.Fresh(in); len(got) != 2 {
		t.Fatalf("first = %d", len(got))
	}
	now = now.Add(time.Minute)
	if got := ev.Fresh(in); len(got) != 0 {
		t.Fatalf("repeat = %d", len(got))
	}
	now = now.Add(10 * time.Minute)
	if got := ev.Fresh(in); len(got) != 2 {
		t.Fatalf("after cooldown = %d", len(got))
	}
}

func TestBuildCatalogue(t *testing.T) {
	set, _ := BuildRuleSet([]SourceFile{
		{Collection: "webserver_generic", Name: "a", Data: []byte(ruleWebTraversal)},
		{Collection: "webserver_generic", Name: "b", Data: []byte(ruleWebShell)},
		{Collection: "proxy_generic", Name: "c", Data: []byte(ruleProxyUA)},
		{Collection: "firewall", Name: "d", Data: []byte(ruleFirewallCleartext)},
		{Collection: "process_creation", Name: "e", Data: []byte(ruleWindows)},
		{Collection: "webserver_generic", Name: "f", Data: []byte(ruleAggregation)},
	})
	cfg := defaults()
	cfg.MinLevel = "high"
	out := BuildCatalogue(set, cfg)
	got := map[string]plugin.ExternalSecurityRule{}
	for _, r := range out {
		got[r.ID] = r
		if len(r.ID) > 200 || len(r.Description) > maxDescription || !utf8.ValidString(r.Description) {
			t.Errorf("bad rule %q", r.ID)
		}
	}
	check := func(id, cat string, enabled bool) plugin.ExternalSecurityRule {
		r, ok := got[id]
		if !ok || r.Category != cat || r.Enabled != enabled {
			t.Errorf("%s = %+v (present %v); want %s enabled=%v", id, r, ok, cat, enabled)
		}
		return r
	}
	tr := check("sigma:0c0a0e0a-0001-4a9d-9a3c-111111111111", "web-rule", true)
	if !strings.Contains(tr.Description, "attack.t1190") || !strings.Contains(tr.Description, "Level: high") || tr.Collection != "webserver_generic" {
		t.Errorf("traversal = %+v", tr)
	}
	check("sigma:0c0a0e0a-0002-4a9d-9a3c-222222222222", "web-rule", true)
	check("sigma:0c0a0e0a-0005-4a9d-9a3c-555555555555", "network-rule", false) // level low < high
	for _, id := range []string{"sigma:0c0a0e0a-0004-4a9d-9a3c-444444444444", "sigma:0c0a0e0a-0007-4a9d-9a3c-777777777777", "sigma:0c0a0e0a-0008-4a9d-9a3c-888888888888"} {
		r := check(id, "unsupported", false)
		if !strings.HasSuffix(r.Description, " [unsupported logsource/condition]") {
			t.Errorf("%s description = %q", id, r.Description)
		}
	}
	check("collection:webserver_generic", "collection", true)
	check("collection:firewall", "collection", true)
	if !strings.HasPrefix(got["collection:webserver_generic"].Description, "3 rules, 2 evaluated") {
		t.Errorf("header = %+v", got["collection:webserver_generic"])
	}
	cfg.DisabledIDs["0c0a0e0a-0002-4a9d-9a3c-222222222222"] = true
	for _, r := range BuildCatalogue(set, cfg) {
		if r.ID == "sigma:0c0a0e0a-0002-4a9d-9a3c-222222222222" && (r.Enabled || r.Category != "web-rule") {
			t.Errorf("disabled rule = %+v", r)
		}
	}
	if BuildCatalogue(nil, cfg) != nil {
		t.Error("nil set")
	}
}

func TestCatalogueBounded(t *testing.T) {
	var files []SourceFile
	for i := 0; i < 1200; i++ {
		body := strings.Replace(ruleWindows, "0c0a0e0a-0007-4a9d-9a3c-777777777777", "id-"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+strings.Repeat("y", i/26), 1)
		files = append(files, SourceFile{Collection: "w", Name: "f.yml", Data: []byte(body)})
	}
	files = append(files, SourceFile{Collection: "w", Name: "live.yml", Data: []byte(ruleWebShell)})
	set, _ := BuildRuleSet(files)
	out := BuildCatalogue(set, defaults())
	if len(out) > plugin.MaxExternalRules {
		t.Fatalf("%d rules", len(out))
	}
	live := false
	for _, r := range out {
		live = live || r.Category == "web-rule"
	}
	if !live {
		t.Error("evaluatable rule shed before unsupported rules")
	}
}

// liveServer runs a real Wayline API with security enabled.
func liveServer(t *testing.T) (*httptest.Server, string, string) {
	t.Helper()
	const opToken = "operator-SECRET-aaaa"
	cfg, err := config.Loader{}.Parse([]byte("auth:\n  operator_token: " + opToken + "\nsecurity:\n  enabled: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return t0 }
	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "w.db"), sqlite.WithClock(now))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	log := slog.New(slog.DiscardHandler)
	svc, err := security.New(security.Options{Store: st, Config: cfg.Security, Logger: log, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Seed(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.New(api.Options{Config: cfg, Store: st, Logger: log, Now: now, Security: svc,
		UI: http.NotFoundHandler()}).Handler())
	t.Cleanup(srv.Close)
	tok, _, err := st.CreateToken(context.Background(), plugin.TokenPlugin, "sigma-rules")
	if err != nil {
		t.Fatal(err)
	}
	return srv, tok, opToken
}

func getJSON(t *testing.T, url, tok string, v any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s = %d", url, resp.StatusCode)
	}
	if err := jsonDecode(resp.Body, v); err != nil {
		t.Fatal(err)
	}
}

func TestEndToEndAgainstWayline(t *testing.T) {
	srv, tok, opToken := liveServer(t)
	ctx := context.Background()
	client, err := pluginsdk.NewClient(srv.URL, pluginsdk.NewToken(tok))
	if err != nil {
		t.Fatal(err)
	}
	// Telemetry for the live server, as an agent would have sent it.
	if _, err := client.PushHTTP(ctx, []plugin.HttpEvent{
		{Time: t0.Add(-time.Minute), Observer: "edge", Host: "a.test", Method: "GET", Path: "/f/../etc", Status: 200, ClientIP: "203.0.113.5"},
		{Time: t0.Add(-time.Minute), Observer: "edge", Host: "a.test", Method: "POST", Path: "/up/c99.php", Status: 200, ClientIP: "203.0.113.6"},
		{Time: t0.Add(-time.Minute), Observer: "edge", Host: "a.test", Method: "GET", Path: "/fine", Status: 200, ClientIP: "203.0.113.7"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PushFlows(ctx, []plugin.FlowEvent{
		{Time: t0.Add(-time.Minute), Observer: "o", SrcIP: "198.51.100.2", DstIP: "192.0.2.4", Protocol: "tcp", DstPort: 23, Bytes: 1, Packets: 1},
	}); err != nil {
		t.Fatal(err)
	}

	// Rules arrive through the hermetic archive URL, like upstream.
	tb := tarball(t, map[string]string{
		"sigma-master/rules/web/webserver_generic/a.yml": ruleWebTraversal,
		"sigma-master/rules/web/webserver_generic/b.yml": ruleWebShell,
		"sigma-master/rules/web/proxy_generic/c.yml":     ruleProxyUA,
		"sigma-master/rules/network/firewall/d.yml":      ruleFirewallCleartext,
		"sigma-master/rules/web/webserver_generic/e.yml": ruleAggregation,
	})
	arch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(tb) }))
	defer arch.Close()
	cfg, err := LoadConfig(func(k string) string {
		return map[string]string{"SIGMA_ARCHIVE_URL": arch.URL + "/tar.gz/master", "SIGMA_EVAL_WINDOW": "10m"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	p := NewPlugin(cfg, slog.New(slog.DiscardHandler))
	if err := p.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	n, err := p.SyncRules(ctx, client)
	if err != nil || n != 8 { // 3 collection headers + 5 rules
		t.Fatalf("sync = %d, %v", n, err)
	}
	var rules struct {
		Rules []struct {
			ID         string `json:"id"`
			Source     string `json:"source"`
			Collection string `json:"collection"`
			Category   string `json:"category"`
			Enabled    bool   `json:"enabled"`
			ReadOnly   bool   `json:"read_only"`
		} `json:"external_rules"`
	}
	getJSON(t, srv.URL+"/api/v1/security/rules", opToken, &rules)
	got := map[string]bool{}
	for _, r := range rules.Rules {
		if r.Source != "sigma-rules" {
			continue
		}
		got[r.Collection+"/"+r.Category+"/"+r.ID] = r.Enabled
		if !r.ReadOnly {
			t.Errorf("rule %s not read-only", r.ID)
		}
	}
	for id, want := range map[string]bool{
		"webserver_generic/web-rule/sigma:0c0a0e0a-0001-4a9d-9a3c-111111111111":    true,
		"firewall/network-rule/sigma:0c0a0e0a-0005-4a9d-9a3c-555555555555":         true,
		"proxy_generic/unsupported/sigma:0c0a0e0a-0004-4a9d-9a3c-444444444444":     false,
		"webserver_generic/unsupported/sigma:0c0a0e0a-0008-4a9d-9a3c-888888888888": false,
		"firewall/collection/collection:firewall":                                  true,
	} {
		if en, ok := got[id]; !ok || en != want {
			t.Errorf("synced %s = %v (present %v); want %v", id, en, ok, want)
		}
	}

	ev := &Evaluator{Cfg: cfg.Eval}
	sent, err := p.EvalOnce(ctx, client, ev)
	if err != nil || sent != 3 {
		t.Fatalf("eval sent %d, %v", sent, err)
	}
	var incs struct {
		Incidents []plugin.SecurityIncident `json:"incidents"`
	}
	getJSON(t, srv.URL+"/api/v1/security/incidents", opToken, &incs)
	targets := map[string]string{}
	for _, i := range incs.Incidents {
		targets[i.Target] = i.RuleID
		if i.Source != "sigma-rules" || i.Status != plugin.IncidentOpen {
			t.Errorf("incident = %+v", i)
		}
	}
	for tgt, rule := range map[string]string{
		"203.0.113.5": "sigma:0c0a0e0a-0001-4a9d-9a3c-111111111111", "203.0.113.6": "sigma:0c0a0e0a-0002-4a9d-9a3c-222222222222",
		"198.51.100.2": "sigma:0c0a0e0a-0005-4a9d-9a3c-555555555555",
	} {
		if targets[tgt] != rule {
			t.Errorf("target %s rule = %q; want %q (all: %v)", tgt, targets[tgt], rule, targets)
		}
	}
	// A repeat inside the cooldown sends nothing, and nothing was blocked.
	if n, err := p.EvalOnce(ctx, client, ev); err != nil || n != 0 {
		t.Fatalf("repeat sent %d, %v", n, err)
	}
	var decs struct {
		Decisions []plugin.SecurityDecision `json:"decisions"`
	}
	getJSON(t, srv.URL+"/api/v1/security/decisions", opToken, &decs)
	if len(decs.Decisions) != 0 {
		t.Errorf("decisions = %+v", decs.Decisions)
	}
}

type stubClient struct {
	httpErr, flowErr error
	pushed           []plugin.SecurityIncident
}

func (s *stubClient) PushRules(context.Context, []plugin.ExternalSecurityRule) (int, error) {
	return 0, nil
}

func (s *stubClient) PushIncidents(_ context.Context, in []plugin.SecurityIncident) (int, error) {
	s.pushed = append(s.pushed, in...)
	return len(in), nil
}

func (s *stubClient) ListHTTPEvents(context.Context, string, int) ([]plugin.HttpEvent, error) {
	return []plugin.HttpEvent{{Time: t0, Host: "a", Method: "POST", Path: "/c99.php", Status: 200, ClientIP: "203.0.113.6"}}, s.httpErr
}

func (s *stubClient) ListFlows(context.Context, string, int) ([]plugin.FlowEvent, error) {
	return []plugin.FlowEvent{{Time: t0, SrcIP: "198.51.100.2", DstIP: "192.0.2.4", Protocol: "tcp", DstPort: 23}}, s.flowErr
}

func TestEvalOnceSurvivesOneFailingRead(t *testing.T) {
	cfg := Config{EvalWindow: time.Minute, EventLimit: 10, Eval: defaults()}
	p := NewPlugin(cfg, slog.New(slog.DiscardHandler))
	p.set = testSet(t, ruleWebShell, ruleFirewallCleartext)
	c := &stubClient{httpErr: context.DeadlineExceeded}
	_, err := p.EvalOnce(context.Background(), c, &Evaluator{Cfg: cfg.Eval})
	if err == nil || len(c.pushed) == 0 {
		t.Fatalf("err = %v, pushed %d", err, len(c.pushed))
	}
	for _, i := range c.pushed {
		if i.Category == "web-rule" && i.Target == "203.0.113.6" && i.HitCount == 1 {
			continue
		}
		if i.Category != "network-rule" {
			t.Errorf("unexpected incident %+v", i)
		}
	}
	if _, err := NewPlugin(cfg, nil).EvalOnce(context.Background(), c, &Evaluator{}); err == nil {
		t.Error("evaluating without rules succeeded")
	}
}

func TestReloadKeepsLastGood(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.yml"), ruleWebShell)
	p := NewPlugin(Config{RulesDir: dir, Eval: defaults()}, slog.New(slog.DiscardHandler))
	if err := p.Reload(context.Background()); err != nil || len(p.Rules().Rules) != 1 {
		t.Fatalf("first load: %v", err)
	}
	writeFile(t, filepath.Join(dir, "a.yml"), "not: [a rule")
	if err := p.Reload(context.Background()); err == nil || len(p.Rules().Rules) != 1 {
		t.Fatalf("bad reload: err %v, rules %d", err, len(p.Rules().Rules))
	}
}
