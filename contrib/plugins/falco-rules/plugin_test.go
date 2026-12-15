package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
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

const catalogueRules = netRules + `
- rule: Read sensitive file untrusted
  desc: Reads /etc/shadow
  condition: open_read
  priority: WARNING
- rule: Disabled network rule
  desc: off
  condition: x
  enabled: false
`

func TestBuildCatalogue(t *testing.T) {
	set := NewRuleSet()
	if err := set.ParseFile("falco-sandbox_rules", []byte(netRules)); err != nil {
		t.Fatal(err)
	}
	if err := set.ParseFile("falco_rules", []byte("- rule: Read sensitive file untrusted\n  desc: Reads /etc/shadow\n  condition: x\n")); err != nil {
		t.Fatal(err)
	}
	if err := set.ParseFile("local", []byte("- rule: "+ruleSSH+"\n  enabled: false\n")); err != nil {
		t.Fatal(err)
	}
	rules := BuildCatalogue(set)
	byID := map[string]plugin.ExternalSecurityRule{}
	for _, r := range rules {
		byID[r.ID] = r
	}
	hdr := byID["collection:falco-sandbox_rules"]
	if hdr.Category != "collection" || !hdr.Enabled || hdr.Collection != "falco-sandbox_rules" {
		t.Errorf("header = %+v", hdr)
	}
	if _, ok := byID["collection:falco_rules"]; !ok {
		t.Error("missing header for falco_rules")
	}
	miner := byID[ruleID(ruleMiner)]
	if miner.Category != categoryNetwork || !miner.Enabled || miner.Collection != "falco-sandbox_rules" || strings.Contains(miner.Description, "requires host") {
		t.Errorf("miner = %+v", miner)
	}
	if ssh := byID[ruleID(ruleSSH)]; ssh.Category != categoryNetwork || ssh.Enabled {
		t.Errorf("YAML-disabled network rule = %+v", ssh)
	}
	sys := byID[ruleID("Read sensitive file untrusted")]
	if sys.Category != categoryHost || sys.Enabled || sys.Description != "Reads /etc/shadow [requires host Falco runtime — syscall rule]" {
		t.Errorf("syscall rule = %+v", sys)
	}
	// A rule whose upstream list is missing cannot be evaluated, so it is not reported enabled.
	noList := NewRuleSet()
	_ = noList.ParseFile("x", []byte("- rule: "+ruleMiner+"\n  desc: d\n  condition: c\n"))
	if r := BuildCatalogue(noList); r[1].Enabled {
		t.Errorf("miner without list reported enabled: %+v", r[1])
	}
	if BuildCatalogue(nil) != nil {
		t.Error("nil set")
	}
}

func TestCatalogueBounds(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 1200; i++ {
		sb.WriteString("- rule: Syscall rule " + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676)) + "\n  desc: " + strings.Repeat("é", 1500) + "\n  condition: c\n")
	}
	sb.WriteString("- rule: " + ruleSSH + "\n  desc: d\n  condition: c\n")
	set := NewRuleSet()
	if err := set.ParseFile("big", []byte(sb.String())); err != nil {
		t.Fatal(err)
	}
	rules := BuildCatalogue(set)
	if len(rules) != plugin.MaxExternalRules {
		t.Fatalf("len = %d", len(rules))
	}
	var sawNet bool
	for _, r := range rules {
		if len(r.Description) > 2000 || !utf8.ValidString(r.Description) {
			t.Fatalf("description too long or cut mid-rune: %d", len(r.Description))
		}
		if r.Category == categoryNetwork {
			sawNet = true
		}
		if r.Category == categoryHost && !strings.HasSuffix(r.Description, hostSuffix) {
			t.Fatalf("suffix lost: %q", r.Description[len(r.Description)-40:])
		}
	}
	if !sawNet {
		t.Error("network rule shed before host rules")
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
	tok, _, err := st.CreateToken(context.Background(), plugin.TokenPlugin, "falco-rules")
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

	// Topology and one flow per detector the fixture should trip.
	tel := telemetry(
		flow("10.1.0.5", "169.254.169.254", "tcp", 80, "egress"),
		flow("10.1.0.5", "203.0.113.7", "tcp", 3333, "egress"),
	)
	for i := range tel.Flows {
		tel.Flows[i].Time = t0.Add(-time.Minute)
	}
	for i := range tel.Bindings {
		tel.Bindings[i].Source, tel.Bindings[i].FirstSeen = "test", t0.Add(-time.Hour)
	}
	if _, err := client.PushTopology(ctx, plugin.Topology{Entities: tel.Entities, Bindings: tel.Bindings}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PushFlows(ctx, tel.Flows); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "falco-sandbox_rules.yaml"), catalogueRules)
	cfg := Config{RulesDir: dir, EvalWindow: 10 * time.Minute, FlowLimit: 100, Eval: evalDefaults()}
	p := NewPlugin(cfg, slog.New(slog.DiscardHandler))
	if err := p.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	// Rules sync: POST /api/v1/plugins/rules, readable at /security/rules.
	n, err := p.SyncRules(ctx, client)
	if err != nil || n < 8 {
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
		if r.Source != "falco-rules" {
			continue
		}
		got[r.ID+"/"+r.Category] = r.Enabled
		if !r.ReadOnly || r.Collection != "falco-sandbox_rules" {
			t.Errorf("rule = %+v", r)
		}
	}
	for id, want := range map[string]bool{
		ruleID(ruleMiner) + "/network-rule": true, ruleID("Read sensitive file untrusted") + "/host-syscall": false,
		ruleID("Disabled network rule") + "/host-syscall": false, "collection:falco-sandbox_rules/collection": true,
	} {
		if en, ok := got[id]; !ok || en != want {
			t.Errorf("synced %s = %v (present %v); want %v", id, en, ok, want)
		}
	}

	// Evaluation: the plugin token reads flows and entities and pushes incidents.
	sent, err := p.EvalOnce(ctx, client, &Evaluator{Cfg: cfg.Eval})
	if err != nil || sent != 3 {
		t.Fatalf("eval sent %d, %v", sent, err)
	}
	var incs struct {
		Incidents []plugin.SecurityIncident `json:"incidents"`
	}
	getJSON(t, srv.URL+"/api/v1/security/incidents", opToken, &incs)
	rulesSeen := map[string]bool{}
	for _, i := range incs.Incidents {
		rulesSeen[i.RuleID] = true
		if i.Source != "falco-rules" || i.Status != plugin.IncidentOpen || i.Target != "10.1.0.5" || i.Category != categoryNetwork {
			t.Errorf("incident = %+v", i)
		}
	}
	for _, name := range []string{ruleMiner, ruleMetadata, ruleEC2} {
		if !rulesSeen[ruleID(name)] {
			t.Errorf("no incident for %s: %+v", name, incs.Incidents)
		}
	}
	// Nothing was blocked.
	var decs struct {
		Decisions []plugin.SecurityDecision `json:"decisions"`
	}
	getJSON(t, srv.URL+"/api/v1/security/decisions", opToken, &decs)
	if len(decs.Decisions) != 0 {
		t.Errorf("decisions = %+v", decs.Decisions)
	}
	// A repeat poll inside the cooldown sends nothing.
	ev := &Evaluator{Cfg: cfg.Eval}
	if n, err := p.EvalOnce(ctx, client, ev); err != nil || n != 3 {
		t.Fatalf("second evaluator sent %d, %v", n, err)
	}
	if n, err := p.EvalOnce(ctx, client, ev); err != nil || n != 0 {
		t.Fatalf("repeat sent %d, %v", n, err)
	}
	getJSON(t, srv.URL+"/api/v1/security/incidents", opToken, &incs)
	if len(incs.Incidents) != 3 {
		t.Errorf("server merged repeats badly: %d incidents", len(incs.Incidents))
	}
}
