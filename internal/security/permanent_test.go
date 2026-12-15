package security

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func falsePtr() *bool { f := false; return &f }

func TestSeverityFor(t *testing.T) {
	cases := []struct {
		rule           string
		domains, hosts int
		want           string
	}{
		{RuleMultiDomainScanner, 1, 1, plugin.SeverityMedium},
		{RuleHTTP4xxSpray, 0, 0, plugin.SeverityMedium},
		{RulePortScanBurst, 0, 1, plugin.SeverityMedium},
		{RuleAuthBruteforce, 1, 1, plugin.SeverityHigh},
		{RuleMultiDomainScanner, 2, 1, plugin.SeverityHigh},
		{RuleMultiDomainScanner, 3, 1, plugin.SeverityHigh},
		{RuleMultiDomainScanner, 4, 1, plugin.SeverityCritical},
		{RuleAuthBruteforce, 2, 1, plugin.SeverityCritical},
		{RuleAuthBruteforce, 4, 1, plugin.SeverityCritical},
		{RulePortScanBurst, 0, 3, plugin.SeverityHigh},
		{RuleHTTP4xxSpray, 1, 3, plugin.SeverityHigh},
		{RuleAuthBruteforce, 1, 5, plugin.SeverityHigh},
	}
	for _, c := range cases {
		if got := severityFor(c.rule, c.domains, c.hosts); got != c.want {
			t.Errorf("severityFor(%s, %d, %d) = %s, want %s", c.rule, c.domains, c.hosts, got, c.want)
		}
	}
}

func TestDetectorFillsHostsAndEscalates(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "")
	if err := r.st.UpsertBindings(ctx, []plugin.AddressBinding{{EntityID: "k8s:svc/web", IP: "10.0.0.7", Hostname: "web-1",
		Source: "k8s", FirstSeen: t0.Add(-time.Hour), LastSeen: t0}}); err != nil {
		t.Fatal(err)
	}
	post := func(host string, n int) {
		var evs []plugin.HttpEvent
		for i := 0; i < n; i++ {
			evs = append(evs, plugin.HttpEvent{Time: r.clk.Now().Add(-time.Duration(i+1) * time.Second), Observer: "edge", Side: "edge",
				Host: host, Method: "GET", Path: "/.env", Status: 404, ClientIP: "203.0.113.9", UpstreamIP: "10.0.0.7"})
		}
		if err := r.st.WriteHTTP(ctx, evs); err != nil {
			t.Fatal(err)
		}
	}
	incident := func() plugin.SecurityIncident {
		is, err := r.st.ListIncidents(ctx, plugin.IncidentQuery{})
		if err != nil || len(is) != 1 {
			t.Fatalf("incidents = %+v, %v", is, err)
		}
		return is[0]
	}
	post("a.example", 12)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	inc := incident()
	if inc.Severity != plugin.SeverityMedium || !reflect.DeepEqual(inc.Hosts, []string{"edge", "web-1"}) {
		t.Fatalf("one domain: %+v", inc)
	}
	post("b.example", 3)
	r.clk.Advance(time.Second)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	if inc = incident(); inc.Severity != plugin.SeverityHigh || len(inc.Domains) != 2 {
		t.Fatalf("two domains: %+v", inc)
	}
	post("c.example", 2)
	post("d.example", 2)
	r.clk.Advance(time.Second)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	if inc = incident(); inc.Severity != plugin.SeverityCritical || len(inc.Domains) != 4 {
		t.Fatalf("four domains: %+v", inc)
	}
}

func TestDetectBruteforceTwoDomainsIsCritical(t *testing.T) {
	r := rule(RuleAuthBruteforce)
	var evs []plugin.HttpEvent
	for i := 0; i < 20; i++ {
		evs = append(evs, plugin.HttpEvent{Time: t0.Add(-time.Minute), Observer: "edge", Host: []string{"a.example", "b.example"}[i%2],
			Path: "/login", Status: 401, ClientIP: "203.0.113.9"})
	}
	got := DetectBruteforce(r, evs, t0.Add(-5*time.Minute), t0, nil)
	if len(got) != 1 || !reflect.DeepEqual(got[0].Hosts, []string{"edge"}) {
		t.Fatalf("findings = %+v", got)
	}
	if sev := severityFor(r.ID, len(got[0].Domains), len(got[0].Hosts)); sev != plugin.SeverityCritical {
		t.Fatalf("severity = %s", sev)
	}
}

func TestDetectPortScansFillsHosts(t *testing.T) {
	r := rule(RulePortScanBurst)
	at := t0.Add(-time.Minute)
	var fs []plugin.FlowEvent
	for p := 1; p <= 15; p++ {
		dst := "10.0.0.5"
		if p%2 == 0 {
			dst = "10.0.0.6"
		}
		fs = append(fs, plugin.FlowEvent{Time: at, Observer: "fw", SrcIP: "203.0.113.40", DstIP: dst, DstPort: 1000 + p, Protocol: "tcp"})
	}
	got := DetectPortScans(r, fs, t0.Add(-5*time.Minute), t0, HostNames{"10.0.0.5": "db-1"})
	if len(got) != 1 || !reflect.DeepEqual(got[0].Hosts, []string{"10.0.0.6", "db-1", "fw"}) {
		t.Fatalf("findings = %+v", got)
	}
	if sev := severityFor(r.ID, 0, len(got[0].Hosts)); sev != plugin.SeverityHigh {
		t.Fatalf("severity = %s", sev)
	}
}

func TestAutoUnblockOffKeepsDecisionsPermanent(t *testing.T) {
	ctx := context.Background()
	cfg := enabledCfg()
	cfg.AutoUnblock = falsePtr()
	r := newRig(t, cfg, "enforce")
	if ov, err := r.svc.Overview(ctx); err != nil || ov.AutoUnblock {
		t.Fatalf("overview = %+v, %v", ov, err)
	}
	// Even an explicit TTL is permanent while auto_unblock is off.
	d, err := r.svc.Block(ctx, BlockRequest{Target: "203.0.113.9", TTL: time.Minute})
	if err != nil || !d.Permanent() {
		t.Fatalf("block = %+v, %v", d, err)
	}
	if len(r.enf.enforced) != 1 || r.enf.enforced[0].TTLSec != 0 {
		t.Fatalf("enforcer saw %+v", r.enf.enforced)
	}
	other, _ := r.svc.Block(ctx, BlockRequest{Target: "203.0.113.10"})
	r.clk.Advance(10 * 365 * 24 * time.Hour)
	r.svc.Tick(ctx)
	for _, id := range []string{d.ID, other.ID} {
		got, _ := r.st.GetDecision(ctx, id)
		if got.Status != plugin.DecisionActive {
			t.Fatalf("decision %s = %s after ten years", id, got.Status)
		}
	}
	// Revoke and allowlist still lift permanent decisions.
	if got, err := r.svc.Revoke(ctx, d.ID); err != nil || got.Status != plugin.DecisionRevoked {
		t.Fatalf("revoke = %+v, %v", got, err)
	}
	if _, err := r.svc.AddAllowlist(ctx, "203.0.113.10", "ok"); err != nil {
		t.Fatal(err)
	}
	got, _ := r.st.GetDecision(ctx, other.ID)
	if got.Status != plugin.DecisionRevoked {
		t.Fatalf("allowlisted decision = %s", got.Status)
	}
}

func TestPermanentRuleDecisionCopiesDomainsAndHosts(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	rl, _ := r.st.GetSecurityRule(ctx, RuleMultiDomainScanner)
	rl.Mode, rl.TTLSec = plugin.ModeEnforce, 0
	if _, err := r.svc.UpdateRule(ctx, rl); err != nil {
		t.Fatal(err)
	}
	r.scan(t, "203.0.113.9", []string{"a.example", "b.example"}, 12)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	ds, _ := r.st.ListDecisions(ctx, plugin.DecisionQuery{})
	if len(ds) != 1 || !ds[0].Permanent() || ds[0].Status != plugin.DecisionActive ||
		!reflect.DeepEqual(ds[0].Domains, []string{"a.example", "b.example"}) || !reflect.DeepEqual(ds[0].Hosts, []string{"edge"}) {
		t.Fatalf("decisions = %+v", ds)
	}
	if len(r.enf.enforced) != 1 || r.enf.enforced[0].TTLSec != 0 {
		t.Fatalf("enforcer saw %+v", r.enf.enforced)
	}
	r.clk.Advance(365 * 24 * time.Hour)
	r.svc.Tick(ctx)
	if got, _ := r.st.GetDecision(ctx, ds[0].ID); got.Status != plugin.DecisionActive {
		t.Fatalf("decision = %s", got.Status)
	}
}

func TestApproveCopiesDomainsAndHostsToDecision(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "")
	r.setMode(t, RuleMultiDomainScanner, plugin.ModeApprove)
	r.scan(t, "203.0.113.9", []string{"a.example", "b.example"}, 12)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	is, _ := r.st.ListIncidents(ctx, plugin.IncidentQuery{})
	if len(is) != 1 {
		t.Fatalf("incidents = %+v", is)
	}
	_, dec, err := r.svc.IncidentAction(ctx, is[0].ID, ActionApprove)
	if err != nil || dec == nil || !reflect.DeepEqual(dec.Domains, is[0].Domains) || !reflect.DeepEqual(dec.Hosts, is[0].Hosts) || len(dec.Hosts) == 0 {
		t.Fatalf("decision = %+v, %v", dec, err)
	}
	if dec.Permanent() {
		t.Fatal("a timed rule produced a permanent decision")
	}
}

func TestSeedAppliesExplicitConfigOverridesToExistingRules(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "") // seeds observe, ttl 3600
	rl, _ := r.st.GetSecurityRule(ctx, RuleMultiDomainScanner)
	if rl.Mode != plugin.ModeObserve || rl.TTLSec != 3600 {
		t.Fatalf("seeded = %+v", rl)
	}
	// The operator tuned the threshold through the API.
	rl.Threshold = 33
	if err := r.st.UpdateSecurityRule(ctx, rl); err != nil {
		t.Fatal(err)
	}
	cfg := enabledCfg()
	cfg.Rules = map[string]config.SecurityRule{RuleMultiDomainScanner: {Mode: plugin.ModeEnforce, TTLNever: true}}
	svc, err := New(Options{Store: r.st, Config: cfg, Now: r.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Seed(ctx); err != nil {
		t.Fatal(err)
	}
	rl, _ = r.st.GetSecurityRule(ctx, RuleMultiDomainScanner)
	if rl.Mode != plugin.ModeEnforce || rl.TTLSec != 0 || rl.Threshold != 33 {
		t.Fatalf("after seed = %+v", rl)
	}
	// Rules the file does not name are untouched.
	if other, _ := r.st.GetSecurityRule(ctx, RuleHTTP4xxSpray); other.Mode != plugin.ModeObserve || other.TTLSec != 3600 {
		t.Fatalf("other = %+v", other)
	}
}
