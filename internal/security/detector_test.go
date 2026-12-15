package security

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func ev(at time.Time, host, path string, status int, ip string) plugin.HttpEvent {
	return plugin.HttpEvent{Time: at, Observer: "edge", Side: "edge", Host: host, Method: "GET", Path: path, Status: status, ClientIP: ip}
}

func rule(id string) plugin.SecurityRule {
	for _, r := range BuiltinRules(config.Security{}) {
		if r.ID == id {
			return r
		}
	}
	panic(id)
}

func TestBuiltinRulesDefaultToObserve(t *testing.T) {
	rs := BuiltinRules(config.Security{})
	if len(rs) != 4 {
		t.Fatalf("%d rules", len(rs))
	}
	for _, r := range rs {
		if r.Mode != plugin.ModeObserve || !r.Enabled || r.Action != plugin.ActionBlock || r.TTLSec <= 0 || r.WindowSec != 300 {
			t.Errorf("rule %s = %+v", r.ID, r)
		}
	}
	f := false
	o := BuiltinRules(config.Security{Rules: map[string]config.SecurityRule{
		RuleHTTP4xxSpray: {Mode: "approve", Threshold: 50, Window: 10 * time.Minute, TTL: time.Hour * 2, Enabled: &f, MinDomains: 3, Action: "challenge"}}})
	var got plugin.SecurityRule
	for _, r := range o {
		if r.ID == RuleHTTP4xxSpray {
			got = r
		}
	}
	if got.Mode != "approve" || got.Threshold != 50 || got.WindowSec != 600 || got.TTLSec != 7200 || got.Enabled || got.MinDomains != 3 || got.Action != "challenge" {
		t.Fatalf("override = %+v", got)
	}
}

func TestDetectScanners(t *testing.T) {
	r := rule(RuleMultiDomainScanner)
	from, to := t0.Add(-5*time.Minute), t0
	at := t0.Add(-time.Minute)
	evs := []plugin.HttpEvent{
		// 203.0.113.9: two domains, one hit each.
		ev(at, "a.example", "/.env", 404, "203.0.113.9"), ev(at, "b.example", "/wp-login.php", 404, "203.0.113.9"),
		// 203.0.113.10: one domain, one hit: nothing.
		ev(at, "a.example", "/.git/config", 404, "203.0.113.10"),
		// 203.0.113.11: ten hits on one domain.
		// 203.0.113.12: two domains but only ordinary paths.
		ev(at, "a.example", "/index.html", 200, "203.0.113.12"), ev(at, "b.example", "/about", 200, "203.0.113.12"),
		// Internal and backend-side events never count.
		ev(at, "a.example", "/.env", 404, "10.0.0.5"), ev(at, "b.example", "/.env", 404, "10.0.0.5"),
		{Time: at, Observer: "app", Side: "backend", Host: "a.example", Path: "/.env", Status: 404, ClientIP: "203.0.113.13"},
		{Time: at, Observer: "app", Side: "backend", Host: "b.example", Path: "/.env", Status: 404, ClientIP: "203.0.113.13"},
		// Outside the window.
		ev(t0.Add(-10*time.Minute), "a.example", "/.env", 404, "203.0.113.14"), ev(t0.Add(-10*time.Minute), "b.example", "/.env", 404, "203.0.113.14"),
	}
	for i := 0; i < 10; i++ {
		evs = append(evs, ev(at, "a.example", "/phpmyadmin/index.php", 404, "203.0.113.11"))
	}
	got := DetectScanners(r, evs, from, to, nil)
	if len(got) != 2 {
		t.Fatalf("findings = %+v", got)
	}
	if got[0].Target != "203.0.113.11" || got[0].Hits != 10 || len(got[0].Domains) != 1 {
		t.Errorf("first = %+v", got[0])
	}
	if got[1].Target != "203.0.113.9" || len(got[1].Domains) != 2 || len(got[1].Paths) != 2 {
		t.Errorf("second = %+v", got[1])
	}
}

func TestIsProbe(t *testing.T) {
	for _, p := range []string{"/.env", "/.env.local", "/.git/HEAD", "/WP-LOGIN.PHP", "/wp-admin/setup.php", "/xmlrpc.php", "/actuator/health",
		"/phpMyAdmin/", "/cgi-bin/x.sh", "/boaform/admin/formLogin", "/HNAP1/", "/vendor/phpunit/src/x.php", "/.aws/credentials"} {
		if !isProbe(p) {
			t.Errorf("%q not a probe", p)
		}
	}
	for _, p := range []string{"/", "/index.html", "/api/v1/users", "/environment", "/static/.envelope.png"} {
		if isProbe(p) {
			t.Errorf("%q is a probe", p)
		}
	}
}

func TestDetectSpray(t *testing.T) {
	r := rule(RuleHTTP4xxSpray)
	at := t0.Add(-time.Minute)
	var evs []plugin.HttpEvent
	for i := 0; i < 30; i++ { // 30 responses, 30 distinct paths
		evs = append(evs, ev(at, "a.example", fmt.Sprintf("/p%d", i), 404, "203.0.113.20"))
	}
	for i := 0; i < 40; i++ { // 40 responses, 3 distinct paths: a broken client, not a scan
		evs = append(evs, ev(at, "a.example", fmt.Sprintf("/same%d", i%3), 403, "203.0.113.21"))
	}
	for i := 0; i < 29; i++ { // one short of the threshold
		evs = append(evs, ev(at, "a.example", fmt.Sprintf("/q%d", i), 404, "203.0.113.22"))
	}
	for i := 0; i < 30; i++ { // 200s do not count
		evs = append(evs, ev(at, "a.example", fmt.Sprintf("/ok%d", i), 200, "203.0.113.23"))
	}
	got := DetectSpray(r, evs, t0.Add(-5*time.Minute), t0, nil)
	if len(got) != 1 || got[0].Target != "203.0.113.20" || got[0].Hits != 30 {
		t.Fatalf("findings = %+v", got)
	}
	if len(got[0].Paths) != sampleLimit {
		t.Fatalf("sample paths = %d", len(got[0].Paths))
	}
}

func TestDetectBruteforce(t *testing.T) {
	r := rule(RuleAuthBruteforce)
	at := t0.Add(-time.Minute)
	var evs []plugin.HttpEvent
	for i := 0; i < 20; i++ {
		st := []int{401, 403, 429}[i%3]
		evs = append(evs, ev(at, "a.example", "/api/v1/login", st, "203.0.113.30"))
	}
	for i := 0; i < 25; i++ { // 404s on a login path are not auth failures
		evs = append(evs, ev(at, "a.example", "/login", 404, "203.0.113.31"))
	}
	for i := 0; i < 25; i++ { // 401s on non-auth paths
		evs = append(evs, ev(at, "a.example", "/static/app.js", 401, "203.0.113.32"))
	}
	for i := 0; i < 19; i++ {
		evs = append(evs, ev(at, "a.example", "/wp-login.php", 401, "203.0.113.33"))
	}
	got := DetectBruteforce(r, evs, t0.Add(-5*time.Minute), t0, nil)
	if len(got) != 1 || got[0].Target != "203.0.113.30" || got[0].Hits != 20 {
		t.Fatalf("findings = %+v", got)
	}
}

func TestDetectPortScans(t *testing.T) {
	r := rule(RulePortScanBurst)
	at := t0.Add(-time.Minute)
	var fs []plugin.FlowEvent
	for p := 1; p <= 15; p++ {
		fs = append(fs, plugin.FlowEvent{Time: at, Observer: "fw", SrcIP: "203.0.113.40", DstIP: "10.0.0.5", DstPort: 1000 + p, Protocol: "tcp"})
	}
	for p := 1; p <= 14; p++ { // one short
		fs = append(fs, plugin.FlowEvent{Time: at, Observer: "fw", SrcIP: "203.0.113.41", DstIP: "10.0.0.5", DstPort: 2000 + p, Protocol: "tcp"})
	}
	for i := 0; i < 50; i++ { // one port many times is not a scan
		fs = append(fs, plugin.FlowEvent{Time: at, Observer: "fw", SrcIP: "203.0.113.42", DstIP: "10.0.0.5", DstPort: 443, Protocol: "tcp"})
	}
	for p := 1; p <= 20; p++ { // internal source and egress
		fs = append(fs, plugin.FlowEvent{Time: at, Observer: "fw", SrcIP: "10.0.0.9", DstIP: "203.0.113.50", DstPort: 3000 + p, Protocol: "tcp"})
		fs = append(fs, plugin.FlowEvent{Time: at, Observer: "fw", SrcIP: "203.0.113.43", DstIP: "198.51.100.1", DstPort: 4000 + p, Protocol: "tcp", Direction: "egress"})
	}
	got := DetectPortScans(r, fs, t0.Add(-5*time.Minute), t0, nil)
	if len(got) != 1 || got[0].Target != "203.0.113.40" || got[0].Hits != 15 || !strings.HasPrefix(got[0].Paths[0], "port ") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestDetectPortScansIgnoresReturnFlows(t *testing.T) {
	r := rule(RulePortScanBurst)
	at := t0.Add(-time.Minute)
	from, to := t0.Add(-5*time.Minute), t0
	fl := func(src string, sp int, dst string, dp int) plugin.FlowEvent {
		return plugin.FlowEvent{Time: at, Observer: "fw", SrcIP: src, DstIP: dst, SrcPort: sp, DstPort: dp, Protocol: "tcp"}
	}
	var fs []plugin.FlowEvent
	for i := 0; i < 25; i++ { // HTTPS replies to 25 ephemeral LAN ports
		fs = append(fs, fl("142.251.175.109", 443, "192.168.1.20", 32768+i))
		fs = append(fs, fl("142.251.175.110", 0, "192.168.1.20", 40000+i)) // collector zeroed src port
	}
	for i := 0; i < 20; i++ { // replies to our own outbound flows on non-ephemeral ports
		fs = append(fs, fl("192.168.1.30", 2000+i, "198.51.100.7", 51820))
		fs = append(fs, fl("198.51.100.7", 51820, "192.168.1.30", 2000+i))
		fs = append(fs, fl("192.168.1.31", 3000+i, "198.51.100.8", 9000))
		fs = append(fs, fl("198.51.100.8", 0, "192.168.1.31", 3000+i))
	}
	if got := DetectPortScans(r, fs, from, to, nil); len(got) != 0 {
		t.Fatalf("return flows fired: %+v", got)
	}

	// Real scanners still fire.
	services := []int{21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 3306, 3389, 5432, 8080}
	for _, p := range services {
		fs = append(fs, fl("203.0.113.60", 54321, "192.168.1.20", p))
	}
	for i := 0; i < 15; i++ { // high ports from an ephemeral source, no outbound match
		fs = append(fs, fl("203.0.113.61", 50000, "192.168.1.20", 33000+i))
	}
	got := DetectPortScans(r, fs, from, to, nil)
	if len(got) != 2 || got[0].Target != "203.0.113.60" || got[1].Target != "203.0.113.61" || got[0].Hits != 15 || got[1].Hits != 15 {
		t.Fatalf("findings = %+v", got)
	}
}

func TestDetectPortScansNATReturnAndBulk(t *testing.T) {
	r := rule(RulePortScanBurst)
	at := t0.Add(-time.Minute)
	from, to := t0.Add(-5*time.Minute), t0
	fl := func(src string, sp int, dst string, dp int, bytes, pkts int64) plugin.FlowEvent {
		return plugin.FlowEvent{Time: at, Observer: "fw", SrcIP: src, DstIP: dst, SrcPort: sp, DstPort: dp, Protocol: "tcp", Bytes: bytes, Packets: pkts}
	}
	var fs []plugin.FlowEvent
	for _, sp := range []int{563, 443, 587} { // FreeBSD NAT returns in 1024..32767
		for j := 0; j < 30; j++ {
			fs = append(fs, fl("198.51.100.20", sp, "192.168.1.216", 1024+j*500, 60, 1))
		}
	}
	for i := 0; i < 30; i++ { // distinct servers so each source is checked alone
		fs = append(fs, fl("198.51.100.21", 563, "192.168.1.216", 2000+i, 1500, 1))
	}
	for i := 0; i < 25; i++ { // bulk flows from an ephemeral source
		fs = append(fs, fl("203.0.113.70", 50000, "192.168.1.20", 20+i, 5_000_000, 4000))
		fs = append(fs, fl("203.0.113.71", 50000, "192.168.1.20", 20+i, 20000, 0))
	}
	if got := DetectPortScans(r, fs, from, to, nil); len(got) != 0 {
		t.Fatalf("false positives: %+v", got)
	}
	services := []int{22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 3306, 3389, 5432, 6379, 8080, 8443, 9200, 11211, 27017, 5900}
	for _, p := range services {
		fs = append(fs, fl("203.0.113.72", 54321, "192.168.1.20", p, 44, 1))
	}
	got := DetectPortScans(r, fs, from, to, nil)
	if len(got) != 1 || got[0].Target != "203.0.113.72" || got[0].Hits != 20 {
		t.Fatalf("findings = %+v", got)
	}
}

func TestDetectObserveRecordsOnly(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	r.scan(t, "203.0.113.9", []string{"a.example", "b.example"}, 4)
	n, err := r.svc.Detect(ctx)
	if err != nil || n != 1 {
		t.Fatalf("detect = %d, %v", n, err)
	}
	incs, _ := r.st.ListIncidents(ctx, plugin.IncidentQuery{})
	if len(incs) != 1 || incs[0].Status != plugin.IncidentOpen || incs[0].RuleID != RuleMultiDomainScanner || incs[0].Source != plugin.SourceDetector ||
		incs[0].HitCount != 4 || len(incs[0].Domains) != 2 {
		t.Fatalf("incidents = %+v", incs)
	}
	if ds, _ := r.st.ListDecisions(ctx, plugin.DecisionQuery{}); len(ds) != 0 {
		t.Fatalf("observe mode made decisions: %+v", ds)
	}
	if e, _ := r.enf.counts(); e != 0 {
		t.Fatal("observe mode called the enforcer")
	}
	// A second pass dedups into the same incident.
	r.clk.Advance(30 * time.Second)
	r.scan(t, "203.0.113.9", []string{"a.example", "b.example"}, 6)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	incs, _ = r.st.ListIncidents(ctx, plugin.IncidentQuery{})
	if len(incs) != 1 {
		t.Fatalf("dedup failed: %d incidents", len(incs))
	}
}

func TestDetectApproveWaitsForHuman(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	r.setMode(t, RuleMultiDomainScanner, plugin.ModeApprove)
	r.scan(t, "203.0.113.9", []string{"a.example", "b.example"}, 4)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	if ds, _ := r.st.ListDecisions(ctx, plugin.DecisionQuery{}); len(ds) != 0 {
		t.Fatalf("approve mode enforced on its own: %+v", ds)
	}
	ov, _ := r.svc.Overview(ctx)
	if ov.PendingApprovals != 1 || ov.OpenIncidents != 1 {
		t.Fatalf("overview = %+v", ov)
	}
}

func TestDetectEnforceBlocksThroughEnforcer(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	r.setMode(t, RuleMultiDomainScanner, plugin.ModeEnforce)
	r.scan(t, "203.0.113.9", []string{"a.example", "b.example"}, 4)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	ds, _ := r.st.ListDecisions(ctx, plugin.DecisionQuery{})
	if len(ds) != 1 {
		t.Fatalf("decisions = %+v", ds)
	}
	d := ds[0]
	if d.Target != "203.0.113.9" || d.Action != plugin.ActionBlock || d.Source != plugin.SourceDetector || d.Simulated ||
		d.ExpiresAt.Sub(d.CreatedAt) != time.Hour || len(d.Receipts) != 1 || d.Receipts[0].Status != plugin.ReceiptApplied {
		t.Fatalf("decision = %+v", d)
	}
	if e, _ := r.enf.counts(); e != 1 || r.enf.enforced[0].TTLSec != 3600 || r.enf.enforced[0].DryRun {
		t.Fatalf("enforcer saw %+v", r.enf.enforced)
	}
	inc, _ := r.st.GetIncident(ctx, d.IncidentID)
	if inc.Status != plugin.IncidentEnforced || inc.DecisionID != d.ID {
		t.Fatalf("incident = %+v", inc)
	}
	// More hits from the same client do not enforce twice.
	r.clk.Advance(time.Minute)
	r.scan(t, "203.0.113.9", []string{"a.example", "b.example"}, 6)
	_, _ = r.svc.Detect(ctx)
	if e, _ := r.enf.counts(); e != 1 {
		t.Fatalf("enforced again: %d", e)
	}
}

func TestDetectEnforceWithoutEnforcerIsSimulated(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "")
	r.setMode(t, RuleMultiDomainScanner, plugin.ModeEnforce)
	r.scan(t, "203.0.113.9", []string{"a.example", "b.example"}, 4)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	ds, _ := r.st.ListDecisions(ctx, plugin.DecisionQuery{})
	if len(ds) != 1 || !ds[0].Simulated || len(ds[0].Receipts) != 0 {
		t.Fatalf("decisions = %+v", ds)
	}
}

func TestDetectEnforceSafetyGateRefuses(t *testing.T) {
	ctx := context.Background()
	cfg := enabledCfg()
	r := newRig(t, cfg, "enforce")
	r.setMode(t, RuleMultiDomainScanner, plugin.ModeEnforce)
	// An estate address that probes its own paths, and an allowlisted client.
	if err := r.st.UpsertEntities(ctx, []plugin.Entity{{ID: "host:web", Kind: "host", Name: "web", UpdatedAt: t0}}); err != nil {
		t.Fatal(err)
	}
	if err := r.st.UpsertBindings(ctx, []plugin.AddressBinding{{EntityID: "host:web", IP: "203.0.113.60", Source: "static", Priority: 50, FirstSeen: t0, LastSeen: t0}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.AddAllowlist(ctx, "203.0.113.61", "office"); err != nil {
		t.Fatal(err)
	}
	r.scan(t, "203.0.113.60", []string{"a.example", "b.example"}, 4)
	r.scan(t, "203.0.113.61", []string{"a.example", "b.example"}, 4)
	// A CDN edge address that a bad forwarding header put in client_ip.
	r.scan(t, "104.16.9.9", []string{"a.example", "b.example"}, 4)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	if ds, _ := r.st.ListDecisions(ctx, plugin.DecisionQuery{}); len(ds) != 0 {
		t.Fatalf("gate let a decision through: %+v", ds)
	}
	incs, _ := r.st.ListIncidents(ctx, plugin.IncidentQuery{})
	if len(incs) != 3 {
		t.Fatalf("incidents = %+v", incs)
	}
	for _, i := range incs {
		if i.Status != plugin.IncidentOpen || !strings.HasPrefix(i.Note, "not enforced:") {
			t.Errorf("incident %s: status %s note %q", i.Target, i.Status, i.Note)
		}
	}
	if e, _ := r.enf.counts(); e != 0 {
		t.Fatal("enforcer was called for a refused target")
	}
}

func TestDetectBreakerTripsAndDemotes(t *testing.T) {
	ctx := context.Background()
	cfg := enabledCfg()
	cfg.MaxAutoBlocks = 2
	r := newRig(t, cfg, "enforce")
	r.setMode(t, RuleMultiDomainScanner, plugin.ModeEnforce)
	for i := 1; i <= 3; i++ {
		r.scan(t, fmt.Sprintf("203.0.113.%d", i), []string{"a.example", "b.example"}, 4)
	}
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	ds, _ := r.st.ListDecisions(ctx, plugin.DecisionQuery{})
	if len(ds) != 2 {
		t.Fatalf("decisions = %d, want the cap of 2", len(ds))
	}
	rl, _ := r.st.GetSecurityRule(ctx, RuleMultiDomainScanner)
	if rl.Mode != plugin.ModeApprove {
		t.Fatalf("rule mode = %s, want approve", rl.Mode)
	}
	an, _ := r.st.ListAnomalies(ctx, 10)
	if len(an) != 1 || an[0].Kind != "security_breaker_tripped" || an[0].Subject != RuleMultiDomainScanner {
		t.Fatalf("anomalies = %+v", an)
	}
	ov, _ := r.svc.Overview(ctx)
	if len(ov.BreakerTripped) != 1 || ov.BreakerTripped[0] != RuleMultiDomainScanner {
		t.Fatalf("overview = %+v", ov)
	}
	open, _ := r.st.ListIncidents(ctx, plugin.IncidentQuery{Status: plugin.IncidentOpen})
	if len(open) != 1 || !strings.Contains(open[0].Note, "circuit breaker") {
		t.Fatalf("open incidents = %+v", open)
	}
	// Promoting the rule again resets the breaker.
	rl.Mode = plugin.ModeEnforce
	if _, err := r.svc.UpdateRule(ctx, rl); err != nil {
		t.Fatal(err)
	}
	if r.svc.Breaker().Tripped(RuleMultiDomainScanner, r.clk.Now()) {
		t.Fatal("breaker still tripped after promotion")
	}
}

func TestDetectReopensWhenDecisionExpired(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	r.setMode(t, RuleMultiDomainScanner, plugin.ModeEnforce)
	r.scan(t, "203.0.113.9", []string{"a.example", "b.example"}, 4)
	_, _ = r.svc.Detect(ctx)
	// The decision runs out an hour later; the client is still scanning.
	r.clk.Advance(61 * time.Minute)
	r.svc.Tick(ctx) // the sweep expires the decision (and runs the detector)
	r.scan(t, "203.0.113.9", []string{"a.example", "b.example"}, 4)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	ds, _ := r.st.ListDecisions(ctx, plugin.DecisionQuery{})
	active := 0
	for _, d := range ds {
		if d.Status == plugin.DecisionActive {
			active++
		}
	}
	if len(ds) != 2 || active != 1 {
		t.Fatalf("decisions = %+v", ds)
	}
}

func TestDetectDisabledRuleSkipped(t *testing.T) {
	ctx := context.Background()
	f := false
	cfg := enabledCfg()
	cfg.Rules = map[string]config.SecurityRule{RuleMultiDomainScanner: {Enabled: &f}}
	r := newRig(t, cfg, "")
	r.scan(t, "203.0.113.9", []string{"a.example", "b.example"}, 4)
	if n, err := r.svc.Detect(ctx); err != nil || n != 0 {
		t.Fatalf("detect = %d, %v", n, err)
	}
}
