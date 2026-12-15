package security

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func sp(s string) *string { return &s }

// detectOne scans ip across hosts and returns its incident.
func detectOne(t *testing.T, r *rig, ip string, hosts []string, n int) plugin.SecurityIncident {
	t.Helper()
	ctx := context.Background()
	r.scan(t, ip, hosts, n)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	incs, _ := r.st.ListIncidents(ctx, plugin.IncidentQuery{})
	for _, i := range incs {
		if i.Target == ip {
			return i
		}
	}
	t.Fatalf("no incident for %s", ip)
	return plugin.SecurityIncident{}
}

func TestPolicyDefaultsAndPersistence(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	if p := r.svc.Policy(ctx); p.AutoBlockMinSeverity != "medium" || !p.AutoUnblock {
		t.Fatalf("default policy = %+v", p)
	}
	if ov, _ := r.svc.Overview(ctx); ov.AutoBlockMinSeverity != "medium" {
		t.Fatalf("overview = %+v", ov)
	}
	f := false
	if _, err := r.svc.UpdatePolicy(ctx, plugin.SecurityPolicyPatch{AutoBlockMinSeverity: sp("high"), AutoUnblock: &f}); err != nil {
		t.Fatal(err)
	}
	// A new service over the same store (a restart) keeps the saved policy,
	// even though the config says otherwise.
	cfg := enabledCfg()
	cfg.AutoBlockMinSeverity = "low"
	svc2, err := New(Options{Store: r.st, Config: cfg, Now: r.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc2.Seed(ctx); err != nil {
		t.Fatal(err)
	}
	if p := svc2.Policy(ctx); p.AutoBlockMinSeverity != "high" || p.AutoUnblock {
		t.Fatalf("restarted policy = %+v", p)
	}
}

func TestPolicyConfigSeed(t *testing.T) {
	cfg := enabledCfg()
	cfg.AutoBlockMinSeverity = "critical"
	r := newRig(t, cfg, "")
	if p := r.svc.Policy(context.Background()); p.AutoBlockMinSeverity != "critical" {
		t.Fatalf("policy = %+v", p)
	}
}

func TestUpdatePolicyValidation(t *testing.T) {
	r := newRig(t, enabledCfg(), "")
	for _, p := range []plugin.SecurityPolicyPatch{{AutoBlockMinSeverity: sp("urgent")}, {AutoBlockMinSeverity: sp("")}, {}} {
		if _, err := r.svc.UpdatePolicy(context.Background(), p); !errors.Is(err, model.ErrInvalid) {
			t.Fatalf("patch %+v err = %v", p, err)
		}
	}
}

func TestSeverityGate(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		min       string
		hosts     []string
		n         int
		wantBlock bool
		wantNote  string
	}{
		// One domain, 10 hits: medium.
		{"medium", []string{"a.example"}, 10, true, ""},
		{"low", []string{"a.example"}, 10, true, ""},
		{"high", []string{"a.example"}, 10, false, "below auto-block threshold (high)"},
		{"critical", []string{"a.example"}, 10, false, "below auto-block threshold (critical)"},
		// Two domains: high.
		{"high", []string{"a.example", "b.example"}, 4, true, ""},
		{"critical", []string{"a.example", "b.example"}, 4, false, "below auto-block threshold (critical)"},
		// Four domains: critical.
		{"critical", []string{"a.example", "b.example", "c.example", "d.example"}, 8, true, ""},
		{"off", []string{"a.example", "b.example", "c.example", "d.example"}, 8, false, "auto-block disabled by policy"},
	} {
		t.Run(tc.min+"/"+strings.Join(tc.hosts, ","), func(t *testing.T) {
			r := newRig(t, enabledCfg(), "enforce")
			r.setMode(t, RuleMultiDomainScanner, plugin.ModeEnforce)
			if _, err := r.svc.UpdatePolicy(ctx, plugin.SecurityPolicyPatch{AutoBlockMinSeverity: &tc.min}); err != nil {
				t.Fatal(err)
			}
			inc := detectOne(t, r, "203.0.113.9", tc.hosts, tc.n)
			if got := inc.Status == plugin.IncidentEnforced; got != tc.wantBlock {
				t.Fatalf("severity %s min %s: status = %s", inc.Severity, tc.min, inc.Status)
			}
			if !tc.wantBlock && (inc.Status != plugin.IncidentOpen || inc.Note != tc.wantNote) {
				t.Fatalf("incident = %+v", inc)
			}
			if e, _ := r.enf.counts(); (e == 1) != tc.wantBlock {
				t.Fatalf("enforcer calls = %d", e)
			}
		})
	}
}

func TestSeverityGateEscalationBlocks(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	r.setMode(t, RuleMultiDomainScanner, plugin.ModeEnforce)
	if _, err := r.svc.UpdatePolicy(ctx, plugin.SecurityPolicyPatch{AutoBlockMinSeverity: sp("high")}); err != nil {
		t.Fatal(err)
	}
	inc := detectOne(t, r, "203.0.113.9", []string{"a.example"}, 10)
	if inc.Severity != plugin.SeverityMedium || inc.Status != plugin.IncidentOpen {
		t.Fatalf("first pass = %+v", inc)
	}
	// The client reaches a second domain: the incident escalates to high.
	r.clk.Advance(time.Minute)
	inc = detectOne(t, r, "203.0.113.9", []string{"b.example"}, 3)
	if inc.Severity != plugin.SeverityHigh || inc.Status != plugin.IncidentEnforced {
		t.Fatalf("after escalation = %+v", inc)
	}
}

func TestSeverityGateAppliesNextTickAfterChange(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	r.setMode(t, RuleMultiDomainScanner, plugin.ModeEnforce)
	if _, err := r.svc.UpdatePolicy(ctx, plugin.SecurityPolicyPatch{AutoBlockMinSeverity: sp("off")}); err != nil {
		t.Fatal(err)
	}
	if inc := detectOne(t, r, "203.0.113.9", []string{"a.example", "b.example"}, 4); inc.Status != plugin.IncidentOpen {
		t.Fatalf("off: %+v", inc)
	}
	if _, err := r.svc.UpdatePolicy(ctx, plugin.SecurityPolicyPatch{AutoBlockMinSeverity: sp("medium")}); err != nil {
		t.Fatal(err)
	}
	r.clk.Advance(time.Minute)
	if inc := detectOne(t, r, "203.0.113.9", []string{"a.example", "b.example"}, 2); inc.Status != plugin.IncidentEnforced {
		t.Fatalf("medium: %+v", inc)
	}
}

func TestAutoUnblockPolicyIsLive(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	off := false
	if _, err := r.svc.UpdatePolicy(ctx, plugin.SecurityPolicyPatch{AutoUnblock: &off}); err != nil {
		t.Fatal(err)
	}
	d, err := r.svc.Block(ctx, BlockRequest{Target: "203.0.113.9", TTL: time.Minute})
	if err != nil || !d.Permanent() {
		t.Fatalf("block = %+v, %v", d, err)
	}
	if ov, _ := r.svc.Overview(ctx); ov.AutoUnblock {
		t.Fatalf("overview = %+v", ov)
	}
}
