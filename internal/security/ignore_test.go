package security

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func ign(mut func(*plugin.SecurityIgnoreRule)) plugin.SecurityIgnoreRule {
	r := plugin.SecurityIgnoreRule{ID: "ign_x", Name: "n", Enabled: true}
	mut(&r)
	return r
}

func TestValidateIgnoreRule(t *testing.T) {
	bad := map[string]plugin.SecurityIgnoreRule{
		"empty catch-all": ign(func(r *plugin.SecurityIgnoreRule) {}),
		"no name":         {Enabled: true, RuleID: "a"},
		"bad target cidr": ign(func(r *plugin.SecurityIgnoreRule) { r.TargetCIDRs = []string{"10.0.0.0/33"} }),
		"bad dest cidr":   ign(func(r *plugin.SecurityIgnoreRule) { r.DestCIDRs = []string{"nope"} }),
		"port zero":       ign(func(r *plugin.SecurityIgnoreRule) { r.DestPorts = []int{0} }),
		"port too big":    ign(func(r *plugin.SecurityIgnoreRule) { r.DestPorts = []int{65536} }),
		"mid glob":        ign(func(r *plugin.SecurityIgnoreRule) { r.RuleID = "fa*lco" }),
		"long name":       {Name: strings.Repeat("x", 201), RuleID: "a"},
		"long reason":     ign(func(r *plugin.SecurityIgnoreRule) { r.RuleID = "a"; r.Reason = strings.Repeat("x", 1025) }),
		"bad domain":      ign(func(r *plugin.SecurityIgnoreRule) { r.Domains = []string{"*."} }),
		"blank prefix":    ign(func(r *plugin.SecurityIgnoreRule) { r.HostPrefixes = []string{" "} }),
	}
	for name, r := range bad {
		if err := ValidateIgnoreRule(&r); !errors.Is(err, model.ErrInvalid) {
			t.Errorf("%s: err = %v; want ErrInvalid", name, err)
		}
	}
	r := ign(func(r *plugin.SecurityIgnoreRule) {
		r.TargetCIDRs = []string{"10.1.2.3/8", "10.0.0.0/8", "::ffff:192.168.1.5"}
		r.DestPorts = []int{443, 443}
	})
	if err := ValidateIgnoreRule(&r); err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.TargetCIDRs, ",") != "10.0.0.0/8,192.168.1.5" || len(r.DestPorts) != 1 {
		t.Errorf("canonical = %v %v", r.TargetCIDRs, r.DestPorts)
	}
	if r.HostPrefixes == nil || r.Domains == nil || r.PathPrefixes == nil || r.DestCIDRs == nil {
		t.Error("lists must not be nil")
	}
}

func TestEvaluateIgnore(t *testing.T) {
	now := t0
	inc := plugin.SecurityIncident{RuleID: "falco:shell", Source: "falco-rules", Target: "10.42.1.7",
		Hosts: []string{"k3s-a", "k3s-b"}, Domains: []string{"a.svc.cluster.local", "b.svc.cluster.local"},
		SamplePaths: []string{"10.43.0.1:443/tcp", "10.43.0.2:6443", "8.8.8.8:53/udp"}}
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	suppress := func(r plugin.SecurityIgnoreRule) IgnoreOutcome {
		t.Helper()
		if err := ValidateIgnoreRule(&r); err != nil {
			t.Fatal(err)
		}
		return EvaluateIgnore(r, inc, now)
	}
	cases := []struct {
		name string
		r    plugin.SecurityIgnoreRule
		want IgnoreOutcome
	}{
		{"exact rule", ign(func(r *plugin.SecurityIgnoreRule) { r.RuleID = "falco:shell" }), IgnoreOutcome{true, true, nil}},
		{"glob rule", ign(func(r *plugin.SecurityIgnoreRule) { r.RuleID = "falco:*" }), IgnoreOutcome{true, true, nil}},
		{"other rule", ign(func(r *plugin.SecurityIgnoreRule) { r.RuleID = "sigma:*" }), IgnoreOutcome{}},
		{"source case-insensitive", ign(func(r *plugin.SecurityIgnoreRule) { r.IncidentSource = "FALCO-rules" }), IgnoreOutcome{true, true, nil}},
		{"target cidr", ign(func(r *plugin.SecurityIgnoreRule) { r.TargetCIDRs = []string{"10.42.0.0/16"} }), IgnoreOutcome{true, true, nil}},
		{"target outside", ign(func(r *plugin.SecurityIgnoreRule) { r.TargetCIDRs = []string{"192.168.0.0/16"} }), IgnoreOutcome{}},
		{"hosts all match", ign(func(r *plugin.SecurityIgnoreRule) { r.HostPrefixes = []string{"k3s-"} }), IgnoreOutcome{true, true, nil}},
		{"hosts one differs", ign(func(r *plugin.SecurityIgnoreRule) { r.HostPrefixes = []string{"k3s-a"} }), IgnoreOutcome{}},
		{"domain wildcard", ign(func(r *plugin.SecurityIgnoreRule) { r.Domains = []string{"*.svc.cluster.local"} }), IgnoreOutcome{true, true, nil}},
		{"domain one differs", ign(func(r *plugin.SecurityIgnoreRule) { r.Domains = []string{"a.svc.cluster.local"} }), IgnoreOutcome{}},
		{"AND across fields", ign(func(r *plugin.SecurityIgnoreRule) { r.RuleID = "falco:*"; r.IncidentSource = "sigma-rules" }), IgnoreOutcome{}},
		{"disabled", ign(func(r *plugin.SecurityIgnoreRule) { r.RuleID = "falco:*"; r.Enabled = false }), IgnoreOutcome{}},
		{"expired", ign(func(r *plugin.SecurityIgnoreRule) { r.RuleID = "falco:*"; r.ExpiresAt = &past }), IgnoreOutcome{}},
		{"not yet expired", ign(func(r *plugin.SecurityIgnoreRule) { r.RuleID = "falco:*"; r.ExpiresAt = &future }), IgnoreOutcome{true, true, nil}},
		{"dest cidr+port strips partly", ign(func(r *plugin.SecurityIgnoreRule) {
			r.DestCIDRs = []string{"10.43.0.0/16"}
			r.DestPorts = []int{443}
		}), IgnoreOutcome{true, false, []string{"10.43.0.2:6443", "8.8.8.8:53/udp"}}},
		{"dest cidr strips two", ign(func(r *plugin.SecurityIgnoreRule) { r.DestCIDRs = []string{"10.43.0.0/16"} }),
			IgnoreOutcome{true, false, []string{"8.8.8.8:53/udp"}}},
		{"dest matches nothing", ign(func(r *plugin.SecurityIgnoreRule) { r.DestPorts = []int{22} }), IgnoreOutcome{}},
		{"path prefix strips all", ign(func(r *plugin.SecurityIgnoreRule) { r.PathPrefixes = []string{"10.43.", "8.8.8.8"} }), IgnoreOutcome{true, true, []string{}}},
	}
	for _, c := range cases {
		got := suppress(c.r)
		if got.Matched != c.want.Matched || got.Suppress != c.want.Suppress {
			t.Errorf("%s: got %+v; want %+v", c.name, got, c.want)
			continue
		}
		if c.want.Paths != nil && strings.Join(got.Paths, ",") != strings.Join(c.want.Paths, ",") {
			t.Errorf("%s: paths = %v; want %v", c.name, got.Paths, c.want.Paths)
		}
	}
	// A host-less incident is never hidden by a host matcher.
	noHost := inc
	noHost.Hosts = nil
	r := ign(func(r *plugin.SecurityIgnoreRule) { r.HostPrefixes = []string{"k3s-"} })
	_ = ValidateIgnoreRule(&r)
	if EvaluateIgnore(r, noHost, now).Matched {
		t.Error("host matcher matched an incident without hosts")
	}
	// IPv6 destinations parse.
	v6 := plugin.SecurityIncident{SamplePaths: []string{"[fd00::1]:8080/tcp"}}
	r = ign(func(r *plugin.SecurityIgnoreRule) { r.DestCIDRs = []string{"fd00::/8"}; r.DestPorts = []int{8080} })
	_ = ValidateIgnoreRule(&r)
	if !EvaluateIgnore(r, v6, now).Suppress {
		t.Error("ipv6 destination not matched")
	}
}

func TestIgnoreSuppressesDetector(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "")
	rule, _, err := r.svc.CreateIgnore(ctx, plugin.SecurityIgnoreRule{Name: "quiet scanner", Enabled: true,
		RuleID: RuleMultiDomainScanner, TargetCIDRs: []string{"203.0.113.0/24"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	r.scan(t, "203.0.113.9", []string{"a.example", "b.example"}, 12)
	r.scan(t, "198.51.100.9", []string{"a.example", "b.example"}, 12)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	incs, _ := r.st.ListIncidents(ctx, plugin.IncidentQuery{})
	for _, i := range incs {
		if i.Target == "203.0.113.9" && i.RuleID == RuleMultiDomainScanner {
			t.Errorf("suppressed target still has an incident: %+v", i)
		}
	}
	found := false
	for _, i := range incs {
		found = found || (i.Target == "198.51.100.9" && i.RuleID == RuleMultiDomainScanner)
	}
	if !found {
		t.Errorf("unrelated target lost its incident: %+v", incs)
	}
	got, _ := r.st.GetIgnoreRule(ctx, rule.ID)
	if got.MatchCount < 1 || got.LastMatchedAt == nil {
		t.Errorf("match not recorded: %+v", got)
	}
}

func TestIgnoreIngestIncidents(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "")
	rule, _, err := r.svc.CreateIgnore(ctx, plugin.SecurityIgnoreRule{Name: "k3s traffic", Enabled: true,
		IncidentSource: "falco-rules", DestCIDRs: []string{"10.43.0.0/16"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(target string, paths ...string) plugin.SecurityIncident {
		return plugin.SecurityIncident{RuleID: "falco:net", Source: "falco-rules", Target: target, Severity: "low", Summary: "s",
			Status: plugin.IncidentOpen, SamplePaths: paths, HitCount: 1, FirstSeen: t0, LastSeen: t0, Domains: []string{}}
	}
	acc, created, supp, err := r.svc.IngestIncidents(ctx, []plugin.SecurityIncident{
		mk("10.0.0.1", "10.43.0.1:443/tcp"),               // fully suppressed
		mk("10.0.0.2", "10.43.0.1:443/tcp", "1.1.1.1:53"), // partly stripped
		mk("10.0.0.3", "1.1.1.1:53"),                      // untouched
	}, time.Hour)
	if err != nil || acc != 3 || created != 2 || supp != 1 {
		t.Fatalf("ingest = %d %d %d %v", acc, created, supp, err)
	}
	incs, _ := r.st.ListIncidents(ctx, plugin.IncidentQuery{})
	for _, i := range incs {
		if i.Target == "10.0.0.2" && (len(i.SamplePaths) != 1 || i.SamplePaths[0] != "1.1.1.1:53") {
			t.Errorf("paths not stripped: %v", i.SamplePaths)
		}
		if i.Target == "10.0.0.1" {
			t.Error("suppressed incident stored")
		}
	}
	if g, _ := r.st.GetIgnoreRule(ctx, rule.ID); g.MatchCount != 1 {
		t.Errorf("match_count = %d; want 1", g.MatchCount)
	}
}

func TestApplyIgnoreRule(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "")
	for _, ip := range []string{"10.9.0.1", "10.9.0.2", "172.16.0.1"} {
		if _, _, err := r.st.UpsertIncident(ctx, plugin.SecurityIncident{RuleID: "x:y", Source: "sigma-rules", Target: ip, Severity: "low",
			Summary: "s", Status: plugin.IncidentOpen, FirstSeen: t0, LastSeen: t0}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	rule, dismissed, err := r.svc.CreateIgnore(ctx, plugin.SecurityIgnoreRule{Name: "lan", Enabled: true, TargetCIDRs: []string{"10.9.0.0/24"}}, false)
	if err != nil || dismissed != 0 {
		t.Fatal(err, dismissed)
	}
	dry, err := r.svc.ApplyIgnoreRule(ctx, rule.ID, true)
	if err != nil || dry.MatchedCount != 2 || dry.DismissedCount != 0 || len(dry.IncidentIDs) != 2 {
		t.Fatalf("dry run = %+v %v", dry, err)
	}
	if open, _ := r.st.ListIncidents(ctx, plugin.IncidentQuery{Status: plugin.IncidentOpen}); len(open) != 3 {
		t.Fatalf("dry run changed incidents: %d open", len(open))
	}
	live, err := r.svc.ApplyIgnoreRule(ctx, rule.ID, false)
	if err != nil || live.MatchedCount != 2 || live.DismissedCount != 2 {
		t.Fatalf("live = %+v %v", live, err)
	}
	inc, _ := r.st.GetIncident(ctx, live.IncidentIDs[0])
	if inc.Status != plugin.IncidentDismissed || inc.Note != "suppressed by ignore rule "+rule.ID+" (lan)" {
		t.Errorf("incident = %+v", inc)
	}
	if g, _ := r.st.GetIgnoreRule(ctx, rule.ID); g.MatchCount != 2 || g.LastMatchedAt == nil {
		t.Errorf("rule = %+v", g)
	}
	if _, err := r.svc.ApplyIgnoreRule(ctx, "ign_missing", true); !errors.Is(err, plugin.ErrNotFound) {
		t.Errorf("missing rule: %v", err)
	}
	// apply_existing at creation dismisses what is already open.
	if _, _, err := r.st.UpsertIncident(ctx, plugin.SecurityIncident{RuleID: "x:y", Source: "sigma-rules", Target: "192.0.2.1", Severity: "low",
		Summary: "s", Status: plugin.IncidentOpen, FirstSeen: t0, LastSeen: t0}, time.Hour); err != nil {
		t.Fatal(err)
	}
	_, n, err := r.svc.CreateIgnore(ctx, plugin.SecurityIgnoreRule{Name: "doc", Enabled: true, TargetCIDRs: []string{"192.0.2.0/24"}}, true)
	if err != nil || n != 1 {
		t.Errorf("apply_existing dismissed %d, %v", n, err)
	}
}

func TestPatchIgnore(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "")
	exp := t0.Add(time.Hour)
	rule, _, err := r.svc.CreateIgnore(ctx, plugin.SecurityIgnoreRule{Name: "a", Enabled: true, RuleID: "x:*", ExpiresAt: &exp}, false)
	if err != nil {
		t.Fatal(err)
	}
	off := false
	got, err := r.svc.PatchIgnore(ctx, rule.ID, plugin.SecurityIgnorePatch{Enabled: &off, ClearExpiresAt: true, Name: sp("b")})
	if err != nil || got.Enabled || got.ExpiresAt != nil || got.Name != "b" || got.RuleID != "x:*" {
		t.Fatalf("patch = %+v %v", got, err)
	}
	got, err = r.svc.PatchIgnore(ctx, rule.ID, plugin.SecurityIgnorePatch{ExpiresAt: sp(exp.Format(time.RFC3339))})
	if err != nil || got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) {
		t.Fatalf("set expiry = %+v %v", got, err)
	}
	if got, err = r.svc.PatchIgnore(ctx, rule.ID, plugin.SecurityIgnorePatch{ExpiresAt: sp("")}); err != nil || got.ExpiresAt != nil {
		t.Fatalf("clear via empty string = %+v %v", got, err)
	}
	if _, err := r.svc.PatchIgnore(ctx, rule.ID, plugin.SecurityIgnorePatch{RuleID: sp("")}); !errors.Is(err, model.ErrInvalid) {
		t.Errorf("emptying the last matcher: %v", err)
	}
	if _, err := r.svc.PatchIgnore(ctx, rule.ID, plugin.SecurityIgnorePatch{ExpiresAt: sp("tomorrow")}); !errors.Is(err, model.ErrInvalid) {
		t.Errorf("bad expiry: %v", err)
	}
	if _, err := r.svc.PatchIgnore(ctx, "ign_none", plugin.SecurityIgnorePatch{Name: sp("x")}); !errors.Is(err, plugin.ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
}

func TestSeedConfigIgnores(t *testing.T) {
	ctx := context.Background()
	cfg := enabledCfg()
	cfg.Ignores = []config.SecurityIgnore{{Slug: "k3s-local", Name: "k3s", Enabled: true, IncidentSource: "falco-rules", TargetCIDRs: []string{"10.42.0.0/16"}}}
	r := newRig(t, cfg, "")
	got, err := r.st.GetIgnoreRule(ctx, "cfg_k3s-local")
	if err != nil || got.Source != plugin.SourceConfig || got.Name != "k3s" {
		t.Fatalf("seeded = %+v %v", got, err)
	}
	// An API edit survives the next seed.
	if _, err := r.svc.PatchIgnore(ctx, got.ID, plugin.SecurityIgnorePatch{Name: sp("edited")}); err != nil {
		t.Fatal(err)
	}
	if err := r.svc.Seed(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ = r.st.GetIgnoreRule(ctx, "cfg_k3s-local"); got.Name != "edited" {
		t.Errorf("reseed overwrote the edit: %+v", got)
	}
	if rs, _ := r.st.ListIgnoreRules(ctx); len(rs) != 1 {
		t.Errorf("rules = %d; want 1", len(rs))
	}
	bad := enabledCfg()
	bad.Ignores = []config.SecurityIgnore{{Slug: "x", Name: "empty", Enabled: true}}
	if _, err := New(Options{Store: r.st, Config: bad}); err == nil {
		t.Error("an ignore without a matcher was accepted")
	}
	o, err := r.svc.Overview(ctx)
	if err != nil || o.IgnoreRulesCount != 1 {
		t.Errorf("overview = %+v %v", o, err)
	}
}
