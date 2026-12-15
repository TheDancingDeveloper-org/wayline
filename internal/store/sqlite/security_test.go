package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func TestSecurityRulesSeedKeepsOperatorChanges(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	rule := plugin.SecurityRule{ID: "r1", Name: "R1", Category: "scan", Enabled: true, Mode: plugin.ModeObserve,
		WindowSec: 300, Threshold: 10, Action: plugin.ActionBlock, TTLSec: 3600}
	if err := s.SeedSecurityRules(ctx, []plugin.SecurityRule{rule}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSecurityRule(ctx, "r1")
	if err != nil || got.Mode != plugin.ModeObserve || !got.Enabled {
		t.Fatalf("rule = %+v, %v", got, err)
	}
	got.Mode, got.Threshold = plugin.ModeApprove, 5
	if err := s.UpdateSecurityRule(ctx, got); err != nil {
		t.Fatal(err)
	}
	// Seeding again must not undo the operator's change.
	if err := s.SeedSecurityRules(ctx, []plugin.SecurityRule{rule}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetSecurityRule(ctx, "r1")
	if got.Mode != plugin.ModeApprove || got.Threshold != 5 {
		t.Fatalf("seed overwrote rule: %+v", got)
	}
	rs, err := s.ListSecurityRules(ctx)
	if err != nil || len(rs) != 1 {
		t.Fatalf("list = %+v, %v", rs, err)
	}
	if _, err := s.GetSecurityRule(ctx, "nope"); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("get missing = %v", err)
	}
	if err := s.UpdateSecurityRule(ctx, plugin.SecurityRule{ID: "nope"}); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("update missing = %v", err)
	}
}

func TestIncidentDedupWithinCooldown(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	cool := 5 * time.Minute
	mk := func(at time.Time, hits int64, dom, path string) plugin.SecurityIncident {
		return plugin.SecurityIncident{RuleID: "r1", Target: "203.0.113.9", Category: "scan", Severity: "medium",
			Source: plugin.SourceDetector, Summary: "s", Domains: []string{dom}, SamplePaths: []string{path},
			HitCount: hits, FirstSeen: at, LastSeen: at}
	}
	a, created, err := s.UpsertIncident(ctx, mk(base, 4, "a.example", "/.env"), cool)
	if err != nil || !created || a.ID == "" || a.Status != plugin.IncidentOpen {
		t.Fatalf("first = %+v %v %v", a, created, err)
	}
	b, created, err := s.UpsertIncident(ctx, mk(base.Add(2*time.Minute), 9, "b.example", "/.git"), cool)
	if err != nil || created || b.ID != a.ID {
		t.Fatalf("second = %+v created=%v err=%v", b, created, err)
	}
	if b.HitCount != 9 || len(b.Domains) != 2 || len(b.SamplePaths) != 2 || !b.LastSeen.Equal(base.Add(2*time.Minute)) || !b.FirstSeen.Equal(base) {
		t.Fatalf("merge = %+v", b)
	}
	// A smaller count in an overlapping window never shrinks the incident.
	b, _, _ = s.UpsertIncident(ctx, mk(base.Add(3*time.Minute), 2, "b.example", "/.git"), cool)
	if b.HitCount != 9 {
		t.Fatalf("hit count shrank: %d", b.HitCount)
	}
	// A different target is a different incident.
	other := mk(base, 1, "a.example", "/x")
	other.Target = "203.0.113.10"
	c, created, _ := s.UpsertIncident(ctx, other, cool)
	if !created || c.ID == a.ID {
		t.Fatalf("other target merged: %+v", c)
	}
	// After the cooldown a new incident starts.
	d, created, _ := s.UpsertIncident(ctx, mk(base.Add(time.Hour), 3, "a.example", "/.env"), cool)
	if !created || d.ID == a.ID {
		t.Fatalf("after cooldown merged: %+v", d)
	}
	// A dismissed incident stays dismissed while its cooldown runs.
	if err := s.UpdateIncidentStatus(ctx, d.ID, plugin.IncidentDismissed, "", ""); err != nil {
		t.Fatal(err)
	}
	e, created, _ := s.UpsertIncident(ctx, mk(base.Add(time.Hour+time.Minute), 5, "a.example", "/.env"), cool)
	if created || e.ID != d.ID || e.Status != plugin.IncidentDismissed {
		t.Fatalf("dismissed incident reopened: %+v", e)
	}
	if _, _, err := s.UpsertIncident(ctx, plugin.SecurityIncident{}, cool); err == nil {
		t.Fatal("empty incident accepted")
	}
}

func TestIncidentListGetStatus(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a, _, _ := s.UpsertIncident(ctx, plugin.SecurityIncident{RuleID: "r1", Target: "203.0.113.1", LastSeen: base}, time.Minute)
	b, _, _ := s.UpsertIncident(ctx, plugin.SecurityIncident{RuleID: "r1", Target: "203.0.113.2", LastSeen: base.Add(time.Second)}, time.Minute)
	all, err := s.ListIncidents(ctx, plugin.IncidentQuery{})
	if err != nil || len(all) != 2 || all[0].ID != b.ID {
		t.Fatalf("list = %+v, %v", all, err)
	}
	if err := s.UpdateIncidentStatus(ctx, a.ID, plugin.IncidentEnforced, "dec_1", "note"); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetIncident(ctx, a.ID)
	if err != nil || got.Status != plugin.IncidentEnforced || got.DecisionID != "dec_1" || got.Note != "note" {
		t.Fatalf("get = %+v, %v", got, err)
	}
	open, _ := s.ListIncidents(ctx, plugin.IncidentQuery{Status: plugin.IncidentOpen})
	if len(open) != 1 || open[0].ID != b.ID {
		t.Fatalf("open = %+v", open)
	}
	if _, err := s.GetIncident(ctx, "x"); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("missing = %v", err)
	}
	if err := s.UpdateIncidentStatus(ctx, "x", "open", "", ""); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("update missing = %v", err)
	}
}

func dec(id, target string, expires time.Time) plugin.SecurityDecision {
	return plugin.SecurityDecision{ID: id, Target: target, Scope: plugin.ScopeIP, Action: plugin.ActionBlock,
		Source: plugin.SourceOperator, Status: plugin.DecisionActive, CreatedAt: base, ExpiresAt: expires}
}

func TestDecisionLifecycleExpiryAndRevoke(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	live := dec("d_live", "203.0.113.1", base.Add(time.Hour))
	stale := dec("d_stale", "203.0.113.2", base.Add(-time.Minute))
	gone := dec("d_gone", "203.0.113.3", base.Add(time.Hour))
	for _, d := range []plugin.SecurityDecision{live, stale, gone} {
		if err := s.PutDecision(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutDecision(ctx, plugin.SecurityDecision{Target: "x"}); err == nil {
		t.Fatal("invalid decision accepted")
	}
	// The stale decision is not active in the map query even before the sweep.
	act, err := s.ActiveDecisions(ctx)
	if err != nil || len(act) != 2 {
		t.Fatalf("active = %+v, %v", act, err)
	}
	if err := s.PutReceipt(ctx, plugin.EnforcementReceipt{DecisionID: "d_stale", Enforcer: "fw", Status: plugin.ReceiptApplied, ExternalID: "x1"}); err != nil {
		t.Fatal(err)
	}
	exp, err := s.ExpireDecisions(ctx)
	if err != nil || len(exp) != 1 || exp[0].ID != "d_stale" || exp[0].Status != plugin.DecisionExpired || len(exp[0].Receipts) != 1 {
		t.Fatalf("expire = %+v, %v", exp, err)
	}
	if again, _ := s.ExpireDecisions(ctx); len(again) != 0 {
		t.Fatalf("second sweep expired %+v", again)
	}
	pending, err := s.PendingRevokes(ctx, 10)
	if err != nil || len(pending) != 1 || pending[0].ID != "d_stale" {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	if err := s.PutReceipt(ctx, plugin.EnforcementReceipt{DecisionID: "d_stale", Enforcer: "fw", Status: plugin.ReceiptRevoked}); err != nil {
		t.Fatal(err)
	}
	if pending, _ = s.PendingRevokes(ctx, 10); len(pending) != 0 {
		t.Fatalf("pending after revoke receipt = %+v", pending)
	}
	// The receipt upsert keeps the external id the enforcer returned.
	rs, _ := s.ListReceipts(ctx, "d_stale")
	if len(rs) != 1 || rs[0].Status != plugin.ReceiptRevoked || rs[0].ExternalID != "x1" {
		t.Fatalf("receipts = %+v", rs)
	}

	if err := s.RevokeDecision(ctx, "d_gone", base); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeDecision(ctx, "d_gone", base); !errors.Is(err, plugin.ErrConflict) {
		t.Fatalf("double revoke = %v", err)
	}
	if err := s.RevokeDecision(ctx, "nope", base); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("revoke missing = %v", err)
	}
	got, err := s.GetDecision(ctx, "d_gone")
	if err != nil || got.Status != plugin.DecisionRevoked || got.RevokedAt == nil || !got.RevokedAt.Equal(base) {
		t.Fatalf("revoked = %+v, %v", got, err)
	}
	// History: every status stays listable; filters narrow it.
	all, _ := s.ListDecisions(ctx, plugin.DecisionQuery{})
	if len(all) != 3 {
		t.Fatalf("history = %d", len(all))
	}
	byStatus, _ := s.ListDecisions(ctx, plugin.DecisionQuery{Status: plugin.DecisionRevoked})
	byTarget, _ := s.ListDecisions(ctx, plugin.DecisionQuery{Target: "203.0.113.1"})
	if len(byStatus) != 1 || len(byTarget) != 1 || byTarget[0].ID != "d_live" {
		t.Fatalf("filters: %+v %+v", byStatus, byTarget)
	}
	if _, err := s.GetDecision(ctx, "nope"); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("get missing = %v", err)
	}
}

func TestDecisionUpsertRefreshesExpiry(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	d := dec("ext-1", "203.0.113.7", base.Add(time.Hour))
	_ = s.PutDecision(ctx, d)
	d.ExpiresAt = base.Add(3 * time.Hour)
	d.Reason = "refreshed"
	_ = s.PutDecision(ctx, d)
	got, _ := s.GetDecision(ctx, "ext-1")
	if !got.ExpiresAt.Equal(base.Add(3*time.Hour)) || got.Reason != "refreshed" {
		t.Fatalf("upsert = %+v", got)
	}
	if all, _ := s.ListDecisions(ctx, plugin.DecisionQuery{}); len(all) != 1 {
		t.Fatalf("duplicate rows: %d", len(all))
	}
}

func TestAllowlistAndCounts(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a, err := s.AddAllowlist(ctx, plugin.AllowlistEntry{CIDR: "203.0.113.5/32", Comment: "office"})
	if err != nil || a.CIDR != "203.0.113.5" || a.Source != plugin.SourceOperator {
		t.Fatalf("add = %+v, %v", a, err)
	}
	b, err := s.AddAllowlist(ctx, plugin.AllowlistEntry{CIDR: "203.0.113.5"})
	if err != nil || b.ID != a.ID {
		t.Fatalf("not idempotent: %+v %v", b, err)
	}
	if _, err := s.AddAllowlist(ctx, plugin.AllowlistEntry{CIDR: "nonsense"}); err == nil {
		t.Fatal("invalid cidr accepted")
	}
	_, _ = s.AddAllowlist(ctx, plugin.AllowlistEntry{CIDR: "198.51.100.0/24", Source: plugin.SourceConfig})
	list, _ := s.ListAllowlist(ctx)
	if len(list) != 2 {
		t.Fatalf("list = %+v", list)
	}

	_ = s.SeedSecurityRules(ctx, []plugin.SecurityRule{{ID: "ra", Mode: plugin.ModeApprove, Action: "block"}, {ID: "ro", Mode: plugin.ModeObserve, Action: "block"}})
	_, _, _ = s.UpsertIncident(ctx, plugin.SecurityIncident{RuleID: "ra", Target: "203.0.113.1", LastSeen: base}, time.Minute)
	_, _, _ = s.UpsertIncident(ctx, plugin.SecurityIncident{RuleID: "ro", Target: "203.0.113.2", LastSeen: base}, time.Minute)
	_ = s.PutDecision(ctx, dec("d1", "203.0.113.1", base.Add(time.Hour)))
	c, err := s.SecurityCounts(ctx)
	if err != nil || c != (plugin.SecurityCounts{ActiveDecisions: 1, OpenIncidents: 2, PendingApprovals: 1, Allowlist: 2}) {
		t.Fatalf("counts = %+v, %v", c, err)
	}

	if err := s.DeleteAllowlist(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAllowlist(ctx, a.ID); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("double delete = %v", err)
	}
}

func TestSecuritySettings(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if _, ok, err := s.GetSecuritySetting(ctx, "k"); err != nil || ok {
		t.Fatalf("unset = %v, %v", ok, err)
	}
	for _, v := range []string{"a", "b"} {
		if err := s.SetSecuritySetting(ctx, "k", v); err != nil {
			t.Fatal(err)
		}
	}
	if v, ok, err := s.GetSecuritySetting(ctx, "k"); err != nil || !ok || v != "b" {
		t.Fatalf("get = %q %v %v", v, ok, err)
	}
}

func TestExternalRulesReplacePerSource(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	rs := func(ids ...string) []plugin.ExternalSecurityRule {
		var out []plugin.ExternalSecurityRule
		for _, id := range ids {
			out = append(out, plugin.ExternalSecurityRule{ID: id, Collection: "c", Name: id, Enabled: true})
		}
		return out
	}
	if err := s.ReplaceExternalRules(ctx, "a", rs("1", "2")); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceExternalRules(ctx, "b", rs("1")); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceExternalRules(ctx, "a", rs("2", "3")); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListExternalRules(ctx)
	if err != nil || len(got) != 3 {
		t.Fatalf("rules = %+v, %v", got, err)
	}
	for _, r := range got {
		if !r.ReadOnly || (r.Source == "a" && r.ID == "1") {
			t.Fatalf("bad rule %+v", r)
		}
	}
	if err := s.ReplaceExternalRules(ctx, "", nil); err == nil {
		t.Fatal("empty source accepted")
	}
}
