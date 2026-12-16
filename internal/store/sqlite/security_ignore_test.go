package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func TestIgnoreRuleStore(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	exp := time.Date(2030, 1, 2, 3, 4, 5, 6, time.UTC)
	r, err := s.CreateIgnoreRule(ctx, plugin.SecurityIgnoreRule{Name: "a", Enabled: true, RuleID: "falco:*", DestPorts: []int{443}, ExpiresAt: &exp})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.ID) != 4+16 || r.ID[:4] != "ign_" || r.Source != plugin.SourceOperator || r.CreatedAt.IsZero() {
		t.Fatalf("created = %+v", r)
	}
	if r.TargetCIDRs == nil || r.HostPrefixes == nil || r.DestCIDRs == nil || r.Domains == nil || r.PathPrefixes == nil {
		t.Errorf("nil slices returned: %+v", r)
	}
	if r.ExpiresAt == nil || !r.ExpiresAt.Equal(exp) || len(r.DestPorts) != 1 {
		t.Errorf("fields lost: %+v", r)
	}
	// Seeding leaves existing rows alone and adds new ones.
	seed := plugin.SecurityIgnoreRule{ID: "cfg_x", Name: "cfg", Enabled: true, Source: plugin.SourceConfig, RuleID: "r"}
	for i := 0; i < 2; i++ {
		if err := s.SeedIgnoreRules(ctx, []plugin.SecurityIgnoreRule{seed}); err != nil {
			t.Fatal(err)
		}
		seed.Name = "changed"
	}
	if g, _ := s.GetIgnoreRule(ctx, "cfg_x"); g.Name != "cfg" {
		t.Errorf("seed overwrote: %+v", g)
	}
	r.Name, r.ExpiresAt = "b", nil
	u, err := s.UpdateIgnoreRule(ctx, r)
	if err != nil || u.Name != "b" || u.ExpiresAt != nil || !u.CreatedAt.Equal(r.CreatedAt) {
		t.Fatalf("update = %+v %v", u, err)
	}
	at := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	if err := s.RecordIgnoreMatch(ctx, r.ID, 3, at); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordIgnoreMatch(ctx, r.ID, 1, at); err != nil {
		t.Fatal(err)
	}
	g, _ := s.GetIgnoreRule(ctx, r.ID)
	if g.MatchCount != 4 || g.LastMatchedAt == nil || !g.LastMatchedAt.Equal(at) {
		t.Errorf("match = %+v", g)
	}
	if rs, err := s.ListIgnoreRules(ctx); err != nil || len(rs) != 2 {
		t.Errorf("list = %d %v", len(rs), err)
	}
	if c, _ := s.SecurityCounts(ctx); c.IgnoreRules != 2 {
		t.Errorf("counts = %+v", c)
	}
	if err := s.DeleteIgnoreRule(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{s.DeleteIgnoreRule(ctx, r.ID), s.RecordIgnoreMatch(ctx, r.ID, 1, at),
		func() error { _, e := s.GetIgnoreRule(ctx, r.ID); return e }(),
		func() error { _, e := s.UpdateIgnoreRule(ctx, r); return e }()} {
		if !errors.Is(err, plugin.ErrNotFound) {
			t.Errorf("err = %v; want ErrNotFound", err)
		}
	}
	if rs, _ := s.ListIgnoreRules(ctx); rs == nil {
		t.Error("list returned nil")
	}
}
