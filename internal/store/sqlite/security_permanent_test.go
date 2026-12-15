package sqlite

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// openAt opens a store whose clock the test moves.
func openAt(t *testing.T) (*Store, func(time.Time)) {
	t.Helper()
	var now atomic.Pointer[time.Time]
	set := func(v time.Time) { now.Store(&v) }
	set(base)
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "w.db"), WithClock(func() time.Time { return *now.Load() }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, set
}

func TestPermanentDecisionNeverExpires(t *testing.T) {
	ctx := context.Background()
	s, setNow := openAt(t)
	perm := dec("d_perm", "203.0.113.1", time.Time{})
	perm.Domains, perm.Hosts = []string{"a.example"}, []string{"edge-1"}
	timed := dec("d_timed", "203.0.113.2", base.Add(time.Hour))
	for _, d := range []plugin.SecurityDecision{perm, timed} {
		if err := s.PutDecision(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.GetDecision(ctx, "d_perm")
	if err != nil || !got.ExpiresAt.IsZero() || !got.Permanent() ||
		!reflect.DeepEqual(got.Domains, []string{"a.example"}) || !reflect.DeepEqual(got.Hosts, []string{"edge-1"}) {
		t.Fatalf("permanent decision = %+v, %v", got, err)
	}
	// Ten years on, only the timed decision has lapsed.
	setNow(base.AddDate(10, 0, 0))
	exp, err := s.ExpireDecisions(ctx)
	if err != nil || len(exp) != 1 || exp[0].ID != "d_timed" {
		t.Fatalf("expire = %+v, %v", exp, err)
	}
	act, err := s.ActiveDecisions(ctx)
	if err != nil || len(act) != 1 || act[0].ID != "d_perm" {
		t.Fatalf("active = %+v, %v", act, err)
	}
	c, err := s.SecurityCounts(ctx)
	if err != nil || c.ActiveDecisions != 1 {
		t.Fatalf("counts = %+v, %v", c, err)
	}
	if again, _ := s.ExpireDecisions(ctx); len(again) != 0 {
		t.Fatalf("second sweep expired %+v", again)
	}
	// An explicit revoke still lifts it.
	if err := s.RevokeDecision(ctx, "d_perm", base.AddDate(10, 0, 0)); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetDecision(ctx, "d_perm")
	if got.Status != plugin.DecisionRevoked || got.RevokedAt == nil {
		t.Fatalf("revoked = %+v", got)
	}
}

func TestPermanentDecisionJSONOmitsExpiry(t *testing.T) {
	perm := dec("d", "203.0.113.1", time.Time{})
	b, err := perm.MarshalJSON()
	if err != nil || containsKey(b, "expires_at") {
		t.Fatalf("permanent json = %s, %v", b, err)
	}
	timed := dec("d", "203.0.113.1", base.Add(time.Hour))
	if b, _ = timed.MarshalJSON(); !containsKey(b, "expires_at") {
		t.Fatalf("timed json lost expires_at: %s", b)
	}
}

func containsKey(b []byte, key string) bool { return strings.Contains(string(b), `"`+key+`"`) }

func TestUpsertIncidentEscalatesAndMergesHosts(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	cool := 5 * time.Minute
	mk := func(sev string, doms, hosts []string) plugin.SecurityIncident {
		return plugin.SecurityIncident{RuleID: "r1", Target: "203.0.113.9", Category: "scan", Severity: sev,
			Source: plugin.SourceDetector, Summary: "s", Domains: doms, Hosts: hosts, HitCount: 1, FirstSeen: base, LastSeen: base}
	}
	a, created, err := s.UpsertIncident(ctx, mk("medium", []string{"a.example"}, []string{"edge-1"}), cool)
	if err != nil || !created || a.Severity != "medium" {
		t.Fatalf("first = %+v %v %v", a, created, err)
	}
	b, created, err := s.UpsertIncident(ctx, mk("high", []string{"a.example", "b.example"}, []string{"edge-2"}), cool)
	if err != nil || created || b.ID != a.ID || b.Severity != "high" {
		t.Fatalf("second = %+v %v %v", b, created, err)
	}
	if !reflect.DeepEqual(b.Domains, []string{"a.example", "b.example"}) || !reflect.DeepEqual(b.Hosts, []string{"edge-1", "edge-2"}) {
		t.Fatalf("merged lists = %v %v", b.Domains, b.Hosts)
	}
	// A later, quieter pass never lowers the severity.
	c, _, err := s.UpsertIncident(ctx, mk("medium", []string{"a.example"}, nil), cool)
	if err != nil || c.Severity != "high" {
		t.Fatalf("third = %+v %v", c, err)
	}
	got, err := s.GetIncident(ctx, a.ID)
	if err != nil || got.Severity != "high" || len(got.Hosts) != 2 {
		t.Fatalf("stored = %+v %v", got, err)
	}
}
