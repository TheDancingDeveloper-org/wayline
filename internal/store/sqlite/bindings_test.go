package sqlite

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func countBindings(t *testing.T, s *Store, table string) int {
	t.Helper()
	var n int
	if err := s.r.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestUpsertBindingsCoalescesPolls(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	poll := func(entity string, at time.Time) {
		t.Helper()
		if err := s.UpsertBindings(ctx, []plugin.AddressBinding{{EntityID: entity, IP: "10.0.0.5", Source: "dhcp",
			FirstSeen: at, LastSeen: at}}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 10; i++ {
		poll("host:a", base.Add(time.Duration(i)*time.Minute))
	}
	if n := countBindings(t, s, "address_bindings"); n != 1 {
		t.Fatalf("address_bindings = %d, want 1", n)
	}
	cur, _ := s.ListCurrentBindings(ctx)
	if len(cur) != 1 || !cur[0].LastSeen.Equal(base.Add(9*time.Minute)) || !cur[0].FirstSeen.Equal(base) {
		t.Fatalf("current = %+v", cur)
	}
	// Another entity claims the address: a new period, history kept.
	poll("host:b", base.Add(10*time.Minute))
	if n := countBindings(t, s, "address_bindings"); n != 2 {
		t.Fatalf("after reassignment = %d, want 2", n)
	}
	// host:a showing up again after host:b took the address is a new period too.
	poll("host:a", base.Add(11*time.Minute))
	if n := countBindings(t, s, "address_bindings"); n != 3 {
		t.Fatalf("after return = %d, want 3", n)
	}
	// And it coalesces from there.
	poll("host:a", base.Add(12*time.Minute))
	if n := countBindings(t, s, "address_bindings"); n != 3 {
		t.Fatalf("after repoll = %d, want 3", n)
	}
	if n := countBindings(t, s, "current_address_bindings"); n != 2 {
		t.Fatalf("current rows = %d, want 2", n)
	}
	// The history still resolves the address as it was.
	b, err := s.ResolveAddress(ctx, "10.0.0.5", base.Add(30*time.Second))
	if err != nil || b.EntityID != "host:a" {
		t.Fatalf("resolve at start = %+v %v", b, err)
	}
}

func TestMigration7BackfillsCurrentBindings(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "wayline.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	// Put the database back to its pre-migration-7 shape, with history.
	for _, q := range []string{
		`DROP TABLE current_address_bindings`,
		`DELETE FROM schema_migrations WHERE version >= 7`, // later migrations re-run too, and are idempotent
		`INSERT INTO address_bindings (entity_id, ip, source, priority, hostname, first_seen, last_seen) VALUES
			('e1', '10.0.0.1', 'dhcp', 1, 'old', 100, 200),
			('e1', '10.0.0.1', 'dhcp', 1, 'new', 300, 400),
			('e1', '10.0.0.1', 'arp', 5, 'tie', 300, 400),
			('e2', '10.0.0.1', 'dhcp', 1, 'other', 500, 600)`,
	} {
		if _, err := s.w.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = s.Close()
	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if v, _ := s.SchemaVersion(ctx); v != len(migrations) {
		t.Fatalf("version = %d", v)
	}
	cur, err := s.ListCurrentBindings(ctx)
	if err != nil || len(cur) != 2 {
		t.Fatalf("current = %+v %v", cur, err)
	}
	for _, b := range cur {
		if b.EntityID == "e1" && b.Hostname != "tie" { // same last_seen: higher priority wins
			t.Fatalf("e1 current = %+v", b)
		}
	}
}

func TestCurrentBindingCachesInvalidate(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	seedEstate(t, s)
	e, err := s.loadEstate(ctx)
	if err != nil || !e.addrs[wanIP] || e.addrs["198.51.100.77"] {
		t.Fatalf("estate = %+v %v", e, err)
	}
	// Callers cannot corrupt the cache.
	e.addrs["198.51.100.77"] = true
	bs, _ := s.ListCurrentBindings(ctx)
	n := len(bs)
	bs[0].IP = "mutated"
	if e, _ = s.loadEstate(ctx); e.addrs["198.51.100.77"] {
		t.Fatal("estate cache was mutated by a caller")
	}
	if bs, _ = s.ListCurrentBindings(ctx); len(bs) != n || bs[0].IP == "mutated" {
		t.Fatalf("bindings cache was mutated: %+v", bs)
	}
	// A new binding is visible at once.
	if err := s.UpsertBindings(ctx, []plugin.AddressBinding{{EntityID: "vps:edge", IP: "198.51.100.77", Source: "agent",
		FirstSeen: base, LastSeen: base}}); err != nil {
		t.Fatal(err)
	}
	if e, _ = s.loadEstate(ctx); !e.addrs["198.51.100.77"] {
		t.Fatal("estate cache not invalidated by UpsertBindings")
	}
	if bs, _ = s.ListCurrentBindings(ctx); len(bs) != n+1 {
		t.Fatalf("bindings = %d, want %d", len(bs), n+1)
	}
	// An entity's kind changing changes the estate.
	if err := s.UpsertEntities(ctx, []plugin.Entity{{ID: "vps:edge", Kind: "address", Name: "edgerouter", Source: "agent"}}); err != nil {
		t.Fatal(err)
	}
	if e, _ = s.loadEstate(ctx); e.addrs[vpsIP] {
		t.Fatal("estate cache not invalidated by UpsertEntities")
	}
}

func TestCurrentBindingReadsStayFast(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	var bs []plugin.AddressBinding
	for i := 0; i < 2000; i++ {
		bs = append(bs, plugin.AddressBinding{EntityID: fmt.Sprintf("e%d", i), IP: fmt.Sprintf("10.1.%d.%d", i/250, i%250),
			Source: "dhcp", FirstSeen: base, LastSeen: base})
	}
	if err := s.UpsertBindings(ctx, bs); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 50; i++ { // polls coalesce, so history does not grow
		for j := range bs {
			bs[j].FirstSeen, bs[j].LastSeen = base.Add(time.Duration(i)*time.Minute), base.Add(time.Duration(i)*time.Minute)
		}
		if err := s.UpsertBindings(ctx, bs[:50]); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	for i := 0; i < 5; i++ {
		if _, err := s.ListCurrentBindings(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := s.loadEstate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start) / 5; d > 50*time.Millisecond {
		t.Fatalf("read took %v", d)
	}
}
