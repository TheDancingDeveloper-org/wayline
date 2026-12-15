package security

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

type fakeBindings struct {
	bs  []plugin.AddressBinding
	err error
}

func (f fakeBindings) ListCurrentBindings(context.Context) ([]plugin.AddressBinding, error) {
	return f.bs, f.err
}

type fakeAllow struct {
	es  []plugin.AllowlistEntry
	err error
}

func (f fakeAllow) ListAllowlist(context.Context) ([]plugin.AllowlistEntry, error) {
	return f.es, f.err
}

func refusalCode(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return ""
}

func TestSafetyGateRefusals(t *testing.T) {
	g := &SafetyGate{
		Bindings:  fakeBindings{bs: []plugin.AddressBinding{{EntityID: "host:web", IP: "203.0.113.50", Priority: 50}, {EntityID: "threat:x", IP: "198.18.0.7", Priority: 10}}},
		Allowlist: fakeAllow{es: []plugin.AllowlistEntry{{CIDR: "198.51.100.0/24"}}},
		Protected: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25")},
	}
	cases := []struct {
		target string
		auto   bool
		want   string
	}{
		{"", true, RefuseInvalid},
		{"not-an-ip", true, RefuseInvalid},
		{"0.0.0.0", true, RefuseInvalid},
		{"::", true, RefuseInvalid},
		{"203.0.112.0/23", true, RefuseTooBroad},
		{"8.8.0.0/16", false, ""},
		{"203.0.0.0/16", false, RefuseEstate},
		{"8.8.0.0/15", false, RefuseTooBroad},
		{"2001:db8::/47", true, RefuseTooBroad},
		{"2001:db8::/32", false, ""},
		{"2001:db8::/31", false, RefuseTooBroad},
		{"10.1.2.3", true, RefuseReserved},
		{"172.16.5.5", true, RefuseReserved},
		{"172.31.255.255", false, RefuseReserved},
		{"192.168.1.1", false, RefuseReserved},
		{"100.64.0.1", true, RefuseReserved},
		{"100.100.1.2", true, RefuseReserved},
		{"127.0.0.1", true, RefuseReserved},
		{"::1", true, RefuseReserved},
		{"169.254.1.1", true, RefuseReserved},
		{"fe80::1", true, RefuseReserved},
		{"224.0.0.5", true, RefuseReserved},
		{"ff02::1", true, RefuseReserved},
		{"fd12:3456::1", true, RefuseReserved},
		{"::ffff:10.0.0.1", true, RefuseReserved},
		{"203.0.113.0/24", true, RefuseEstate}, // covers a bound estate address
		{"203.0.113.50", true, RefuseEstate},   // is one
		{"203.0.113.51", true, ""},             // a neighbour is fine
		{"198.18.0.7", true, ""},               // low-priority binding does not protect
		{"198.51.100.20", true, RefuseAllowlist},
		{"198.51.100.0/24", true, RefuseAllowlist},
		{"198.51.0.0/16", false, RefuseAllowlist}, // wider target overlapping an allowlist entry
		{"192.0.2.9", true, RefuseProtected},
		{"192.0.2.200", true, ""},
		{"104.16.1.1", true, RefuseProtected}, // default proxy range
		{"2606:4700::1", true, RefuseProtected},
		{"8.8.8.8", true, ""},
		{"8.8.8.0/24", true, ""},
		{"2001:4860:4860::8888", true, ""},
	}
	for _, c := range cases {
		err := g.Check(context.Background(), c.target, c.auto)
		if got := refusalCode(err); got != c.want {
			t.Errorf("Check(%q, auto=%v) = %v; want code %q", c.target, c.auto, err, c.want)
		}
		if c.want != "" {
			var r *Refusal
			if !errors.As(err, &r) || r.Reason == "" {
				t.Errorf("Check(%q): refusal has no reason", c.target)
			}
		}
	}
}

func TestSafetyGateFailsClosed(t *testing.T) {
	boom := errors.New("db down")
	if err := (&SafetyGate{Bindings: fakeBindings{err: boom}}).Check(context.Background(), "8.8.8.8", true); refusalCode(err) != RefuseEstate {
		t.Fatalf("binding error: %v", err)
	}
	if err := (&SafetyGate{Allowlist: fakeAllow{err: boom}}).Check(context.Background(), "8.8.8.8", true); refusalCode(err) != RefuseAllowlist {
		t.Fatalf("allowlist error: %v", err)
	}
	if err := (&SafetyGate{}).Check(context.Background(), "8.8.8.8", true); err != nil {
		t.Fatalf("no listers: %v", err)
	}
}

func TestIsExternal(t *testing.T) {
	for ip, want := range map[string]bool{"8.8.8.8": true, "2001:4860::1": true, "10.0.0.1": false, "100.64.1.1": false,
		"127.0.0.1": false, "": false, "junk": false, "fd00::1": false, "::ffff:192.168.0.1": false, "203.0.113.5": true} {
		if got := IsExternal(ip); got != want {
			t.Errorf("IsExternal(%q) = %v", ip, got)
		}
	}
}

func TestBreakerCapsAndClears(t *testing.T) {
	b := NewBreaker(3, time.Minute)
	for i := 0; i < 3; i++ {
		if !b.Allow("r", t0.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("allow %d refused", i)
		}
	}
	if b.Allow("r", t0.Add(5*time.Second)) || !b.Tripped("r", t0.Add(5*time.Second)) {
		t.Fatal("fourth was allowed")
	}
	if got := b.TrippedRules(t0.Add(6 * time.Second)); len(got) != 1 || got[0] != "r" {
		t.Fatalf("tripped = %v", got)
	}
	// Other rules are independent.
	if !b.Allow("other", t0) {
		t.Fatal("other rule refused")
	}
	// Still tripped while any event is in the window, even if capacity returns.
	if b.Allow("r", t0.Add(61*time.Second)) {
		// events at +0,+1,+2 aged out only at +62; +61 still has +2.
		t.Fatal("allowed before the window cleared")
	}
	if !b.Allow("r", t0.Add(3*time.Minute)) || b.Tripped("r", t0.Add(3*time.Minute)) {
		t.Fatal("did not recover after the window")
	}
	b.Reset("r")
	if b.Tripped("r", t0) || len(b.TrippedRules(t0)) != 0 {
		t.Fatal("reset left it tripped")
	}
	d := NewBreaker(0, 0)
	if d.MaxAutoBlocks != DefaultMaxAutoBlocks || d.Window != DefaultBreakerWindow {
		t.Fatalf("defaults = %d %s", d.MaxAutoBlocks, d.Window)
	}
}

func TestBreakerRace(t *testing.T) {
	b := NewBreaker(1000, time.Minute)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			for j := 0; j < 100; j++ {
				b.Allow("r", t0)
				b.TrippedRules(t0)
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
}
