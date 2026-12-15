package enrich

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

func TestHitMissAndNormalisation(t *testing.T) {
	var calls atomic.Int32
	p := NewPTR(PTROptions{LookupAddr: func(_ context.Context, a string) ([]string, error) {
		calls.Add(1)
		return []string{"EDGE-1.Example.NET."}, nil
	}})
	defer p.Close()
	if got := p.Lookup("198.51.100.108"); got != "" {
		t.Fatalf("first lookup must miss, got %q", got)
	}
	waitFor(t, func() bool { return p.Lookup("198.51.100.108") != "" })
	if got := p.Lookup("198.51.100.108"); got != "edge-1.example.net" {
		t.Fatalf("got %q", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls %d, want 1 (cache hit)", calls.Load())
	}
}

func TestNegativeCachingAndExpiry(t *testing.T) {
	var calls atomic.Int32
	c := &clock{t: time.Unix(1000, 0)}
	p := NewPTR(PTROptions{Now: c.now, NegTTL: time.Minute, TTL: time.Hour,
		LookupAddr: func(context.Context, string) ([]string, error) {
			calls.Add(1)
			return nil, &net_err{}
		}})
	defer p.Close()
	p.Lookup("8.8.8.8")
	waitFor(t, func() bool { return calls.Load() == 1 && p.Len() == 1 })
	for i := 0; i < 5; i++ {
		if p.Lookup("8.8.8.8") != "" {
			t.Fatal("negative entry must be empty")
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("negative result not cached: %d calls", calls.Load())
	}
	c.add(2 * time.Minute)
	p.Lookup("8.8.8.8")
	waitFor(t, func() bool { return calls.Load() == 2 })
}

type net_err struct{}

func (*net_err) Error() string { return "no such host" }

func TestStaleServedWhileRefreshing(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	var n atomic.Int32
	p := NewPTR(PTROptions{Now: c.now, TTL: time.Minute, LookupAddr: func(context.Context, string) ([]string, error) {
		if n.Add(1) == 1 {
			return []string{"a.example"}, nil
		}
		return []string{"b.example"}, nil
	}})
	defer p.Close()
	p.Lookup("9.9.9.9")
	waitFor(t, func() bool { return p.Lookup("9.9.9.9") == "a.example" })
	c.add(2 * time.Minute)
	if got := p.Lookup("9.9.9.9"); got != "a.example" {
		t.Fatalf("stale name should be served, got %q", got)
	}
	waitFor(t, func() bool { return p.Lookup("9.9.9.9") == "b.example" })
}

func TestSkipsUnresolvableAndInvalid(t *testing.T) {
	var calls atomic.Int32
	p := NewPTR(PTROptions{LookupAddr: func(context.Context, string) ([]string, error) {
		calls.Add(1)
		return []string{"bad name.example", "-x.example", ""}, nil
	}})
	defer p.Close()
	for _, ip := range []string{"", "nope", "0.0.0.0", "::", "127.0.0.1", "::1", "224.0.0.1", "ff02::1"} {
		if p.Lookup(ip) != "" {
			t.Fatalf("%q resolved", ip)
		}
	}
	p.Lookup("1.1.1.1")
	waitFor(t, func() bool { return p.Len() == 1 })
	if p.Lookup("1.1.1.1") != "" {
		t.Fatal("malformed names must not be accepted")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls %d", calls.Load())
	}
}

func TestConcurrencyCapAndTimeout(t *testing.T) {
	var cur, peak atomic.Int32
	release := make(chan struct{})
	p := NewPTR(PTROptions{Workers: 2, Queue: 64, LookupAddr: func(context.Context, string) ([]string, error) {
		v := cur.Add(1)
		for {
			o := peak.Load()
			if v <= o || peak.CompareAndSwap(o, v) {
				break
			}
		}
		<-release
		cur.Add(-1)
		return []string{"h.example"}, nil
	}, Timeout: 50 * time.Millisecond})
	defer p.Close()
	for _, ip := range []string{"1.0.0.1", "1.0.0.2", "1.0.0.3", "1.0.0.4"} {
		p.Lookup(ip)
	}
	// The resolver ignores its context; the timeout must still free workers.
	waitFor(t, func() bool { return p.Len() == 4 })
	close(release)
	if peak.Load() > 4 { // each timed-out lookup may linger, but workers stay at 2
		t.Fatalf("peak %d", peak.Load())
	}
	if got := p.Lookup("1.0.0.1"); got != "" {
		t.Fatalf("timed-out lookup should cache a negative, got %q", got)
	}
}

func TestQueueFullDropsWithoutBlocking(t *testing.T) {
	block := make(chan struct{})
	p := NewPTR(PTROptions{Workers: 1, Queue: 2, Timeout: time.Second, LookupAddr: func(ctx context.Context, _ string) ([]string, error) {
		select {
		case <-block:
		case <-ctx.Done():
		}
		return nil, errors.New("x")
	}})
	defer func() { close(block); p.Close() }()
	done := make(chan struct{})
	go func() {
		for i := 1; i <= 200; i++ {
			p.Lookup("10.1.0." + itoa(i))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Lookup blocked on a full queue")
	}
}

func TestLRUBound(t *testing.T) {
	p := NewPTR(PTROptions{MaxEntries: 3, LookupAddr: func(context.Context, string) ([]string, error) {
		return []string{"h.example"}, nil
	}})
	defer p.Close()
	for i := 1; i <= 10; i++ {
		p.Lookup("10.2.0." + itoa(i))
		time.Sleep(2 * time.Millisecond)
	}
	waitFor(t, func() bool { return p.Len() == 3 })
	time.Sleep(30 * time.Millisecond)
	if p.Len() > 3 {
		t.Fatalf("len %d", p.Len())
	}
}

func TestNilIsInert(t *testing.T) {
	var p *PTR
	if p.Lookup("1.1.1.1") != "" || p.Len() != 0 {
		t.Fatal("nil PTR must resolve nothing")
	}
	p.Close()
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}
