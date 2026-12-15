// Package enrich holds shared, non-blocking enrichment of addresses shown in
// the API and UI.
//
// PTR resolves reverse-DNS names in the background. [PTR.Lookup] never waits
// for the network: it returns a cached name at once, or "" and queues the
// address so a later call finds the answer.
package enrich

import (
	"container/list"
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// PTR defaults.
const (
	DefaultPTRTTL        = time.Hour
	DefaultPTRNegTTL     = 15 * time.Minute
	DefaultPTRMaxEntries = 10000
	DefaultPTRWorkers    = 8
	DefaultPTRQueue      = 1024
	// MaxPTRTimeout caps one lookup.
	MaxPTRTimeout = 1500 * time.Millisecond
)

// PTROptions configures a PTR resolver. Zero values take the defaults.
type PTROptions struct {
	// LookupAddr resolves an address to names. Default: the system resolver.
	LookupAddr func(ctx context.Context, addr string) ([]string, error)
	TTL        time.Duration // positive answers
	NegTTL     time.Duration // NXDOMAIN, errors and empty answers
	MaxEntries int
	Workers    int
	Queue      int
	Timeout    time.Duration // per lookup, at most MaxPTRTimeout
	Now        func() time.Time
}

type ptrEntry struct {
	ip      string
	name    string
	expires time.Time
}

// PTR is a bounded, asynchronous reverse-DNS cache. A nil *PTR is valid and
// resolves nothing.
type PTR struct {
	lookup  func(context.Context, string) ([]string, error)
	ttl     time.Duration
	negTTL  time.Duration
	max     int
	timeout time.Duration
	now     func() time.Time

	mu       sync.Mutex
	entries  map[string]*list.Element // value *ptrEntry
	order    *list.List               // front = most recently used
	inflight map[string]struct{}      // queued or being resolved

	queue chan string
	stop  chan struct{}
	wg    sync.WaitGroup
	once  sync.Once
}

// NewPTR starts a resolver. Call Close to stop its workers.
func NewPTR(o PTROptions) *PTR {
	if o.LookupAddr == nil {
		o.LookupAddr = net.DefaultResolver.LookupAddr
	}
	if o.TTL <= 0 {
		o.TTL = DefaultPTRTTL
	}
	if o.NegTTL <= 0 {
		o.NegTTL = DefaultPTRNegTTL
	}
	if o.MaxEntries <= 0 {
		o.MaxEntries = DefaultPTRMaxEntries
	}
	if o.Workers <= 0 {
		o.Workers = DefaultPTRWorkers
	}
	if o.Queue <= 0 {
		o.Queue = DefaultPTRQueue
	}
	if o.Timeout <= 0 || o.Timeout > MaxPTRTimeout {
		o.Timeout = MaxPTRTimeout
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	p := &PTR{lookup: o.LookupAddr, ttl: o.TTL, negTTL: o.NegTTL, max: o.MaxEntries, timeout: o.Timeout,
		now: o.Now, entries: map[string]*list.Element{}, order: list.New(), inflight: map[string]struct{}{},
		queue: make(chan string, o.Queue), stop: make(chan struct{})}
	for i := 0; i < o.Workers; i++ {
		p.wg.Add(1)
		go p.worker()
	}
	return p
}

// Close stops the workers. Lookup keeps serving the cache afterwards but no
// longer resolves.
func (p *PTR) Close() {
	if p == nil {
		return
	}
	p.once.Do(func() { close(p.stop) })
	p.wg.Wait()
}

// Lookup returns the cached PTR name for ip, or "" when none is known yet. A
// miss queues a background lookup; a full queue drops it. It never blocks on
// the network.
func (p *PTR) Lookup(ip string) string {
	if p == nil {
		return ""
	}
	addr, ok := resolvable(ip)
	if !ok {
		return ""
	}
	key := addr.String()
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if el, ok := p.entries[key]; ok {
		e := el.Value.(*ptrEntry)
		p.order.MoveToFront(el)
		if now.Before(e.expires) {
			return e.name
		}
		// Expired: serve the stale name while it refreshes (empty stays empty).
		p.enqueueLocked(key)
		return e.name
	}
	p.enqueueLocked(key)
	return ""
}

// Warm queues ip for resolution without returning anything.
func (p *PTR) Warm(ip string) { _ = p.Lookup(ip) }

func (p *PTR) enqueueLocked(key string) {
	if _, busy := p.inflight[key]; busy {
		return
	}
	select {
	case <-p.stop:
		return
	default:
	}
	select {
	case p.queue <- key:
		p.inflight[key] = struct{}{}
	default: // queue full: drop, the next poll retries
	}
}

func (p *PTR) worker() {
	defer p.wg.Done()
	for {
		select {
		case <-p.stop:
			return
		case key := <-p.queue:
			p.resolve(key)
		}
	}
}

func (p *PTR) resolve(key string) {
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()
	// Run the lookup apart so a resolver that ignores ctx cannot hold a worker.
	type result struct {
		names []string
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		names, err := p.lookup(ctx, key)
		ch <- result{names, err}
	}()
	var name string
	var ttl = p.negTTL
	select {
	case r := <-ch:
		if r.err == nil {
			for _, n := range r.names {
				if h, ok := cleanHostname(n); ok {
					name, ttl = h, p.ttl
					break
				}
			}
		}
	case <-ctx.Done():
	}
	p.store(key, name, ttl)
}

func (p *PTR) store(key, name string, ttl time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.inflight, key)
	e := &ptrEntry{ip: key, name: name, expires: p.now().Add(ttl)}
	if el, ok := p.entries[key]; ok {
		el.Value = e
		p.order.MoveToFront(el)
		return
	}
	p.entries[key] = p.order.PushFront(e)
	for p.order.Len() > p.max {
		last := p.order.Back()
		delete(p.entries, last.Value.(*ptrEntry).ip)
		p.order.Remove(last)
	}
}

// Len reports the cached entries.
func (p *PTR) Len() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.order.Len()
}

// resolvable reports whether ip is an address worth a reverse lookup.
func resolvable(ip string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return netip.Addr{}, false
	}
	a = a.Unmap().WithZone("")
	if a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return netip.Addr{}, false
	}
	return a, true
}

// cleanHostname lowercases n, drops the trailing dot and checks it is shaped
// like a DNS name.
func cleanHostname(n string) (string, bool) {
	n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
	if n == "" || len(n) > 253 {
		return "", false
	}
	for _, label := range strings.Split(n, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !isDNSLabelChar(c) {
				return "", false
			}
		}
	}
	return n, true
}

// isDNSLabelChar reports whether c is allowed in a cleaned hostname label.
func isDNSLabelChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}
