package security

import (
	"slices"
	"sync"
	"time"
)

// Breaker defaults.
const (
	DefaultMaxAutoBlocks = 20
	DefaultBreakerWindow = 10 * time.Minute
)

// Breaker caps automatic enforcements per rule in a sliding window. When a
// rule exceeds the cap the breaker trips for that rule: Allow refuses until
// Reset is called or the window has cleared. A spike of automatic blocks is
// more likely a false-positive storm than an attack, so the detector demotes
// the rule to approve mode when the breaker trips.
type Breaker struct {
	MaxAutoBlocks int
	Window        time.Duration

	mu      sync.Mutex
	events  map[string][]time.Time
	tripped map[string]bool
}

// NewBreaker returns a Breaker; non-positive arguments use the defaults.
func NewBreaker(max int, window time.Duration) *Breaker {
	if max <= 0 {
		max = DefaultMaxAutoBlocks
	}
	if window <= 0 {
		window = DefaultBreakerWindow
	}
	return &Breaker{MaxAutoBlocks: max, Window: window, events: map[string][]time.Time{}, tripped: map[string]bool{}}
}

func (b *Breaker) prune(rule string, now time.Time) []time.Time {
	cut := now.Add(-b.Window)
	ev := b.events[rule]
	i := 0
	for i < len(ev) && !ev[i].After(cut) {
		i++
	}
	ev = ev[i:]
	if len(ev) == 0 {
		delete(b.events, rule)
		// The window has cleared: the rule may enforce again.
		delete(b.tripped, rule)
		return nil
	}
	b.events[rule] = ev
	return ev
}

// Allow reports whether the rule may enforce one more block at now, and
// counts it when it may. It returns false, and keeps returning false, once
// the cap is exceeded.
func (b *Breaker) Allow(rule string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	ev := b.prune(rule, now)
	if b.tripped[rule] {
		return false
	}
	if len(ev) >= b.MaxAutoBlocks {
		b.tripped[rule] = true
		return false
	}
	b.events[rule] = append(ev, now)
	return true
}

// Tripped reports whether the rule's breaker is tripped.
func (b *Breaker) Tripped(rule string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.prune(rule, now)
	return b.tripped[rule]
}

// TrippedRules lists the rules whose breaker is tripped, sorted.
func (b *Breaker) TrippedRules(now time.Time) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []string{}
	for r := range b.tripped {
		b.prune(r, now)
	}
	for r := range b.tripped {
		out = append(out, r)
	}
	slices.Sort(out)
	return out
}

// Reset clears the rule's count and its tripped state.
func (b *Breaker) Reset(rule string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.events, rule)
	delete(b.tripped, rule)
}
