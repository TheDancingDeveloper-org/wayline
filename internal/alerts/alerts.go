// Package alerts turns Wayline anomalies into notifications.
//
// Rules (see rules.go) are pure functions that decide whether something is
// worth an alert. The [Dispatcher] rate-limits them per (kind, subject) so an
// operator is told once about a dangling DNS record or an offline agent, not
// on every evaluation pass, and fans the survivors out to [Notifier]s: a
// generic JSON webhook and a Telegram bot.
//
// Notification errors never contain a webhook URL, bearer token or bot token.
package alerts

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Kind classifies an alert.
type Kind string

// Alert kinds.
const (
	KindDanglingDNS         Kind = "dangling_dns"
	KindUnmappedProxyHost   Kind = "unmapped_proxy_host"
	KindHTTP5xxSpike        Kind = "http_5xx_spike"
	KindAgentOffline        Kind = "agent_offline"
	KindUnexpectedEgressASN Kind = "unexpected_egress_asn"
)

// Severity ranks an alert.
type Severity string

// Severities.
const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

// Alert is one thing an operator should hear about.
type Alert struct {
	Kind     Kind
	Subject  string // what it is about: a host name, address, agent, ASN
	Detail   string
	Severity Severity
	At       time.Time // zero means "now" at dispatch
}

// Validate reports whether a can be sent.
func (a Alert) Validate() error {
	if a.Kind == "" || a.Subject == "" {
		return errors.New("alerts: kind and subject are required")
	}
	return nil
}

// Notifier delivers an alert somewhere.
type Notifier interface {
	// Name identifies the transport in logs and errors ("webhook", "telegram").
	Name() string
	Notify(ctx context.Context, a Alert) error
}

type key struct {
	kind    Kind
	subject string
}

// Stats counts dispatch outcomes.
type Stats struct {
	Sent       int // alerts delivered by at least one notifier
	Suppressed int // alerts dropped by the cooldown
	Failed     int // alerts that no notifier could deliver
}

// maxTracked bounds the cooldown table; expired entries are swept past it.
const maxTracked = 4096

// Dispatcher rate-limits alerts and delivers them. It is safe for concurrent
// use.
type Dispatcher struct {
	notifiers []Notifier
	cooldown  time.Duration
	now       func() time.Time

	mu    sync.Mutex
	last  map[key]time.Time
	stats Stats
}

// Option configures a Dispatcher.
type Option func(*Dispatcher)

// WithClock injects the clock; tests use it instead of sleeping.
func WithClock(now func() time.Time) Option { return func(d *Dispatcher) { d.now = now } }

// NewDispatcher returns a Dispatcher that suppresses a repeat of the same
// (kind, subject) for cooldown after it was delivered. A cooldown of zero or
// less disables suppression.
func NewDispatcher(cooldown time.Duration, notifiers []Notifier, opts ...Option) *Dispatcher {
	d := &Dispatcher{notifiers: notifiers, cooldown: cooldown, now: time.Now, last: map[key]time.Time{}}
	for _, o := range opts {
		o(d)
	}
	return d
}

// Stats returns a snapshot of the outcome counters.
func (d *Dispatcher) Stats() Stats {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stats
}

// Dispatch delivers a unless the same (kind, subject) was delivered within the
// cooldown. It reports whether a was delivered. Delivery is attempted on every
// notifier; it counts as delivered, and starts the cooldown, when at least one
// succeeds. When none does, the cooldown is not started so the next pass
// retries, and the joined errors are returned.
func (d *Dispatcher) Dispatch(ctx context.Context, a Alert) (bool, error) {
	if err := a.Validate(); err != nil {
		return false, err
	}
	k := key{a.Kind, a.Subject}
	now := d.now()

	d.mu.Lock()
	if prev, ok := d.last[k]; ok && d.cooldown > 0 && now.Sub(prev) < d.cooldown {
		d.stats.Suppressed++
		d.mu.Unlock()
		return false, nil
	}
	// Reserve the slot so concurrent duplicates are suppressed while we send.
	prev, had := d.last[k]
	d.last[k] = now
	d.sweepLocked(now)
	d.mu.Unlock()

	if a.At.IsZero() {
		a.At = now
	}
	if a.Severity == "" {
		a.Severity = SeverityWarning
	}
	var errs []error
	delivered := false
	for _, n := range d.notifiers {
		if err := n.Notify(ctx, a); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Name(), err))
			continue
		}
		delivered = true
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if delivered {
		d.stats.Sent++
		return true, errors.Join(errs...) // a partial failure is still reported
	}
	if had {
		d.last[k] = prev
	} else {
		delete(d.last, k)
	}
	d.stats.Failed++
	if len(d.notifiers) == 0 {
		return false, errors.New("alerts: no notifiers configured")
	}
	return false, errors.Join(errs...)
}

// DispatchAll dispatches each alert and returns how many were delivered along
// with the joined errors.
func (d *Dispatcher) DispatchAll(ctx context.Context, as []Alert) (int, error) {
	var (
		sent int
		errs []error
	)
	for _, a := range as {
		ok, err := d.Dispatch(ctx, a)
		if ok {
			sent++
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return sent, errors.Join(errs...)
}

func (d *Dispatcher) sweepLocked(now time.Time) {
	if len(d.last) <= maxTracked {
		return
	}
	for k, t := range d.last {
		if now.Sub(t) >= d.cooldown {
			delete(d.last, k)
		}
	}
}
