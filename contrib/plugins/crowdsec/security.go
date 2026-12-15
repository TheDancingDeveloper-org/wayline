package main

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const (
	// maxPushBatch matches the server's per-request decision limit.
	maxPushBatch = 1000
	// fallbackTTL is used when a decision carries no parsable duration.
	fallbackTTL = time.Hour
	// waylineOrigin marks decisions this plugin's enforcer created; they are
	// Wayline's own and are never fed back as CrowdSec observations.
	waylineOrigin = "wayline"
)

// DecisionAction maps a CrowdSec decision type to a Wayline action. Types
// that neither ban nor challenge (throttle, custom types) are shown as watch.
func DecisionAction(t string) string {
	switch strings.ToLower(t) {
	case "ban":
		return plugin.ActionBlock
	case "captcha":
		return plugin.ActionChallenge
	}
	return plugin.ActionWatch
}

// decisionTTL parses a CrowdSec duration such as "3h59m12.5s".
func decisionTTL(s string) time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil || d <= 0 {
		return fallbackTTL
	}
	return min(d, plugin.MaxDecisionTTL)
}

// SecurityDecisions returns the active CrowdSec decisions as generic Wayline
// security decisions, local origins first and capped at MaxEntities. IP and
// Range decisions only; decisions Wayline's own enforcer created are left out.
func (p *Plugin) SecurityDecisions(ctx context.Context) []plugin.SecurityDecision {
	s := p.current(ctx)
	items := s.ordered(func(d Decision) bool {
		return !strings.EqualFold(d.Origin, waylineOrigin) && p.originOK(d)
	})
	if p.MaxEntities >= 0 && len(items) > p.MaxEntities {
		items = items[:p.MaxEntities]
	}
	now := p.now().UTC()
	link := safePublicURL(p.PublicURL)
	out := make([]plugin.SecurityDecision, 0, len(items))
	for _, it := range items {
		target, scope, err := plugin.ParseTarget(it.value)
		if err != nil {
			continue
		}
		reason := it.d.Scenario
		if it.d.Origin != "" {
			reason = strings.TrimSpace(it.d.Origin + ": " + reason)
		}
		if len(reason) > 1024 {
			reason = reason[:1024]
		}
		cat := it.d.Scenario
		if len(cat) > 128 {
			cat = cat[:128]
		}
		out = append(out, plugin.SecurityDecision{
			Target:      target,
			Scope:       scope,
			Action:      DecisionAction(it.d.Type),
			Source:      "crowdsec",
			Reason:      reason,
			Category:    cat,
			Simulated:   it.d.Simulated,
			Status:      plugin.DecisionActive,
			CreatedAt:   now,
			ExpiresAt:   now.Add(decisionTTL(it.d.Duration)),
			ExternalURL: link,
			Receipts:    []plugin.EnforcementReceipt{},
		})
	}
	return out
}

// DecisionPusher sends decisions to Wayline; *pluginsdk.Client implements it.
type DecisionPusher interface {
	PushDecisions(ctx context.Context, decisions []plugin.SecurityDecision) (int, error)
}

// PushDecisionsOnce pushes the current decisions in server-sized batches and
// returns how many Wayline accepted. With no decisions it makes no call.
func PushDecisionsOnce(ctx context.Context, p *Plugin, c DecisionPusher) (int, error) {
	ds := p.SecurityDecisions(ctx)
	total := 0
	for len(ds) > 0 {
		n := min(len(ds), maxPushBatch)
		got, err := c.PushDecisions(ctx, ds[:n])
		total += got
		if err != nil {
			return total, err
		}
		ds = ds[n:]
	}
	return total, nil
}

// RunDecisionPush pushes decisions every interval until ctx is done.
func RunDecisionPush(ctx context.Context, p *Plugin, c DecisionPusher, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if n, err := PushDecisionsOnce(ctx, p, c); err != nil {
			log.Warn("decision push failed", "err", err)
		} else {
			log.Info("decisions pushed", "accepted", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
