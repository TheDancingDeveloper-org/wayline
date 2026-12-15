package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/caddy"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/cloudflare"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/common"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/netflow"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/opnsense"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/tailscale"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/traefik"
	"github.com/TheDancingDeveloper-org/wayline/internal/correlator"
	"github.com/TheDancingDeveloper-org/wayline/internal/plugins/external"
	"github.com/TheDancingDeveloper-org/wayline/internal/security"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const (
	defaultSyncInterval    = 5 * time.Minute
	defaultAnomalyInterval = 5 * time.Minute
)

// built is the set of connectors one config enables.
type built struct {
	topology  []topologyJob
	flows     []plugin.FlowSource
	webhooks  []*external.Runner
	enforcers []*security.Enforcer
	anomalies time.Duration
}

type topologyJob struct {
	p        plugin.TopologyProvider
	interval time.Duration
}

// buildConnectors builds every enabled connector. A connector's kind is its
// "type" setting, else its name, so one kind can run more than once.
func buildConnectors(cfg *config.Config, log *slog.Logger) (built, error) {
	var b built
	names := make([]string, 0, len(cfg.Connectors))
	for n := range cfg.Connectors {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		c := cfg.Connectors[name]
		if !c.Enabled {
			continue
		}
		interval, err := common.DurationSetting(c, "interval", defaultSyncInterval)
		if err != nil {
			return b, fmt.Errorf("connector %s: %w", name, err)
		}
		var p plugin.TopologyProvider
		switch kind := common.Setting(c, "type", name); kind {
		case "cloudflare":
			p, err = cloudflare.New(name, c)
		case "opnsense":
			p, err = opnsense.New(name, c)
			if listen := common.Setting(c, "netflow_listen", ""); err == nil && listen != "" {
				b.flows = append(b.flows, netflow.NewListener(name+"-netflow", listen, common.Setting(c, "netflow_observer", name), log))
			}
		case "tailscale":
			p, err = tailscale.New(name, c)
		case "caddy":
			p = caddy.New(name, c)
		case "traefik":
			p = traefik.New(name, c)
		case "netflow":
			b.flows = append(b.flows, netflow.New(name, c, log))
		case "webhook":
			var r *external.Runner
			if r, err = external.New(name, c, external.Options{Logger: log}); err == nil {
				b.webhooks = append(b.webhooks, r)
			}
		case "enforcer":
			// An enforcer is called only for decisions an operator approved
			// or a rule in enforce mode made; registering one changes nothing.
			var e *security.Enforcer
			if e, err = security.NewEnforcer(name, c, security.EnforcerOptions{}); err == nil {
				b.enforcers = append(b.enforcers, e)
			}
		default:
			log.Warn("connector kind is not built in; skipping", "connector", name, "kind", kind)
			continue
		}
		if err != nil {
			return b, fmt.Errorf("connector %s: %w", name, err)
		}
		if p != nil {
			b.topology = append(b.topology, topologyJob{p: p, interval: interval})
		}
	}
	if len(b.topology) > 0 || len(b.flows) > 0 || len(b.webhooks) > 0 {
		b.anomalies = defaultAnomalyInterval
	}
	return b, nil
}

// storeSink writes connector output to the store.
type storeSink struct {
	store plugin.Store
	id    string
	now   func() time.Time
}

func (s storeSink) PutTopology(ctx context.Context, t plugin.Topology) error {
	if err := s.store.UpsertZones(ctx, t.Zones); err != nil {
		return err
	}
	if err := s.store.UpsertEntities(ctx, t.Entities); err != nil {
		return err
	}
	if err := s.store.UpsertBindings(ctx, t.Bindings); err != nil {
		return err
	}
	if err := s.store.UpsertRouteEdges(ctx, t.Edges); err != nil {
		return err
	}
	return s.store.TouchPlugin(ctx, plugin.PluginRecord{ID: s.id, Kind: "connector", Name: s.id, LastSeen: s.now()})
}

func (s storeSink) PutFlows(ctx context.Context, flows []plugin.FlowEvent) error {
	return s.store.WriteFlows(ctx, flows)
}

// runConnectors starts every built connector. The returned stop function
// cancels them and waits until all have returned, so the caller can close
// the store afterwards.
func runConnectors(ctx context.Context, b built, store plugin.Store, log *slog.Logger) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for _, j := range b.topology {
		wg.Go(func() { syncLoop(ctx, j, store, log) })
	}
	for _, f := range b.flows {
		wg.Go(func() {
			log.Info("connector started", "connector", f.ID())
			if err := f.Run(ctx, storeSink{store: store, id: f.ID(), now: time.Now}); err != nil && !errors.Is(err, context.Canceled) {
				log.Error("flow connector stopped", "connector", f.ID(), "err", err)
			}
		})
	}
	// Each webhook plugin runs on its own goroutine with its own timeout and
	// circuit breaker, so a broken plugin cannot stall the others.
	for _, r := range b.webhooks {
		wg.Go(func() { r.Run(ctx, store) })
	}
	if b.anomalies > 0 {
		wg.Go(func() { anomalyLoop(ctx, b.anomalies, store, log) })
	}
	return func() {
		cancel()
		wg.Wait()
	}
}

func syncLoop(ctx context.Context, j topologyJob, store plugin.Store, log *slog.Logger) {
	log.Info("connector started", "connector", j.p.ID(), "interval", j.interval.String())
	sink := storeSink{store: store, id: j.p.ID(), now: time.Now}
	tick := time.NewTicker(j.interval)
	defer tick.Stop()
	for {
		// Connector errors name the endpoint and status only, never a secret.
		if err := j.p.Sync(ctx, sink); err != nil && ctx.Err() == nil {
			log.Warn("connector sync failed", "connector", j.p.ID(), "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func anomalyLoop(ctx context.Context, every time.Duration, store plugin.Store, log *slog.Logger) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now().UTC()
		evs, err := store.QueryHTTP(ctx, plugin.HTTPQuery{TimeRange: plugin.TimeRange{From: now.Add(-every), To: now}, Limit: 10000})
		if err == nil {
			_, err = correlator.DetectAnomalies(ctx, store, evs, now)
		}
		if err != nil && ctx.Err() == nil {
			log.Warn("anomaly detection failed", "err", err)
		}
	}
}
