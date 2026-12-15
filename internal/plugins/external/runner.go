// Package external runs pull-webhook plugins: Wayline periodically calls an
// external service's GET /sync for topology and POST /enrich with batches of
// entities it has not yet enriched, and merges the returned annotations and
// links onto those entities as annotation.<key> and link.<label> labels.
//
// Each plugin has its own bounded request timeout and a circuit breaker, so a
// slow or broken plugin never stalls core or another plugin.
package external

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

// Label prefixes the runner writes. Nothing else on an entity is changed.
const (
	AnnotationPrefix = "annotation."
	LinkPrefix       = "link."
)

// Defaults for a webhook connector.
const (
	DefaultInterval     = 5 * time.Minute
	DefaultTimeout      = 10 * time.Second
	DefaultFailures     = 3
	DefaultCooldown     = 5 * time.Minute
	DefaultBatch        = 100
	maxResponse         = 16 << 20
	maxAnnotationsValue = 1024
	maxLabelsPerEntity  = 64
)

// Capabilities a webhook connector can enable.
const (
	CapTopology = "topology"
	CapEnrich   = "enrich"
)

// ErrCircuitOpen is returned by Tick while the plugin's breaker is open.
var ErrCircuitOpen = errors.New("circuit open")

var labelKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)

// Options are test seams.
type Options struct {
	Now    func() time.Time // nil uses time.Now
	HTTP   *http.Client     // nil builds one from the timeout
	Logger *slog.Logger
}

// Runner runs one webhook plugin.
type Runner struct {
	name      string
	base      string
	token     config.Secret
	interval  time.Duration
	timeout   time.Duration
	batch     int
	topology  bool
	enrich    bool
	threshold int
	cooldown  time.Duration
	http      *http.Client
	now       func() time.Time
	log       *slog.Logger

	mu        sync.Mutex
	failures  int
	openUntil time.Time
	enriched  map[string]time.Time // entity ID -> UpdatedAt when last enriched
}

// New builds a Runner from connectors.<name> with type: webhook.
//
// Settings: url (required), interval, timeout, capabilities (comma-separated
// topology,enrich; default both), batch_size, failure_threshold, cooldown,
// allow_insecure_http. Secrets: bearer_token.
func New(name string, c config.Connector, o Options) (*Runner, error) {
	r := &Runner{name: name, token: c.Secrets["bearer_token"], now: o.Now, log: o.Logger, enriched: map[string]time.Time{}}
	if r.now == nil {
		r.now = time.Now
	}
	if r.log == nil {
		r.log = slog.Default()
	}
	allowInsecure := false
	if v := c.Settings["allow_insecure_http"]; v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, errors.New("allow_insecure_http must be a boolean")
		}
		allowInsecure = b
	}
	base, err := validateURL(c.Settings["url"], allowInsecure)
	if err != nil {
		return nil, err
	}
	r.base = base
	if r.interval, err = duration(c, "interval", DefaultInterval); err != nil {
		return nil, err
	}
	if r.timeout, err = duration(c, "timeout", DefaultTimeout); err != nil {
		return nil, err
	}
	if r.cooldown, err = duration(c, "cooldown", DefaultCooldown); err != nil {
		return nil, err
	}
	if r.batch, err = positiveInt(c, "batch_size", DefaultBatch); err != nil {
		return nil, err
	}
	r.batch = min(r.batch, pluginsdk.MaxEnrichBatch)
	if r.threshold, err = positiveInt(c, "failure_threshold", DefaultFailures); err != nil {
		return nil, err
	}
	caps := c.Settings["capabilities"]
	if caps == "" {
		caps = CapTopology + "," + CapEnrich
	}
	for cp := range strings.SplitSeq(caps, ",") {
		switch strings.TrimSpace(cp) {
		case CapTopology:
			r.topology = true
		case CapEnrich:
			r.enrich = true
		case "":
		default:
			return nil, fmt.Errorf("capabilities: unknown capability %q (allowed: topology, enrich)", strings.TrimSpace(cp))
		}
	}
	if !r.topology && !r.enrich {
		return nil, errors.New("capabilities must include topology or enrich")
	}
	r.http = o.HTTP
	if r.http == nil {
		r.http = &http.Client{Timeout: r.timeout}
	}
	return r, nil
}

// ID is the connector name.
func (r *Runner) ID() string { return r.name }

// Interval is how often Run ticks.
func (r *Runner) Interval() time.Duration { return r.interval }

func validateURL(raw string, allowInsecure bool) (string, error) {
	if raw == "" {
		return "", errors.New("url is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("url must be an absolute http(s) URL without credentials, query or fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowInsecure && !isLoopback(u.Hostname()) {
			return "", errors.New("url must use https unless it is loopback or allow_insecure_http is true")
		}
	default:
		return "", errors.New("url must use http or https")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func duration(c config.Connector, key string, def time.Duration) (time.Duration, error) {
	v := c.Settings[key]
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", key)
	}
	return d, nil
}

func positiveInt(c config.Connector, key string, def int) (int, error) {
	v := c.Settings[key]
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", key)
	}
	return n, nil
}

// Run ticks until ctx is done.
func (r *Runner) Run(ctx context.Context, store plugin.Store) {
	r.log.Info("webhook plugin started", "connector", r.name, "interval", r.interval.String())
	tick := time.NewTicker(r.interval)
	defer tick.Stop()
	for {
		if err := r.Tick(ctx, store); err != nil && ctx.Err() == nil {
			if errors.Is(err, ErrCircuitOpen) {
				r.log.Debug("webhook plugin skipped", "connector", r.name, "err", err)
			} else {
				r.log.Warn("webhook plugin failed", "connector", r.name, "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Tick runs one sync and one enrich round. While the breaker is open it
// returns ErrCircuitOpen without calling the plugin.
func (r *Runner) Tick(ctx context.Context, store plugin.Store) error {
	if !r.allow() {
		return ErrCircuitOpen
	}
	err := r.round(ctx, store)
	if ctx.Err() != nil {
		return err // shutting down; not the plugin's fault
	}
	r.record(err)
	return err
}

// allow reports whether a call may go out. After the cooldown one trial
// round runs; its result closes or reopens the breaker.
func (r *Runner) allow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.openUntil.IsZero() || !r.now().Before(r.openUntil)
}

func (r *Runner) record(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		r.failures = 0
		r.openUntil = time.Time{}
		return
	}
	r.failures++
	if r.failures >= r.threshold {
		r.openUntil = r.now().Add(r.cooldown)
		r.log.Warn("webhook plugin circuit opened", "connector", r.name, "failures", r.failures, "cooldown", r.cooldown.String())
	}
}

// Open reports whether the breaker is open now.
func (r *Runner) Open() bool { return !r.allow() }

func (r *Runner) round(ctx context.Context, store plugin.Store) error {
	if r.topology {
		if err := r.sync(ctx, store); err != nil {
			return err
		}
	}
	if r.enrich {
		if err := r.enrichAll(ctx, store); err != nil {
			return err
		}
	}
	return store.TouchPlugin(ctx, plugin.PluginRecord{ID: r.name, Kind: "webhook", Name: r.name, LastSeen: r.now()})
}

func (r *Runner) sync(ctx context.Context, store plugin.Store) error {
	var t plugin.Topology
	if err := r.call(ctx, http.MethodGet, "/sync", nil, &t); err != nil {
		return err
	}
	for i := range t.Entities {
		if t.Entities[i].Source == "" {
			t.Entities[i].Source = r.name
		}
		// Plugins supply annotations through /enrich only, where they are
		// validated; strip any smuggled in through topology.
		t.Entities[i].Labels = withoutPluginLabels(t.Entities[i].Labels)
	}
	if err := store.UpsertZones(ctx, t.Zones); err != nil {
		return fmt.Errorf("store sync topology: %w", err)
	}
	if err := store.UpsertEntities(ctx, t.Entities); err != nil {
		return fmt.Errorf("store sync topology: %w", err)
	}
	if err := store.UpsertBindings(ctx, t.Bindings); err != nil {
		return fmt.Errorf("store sync topology: %w", err)
	}
	if err := store.UpsertRouteEdges(ctx, t.Edges); err != nil {
		return fmt.Errorf("store sync topology: %w", err)
	}
	// Re-upserting an entity replaces its labels, so enrich it again.
	r.mu.Lock()
	for _, e := range t.Entities {
		delete(r.enriched, e.ID)
	}
	r.mu.Unlock()
	return nil
}

func withoutPluginLabels(l map[string]string) map[string]string {
	for k := range l {
		if strings.HasPrefix(k, AnnotationPrefix) || strings.HasPrefix(k, LinkPrefix) {
			delete(l, k)
		}
	}
	return l
}

// enrichAll sends every entity that changed since this plugin last enriched
// it, in batches.
func (r *Runner) enrichAll(ctx context.Context, store plugin.Store) error {
	all, err := store.ListEntities(ctx)
	if err != nil {
		return fmt.Errorf("list entities: %w", err)
	}
	r.mu.Lock()
	var pending []plugin.Entity
	for _, e := range all {
		if at, ok := r.enriched[e.ID]; !ok || !at.Equal(e.UpdatedAt) {
			pending = append(pending, e)
		}
	}
	r.mu.Unlock()
	for start := 0; start < len(pending); start += r.batch {
		batch := pending[start:min(start+r.batch, len(pending))]
		var resp pluginsdk.EnrichResponse
		if err := r.call(ctx, http.MethodPost, "/enrich", pluginsdk.EnrichRequest{Entities: batch}, &resp); err != nil {
			return err
		}
		byID := make(map[string]pluginsdk.Enrichment, len(resp.Enrichments))
		for _, en := range resp.Enrichments {
			byID[en.EntityID] = en
		}
		var changed []plugin.Entity
		done := make(map[string]time.Time, len(batch))
		for _, e := range batch {
			done[e.ID] = e.UpdatedAt
			en, ok := byID[e.ID]
			if !ok {
				continue
			}
			if merged, ok := Merge(e, en); ok {
				changed = append(changed, merged)
			}
		}
		// UpdatedAt is kept, so a merge alone does not trigger re-enrichment.
		if err := store.UpsertEntities(ctx, changed); err != nil {
			return fmt.Errorf("store enrichments: %w", err)
		}
		r.mu.Lock()
		for id, at := range done {
			r.enriched[id] = at
		}
		r.mu.Unlock()
	}
	return nil
}

// Merge applies an enrichment to e: annotations become annotation.<key>
// labels and links become link.<label> labels. Only http(s) link URLs are
// kept; invalid keys, oversize values and non-http(s) links are dropped.
// Core fields and other labels are never changed. It reports whether any
// label changed.
func Merge(e plugin.Entity, en pluginsdk.Enrichment) (plugin.Entity, bool) {
	labels := make(map[string]string, len(e.Labels)+len(en.Annotations)+len(en.Links))
	for k, v := range e.Labels {
		labels[k] = v
	}
	changed := false
	added := 0
	set := func(k, v string) {
		if added >= maxLabelsPerEntity {
			return
		}
		added++
		if labels[k] != v {
			labels[k] = v
			changed = true
		}
	}
	for k, v := range en.Annotations {
		if !labelKey.MatchString(k) || len(v) > maxAnnotationsValue {
			continue
		}
		set(AnnotationPrefix+k, v)
	}
	for _, l := range en.Links {
		u, ok := SafeLinkURL(l.URL)
		if !ok || !labelKey.MatchString(l.Label) {
			continue
		}
		set(LinkPrefix+l.Label, u)
	}
	e.Labels = labels
	return e, changed
}

// SafeLinkURL accepts only absolute http(s) URLs with a host.
func SafeLinkURL(raw string) (string, bool) {
	if len(raw) > 2048 {
		return "", false
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", false
	}
	return u.String(), true
}

// StatusError is a non-success plugin response. It names the method, path
// and status only, never the URL's host or the bearer token.
type StatusError struct {
	Method, Path string
	Status       int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s %s: HTTP %d", e.Method, e.Path, e.Status)
}

func (r *Runner) call(ctx context.Context, method, path string, body, out any) error {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("%s %s: encode body", method, path)
		}
		rd = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.base+path, rd)
	if err != nil {
		return fmt.Errorf("%s %s: bad request", method, path)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.token.IsSet() {
		req.Header.Set("Authorization", "Bearer "+r.token.Reveal())
	}
	resp, err := r.http.Do(req)
	if err != nil {
		// url.Error embeds the URL; report only method and path.
		if ctx.Err() != nil {
			return fmt.Errorf("%s %s: timed out or cancelled", method, path)
		}
		return fmt.Errorf("%s %s: transport error", method, path)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return &StatusError{Method: method, Path: path, Status: resp.StatusCode}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(out); err != nil {
		return fmt.Errorf("%s %s: invalid JSON response", method, path)
	}
	return nil
}
