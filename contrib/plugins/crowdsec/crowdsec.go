// Package main implements a Wayline plugin that surfaces active CrowdSec
// decisions (bans, captchas, ...) as entities, address bindings, entity
// annotations and generic Wayline security decisions. By default it only
// reads from the CrowdSec Local API (LAPI) with a bouncer key. An opt-in
// enforcer (enforce.go) can also write decisions with watcher credentials.
// It uses nothing but the standard library.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const (
	maxDecisionBytes = 16 << 20
	bindingPriority  = 30
	defaultMaxSync   = 500
)

// Decision is one active CrowdSec decision as served by GET /v1/decisions.
type Decision struct {
	ID        int64  `json:"id"`
	Origin    string `json:"origin"`
	Type      string `json:"type"`
	Scope     string `json:"scope"`
	Value     string `json:"value"`
	Duration  string `json:"duration"`
	Scenario  string `json:"scenario"`
	Simulated bool   `json:"simulated"`
}

// isLocal reports whether the decision was made by this estate's own
// CrowdSec engine or an operator rather than by a bulk community list.
func (d Decision) isLocal() bool {
	o := strings.ToLower(d.Origin)
	return o == "crowdsec" || o == "cscli"
}

// better reports whether d should be preferred over o for the same value:
// local origins first, then a deterministic tie-break.
func (d Decision) better(o Decision) bool {
	if d.isLocal() != o.isLocal() {
		return d.isLocal()
	}
	if d.Type != o.Type {
		return d.Type < o.Type
	}
	return d.ID < o.ID
}

// Source fetches the active decisions.
type Source interface {
	Decisions(ctx context.Context) ([]Decision, error)
}

// LAPIClient reads GET <BaseURL>/v1/decisions with a bouncer key. Its errors
// never include the URL or the key.
type LAPIClient struct {
	BaseURL string
	Key     pluginsdk.Token
	HTTP    *http.Client
}

// Decisions implements Source.
func (c *LAPIClient) Decisions(ctx context.Context) ([]Decision, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.BaseURL, "/")+"/v1/decisions", nil)
	if err != nil {
		return nil, errors.New("bad CrowdSec LAPI URL")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Api-Key", c.Key.Reveal())
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{
			Timeout: 30 * time.Second,
			// Never forward the key to a redirect target.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, errors.New("crowdsec LAPI request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crowdsec LAPI: HTTP %d", resp.StatusCode)
	}
	var out []Decision // a JSON null (no active decisions) decodes to nil
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDecisionBytes)).Decode(&out); err != nil {
		return nil, errors.New("invalid CrowdSec LAPI JSON")
	}
	return out, nil
}

// NewHTTPClient builds the LAPI HTTP client with optional TLS settings.
func NewHTTPClient(caFile string, insecure bool) (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure} //nolint:gosec // explicit opt-in
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, errors.New("cannot read CROWDSEC_CA_FILE")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("CROWDSEC_CA_FILE holds no PEM certificates")
		}
		tc.RootCAs = pool
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// snapshot is an immutable index of the active decisions.
type snapshot struct {
	ips     map[netip.Addr]Decision
	ranges  map[int]map[netip.Prefix]Decision // by prefix length
	lens    []int                             // prefix lengths present, longest first
	nPrefix int
	nAddr   int
}

func newSnapshot(ds []Decision, keep func(Decision) bool) *snapshot {
	s := &snapshot{ips: map[netip.Addr]Decision{}, ranges: map[int]map[netip.Prefix]Decision{}}
	for _, d := range ds {
		if !keep(d) {
			continue
		}
		switch strings.ToLower(d.Scope) {
		case "ip":
			a, err := netip.ParseAddr(strings.TrimSpace(d.Value))
			if err != nil {
				continue
			}
			a = a.Unmap()
			if old, ok := s.ips[a]; !ok || d.better(old) {
				s.ips[a] = d
			}
		case "range":
			p, err := netip.ParsePrefix(strings.TrimSpace(d.Value))
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
			m := s.ranges[p.Bits()]
			if m == nil {
				m = map[netip.Prefix]Decision{}
				s.ranges[p.Bits()] = m
			}
			if old, ok := m[p]; !ok || d.better(old) {
				m[p] = d
			}
		}
	}
	for bits, m := range s.ranges {
		s.lens = append(s.lens, bits)
		s.nPrefix += len(m)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(s.lens)))
	s.nAddr = len(s.ips)
	return s
}

// lookup returns the decision covering a: an exact IP decision first, then
// the most specific containing range.
func (s *snapshot) lookup(a netip.Addr) (Decision, bool) {
	a = a.Unmap()
	if d, ok := s.ips[a]; ok {
		return d, true
	}
	for _, bits := range s.lens {
		p, err := a.Prefix(bits)
		if err != nil {
			continue
		}
		if d, ok := s.ranges[bits][p]; ok {
			return d, true
		}
	}
	return Decision{}, false
}

type item struct {
	value string
	id    string
	d     Decision
	addr  netip.Addr
}

// ordered returns every indexed value, local decisions first, then sorted by
// value, so a capped /sync is deterministic.
func (s *snapshot) ordered(originOK func(Decision) bool) []item {
	var out []item
	for a, d := range s.ips {
		if originOK(d) {
			out = append(out, item{value: a.String(), id: "crowdsec:ip:" + a.String(), d: d, addr: a})
		}
	}
	for _, m := range s.ranges {
		for p, d := range m {
			if originOK(d) {
				out = append(out, item{value: p.String(), id: "crowdsec:range:" + p.String(), d: d})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if li, lj := out[i].d.isLocal(), out[j].d.isLocal(); li != lj {
			return li
		}
		return out[i].id < out[j].id
	})
	return out
}

// Plugin is the CrowdSec enricher and topology provider.
type Plugin struct {
	Source          Source
	TTL             time.Duration
	Origins         []string // /sync allowlist; empty = all
	Scenarios       []string // decision filter; empty = all
	IncludeSimulate bool
	MaxEntities     int
	PublicURL       string
	Now             func() time.Time
	Logger          *slog.Logger

	mu    sync.Mutex
	snap  *snapshot
	have  bool
	retry time.Time
}

func (p *Plugin) log() *slog.Logger {
	if p.Logger != nil {
		return p.Logger
	}
	return slog.Default()
}

func (p *Plugin) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Plugin) keep(d Decision) bool {
	if d.Simulated && !p.IncludeSimulate {
		return false
	}
	if len(p.Scenarios) == 0 {
		return true
	}
	sc := strings.ToLower(d.Scenario)
	for _, f := range p.Scenarios {
		if f != "" && strings.Contains(sc, strings.ToLower(f)) {
			return true
		}
	}
	return false
}

func (p *Plugin) originOK(d Decision) bool {
	if len(p.Origins) == 0 {
		return true
	}
	for _, o := range p.Origins {
		if strings.EqualFold(o, d.Origin) {
			return true
		}
	}
	return false
}

// current returns the cached index, refreshing it when the TTL has passed.
// A failed refresh keeps the last good snapshot, or an empty one when there
// has never been one; either way the caller is never given an error.
func (p *Plugin) current(ctx context.Context) *snapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if !p.retry.IsZero() && now.Before(p.retry) {
		return p.snapshotLocked()
	}
	ds, err := p.Source.Decisions(ctx)
	p.retry = now.Add(p.TTL)
	if err != nil {
		if p.have {
			p.log().Warn("crowdsec unavailable, serving last good snapshot", "err", err)
		} else {
			p.log().Warn("crowdsec unavailable, no snapshot yet", "err", err)
		}
		return p.snapshotLocked()
	}
	p.snap, p.have = newSnapshot(ds, p.keep), true
	return p.snap
}

func (p *Plugin) snapshotLocked() *snapshot {
	if p.snap == nil {
		return newSnapshot(nil, p.keep)
	}
	return p.snap
}

func decisionLabels(d Decision) map[string]string {
	return map[string]string{
		"crowdsec_decision":  d.Type,
		"crowdsec_origin":    d.Origin,
		"crowdsec_scenario":  d.Scenario,
		"crowdsec_scope":     d.Scope,
		"crowdsec_duration":  d.Duration,
		"crowdsec_simulated": strconv.FormatBool(d.Simulated),
	}
}

// Sync implements pluginsdk.Syncer. Entities are capped at MaxEntities, local
// decisions first. Annotations and links are left to Enrich.
func (p *Plugin) Sync(ctx context.Context) (plugin.Topology, error) {
	s := p.current(ctx)
	items := s.ordered(p.originOK)
	if p.MaxEntities >= 0 && len(items) > p.MaxEntities {
		items = items[:p.MaxEntities]
	}
	now := p.now()
	var t plugin.Topology
	for _, it := range items {
		labels := decisionLabels(it.d)
		if it.addr.IsValid() {
			labels["ip"] = it.value
		}
		t.Entities = append(t.Entities, plugin.Entity{
			ID: it.id, Kind: "address", Name: it.value, Source: "crowdsec", Labels: labels, UpdatedAt: now,
		})
		if it.addr.IsValid() {
			t.Bindings = append(t.Bindings, plugin.AddressBinding{
				EntityID: it.id, IP: it.value, Source: "crowdsec", Priority: bindingPriority,
				FirstSeen: now, LastSeen: now.Add(5 * time.Minute),
			})
		}
	}
	return t, nil
}

// candidateAddrs lists the IPs an entity may be known by.
func candidateAddrs(en plugin.Entity) []netip.Addr {
	var raws []string
	for _, pre := range []string{"crowdsec:ip:", "ip:"} {
		if v, ok := strings.CutPrefix(en.ID, pre); ok {
			raws = append(raws, v)
			break
		}
	}
	for _, k := range []string{"ip", "address", "ipv4", "ipv6"} {
		if v := en.Labels[k]; v != "" {
			raws = append(raws, v)
		}
	}
	raws = append(raws, en.Name)
	var out []netip.Addr
	for _, r := range raws {
		if a, err := netip.ParseAddr(strings.TrimSpace(r)); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// Enrich implements pluginsdk.Enricher. It matches every entity against the
// full decision set, uncapped. It never fails because CrowdSec is down.
func (p *Plugin) Enrich(ctx context.Context, entities []plugin.Entity) ([]pluginsdk.Enrichment, error) {
	s := p.current(ctx)
	if s.nAddr == 0 && s.nPrefix == 0 {
		return nil, nil
	}
	link := safePublicURL(p.PublicURL)
	var out []pluginsdk.Enrichment
	for _, en := range entities {
		var d Decision
		var hit bool
		for _, a := range candidateAddrs(en) {
			if d, hit = s.lookup(a); hit {
				break
			}
		}
		if !hit {
			continue
		}
		enr := pluginsdk.Enrichment{
			EntityID: en.ID,
			Annotations: map[string]string{
				"crowdsec_status":    d.Type,
				"crowdsec_scenario":  d.Scenario,
				"crowdsec_origin":    d.Origin,
				"crowdsec_scope":     d.Scope,
				"crowdsec_duration":  d.Duration,
				"crowdsec_simulated": strconv.FormatBool(d.Simulated),
			},
		}
		if link != "" {
			enr.Links = []pluginsdk.Link{{Label: "crowdsec", URL: link}}
		}
		out = append(out, enr)
	}
	return out, nil
}

// safePublicURL returns raw when it is an absolute http(s) URL without
// credentials, else "".
func safePublicURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return u.String()
}

// Pusher sends topology to Wayline; *pluginsdk.Client implements it.
type Pusher interface {
	PushTopology(ctx context.Context, t plugin.Topology) (int, error)
}

// PushOnce syncs and pushes one topology batch.
func PushOnce(ctx context.Context, s pluginsdk.Syncer, c Pusher) (int, error) {
	t, err := s.Sync(ctx)
	if err != nil {
		return 0, err
	}
	return c.PushTopology(ctx, t)
}

// RunPush pushes topology every interval until ctx is done.
func RunPush(ctx context.Context, s pluginsdk.Syncer, c Pusher, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if n, err := PushOnce(ctx, s, c); err != nil {
			log.Warn("push failed", "err", err)
		} else {
			log.Info("topology pushed", "accepted", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Config is the plugin's environment configuration.
type Config struct {
	LAPIURL         string
	Key             pluginsdk.Token
	CAFile          string
	Insecure        bool
	Origins         []string
	Scenarios       []string
	IncludeSimulate bool
	MaxEntities     int
	PublicURL       string
	TTL             time.Duration
	Interval        time.Duration
	Hub             HubConfig

	// Opt-in LAPI enforcement (CROWDSEC_ENFORCE_ENABLED, default false).
	EnforceEnabled  bool
	MachineLogin    string
	MachinePassword pluginsdk.Token
	Simulated       bool
}

func tokenFrom(file, envName string, getenv func(string) string) (pluginsdk.Token, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return pluginsdk.Token{}, errors.New("cannot read token file")
		}
		return pluginsdk.NewToken(string(b)), nil
	}
	if envName != "" {
		return pluginsdk.NewToken(getenv(envName)), nil
	}
	return pluginsdk.Token{}, nil
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func durationEnv(getenv func(string) string, name string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(getenv(name))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, errors.New(name + " must be a positive duration")
	}
	return d, nil
}

func boolEnv(getenv func(string) string, name string, def bool) (bool, error) {
	v := strings.TrimSpace(getenv(name))
	if v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, errors.New(name + " must be a boolean")
	}
	return b, nil
}

// LoadConfig reads and validates the CROWDSEC_* environment.
func LoadConfig(getenv func(string) string) (Config, error) {
	var c Config
	var err error
	c.LAPIURL = strings.TrimSpace(getenv("CROWDSEC_LAPI_URL"))
	u, perr := url.Parse(c.LAPIURL)
	if perr != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return c, errors.New("CROWDSEC_LAPI_URL must be an absolute http(s) URL without credentials")
	}
	envName := getenv("CROWDSEC_API_KEY_ENV")
	if envName == "" && getenv("CROWDSEC_API_KEY_FILE") == "" {
		envName = "CROWDSEC_API_KEY"
	}
	if c.Key, err = tokenFrom(getenv("CROWDSEC_API_KEY_FILE"), envName, getenv); err != nil {
		return c, err
	}
	if !c.Key.IsSet() {
		return c, errors.New("a CrowdSec bouncer key is required (CROWDSEC_API_KEY_FILE or CROWDSEC_API_KEY_ENV)")
	}
	c.CAFile = getenv("CROWDSEC_CA_FILE")
	if c.Insecure, err = boolEnv(getenv, "CROWDSEC_INSECURE_SKIP_VERIFY", false); err != nil {
		return c, err
	}
	if c.IncludeSimulate, err = boolEnv(getenv, "CROWDSEC_INCLUDE_SIMULATED", true); err != nil {
		return c, err
	}
	c.Origins = splitList(getenv("CROWDSEC_ORIGINS"))
	c.Scenarios = splitList(getenv("CROWDSEC_SCENARIOS"))
	c.MaxEntities = defaultMaxSync
	if v := strings.TrimSpace(getenv("CROWDSEC_MAX_ENTITIES")); v != "" {
		if c.MaxEntities, err = strconv.Atoi(v); err != nil || c.MaxEntities < 0 {
			return c, errors.New("CROWDSEC_MAX_ENTITIES must be a non-negative integer")
		}
	}
	if raw := strings.TrimSpace(getenv("CROWDSEC_PUBLIC_URL")); raw != "" {
		if c.PublicURL = safePublicURL(raw); c.PublicURL == "" {
			return c, errors.New("CROWDSEC_PUBLIC_URL must be an absolute http(s) URL without credentials")
		}
	}
	if c.TTL, err = durationEnv(getenv, "CROWDSEC_TTL", 30*time.Second); err != nil {
		return c, err
	}
	if c.Interval, err = durationEnv(getenv, "CROWDSEC_INTERVAL", 60*time.Second); err != nil {
		return c, err
	}
	c.Hub.CollectionsDir = defaultCollectionsDir
	if v := strings.TrimSpace(getenv("CROWDSEC_COLLECTIONS_DIR")); v != "" {
		c.Hub.CollectionsDir = v
	}
	c.Hub.ScenariosDir = defaultScenariosDir
	if v := strings.TrimSpace(getenv("CROWDSEC_SCENARIOS_DIR")); v != "" {
		c.Hub.ScenariosDir = v
	}
	if strings.TrimSpace(getenv("CROWDSEC_HUB_ENABLED")) != "" {
		b, err := boolEnv(getenv, "CROWDSEC_HUB_ENABLED", true)
		if err != nil {
			return c, err
		}
		c.Hub.Enabled = &b
	}
	if c.EnforceEnabled, err = boolEnv(getenv, "CROWDSEC_ENFORCE_ENABLED", false); err != nil {
		return c, err
	}
	if c.Simulated, err = boolEnv(getenv, "CROWDSEC_SIMULATED", false); err != nil {
		return c, err
	}
	if c.EnforceEnabled {
		c.MachineLogin = strings.TrimSpace(getenv("CROWDSEC_MACHINE_LOGIN"))
		if c.MachineLogin == "" {
			return c, errors.New("CROWDSEC_MACHINE_LOGIN is required when CROWDSEC_ENFORCE_ENABLED is true")
		}
		pwEnv := getenv("CROWDSEC_MACHINE_PASSWORD_ENV")
		if pwEnv == "" && getenv("CROWDSEC_MACHINE_PASSWORD_FILE") == "" {
			pwEnv = "CROWDSEC_MACHINE_PASSWORD"
		}
		if c.MachinePassword, err = tokenFrom(getenv("CROWDSEC_MACHINE_PASSWORD_FILE"), pwEnv, getenv); err != nil {
			return c, err
		}
		if !c.MachinePassword.IsSet() {
			return c, errors.New("a CrowdSec machine password is required (CROWDSEC_MACHINE_PASSWORD_FILE or CROWDSEC_MACHINE_PASSWORD_ENV)")
		}
	}
	return c, nil
}

// NewEnforcer builds the opt-in LAPI enforcer for cfg, or nil when
// enforcement is disabled. p supplies the active-decision count.
func NewEnforcer(cfg Config, p *Plugin) (*LAPIEnforcer, error) {
	if !cfg.EnforceEnabled {
		return nil, nil
	}
	hc, err := NewHTTPClient(cfg.CAFile, cfg.Insecure)
	if err != nil {
		return nil, err
	}
	e := &LAPIEnforcer{BaseURL: cfg.LAPIURL, Login: cfg.MachineLogin, Password: cfg.MachinePassword, Simulated: cfg.Simulated, HTTP: hc}
	if p != nil {
		e.Active = p.waylineActive
	}
	return e, nil
}

// NewPlugin builds the Plugin for cfg.
func NewPlugin(cfg Config) (*Plugin, error) {
	hc, err := NewHTTPClient(cfg.CAFile, cfg.Insecure)
	if err != nil {
		return nil, err
	}
	return &Plugin{
		Source:          &LAPIClient{BaseURL: cfg.LAPIURL, Key: cfg.Key, HTTP: hc},
		TTL:             cfg.TTL,
		Origins:         cfg.Origins,
		Scenarios:       cfg.Scenarios,
		IncludeSimulate: cfg.IncludeSimulate,
		MaxEntities:     cfg.MaxEntities,
		PublicURL:       cfg.PublicURL,
	}, nil
}
