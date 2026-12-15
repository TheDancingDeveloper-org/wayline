package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

// Version is the plugin's manifest version.
const Version = "1.0.0"

// Config is the plugin's environment configuration.
type Config struct {
	RulesDir     string
	RulesFiles   []string
	Upstream     bool
	ArchiveURL   string
	Paths        []string
	RulesRefresh time.Duration
	EvalInterval time.Duration
	EvalWindow   time.Duration
	EventLimit   int
	Eval         EvalConfig
}

// LoadConfig reads the configuration from getenv.
func LoadConfig(getenv func(string) string) (Config, error) {
	c := Config{
		RulesDir: strings.TrimSpace(getenv("SIGMA_RULES_DIR")), RulesFiles: splitList(getenv("SIGMA_RULES_FILES")),
		EventLimit: 5000, Eval: EvalConfig{DisabledIDs: map[string]bool{}},
	}
	local := c.RulesDir != "" || len(c.RulesFiles) > 0
	switch v := strings.ToLower(strings.TrimSpace(getenv("SIGMA_UPSTREAM_ENABLED"))); v {
	case "":
		c.Upstream = !local
	case "true", "1", "yes":
		c.Upstream = true
	case "false", "0", "no":
		c.Upstream = false
	default:
		return c, errors.New("SIGMA_UPSTREAM_ENABLED must be true or false")
	}
	if c.Upstream {
		repo, ref := envOr(getenv, "SIGMA_REPO", defaultRepo), envOr(getenv, "SIGMA_REF", defaultRef)
		if u := strings.TrimSpace(getenv("SIGMA_ARCHIVE_URL")); u != "" {
			if err := validateArchiveURL(u); err != nil {
				return c, err
			}
			c.ArchiveURL = u
		} else {
			u, err := ArchiveURL(repo, ref)
			if err != nil {
				return c, err
			}
			c.ArchiveURL = u
		}
		c.Paths = splitList(envOr(getenv, "SIGMA_PATHS", defaultPaths))
		if len(c.Paths) == 0 {
			return c, errors.New("SIGMA_PATHS is empty")
		}
	}
	var err error
	for _, d := range []struct {
		dst  *time.Duration
		name string
		def  time.Duration
	}{
		{&c.RulesRefresh, "SIGMA_RULES_REFRESH", time.Hour},
		{&c.EvalInterval, "SIGMA_EVAL_INTERVAL", time.Minute},
		{&c.EvalWindow, "SIGMA_EVAL_WINDOW", 5 * time.Minute},
		{&c.Eval.Cooldown, "SIGMA_COOLDOWN", 10 * time.Minute},
	} {
		if *d.dst, err = durationEnv(getenv, d.name, d.def); err != nil {
			return c, err
		}
	}
	if c.RulesRefresh < time.Minute {
		return c, errors.New("SIGMA_RULES_REFRESH must be at least 1m")
	}
	var ok bool
	if c.Eval.MinLevel, ok = normaliseMinLevel(getenv("SIGMA_MIN_LEVEL")); !ok {
		return c, errors.New("SIGMA_MIN_LEVEL must be informational, low, medium, high or critical")
	}
	for _, s := range splitList(getenv("SIGMA_ALLOWLIST_IPS")) {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return c, errors.New("SIGMA_ALLOWLIST_IPS holds an invalid address")
		}
		c.Eval.AllowIPs = append(c.Eval.AllowIPs, a.Unmap())
	}
	for _, s := range splitList(getenv("SIGMA_ALLOWLIST_CIDRS")) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return c, errors.New("SIGMA_ALLOWLIST_CIDRS holds an invalid prefix")
		}
		c.Eval.AllowCIDRs = append(c.Eval.AllowCIDRs, p.Masked())
	}
	for _, s := range splitList(getenv("SIGMA_DISABLED_IDS")) {
		c.Eval.DisabledIDs[s] = true
	}
	if v := strings.TrimSpace(getenv("SIGMA_EVENT_LIMIT")); v != "" {
		if c.EventLimit, err = strconv.Atoi(v); err != nil || c.EventLimit < 1 || c.EventLimit > 100000 {
			return c, errors.New("SIGMA_EVENT_LIMIT must be 1-100000")
		}
	}
	return c, nil
}

func envOr(getenv func(string) string, name, def string) string {
	if v := strings.TrimSpace(getenv(name)); v != "" {
		return v
	}
	return def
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
		return 0, fmt.Errorf("%s must be a positive duration", name)
	}
	return d, nil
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

// Plugin holds the loaded rules.
type Plugin struct {
	cfg     Config
	fetcher *Fetcher
	log     *slog.Logger

	mu  sync.RWMutex
	set *RuleSet
}

// NewPlugin returns a plugin with no rules loaded.
func NewPlugin(cfg Config, log *slog.Logger) *Plugin {
	if log == nil {
		log = slog.Default()
	}
	p := &Plugin{cfg: cfg, log: log}
	if cfg.Upstream && cfg.ArchiveURL != "" {
		p.fetcher = &Fetcher{URL: cfg.ArchiveURL, Paths: cfg.Paths}
	}
	return p
}

// Rules returns the current rule set, nil before the first load.
func (p *Plugin) Rules() *RuleSet {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.set
}

// Reload reads every source and replaces the rule set. Local files come
// first, so a local rule overrides an upstream rule with the same id. When
// nothing usable loads, the last good set stays.
func (p *Plugin) Reload(ctx context.Context) error {
	var errs []error
	files, err := ReadLocal(p.cfg.RulesDir, p.cfg.RulesFiles)
	if err != nil {
		errs = append(errs, err)
	}
	if p.fetcher != nil {
		got, err := p.fetcher.Fetch(ctx)
		if err != nil {
			errs = append(errs, err)
		}
		files = append(files, got...)
	}
	set, perrs := BuildRuleSet(files)
	if len(set.Rules) == 0 {
		return fmt.Errorf("no rules loaded: %w", errors.Join(append(errs, perrs...)...))
	}
	p.mu.Lock()
	p.set = set
	p.mu.Unlock()
	return errors.Join(errs...)
}

// Client is the part of pluginsdk.Client the plugin uses.
type Client interface {
	PushRules(ctx context.Context, rules []plugin.ExternalSecurityRule) (int, error)
	PushIncidents(ctx context.Context, incidents []plugin.SecurityIncident) (int, error)
	ListHTTPEvents(ctx context.Context, since string, limit int) ([]plugin.HttpEvent, error)
	ListFlows(ctx context.Context, since string, limit int) ([]plugin.FlowEvent, error)
}

// SyncRules pushes the catalogue of the current rules.
func (p *Plugin) SyncRules(ctx context.Context, c Client) (int, error) {
	set := p.Rules()
	if set == nil {
		return 0, errors.New("no rules loaded")
	}
	return c.PushRules(ctx, BuildCatalogue(set, p.cfg.Eval))
}

// EvalOnce reads HTTP and flow events, evaluates the active rules and pushes
// the incidents not reported within the cooldown. It returns how many it
// sent. A failed read of one telemetry kind does not stop the other.
func (p *Plugin) EvalOnce(ctx context.Context, c Client, ev *Evaluator) (int, error) {
	set := p.Rules()
	if set == nil {
		return 0, errors.New("no rules loaded")
	}
	var needWeb, needFlow bool
	for _, r := range set.Rules {
		if p.cfg.Eval.Active(r) {
			needWeb = needWeb || r.Kind == KindWeb
			needFlow = needFlow || r.Kind == KindFlow
		}
	}
	var tel Telemetry
	var errs []error
	if needWeb {
		h, err := c.ListHTTPEvents(ctx, p.cfg.EvalWindow.String(), p.cfg.EventLimit)
		tel.HTTP = h
		if err != nil {
			errs = append(errs, err)
		}
	}
	if needFlow {
		f, err := c.ListFlows(ctx, p.cfg.EvalWindow.String(), p.cfg.EventLimit)
		tel.Flows = f
		if err != nil {
			errs = append(errs, err)
		}
	}
	incs := ev.Fresh(ev.Evaluate(set, tel))
	sent := 0
	if len(incs) > 0 {
		n, err := c.PushIncidents(ctx, incs)
		sent = n
		if err != nil {
			errs = append(errs, err)
		}
	}
	return sent, errors.Join(errs...)
}

// Run reloads and syncs rules every RulesRefresh and evaluates events every
// EvalInterval until ctx is done.
func (p *Plugin) Run(ctx context.Context, c Client) {
	ev := &Evaluator{Cfg: p.cfg.Eval}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(p.cfg.RulesRefresh)
		defer t.Stop()
		for {
			if err := p.Reload(ctx); err != nil {
				p.log.Warn("sigma rules load", "err", err)
			}
			if n, err := p.SyncRules(ctx, c); err != nil {
				p.log.Warn("sigma rules sync", "err", err)
			} else {
				p.log.Info("sigma rules synced", "accepted", n)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	t := time.NewTicker(p.cfg.EvalInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-t.C:
			if n, err := p.EvalOnce(ctx, c, ev); err != nil {
				p.log.Warn("sigma evaluation", "err", err)
			} else if n > 0 {
				p.log.Info("sigma incidents reported", "accepted", n)
			}
		}
	}
}
