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
	RulesURLs    []string
	RulesRefresh time.Duration
	EvalInterval time.Duration
	EvalWindow   time.Duration
	FlowLimit    int
	Eval         EvalConfig

	WebhookListen string
	WebhookToken  pluginsdk.Token
	WebhookTarget netip.Addr
}

// LoadConfig reads the configuration from getenv.
func LoadConfig(getenv func(string) string) (Config, error) {
	c := Config{
		RulesDir: strings.TrimSpace(getenv("FALCO_RULES_DIR")), RulesFiles: splitList(getenv("FALCO_RULES_FILES")),
		RulesURLs: splitList(getenv("FALCO_RULES_URLS")), FlowLimit: 5000,
		WebhookListen: strings.TrimSpace(getenv("FALCO_WEBHOOK_LISTEN")),
		WebhookToken:  pluginsdk.NewToken(getenv("FALCO_WEBHOOK_TOKEN")),
	}
	if c.RulesDir == "" && len(c.RulesFiles) == 0 && len(c.RulesURLs) == 0 {
		c.RulesURLs = upstreamURLs
	}
	for _, u := range c.RulesURLs {
		if err := validateURL(u); err != nil {
			return c, err
		}
	}
	var err error
	for _, d := range []struct {
		dst  *time.Duration
		name string
		def  time.Duration
	}{
		{&c.RulesRefresh, "FALCO_RULES_REFRESH", time.Hour},
		{&c.EvalInterval, "FALCO_EVAL_INTERVAL", time.Minute},
		{&c.EvalWindow, "FALCO_EVAL_WINDOW", 5 * time.Minute},
		{&c.Eval.Cooldown, "FALCO_COOLDOWN", 10 * time.Minute},
	} {
		if *d.dst, err = durationEnv(getenv, d.name, d.def); err != nil {
			return c, err
		}
	}
	if c.RulesRefresh < time.Minute {
		return c, errors.New("FALCO_RULES_REFRESH must be at least 1m")
	}
	for _, s := range splitList(getenv("FALCO_K8S_API_ADDRS")) {
		p, err := parseAddrOrPrefix(s)
		if err != nil {
			return c, errors.New("FALCO_K8S_API_ADDRS holds an invalid address")
		}
		c.Eval.K8sAPIAddrs = append(c.Eval.K8sAPIAddrs, p)
	}
	ssh := getenv("FALCO_DISALLOWED_SSH_PORTS")
	if strings.TrimSpace(ssh) == "" {
		ssh = "2222,22222"
	}
	for _, s := range splitList(ssh) {
		pr, ok := parsePortRange(s)
		if !ok {
			return c, errors.New("FALCO_DISALLOWED_SSH_PORTS holds an invalid port")
		}
		c.Eval.DisallowedSSHPorts = append(c.Eval.DisallowedSSHPorts, pr)
	}
	for _, s := range splitList(getenv("FALCO_ALLOWLIST_IPS")) {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return c, errors.New("FALCO_ALLOWLIST_IPS holds an invalid address")
		}
		c.Eval.AllowIPs = append(c.Eval.AllowIPs, a.Unmap())
	}
	for _, s := range splitList(getenv("FALCO_ALLOWLIST_CIDRS")) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return c, errors.New("FALCO_ALLOWLIST_CIDRS holds an invalid prefix")
		}
		c.Eval.AllowCIDRs = append(c.Eval.AllowCIDRs, p.Masked())
	}
	c.Eval.AllowEntities = splitList(getenv("FALCO_ALLOWLIST_ENTITIES"))
	if v := strings.TrimSpace(getenv("FALCO_WEBHOOK_TARGET")); v != "" {
		if c.WebhookTarget, err = netip.ParseAddr(v); err != nil {
			return c, errors.New("FALCO_WEBHOOK_TARGET is not an IP address")
		}
	}
	if v := strings.TrimSpace(getenv("FALCO_FLOW_LIMIT")); v != "" {
		if c.FlowLimit, err = strconv.Atoi(v); err != nil || c.FlowLimit < 1 || c.FlowLimit > 100000 {
			return c, errors.New("FALCO_FLOW_LIMIT must be 1-100000")
		}
	}
	return c, nil
}

func parseAddrOrPrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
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
	if len(cfg.RulesURLs) > 0 {
		p.fetcher = &Fetcher{URLs: cfg.RulesURLs}
	}
	return p
}

// Rules returns the current rule set, nil before the first load.
func (p *Plugin) Rules() *RuleSet {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.set
}

// Reload reads every source and replaces the rule set. URLs load first and
// local files after them, so a local file overrides and appends to upstream.
// When nothing usable loads, the last good set stays.
func (p *Plugin) Reload(ctx context.Context) error {
	var files []SourceFile
	var errs []error
	if p.fetcher != nil {
		got, es := p.fetcher.Fetch(ctx)
		files, errs = append(files, got...), append(errs, es...)
	}
	local, err := ReadLocal(p.cfg.RulesDir, p.cfg.RulesFiles)
	if err != nil {
		errs = append(errs, err)
	}
	files = append(files, local...)
	set, perrs := BuildRuleSet(files)
	errs = append(errs, perrs...)
	if len(set.Rules) == 0 {
		return fmt.Errorf("no rules loaded: %w", errors.Join(append(errs, errors.New("keeping the last good rules"))...))
	}
	p.mu.Lock()
	p.set = set
	p.mu.Unlock()
	return errors.Join(errs...)
}

// Client is the part of pluginsdk.Client the plugin uses.
type Client interface {
	IncidentPusher
	RulePusher
	ListFlows(ctx context.Context, since string, limit int) ([]plugin.FlowEvent, error)
	ListEntities(ctx context.Context) ([]plugin.Entity, []plugin.AddressBinding, error)
}

// RulePusher sends the rules catalogue to Wayline.
type RulePusher interface {
	PushRules(ctx context.Context, rules []plugin.ExternalSecurityRule) (int, error)
}

// SyncRules pushes the catalogue of the current rules.
func (p *Plugin) SyncRules(ctx context.Context, c RulePusher) (int, error) {
	set := p.Rules()
	if set == nil {
		return 0, errors.New("no rules loaded")
	}
	return c.PushRules(ctx, BuildCatalogue(set))
}

// EvalOnce reads flows and topology, evaluates the network rules and pushes
// the incidents not reported within the cooldown. It returns how many it sent.
func (p *Plugin) EvalOnce(ctx context.Context, c Client, ev *Evaluator) (int, error) {
	set := p.Rules()
	if set == nil {
		return 0, errors.New("no rules loaded")
	}
	flows, err := c.ListFlows(ctx, p.cfg.EvalWindow.String(), p.cfg.FlowLimit)
	if err != nil {
		return 0, err
	}
	ents, binds, err := c.ListEntities(ctx)
	if err != nil {
		return 0, err
	}
	incs := ev.Fresh(ev.Evaluate(set, Telemetry{Flows: flows, Entities: ents, Bindings: binds}))
	if len(incs) == 0 {
		return 0, nil
	}
	return c.PushIncidents(ctx, incs)
}

// Run reloads and syncs rules every RulesRefresh and evaluates flows every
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
				p.log.Warn("falco rules load", "err", err)
			}
			if n, err := p.SyncRules(ctx, c); err != nil {
				p.log.Warn("falco rules sync", "err", err)
			} else {
				p.log.Info("falco rules synced", "accepted", n)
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
				p.log.Warn("falco evaluation", "err", err)
			} else if n > 0 {
				p.log.Info("falco incidents reported", "accepted", n)
			}
		}
	}
}
