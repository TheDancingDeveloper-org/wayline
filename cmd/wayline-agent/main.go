// Command wayline-agent is Wayline's static Linux host agent. It collects
// host metrics (from a local Netdata when one is found, else /proc), L3/L4
// flows from conntrack, tailnet peers from a local tailscaled, and scrubbed
// reverse-proxy access logs, and pushes them to wayline-server over HTTPS
// through a bounded offline spool. It only reads; it never changes the host.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/TheDancingDeveloper-org/wayline/internal/agent/client"
	"github.com/TheDancingDeveloper-org/wayline/internal/agent/conntrack"
	"github.com/TheDancingDeveloper-org/wayline/internal/agent/logtail"
	"github.com/TheDancingDeveloper-org/wayline/internal/agent/netdata"
	"github.com/TheDancingDeveloper-org/wayline/internal/agent/tailscale"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `usage:
  wayline-agent [-config /etc/wayline/agent.yaml]
  wayline-agent -version
`

// DefaultTokenEnv is read when no token_file is configured.
const DefaultTokenEnv = "WAYLINE_AGENT_TOKEN"

// Config is the agent's YAML configuration.
type Config struct {
	ServerURL string `yaml:"server_url"`
	TokenFile string `yaml:"token_file"`
	TokenEnv  string `yaml:"token_env"`
	Hostname  string `yaml:"hostname"` // os.Hostname() by default
	ProcRoot  string `yaml:"proc_root"`

	HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`

	Spool struct {
		Dir        string `yaml:"dir"` // in memory when empty
		MaxBatches int    `yaml:"max_batches"`
		MaxBytes   int64  `yaml:"max_bytes"`
	} `yaml:"spool"`

	Metrics struct {
		Enabled  *bool         `yaml:"enabled"`
		Interval time.Duration `yaml:"interval"`
		Netdata  struct {
			Enabled *bool    `yaml:"enabled"`
			URLs    []string `yaml:"urls"`
		} `yaml:"netdata"`
	} `yaml:"metrics"`

	Conntrack struct {
		Enabled      *bool         `yaml:"enabled"`
		Window       time.Duration `yaml:"window"`
		MaxTuples    int           `yaml:"max_tuples"`
		MaxRollup    int           `yaml:"max_rollup"`
		LANCIDRs     []string      `yaml:"lan_cidrs"`
		OverlayCIDRs []string      `yaml:"overlay_cidrs"`
	} `yaml:"conntrack"`

	Tailscale struct {
		Enabled  *bool         `yaml:"enabled"`
		Socket   string        `yaml:"socket"`
		Interval time.Duration `yaml:"interval"`
	} `yaml:"tailscale"`

	Logs struct {
		Interval time.Duration      `yaml:"interval"`
		FromEnd  *bool              `yaml:"from_end"`
		Files    []logtail.FileSpec `yaml:"files"`
	} `yaml:"logs"`
}

func on(b *bool) bool { return b == nil || *b }

// ParseConfig reads YAML, applies defaults and validates. Unknown keys are
// errors, so a typo does not silently disable a collector.
func ParseConfig(r io.Reader) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: %w", err)
	}
	if c.TokenEnv == "" {
		c.TokenEnv = DefaultTokenEnv
	}
	if c.ProcRoot == "" {
		c.ProcRoot = "/proc"
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&c.HeartbeatInterval, 30*time.Second)
	def(&c.Metrics.Interval, 15*time.Second)
	def(&c.Conntrack.Window, conntrack.DefaultWindow)
	def(&c.Tailscale.Interval, time.Minute)
	def(&c.Logs.Interval, time.Second)
	if c.Hostname == "" {
		h, err := os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("config: hostname: %w", err)
		}
		c.Hostname = h
	}
	u, err := url.Parse(c.ServerURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("config: server_url must be an http(s) URL")
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, errors.New("config: server_url must use https unless it is a loopback address")
	}
	if u.User != nil {
		return nil, errors.New("config: server_url must not carry credentials; use token_file")
	}
	for _, s := range append(append([]string{}, c.Conntrack.LANCIDRs...), c.Conntrack.OverlayCIDRs...) {
		if _, err := netip.ParsePrefix(s); err != nil {
			return nil, fmt.Errorf("config: bad CIDR %q", s)
		}
	}
	for _, f := range c.Logs.Files {
		switch f.Format {
		case logtail.FormatAuto, logtail.FormatCaddy, logtail.FormatTraefik, logtail.FormatNginx:
		default:
			return nil, fmt.Errorf("config: log %s: unknown format %q", f.Path, f.Format)
		}
		if f.Path == "" {
			return nil, errors.New("config: log file path is required")
		}
	}
	return &c, nil
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.IsLoopback()
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(os.Args[1:], os.Stdout, log); err != nil {
		log.Error("wayline-agent failed", "err", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer, log *slog.Logger) error {
	fs := flag.NewFlagSet("wayline-agent", flag.ContinueOnError)
	cfgPath := fs.String("config", "/etc/wayline/agent.yaml", "path to the YAML config file")
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() { _, _ = fmt.Fprint(fs.Output(), usage) }
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		_, err := fmt.Fprintln(stdout, version)
		return err
	}
	f, err := os.Open(*cfgPath)
	if err != nil {
		return err
	}
	cfg, err := ParseConfig(f)
	_ = f.Close()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a, err := NewAgent(cfg, log)
	if err != nil {
		return err
	}
	return a.Run(ctx)
}

// Agent wires the collectors to the push client.
type Agent struct {
	cfg     *Config
	log     *slog.Logger
	client  *client.Client
	metrics *netdata.Collector
	ts      *tailscale.Client
	now     func() time.Time

	mu         sync.Mutex
	netdataURL string
	tsAddrs    []netip.Addr
}

// NewAgent builds an Agent from cfg.
func NewAgent(cfg *Config, log *slog.Logger) (*Agent, error) {
	tok, err := client.LoadToken(cfg.TokenFile, cfg.TokenEnv)
	if err != nil {
		return nil, err
	}
	lim := client.Limits{MaxBatches: cfg.Spool.MaxBatches, MaxBytes: cfg.Spool.MaxBytes}
	var spool client.Spool = client.NewMemSpool(lim)
	if cfg.Spool.Dir != "" {
		if spool, err = client.OpenDirSpool(cfg.Spool.Dir, lim); err != nil {
			return nil, fmt.Errorf("spool: %w", err)
		}
	}
	c, err := client.New(client.Options{BaseURL: cfg.ServerURL, Token: tok, Spool: spool, Logger: log})
	if err != nil {
		return nil, err
	}
	a := &Agent{cfg: cfg, log: log, client: c, now: time.Now}
	a.metrics = netdata.New(netdata.Options{Host: cfg.Hostname, URLs: cfg.Metrics.Netdata.URLs,
		Disable: !on(cfg.Metrics.Netdata.Enabled), ProcRoot: cfg.ProcRoot})
	if on(cfg.Tailscale.Enabled) {
		a.ts = tailscale.New(cfg.Tailscale.Socket)
	}
	return a, nil
}

// Heartbeat detects Netdata and reports liveness once.
func (a *Agent) Heartbeat(ctx context.Context) error {
	u := a.metrics.Detect(ctx)
	a.mu.Lock()
	changed := u != a.netdataURL
	a.netdataURL = u
	a.mu.Unlock()
	if changed {
		a.log.Info("netdata detection changed", "netdata_url", u)
	}
	_, err := a.client.SendHeartbeat(ctx, client.Heartbeat{Hostname: a.cfg.Hostname, Version: version,
		NetdataDetected: u != "", NetdataURL: u})
	return err
}

// CollectMetrics takes and pushes one metric snapshot.
func (a *Agent) CollectMetrics(ctx context.Context) error {
	return a.metrics.Collect(ctx, a.client)
}

// ProbeTailscale pushes tailnet topology once. An absent tailscaled is not
// an error.
func (a *Agent) ProbeTailscale(ctx context.Context) error {
	if a.ts == nil {
		return nil
	}
	st, err := a.ts.Status(ctx)
	if errors.Is(err, tailscale.ErrAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	var addrs []netip.Addr
	for _, s := range st.Self.TailscaleIP {
		if ad, err := netip.ParseAddr(s); err == nil {
			addrs = append(addrs, ad)
		}
	}
	a.mu.Lock()
	a.tsAddrs = addrs
	a.mu.Unlock()
	return a.client.PutTopology(ctx, st.Topology(a.now().UTC()))
}

func localAddrs() []netip.Addr {
	var out []netip.Addr
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out
}

func (a *Agent) every(ctx context.Context, wg *sync.WaitGroup, name string, d time.Duration, fn func(context.Context) error) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(d)
		defer t.Stop()
		for {
			if err := fn(ctx); err != nil && ctx.Err() == nil {
				a.log.Warn("collector round failed", "collector", name, "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// Run runs every enabled collector until ctx is done.
func (a *Agent) Run(ctx context.Context) error {
	a.log.Info("starting", "version", version, "hostname", a.cfg.Hostname, "server", a.cfg.ServerURL)
	var wg sync.WaitGroup
	a.every(ctx, &wg, "heartbeat", a.cfg.HeartbeatInterval, a.Heartbeat)
	if on(a.cfg.Metrics.Enabled) {
		a.every(ctx, &wg, "metrics", a.cfg.Metrics.Interval, a.CollectMetrics)
	}
	if a.ts != nil {
		a.every(ctx, &wg, "tailscale", a.cfg.Tailscale.Interval, a.ProbeTailscale)
	}
	if on(a.cfg.Conntrack.Enabled) {
		local := localAddrs()
		a.mu.Lock()
		local = append(local, a.tsAddrs...)
		a.mu.Unlock()
		cls, err := conntrack.NewClassifier(local, a.cfg.Conntrack.LANCIDRs, a.cfg.Conntrack.OverlayCIDRs)
		if err != nil {
			return err
		}
		ct := conntrack.New(conntrack.Options{Observer: a.cfg.Hostname, ProcRoot: a.cfg.ProcRoot, Window: a.cfg.Conntrack.Window,
			MaxTuples: a.cfg.Conntrack.MaxTuples, MaxRollup: a.cfg.Conntrack.MaxRollup, Class: cls})
		a.goRun(ctx, &wg, "conntrack", func(ctx context.Context) error { return ct.Run(ctx, a.client) })
	}
	if len(a.cfg.Logs.Files) > 0 {
		src := &logtail.Source{Observer: a.cfg.Hostname, Files: a.cfg.Logs.Files, Interval: a.cfg.Logs.Interval, FromEnd: on(a.cfg.Logs.FromEnd)}
		a.goRun(ctx, &wg, "logtail", func(ctx context.Context) error { return src.Run(ctx, a.client) })
	}
	<-ctx.Done()
	wg.Wait()
	a.log.Info("stopped", "spooled", a.client.Stats().Spooled)
	return nil
}

// goRun runs a streaming source, restarting it after a failure.
func (a *Agent) goRun(ctx context.Context, wg *sync.WaitGroup, name string, fn func(context.Context) error) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			if err := fn(ctx); err != nil && ctx.Err() == nil {
				a.log.Warn("collector stopped; restarting", "collector", name, "err", err)
				select {
				case <-ctx.Done():
				case <-time.After(30 * time.Second):
				}
			}
		}
	}()
}
