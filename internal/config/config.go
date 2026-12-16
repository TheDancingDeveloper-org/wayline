// Package config loads Wayline's YAML configuration and resolves secrets from
// files or environment variables without ever echoing them.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Redaction is what a secret prints as.
const Redaction = "[redacted]"

// Secret holds a sensitive string. Every formatting, JSON, YAML and slog path
// prints Redaction; only Reveal returns the value.
type Secret struct{ v string }

// NewSecret wraps v.
func NewSecret(v string) Secret { return Secret{v: v} }

// Reveal returns the secret value. Call it only where the value is used.
func (s Secret) Reveal() string { return s.v }

// IsSet reports whether the secret has a value.
func (s Secret) IsSet() bool { return s.v != "" }

func (s Secret) String() string { return s.redacted() }

// GoString implements fmt.GoStringer.
func (s Secret) GoString() string { return s.redacted() }

// LogValue implements slog.LogValuer.
func (s Secret) LogValue() slog.Value { return slog.StringValue(s.redacted()) }

// MarshalJSON implements json.Marshaler.
func (s Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + s.redacted() + `"`), nil }

// MarshalText implements encoding.TextMarshaler.
func (s Secret) MarshalText() ([]byte, error) { return []byte(s.redacted()), nil }

// MarshalYAML implements yaml.Marshaler.
func (s Secret) MarshalYAML() (any, error) { return s.redacted(), nil }

func (s Secret) redacted() string {
	if s.v == "" {
		return ""
	}
	return Redaction
}

// Config is the server configuration.
type Config struct {
	Server     Server               `json:"server"`
	Storage    Storage              `json:"storage"`
	Auth       Auth                 `json:"auth"`
	Connectors map[string]Connector `json:"connectors"`
	Security   Security             `json:"security"`
	Network    Network              `json:"network"`
	Enrich     Enrich               `json:"enrich"`
}

// Enrich configures address enrichment shown in the API and UI.
type Enrich struct {
	// PTREnabled turns on background reverse-DNS names. Default true.
	PTREnabled bool `json:"ptr_enabled"`
	// PTRTTL is how long a resolved name is trusted (default 1h).
	PTRTTL time.Duration `json:"ptr_ttl"`
	// PTRNegTTL is how long a failed or empty lookup is remembered (default 15m).
	PTRNegTTL time.Duration `json:"ptr_neg_ttl"`
}

// Network describes which public addresses are on our side of the edge, so
// traffic from a NATed WAN address or a VPS's public address counts as egress.
type Network struct {
	EstateNets []netip.Prefix `json:"estate_nets"` // from estate_ips and estate_cidrs
}

// Server holds listener settings.
type Server struct {
	Listen          string        `json:"listen"`
	ShutdownTimeout time.Duration `json:"shutdown_timeout"`
}

// Storage holds database settings.
type Storage struct {
	Path          string `json:"path"`
	RetentionDays int    `json:"retention_days"`
}

// Auth holds operator authentication settings.
type Auth struct {
	OperatorToken Secret       `json:"operator_token"`
	TrustedProxy  TrustedProxy `json:"trusted_proxy"`
	// BootstrapTokens are agent and plugin tokens registered at startup, so
	// GitOps can provision them without running the CLI.
	BootstrapTokens []BootstrapToken `json:"bootstrap_tokens"`
}

// BootstrapToken is a caller-supplied ingest token to register at startup.
type BootstrapToken struct {
	Kind  string `json:"kind"` // "agent" or "plugin"
	Name  string `json:"name"`
	Token Secret `json:"token"`
}

// TrustedProxy lets an authenticating reverse proxy vouch for operators by
// header, but only for requests arriving from Sources.
type TrustedProxy struct {
	Enabled bool           `json:"enabled"`
	Header  string         `json:"header"`
	Sources []netip.Prefix `json:"sources"`
}

// Security defaults.
const (
	DefaultSecurityInterval      = 30 * time.Second
	DefaultSecurityTTL           = time.Hour
	DefaultMaxAutoBlocks         = 20
	DefaultSecurityBreakerWindow = 10 * time.Minute
)

// MaxSecurityTTL is the longest decision lifetime.
const MaxSecurityTTL = 30 * 24 * time.Hour

// Security configures the optional Security domain. The detector runs only
// when Enabled; the read-only API is served either way.
type Security struct {
	Enabled bool `json:"enabled"`
	// Interval is how often the detector and the expiry sweep run.
	Interval time.Duration `json:"interval"`
	// DefaultTTL is the lifetime of a decision that names none. Zero (written
	// default_ttl: 0, 0s or never) means permanent and implies AutoUnblock
	// false.
	DefaultTTL time.Duration `json:"default_ttl"`
	// AutoUnblock is nil or true when decisions may lapse by themselves. When
	// it is false no decision Wayline makes ever expires: new blocks are
	// permanent until an operator revokes or allowlists them.
	AutoUnblock *bool `json:"auto_unblock,omitempty"`
	// AutoBlockMinSeverity is the lowest severity an enforcing rule blocks on
	// its own: off, low, medium, high or critical. Empty means the default,
	// medium. It seeds the policy; a change made through the API is stored
	// and takes precedence over this value.
	AutoBlockMinSeverity string `json:"auto_block_min_severity,omitempty"`
	// MaxAutoBlocks caps automatic enforcements per rule within
	// BreakerWindow before the rule falls back to approve mode.
	MaxAutoBlocks  int            `json:"max_auto_blocks_per_10m"`
	BreakerWindow  time.Duration  `json:"breaker_window"`
	ProtectedCIDRs []netip.Prefix `json:"protected_cidrs"`
	Allowlist      []netip.Prefix `json:"allowlist"`
	// Rules overrides built-in rule defaults, keyed by rule id. The detector
	// applies an override when it first seeds a rule.
	Rules map[string]SecurityRule `json:"rules"`
	// Ignores are ignore (suppression) rules seeded at startup. A seeded rule
	// keeps what an operator later changes through the API.
	Ignores []SecurityIgnore `json:"ignores,omitempty"`
}

// SecurityIgnore is one configured ignore rule. Its stored id is "cfg_"+Slug.
type SecurityIgnore struct {
	Slug           string     `json:"id"`
	Name           string     `json:"name"`
	Reason         string     `json:"reason,omitempty"`
	Enabled        bool       `json:"enabled"`
	RuleID         string     `json:"rule_id,omitempty"`
	IncidentSource string     `json:"incident_source,omitempty"`
	TargetCIDRs    []string   `json:"target_cidrs,omitempty"`
	HostPrefixes   []string   `json:"host_prefixes,omitempty"`
	DestCIDRs      []string   `json:"dest_cidrs,omitempty"`
	DestPorts      []int      `json:"dest_ports,omitempty"`
	Domains        []string   `json:"domains,omitempty"`
	PathPrefixes   []string   `json:"path_prefixes,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
}

// SecurityRule overrides one built-in rule's settings. A zero field keeps the
// built-in default.
type SecurityRule struct {
	Enabled    *bool         `json:"enabled,omitempty"`
	Mode       string        `json:"mode,omitempty"`
	Threshold  int           `json:"threshold,omitempty"`
	Window     time.Duration `json:"window,omitempty"`
	MinDomains int           `json:"min_domains,omitempty"`
	TTL        time.Duration `json:"ttl,omitempty"`
	Action     string        `json:"action,omitempty"`
	// TTLNever marks an explicit ttl of 0, 0s or never: the rule's decisions
	// are permanent.
	TTLNever bool `json:"ttl_never,omitempty"`
}

// DefaultAutoBlockMinSeverity is the threshold when none is configured.
const DefaultAutoBlockMinSeverity = "medium"

// ValidAutoBlockSeverity reports whether v is an accepted threshold.
func ValidAutoBlockSeverity(v string) bool {
	switch v {
	case "off", "low", "medium", "high", "critical":
		return true
	}
	return false
}

// AutoBlockSeverity returns the configured threshold, defaulting to medium.
func (s Security) AutoBlockSeverity() string {
	if s.AutoBlockMinSeverity == "" {
		return DefaultAutoBlockMinSeverity
	}
	return s.AutoBlockMinSeverity
}

// AutoUnblockEnabled reports whether decisions may expire by themselves.
func (s Security) AutoUnblockEnabled() bool { return s.AutoUnblock == nil || *s.AutoUnblock }

// Connector is one opt-in connector. Secrets never leave this process.
type Connector struct {
	Enabled  bool              `json:"enabled"`
	Settings map[string]string `json:"settings"`
	Secrets  map[string]Secret `json:"secrets"`
}

type rawConfig struct {
	Server struct {
		Listen          string `yaml:"listen"`
		ShutdownTimeout string `yaml:"shutdown_timeout"`
	} `yaml:"server"`
	Storage struct {
		Path          string `yaml:"path"`
		RetentionDays *int   `yaml:"retention_days"`
	} `yaml:"storage"`
	Auth struct {
		OperatorToken     string `yaml:"operator_token"`
		OperatorTokenFile string `yaml:"operator_token_file"`
		OperatorTokenEnv  string `yaml:"operator_token_env"`
		TrustedProxy      struct {
			Enabled bool     `yaml:"enabled"`
			Header  string   `yaml:"header"`
			Sources []string `yaml:"sources"`
		} `yaml:"trusted_proxy"`
		BootstrapTokens []struct {
			Kind      string `yaml:"kind"`
			Name      string `yaml:"name"`
			Token     string `yaml:"token"`
			TokenFile string `yaml:"token_file"`
			TokenEnv  string `yaml:"token_env"`
		} `yaml:"bootstrap_tokens"`
	} `yaml:"auth"`
	Connectors map[string]map[string]any `yaml:"connectors"`
	Network    struct {
		EstateIPs   []string `yaml:"estate_ips"`
		EstateCIDRs []string `yaml:"estate_cidrs"`
	} `yaml:"network"`
	Enrich struct {
		PTREnabled *bool  `yaml:"ptr_enabled"`
		PTRTTL     string `yaml:"ptr_ttl"`
		PTRNegTTL  string `yaml:"ptr_neg_ttl"`
	} `yaml:"enrich"`
	Security struct {
		Enabled       bool     `yaml:"enabled"`
		Interval      string   `yaml:"interval"`
		DefaultTTL    string   `yaml:"default_ttl"`
		AutoUnblock   *bool    `yaml:"auto_unblock"`
		AutoBlockMin  string   `yaml:"auto_block_min_severity"`
		MaxAutoBlocks *int     `yaml:"max_auto_blocks_per_10m"`
		BreakerWindow string   `yaml:"breaker_window"`
		ProtectedCIDR []string `yaml:"protected_cidrs"`
		Allowlist     []string `yaml:"allowlist"`
		Rules         map[string]struct {
			Enabled    *bool  `yaml:"enabled"`
			Mode       string `yaml:"mode"`
			Threshold  int    `yaml:"threshold"`
			Window     string `yaml:"window"`
			MinDomains int    `yaml:"min_domains"`
			TTL        string `yaml:"ttl"`
			Action     string `yaml:"action"`
		} `yaml:"rules"`
		Ignores []struct {
			ID             string   `yaml:"id"`
			Name           string   `yaml:"name"`
			Reason         string   `yaml:"reason"`
			Enabled        *bool    `yaml:"enabled"`
			RuleID         string   `yaml:"rule_id"`
			IncidentSource string   `yaml:"incident_source"`
			TargetCIDRs    []string `yaml:"target_cidrs"`
			HostPrefixes   []string `yaml:"host_prefixes"`
			DestCIDRs      []string `yaml:"dest_cidrs"`
			DestPorts      []int    `yaml:"dest_ports"`
			Domains        []string `yaml:"domains"`
			PathPrefixes   []string `yaml:"path_prefixes"`
			ExpiresAt      string   `yaml:"expires_at"`
		} `yaml:"ignores"`
	} `yaml:"security"`
}

var quoted = regexp.MustCompile("`[^`]*`")

// Defaults.
const (
	DefaultListen        = "127.0.0.1:8470"
	DefaultPath          = "wayline.db"
	DefaultRetentionDays = 14
)

// Env reads an environment variable. Tests replace it.
type Env func(string) (string, bool)

// Loader resolves secrets. The zero value uses the process environment and
// file system.
type Loader struct {
	Env      Env
	ReadFile func(string) ([]byte, error)
}

// LoadFile reads and parses the file at path.
func LoadFile(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, errors.Unwrap(err))
	}
	return Loader{}.Parse(b)
}

// Parse parses YAML and resolves every secret reference.
func (l Loader) Parse(b []byte) (*Config, error) {
	if l.Env == nil {
		l.Env = os.LookupEnv
	}
	if l.ReadFile == nil {
		l.ReadFile = os.ReadFile
	}
	var raw rawConfig
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		// YAML errors can quote the offending value; drop it.
		return nil, fmt.Errorf("config: parse: %s", quoted.ReplaceAllString(err.Error(), "`…`"))
	}
	c := &Config{
		Server:     Server{Listen: raw.Server.Listen, ShutdownTimeout: 10 * time.Second},
		Storage:    Storage{Path: raw.Storage.Path, RetentionDays: DefaultRetentionDays},
		Connectors: map[string]Connector{},
	}
	if c.Server.Listen == "" {
		c.Server.Listen = DefaultListen
	}
	if raw.Server.ShutdownTimeout != "" {
		d, err := time.ParseDuration(raw.Server.ShutdownTimeout)
		if err != nil || d <= 0 {
			return nil, errors.New("config: server.shutdown_timeout must be a positive duration")
		}
		c.Server.ShutdownTimeout = d
	}
	for _, e := range []struct {
		field string
		in    []string
	}{{"network.estate_ips", raw.Network.EstateIPs}, {"network.estate_cidrs", raw.Network.EstateCIDRs}} {
		for _, v := range e.in {
			p, err := parsePrefix(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("config: %s: %q is not an address or CIDR", e.field, v)
			}
			c.Network.EstateNets = append(c.Network.EstateNets, p)
		}
	}
	if c.Storage.Path == "" {
		c.Storage.Path = DefaultPath
	}
	if raw.Storage.RetentionDays != nil {
		if *raw.Storage.RetentionDays < 1 {
			return nil, errors.New("config: storage.retention_days must be at least 1")
		}
		c.Storage.RetentionDays = *raw.Storage.RetentionDays
	}

	tok, err := l.resolve("auth.operator_token", raw.Auth.OperatorToken, raw.Auth.OperatorTokenFile, raw.Auth.OperatorTokenEnv)
	if err != nil {
		return nil, err
	}
	c.Auth.OperatorToken = tok
	tp := raw.Auth.TrustedProxy
	c.Auth.TrustedProxy = TrustedProxy{Enabled: tp.Enabled, Header: tp.Header}
	for _, src := range tp.Sources {
		p, err := parsePrefix(src)
		if err != nil {
			return nil, fmt.Errorf("config: auth.trusted_proxy.sources: %q is not an address or CIDR", src)
		}
		c.Auth.TrustedProxy.Sources = append(c.Auth.TrustedProxy.Sources, p)
	}
	if tp.Enabled && (tp.Header == "" || len(tp.Sources) == 0) {
		return nil, errors.New("config: auth.trusted_proxy needs a header and at least one source")
	}

	for i, bt := range raw.Auth.BootstrapTokens {
		field := fmt.Sprintf("auth.bootstrap_tokens[%d]", i)
		if bt.Kind != "agent" && bt.Kind != "plugin" {
			return nil, fmt.Errorf("config: %s.kind must be agent or plugin", field)
		}
		if bt.Name == "" {
			return nil, fmt.Errorf("config: %s.name is required", field)
		}
		sec, err := l.resolve(field+".token", bt.Token, bt.TokenFile, bt.TokenEnv)
		if err != nil {
			return nil, err
		}
		if !sec.IsSet() {
			return nil, fmt.Errorf("config: %s: a token, token_file or token_env is required", field)
		}
		c.Auth.BootstrapTokens = append(c.Auth.BootstrapTokens, BootstrapToken{Kind: bt.Kind, Name: bt.Name, Token: sec})
	}

	names := make([]string, 0, len(raw.Connectors))
	for n := range raw.Connectors {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		conn, err := l.connector(name, raw.Connectors[name])
		if err != nil {
			return nil, err
		}
		c.Connectors[name] = conn
	}
	c.Enrich = Enrich{PTREnabled: raw.Enrich.PTREnabled == nil || *raw.Enrich.PTREnabled}
	if c.Enrich.PTRTTL, err = positiveDuration("enrich.ptr_ttl", raw.Enrich.PTRTTL, time.Hour); err != nil {
		return nil, err
	}
	if c.Enrich.PTRNegTTL, err = positiveDuration("enrich.ptr_neg_ttl", raw.Enrich.PTRNegTTL, 15*time.Minute); err != nil {
		return nil, err
	}
	if err := parseSecurity(&raw, c); err != nil {
		return nil, err
	}
	return c, nil
}

func positiveDuration(field, v string, def time.Duration) (time.Duration, error) {
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("config: %s must be a positive duration", field)
	}
	return d, nil
}

// neverDuration reports whether v asks for "no expiry": 0, 0s or never.
func neverDuration(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "0s", "never":
		return true
	}
	return false
}

func parseSecurity(raw *rawConfig, c *Config) error {
	r := raw.Security
	sec := Security{Enabled: r.Enabled, MaxAutoBlocks: DefaultMaxAutoBlocks, Rules: map[string]SecurityRule{}}
	var err error
	if sec.Interval, err = positiveDuration("security.interval", r.Interval, DefaultSecurityInterval); err != nil {
		return err
	}
	if neverDuration(r.DefaultTTL) {
		f := false
		sec.AutoUnblock = &f
	} else if sec.DefaultTTL, err = positiveDuration("security.default_ttl", r.DefaultTTL, DefaultSecurityTTL); err != nil {
		return err
	}
	if r.AutoUnblock != nil {
		v := *r.AutoUnblock
		sec.AutoUnblock = &v
	}
	if v := strings.ToLower(strings.TrimSpace(r.AutoBlockMin)); v != "" {
		if !ValidAutoBlockSeverity(v) {
			return errors.New("config: security.auto_block_min_severity must be off, low, medium, high or critical")
		}
		sec.AutoBlockMinSeverity = v
	}
	if sec.DefaultTTL > MaxSecurityTTL {
		return errors.New("config: security.default_ttl must be at most 720h")
	}
	if sec.BreakerWindow, err = positiveDuration("security.breaker_window", r.BreakerWindow, DefaultSecurityBreakerWindow); err != nil {
		return err
	}
	if r.MaxAutoBlocks != nil {
		if *r.MaxAutoBlocks < 1 {
			return errors.New("config: security.max_auto_blocks_per_10m must be at least 1")
		}
		sec.MaxAutoBlocks = *r.MaxAutoBlocks
	}
	for _, e := range []struct {
		field string
		in    []string
		out   *[]netip.Prefix
	}{{"security.protected_cidrs", r.ProtectedCIDR, &sec.ProtectedCIDRs}, {"security.allowlist", r.Allowlist, &sec.Allowlist}} {
		for _, v := range e.in {
			p, err := parsePrefix(strings.TrimSpace(v))
			if err != nil {
				return fmt.Errorf("config: %s: %q is not an address or CIDR", e.field, v)
			}
			*e.out = append(*e.out, p)
		}
	}
	for id, rr := range r.Rules {
		field := "security.rules." + id
		o := SecurityRule{Enabled: rr.Enabled, Mode: rr.Mode, Threshold: rr.Threshold, MinDomains: rr.MinDomains, Action: rr.Action}
		switch rr.Mode {
		case "", "observe", "approve", "enforce":
		default:
			return fmt.Errorf("config: %s.mode must be observe, approve or enforce", field)
		}
		switch rr.Action {
		case "", "block", "challenge":
		default:
			return fmt.Errorf("config: %s.action must be block or challenge", field)
		}
		if rr.Threshold < 0 || rr.MinDomains < 0 {
			return fmt.Errorf("config: %s: threshold and min_domains must not be negative", field)
		}
		if o.Window, err = positiveDuration(field+".window", rr.Window, 0); err != nil {
			return err
		}
		if neverDuration(rr.TTL) {
			o.TTLNever = true
		} else if o.TTL, err = positiveDuration(field+".ttl", rr.TTL, 0); err != nil {
			return err
		}
		if o.TTL > MaxSecurityTTL {
			return fmt.Errorf("config: %s.ttl must be at most 720h", field)
		}
		sec.Rules[id] = o
	}
	seen := map[string]bool{}
	for i, ir := range r.Ignores {
		field := fmt.Sprintf("security.ignores[%d]", i)
		if !ignoreSlug.MatchString(ir.ID) || len(ir.ID) > 64 {
			return fmt.Errorf("config: %s.id must be a lowercase slug of letters, digits, - and _", field)
		}
		if seen[ir.ID] {
			return fmt.Errorf("config: %s.id %q is used twice", field, ir.ID)
		}
		seen[ir.ID] = true
		ig := SecurityIgnore{Slug: ir.ID, Name: ir.Name, Reason: ir.Reason, Enabled: ir.Enabled == nil || *ir.Enabled,
			RuleID: ir.RuleID, IncidentSource: ir.IncidentSource, TargetCIDRs: ir.TargetCIDRs, HostPrefixes: ir.HostPrefixes,
			DestCIDRs: ir.DestCIDRs, DestPorts: ir.DestPorts, Domains: ir.Domains, PathPrefixes: ir.PathPrefixes}
		if v := strings.TrimSpace(ir.ExpiresAt); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return fmt.Errorf("config: %s.expires_at must be an RFC3339 time", field)
			}
			t = t.UTC()
			ig.ExpiresAt = &t
		}
		sec.Ignores = append(sec.Ignores, ig)
	}
	c.Security = sec
	return nil
}

var ignoreSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// resolve returns the secret for field from exactly one of an inline value,
// a file or an environment variable. Errors name the field and the
// reference, never the value.
func (l Loader) resolve(field, inline, file, env string) (Secret, error) {
	set := 0
	for _, v := range []string{inline, file, env} {
		if v != "" {
			set++
		}
	}
	if set > 1 {
		return Secret{}, fmt.Errorf("config: %s: set only one of the value, _file or _env", field)
	}
	switch {
	case file != "":
		b, err := l.ReadFile(file)
		if err != nil {
			return Secret{}, fmt.Errorf("config: %s: cannot read file %s", field, file)
		}
		return NewSecret(strings.TrimRight(string(b), "\r\n")), nil
	case env != "":
		v, ok := l.Env(env)
		if !ok || v == "" {
			return Secret{}, fmt.Errorf("config: %s: environment variable %s is not set", field, env)
		}
		return NewSecret(v), nil
	}
	return NewSecret(inline), nil
}

var secretWords = []string{"token", "secret", "password", "passwd", "key", "credential", "auth"}

// IsSecretKey reports whether a connector setting name looks sensitive.
func IsSecretKey(k string) bool {
	k = strings.ToLower(k)
	for _, w := range secretWords {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}

func (l Loader) connector(name string, raw map[string]any) (Connector, error) {
	c := Connector{Settings: map[string]string{}, Secrets: map[string]Secret{}}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := raw[k]
		if k == "enabled" {
			b, ok := v.(bool)
			if !ok {
				return c, fmt.Errorf("config: connectors.%s.enabled must be a boolean", name)
			}
			c.Enabled = b
			continue
		}
		var s string
		switch t := v.(type) {
		case string:
			s = t
		case int, int64, float64, bool:
			s = fmt.Sprint(t)
		case nil:
		default:
			return c, fmt.Errorf("config: connectors.%s.%s must be a scalar", name, k)
		}
		field := "connectors." + name + "." + k
		switch {
		case strings.HasSuffix(k, "_file"):
			base := strings.TrimSuffix(k, "_file")
			sec, err := l.resolve(field, "", s, "")
			if err != nil {
				return c, err
			}
			if err := c.putSecret(name, base, sec); err != nil {
				return c, err
			}
		case strings.HasSuffix(k, "_env"):
			base := strings.TrimSuffix(k, "_env")
			sec, err := l.resolve(field, "", "", s)
			if err != nil {
				return c, err
			}
			if err := c.putSecret(name, base, sec); err != nil {
				return c, err
			}
		case IsSecretKey(k):
			if err := c.putSecret(name, k, NewSecret(s)); err != nil {
				return c, err
			}
		default:
			c.Settings[k] = s
		}
	}
	return c, nil
}

func (c *Connector) putSecret(conn, key string, s Secret) error {
	if _, dup := c.Secrets[key]; dup {
		return fmt.Errorf("config: connectors.%s.%s: set only one of the value, _file or _env", conn, key)
	}
	c.Secrets[key] = s
	return nil
}

// Redacted returns a copy safe to serialize or log: every secret is replaced
// by Redaction (or left empty when unset).
func (c *Config) Redacted() *Config {
	out := *c
	out.Auth.OperatorToken = redactSecret(c.Auth.OperatorToken)
	out.Auth.TrustedProxy.Sources = append([]netip.Prefix(nil), c.Auth.TrustedProxy.Sources...)
	out.Auth.BootstrapTokens = nil
	for _, bt := range c.Auth.BootstrapTokens {
		bt.Token = redactSecret(bt.Token)
		out.Auth.BootstrapTokens = append(out.Auth.BootstrapTokens, bt)
	}
	out.Connectors = make(map[string]Connector, len(c.Connectors))
	for name, conn := range c.Connectors {
		rc := Connector{Enabled: conn.Enabled, Settings: map[string]string{}, Secrets: map[string]Secret{}}
		for k, v := range conn.Settings {
			rc.Settings[k] = v
		}
		for k, v := range conn.Secrets {
			rc.Secrets[k] = redactSecret(v)
		}
		out.Connectors[name] = rc
	}
	return &out
}

func redactSecret(s Secret) Secret {
	if s.IsSet() {
		return NewSecret(Redaction)
	}
	return Secret{}
}

// SecretValues returns every secret value, for scrubbing output in tests and
// log handlers. Empty values are skipped.
func (c *Config) SecretValues() []string {
	var out []string
	if c.Auth.OperatorToken.IsSet() {
		out = append(out, c.Auth.OperatorToken.Reveal())
	}
	for _, bt := range c.Auth.BootstrapTokens {
		if bt.Token.IsSet() {
			out = append(out, bt.Token.Reveal())
		}
	}
	for _, conn := range c.Connectors {
		for _, s := range conn.Secrets {
			if s.IsSet() {
				out = append(out, s.Reveal())
			}
		}
	}
	return out
}
