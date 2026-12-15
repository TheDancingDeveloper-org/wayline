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
	return c, nil
}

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
