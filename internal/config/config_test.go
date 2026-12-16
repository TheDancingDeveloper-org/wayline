package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	opToken   = "op-SECRET-1111"
	fileToken = "cf-SECRET-2222"
	envToken  = "opn-SECRET-3333"
	inlineKey = "inline-SECRET-4444"
)

func loader() Loader {
	return Loader{
		Env: func(k string) (string, bool) {
			if k == "WL_OPN" {
				return envToken, true
			}
			return "", false
		},
		ReadFile: func(p string) ([]byte, error) {
			if p == "/run/secrets/cf" {
				return []byte(fileToken + "\n"), nil
			}
			return nil, errors.New("no such file")
		},
	}
}

const sample = `
server:
  listen: 127.0.0.1:9000
storage:
  path: /var/lib/wayline/wayline.db
  retention_days: 7
auth:
  operator_token: ` + opToken + `
  trusted_proxy:
    enabled: true
    header: X-Auth-User
    sources: [203.0.113.7, 2001:db8::/32]
connectors:
  cloudflare:
    enabled: true
    zone: example.test
    api_token_file: /run/secrets/cf
  opnsense:
    enabled: false
    url: https://router.example.test
    api_secret_env: WL_OPN
    api_key: ` + inlineKey + `
`

func TestParseResolvesSecrets(t *testing.T) {
	c, err := loader().Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Listen != "127.0.0.1:9000" || c.Storage.RetentionDays != 7 {
		t.Fatalf("parsed %+v", c)
	}
	if c.Auth.OperatorToken.Reveal() != opToken {
		t.Fatal("operator token not resolved")
	}
	cf := c.Connectors["cloudflare"]
	if !cf.Enabled || cf.Settings["zone"] != "example.test" || cf.Secrets["api_token"].Reveal() != fileToken {
		t.Fatalf("cloudflare = %+v", cf)
	}
	opn := c.Connectors["opnsense"]
	if opn.Secrets["api_secret"].Reveal() != envToken || opn.Secrets["api_key"].Reveal() != inlineKey || opn.Settings["url"] == "" {
		t.Fatalf("opnsense secrets not resolved")
	}
	if len(c.Auth.TrustedProxy.Sources) != 2 {
		t.Fatalf("sources = %v", c.Auth.TrustedProxy.Sources)
	}
}

func TestDefaults(t *testing.T) {
	c, err := loader().Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Listen != DefaultListen || c.Storage.Path != DefaultPath || c.Storage.RetentionDays != DefaultRetentionDays {
		t.Fatalf("defaults = %+v", c)
	}
}

func assertClean(t *testing.T, where, s string) {
	t.Helper()
	for _, v := range []string{opToken, fileToken, envToken, inlineKey} {
		if strings.Contains(s, v) {
			t.Fatalf("%s leaks a secret: %s", where, s)
		}
	}
}

// Part of T4: secrets never reach JSON, YAML, fmt or slog output.
func TestSecretsNeverPrinted(t *testing.T) {
	c, err := loader().Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{c, *c, c.Redacted()} {
		j, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		assertClean(t, "json", string(j))
		y, err := yaml.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		assertClean(t, "yaml", string(y))
		assertClean(t, "fmt %v", fmt.Sprintf("%v %+v %#v %s", v, v, v, v))
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	log.Info("cfg", "config", c, "token", c.Auth.OperatorToken, "conn", c.Connectors["opnsense"])
	slog.New(slog.NewTextHandler(&buf, nil)).Info("cfg", "config", c)
	assertClean(t, "slog", buf.String())

	r := c.Redacted()
	if r.Auth.OperatorToken.Reveal() != Redaction || r.Connectors["cloudflare"].Secrets["api_token"].Reveal() != Redaction {
		t.Fatal("Redacted() kept a secret value")
	}
	if c.Auth.OperatorToken.Reveal() != opToken {
		t.Fatal("Redacted() modified the original")
	}
	if len(c.SecretValues()) != 4 {
		t.Fatalf("SecretValues = %d", len(c.SecretValues()))
	}
}

func TestErrorsNeverQuoteSecrets(t *testing.T) {
	cases := map[string]string{
		"missing env":  "connectors:\n  x:\n    token_env: WL_MISSING\n",
		"missing file": "connectors:\n  x:\n    token_file: /nope\n",
		"two sources":  "auth:\n  operator_token: " + opToken + "\n  operator_token_env: WL_OPN\n",
		"dup secret":   "connectors:\n  x:\n    api_key: " + inlineKey + "\n    api_key_env: WL_OPN\n",
		"bad type":     "storage:\n  retention_days: " + opToken + "\n",
		"unknown key":  "auth:\n  operator_tokn: " + opToken + "\n",
		"proxy":        "auth:\n  trusted_proxy:\n    enabled: true\n    header: X\n",
		"bad source":   "auth:\n  trusted_proxy:\n    enabled: true\n    header: X\n    sources: [" + opToken + "]\n",
	}
	for name, in := range cases {
		_, err := loader().Parse([]byte(in))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if name == "bad source" {
			continue // a source is not a secret; it is quoted to help the operator
		}
		assertClean(t, name, err.Error())
	}
}

func TestBootstrapTokens(t *testing.T) {
	const fromFile, fromEnv, inline = "wl_plug_file-SECRET-5555", "wl_agt_env-SECRET-6666", "wl_agt_inline-SECRET-7777"
	l := Loader{
		Env: func(k string) (string, bool) {
			if k == "BT_ENV" {
				return fromEnv, true
			}
			return "", false
		},
		ReadFile: func(p string) ([]byte, error) {
			if p == "/run/bt" {
				return []byte(fromFile + "\n"), nil
			}
			return nil, errors.New("missing")
		},
	}
	c, err := l.Parse([]byte(`
auth:
  bootstrap_tokens:
    - {kind: plugin, name: a, token_file: /run/bt}
    - {kind: agent, name: b, token_env: BT_ENV}
    - {kind: agent, name: c, token: ` + inline + `}
`))
	if err != nil {
		t.Fatal(err)
	}
	got := c.Auth.BootstrapTokens
	if len(got) != 3 || got[0].Token.Reveal() != fromFile || got[1].Token.Reveal() != fromEnv || got[2].Token.Reveal() != inline {
		t.Fatalf("bootstrap tokens = %+v", got)
	}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("cfg", "config", c.Redacted(), "raw", c)
	j, _ := json.Marshal(c)
	y, _ := yaml.Marshal(c)
	for _, out := range []string{buf.String(), string(j), string(y), fmt.Sprintf("%v %+v", c, c)} {
		for _, secret := range []string{fromFile, fromEnv, inline} {
			if strings.Contains(out, secret) {
				t.Errorf("secret leaked: %s", out)
			}
		}
	}
	if r := c.Redacted(); r.Auth.BootstrapTokens[0].Token.Reveal() != Redaction || c.Auth.BootstrapTokens[0].Token.Reveal() != fromFile {
		t.Error("Redacted must mask a copy only")
	}
	if len(c.SecretValues()) != 3 {
		t.Errorf("SecretValues = %d", len(c.SecretValues()))
	}
	for name, doc := range map[string]string{
		"bad kind":    "auth:\n  bootstrap_tokens:\n    - {kind: root, name: a, token: x}\n",
		"no name":     "auth:\n  bootstrap_tokens:\n    - {kind: agent, token: x}\n",
		"no secret":   "auth:\n  bootstrap_tokens:\n    - {kind: agent, name: a}\n",
		"two sources": "auth:\n  bootstrap_tokens:\n    - {kind: agent, name: a, token: x, token_env: BT_ENV}\n",
	} {
		if _, err := l.Parse([]byte(doc)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestSecurityDefaultsAndParse(t *testing.T) {
	c, err := loader().Parse([]byte("security:\n  enabled: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	s := c.Security
	if s.Enabled || s.Interval != DefaultSecurityInterval || s.DefaultTTL != DefaultSecurityTTL ||
		s.MaxAutoBlocks != DefaultMaxAutoBlocks || s.BreakerWindow != DefaultSecurityBreakerWindow {
		t.Fatalf("defaults = %+v", s)
	}
	c, err = loader().Parse([]byte(`
security:
  enabled: true
  interval: 1m
  default_ttl: 2h
  max_auto_blocks_per_10m: 5
  breaker_window: 20m
  protected_cidrs: [198.51.100.0/24, 203.0.113.9]
  allowlist: [192.0.2.1]
  rules:
    http-4xx-spray:
      mode: approve
      threshold: 50
      window: 10m
      ttl: 30m
      enabled: false
`))
	if err != nil {
		t.Fatal(err)
	}
	s = c.Security
	r := s.Rules["http-4xx-spray"]
	if !s.Enabled || s.Interval.String() != "1m0s" || s.DefaultTTL.String() != "2h0m0s" || s.MaxAutoBlocks != 5 ||
		len(s.ProtectedCIDRs) != 2 || s.ProtectedCIDRs[1].String() != "203.0.113.9/32" || len(s.Allowlist) != 1 ||
		r.Mode != "approve" || r.Threshold != 50 || r.Window.String() != "10m0s" || r.TTL.String() != "30m0s" ||
		r.Enabled == nil || *r.Enabled {
		t.Fatalf("parsed = %+v", s)
	}
}

func TestSecurityRejectsBadValues(t *testing.T) {
	for name, y := range map[string]string{
		"interval":   "security:\n  interval: soon\n",
		"ttl":        "security:\n  default_ttl: -1h\n",
		"ttl max":    "security:\n  default_ttl: 9999h\n",
		"max blocks": "security:\n  max_auto_blocks_per_10m: 0\n",
		"cidr":       "security:\n  protected_cidrs: [nope]\n",
		"allowlist":  "security:\n  allowlist: [1.2.3.4/99]\n",
		"mode":       "security:\n  rules:\n    r:\n      mode: yolo\n",
		"action":     "security:\n  rules:\n    r:\n      action: nuke\n",
		"neg":        "security:\n  rules:\n    r:\n      threshold: -1\n",
		"rule ttl":   "security:\n  rules:\n    r:\n      ttl: 9999h\n",
		"unknown":    "security:\n  bogus: true\n",
	} {
		if _, err := loader().Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSecurityNoAutoUnblock(t *testing.T) {
	for name, y := range map[string]string{
		"default_ttl 0":     "security:\n  default_ttl: 0\n",
		"default_ttl 0s":    "security:\n  default_ttl: 0s\n",
		"default_ttl never": "security:\n  default_ttl: never\n",
		"auto_unblock":      "security:\n  auto_unblock: false\n  default_ttl: 4h\n",
	} {
		c, err := loader().Parse([]byte(y))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.Security.AutoUnblockEnabled() || c.Security.AutoUnblock == nil {
			t.Errorf("%s: auto unblock still on: %+v", name, c.Security)
		}
	}
	// A config written before auto_unblock existed keeps expiring decisions.
	for _, y := range []string{"security:\n  default_ttl: 4h\n", "security:\n  enabled: true\n", "security:\n  auto_unblock: true\n  default_ttl: 4h\n"} {
		c, err := loader().Parse([]byte(y))
		if err != nil || !c.Security.AutoUnblockEnabled() {
			t.Errorf("%q: %+v, %v", y, c.Security, err)
		}
	}
	c, _ := loader().Parse([]byte("security:\n  default_ttl: never\n"))
	if c.Security.DefaultTTL != 0 {
		t.Errorf("default ttl = %s", c.Security.DefaultTTL)
	}
	c, err := loader().Parse([]byte("security:\n  rules:\n    a:\n      ttl: never\n    b:\n      ttl: 0s\n    c:\n      ttl: \"0\"\n    d:\n      ttl: 1h\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b", "c"} {
		if r := c.Security.Rules[id]; !r.TTLNever || r.TTL != 0 {
			t.Errorf("rule %s = %+v", id, r)
		}
	}
	if r := c.Security.Rules["d"]; r.TTLNever || r.TTL.String() != "1h0m0s" {
		t.Errorf("rule d = %+v", r)
	}
}

func TestSecurityAutoBlockMinSeverity(t *testing.T) {
	c, err := Loader{}.Parse([]byte("security:\n  enabled: true\n"))
	if err != nil || c.Security.AutoBlockSeverity() != "medium" {
		t.Fatalf("default = %q, %v", c.Security.AutoBlockSeverity(), err)
	}
	c, err = Loader{}.Parse([]byte("security:\n  auto_block_min_severity: High\n"))
	if err != nil || c.Security.AutoBlockSeverity() != "high" {
		t.Fatalf("high = %q, %v", c.Security.AutoBlockSeverity(), err)
	}
	if _, err := (Loader{}).Parse([]byte("security:\n  auto_block_min_severity: severe\n")); err == nil {
		t.Fatal("invalid severity accepted")
	}
}

func TestNetworkEstate(t *testing.T) {
	c, err := Loader{}.Parse([]byte("network:\n  estate_ips: [\"203.0.113.7\"]\n  estate_cidrs: [\"198.51.100.0/24\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Network.EstateNets) != 2 || c.Network.EstateNets[0].String() != "203.0.113.7/32" {
		t.Fatalf("estate nets = %v", c.Network.EstateNets)
	}
	if _, err := (Loader{}).Parse([]byte("network:\n  estate_ips: [nope]\n")); err == nil {
		t.Fatal("bad estate ip accepted")
	}
}

func TestEnrichPTR(t *testing.T) {
	c, err := loader().Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Enrich.PTREnabled || c.Enrich.PTRTTL != time.Hour || c.Enrich.PTRNegTTL != 15*time.Minute {
		t.Fatalf("defaults = %+v", c.Enrich)
	}
	c, err = loader().Parse([]byte("enrich:\n  ptr_enabled: false\n  ptr_ttl: 6h\n  ptr_neg_ttl: 30m\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Enrich.PTREnabled || c.Enrich.PTRTTL != 6*time.Hour || c.Enrich.PTRNegTTL != 30*time.Minute {
		t.Fatalf("parsed = %+v", c.Enrich)
	}
	if _, err := loader().Parse([]byte("enrich:\n  ptr_ttl: nope\n")); err == nil {
		t.Fatal("bad ptr_ttl accepted")
	}
}

func TestSecurityIgnoresParse(t *testing.T) {
	c, err := Loader{}.Parse([]byte(`security:
  ignores:
    - id: k3s-local
      name: Local k3s traffic
      incident_source: falco-rules
      target_cidrs: ["10.42.0.0/16"]
      dest_ports: [6443]
      expires_at: "2031-01-02T03:04:05Z"
    - id: off
      name: Off
      enabled: false
      rule_id: "sigma:*"
`))
	if err != nil {
		t.Fatal(err)
	}
	ig := c.Security.Ignores
	if len(ig) != 2 || ig[0].Slug != "k3s-local" || !ig[0].Enabled || ig[0].ExpiresAt == nil || ig[0].DestPorts[0] != 6443 || ig[1].Enabled {
		t.Fatalf("ignores = %+v", ig)
	}
	for name, y := range map[string]string{
		"bad slug":   "security:\n  ignores:\n    - id: Bad Slug\n      name: x\n",
		"dup slug":   "security:\n  ignores:\n    - id: a\n      name: x\n    - id: a\n      name: y\n",
		"bad expiry": "security:\n  ignores:\n    - id: a\n      name: x\n      expires_at: soon\n",
	} {
		if _, err := (Loader{}).Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
