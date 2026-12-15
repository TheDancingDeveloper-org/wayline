package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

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
