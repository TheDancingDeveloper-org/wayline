package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/store/sqlite"
)

func TestConnectorRegistry(t *testing.T) {
	caddyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"apps":{"http":{"servers":{"s":{"routes":[{"match":[{"host":["a.example.test"]}],
			"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.1:80"}]}]}]}}}}}`)
	}))
	defer caddyAPI.Close()
	yaml := "connectors:\n" +
		"  caddy:\n    enabled: true\n    admin_url: " + caddyAPI.URL + "\n" +
		"  flows:\n    enabled: true\n    type: netflow\n    listen: 127.0.0.1:0\n" +
		"  traefik:\n    enabled: false\n" +
		"  nginx:\n    enabled: true\n"
	cfg, err := config.Loader{}.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	b, err := buildConnectors(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.topology) != 1 || b.topology[0].p.ID() != "caddy" || len(b.flows) != 1 || b.flows[0].ID() != "flows" {
		t.Fatalf("built %+v", b)
	}
	if !strings.Contains(logs.String(), "not built in") {
		t.Error("unknown kind not reported")
	}

	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	stop := runConnectors(ctx, b, st, log)
	deadline := time.Now().Add(10 * time.Second)
	for {
		es, err := st.ListRouteEdges(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(es) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("caddy routes never synced")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop() // returns only once every connector has stopped
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestConnectorConfigErrorsNeverLeakSecrets(t *testing.T) {
	cfg, err := config.Loader{}.Parse([]byte("connectors:\n  opnsense:\n    enabled: true\n    api_key: SECRET-k\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = buildConnectors(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("err %v", err)
	}
}

func TestWebhookConnectorWiring(t *testing.T) {
	cfg, err := config.Loader{}.Parse([]byte("connectors:\n  cmdb:\n    enabled: true\n    type: webhook\n    url: https://plugin.example.test\n    bearer_token: hook-SECRET\n"))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	b, err := buildConnectors(cfg, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.webhooks) != 1 || b.webhooks[0].ID() != "cmdb" || b.anomalies == 0 {
		t.Fatalf("built = %+v", b)
	}
	bad, err := config.Loader{}.Parse([]byte("connectors:\n  cmdb:\n    enabled: true\n    type: webhook\n    url: http://plugin.example.test\n    bearer_token: hook-SECRET\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := buildConnectors(bad, slog.New(slog.NewTextHandler(&logs, nil))); err == nil || strings.Contains(err.Error(), "hook-SECRET") {
		t.Fatalf("plain-http webhook err = %v", err)
	}
	if strings.Contains(logs.String(), "hook-SECRET") {
		t.Fatal("secret logged")
	}
}

func TestEnforcerConnectorWiring(t *testing.T) {
	cfg, err := config.Loader{}.Parse([]byte("connectors:\n  fw:\n    enabled: true\n    type: enforcer\n    url: https://enforcer.example.test\n    bearer_token: enf-SECRET\n    mode: enforce\n" +
		"  off:\n    enabled: false\n    type: enforcer\n    url: https://other.example.test\n    bearer_token: x\n"))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	b, err := buildConnectors(cfg, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.enforcers) != 1 || b.enforcers[0].Name() != "fw" || b.enforcers[0].Mode() != "enforce" {
		t.Fatalf("enforcers = %+v", b.enforcers)
	}
	for name, y := range map[string]string{
		"plain http": "url: http://enforcer.example.test\n    bearer_token: enf-SECRET\n",
		"no token":   "url: https://enforcer.example.test\n",
		"bad mode":   "url: https://enforcer.example.test\n    bearer_token: enf-SECRET\n    mode: yolo\n",
	} {
		bad, err := config.Loader{}.Parse([]byte("connectors:\n  fw:\n    enabled: true\n    type: enforcer\n    " + y))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := buildConnectors(bad, slog.New(slog.NewTextHandler(&logs, nil))); err == nil || strings.Contains(err.Error(), "enf-SECRET") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if strings.Contains(logs.String(), "enf-SECRET") {
		t.Fatal("secret logged")
	}
}
