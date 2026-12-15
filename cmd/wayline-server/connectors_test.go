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
