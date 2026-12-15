package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseConfigDefaults(t *testing.T) {
	c, err := ParseConfig(strings.NewReader("server_url: https://wayline.example.com\nhostname: h1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.TokenEnv != DefaultTokenEnv || c.HeartbeatInterval != 30*time.Second || c.Conntrack.Window != 10*time.Second ||
		!on(c.Metrics.Enabled) || !on(c.Tailscale.Enabled) || c.ProcRoot != "/proc" {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestParseConfigRejects(t *testing.T) {
	for name, y := range map[string]string{
		"no url":         "hostname: h\n",
		"plain http":     "server_url: http://wayline.example.com\n",
		"userinfo":       "server_url: https://u:p@wayline.example.com\n",
		"unknown key":    "server_url: https://w.example.com\nconntrak: {}\n",
		"bad cidr":       "server_url: https://w.example.com\nconntrack: {lan_cidrs: [nope]}\n",
		"bad log format": "server_url: https://w.example.com\nlogs: {files: [{path: /x, format: apache}]}\n",
	} {
		if _, err := ParseConfig(strings.NewReader(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseConfig(strings.NewReader("server_url: http://127.0.0.1:8080\nhostname: h\n")); err != nil {
		t.Fatalf("loopback http refused: %v", err)
	}
}

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"-version"}, &out, slog.New(slog.DiscardHandler)); err != nil || strings.TrimSpace(out.String()) != version {
		t.Fatalf("%q %v", out.String(), err)
	}
}

// The agent enrolls by heartbeat and pushes /proc metrics with Netdata off
// and no tailscaled present.
func TestAgentHeartbeatAndMetrics(t *testing.T) {
	const tok = "wl_agt_testtoken"
	var mu sync.Mutex
	got := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		mu.Lock()
		got[r.URL.Path] = buf.Bytes()
		mu.Unlock()
		_, _ = w.Write([]byte(`{"agent":{"id":"x"}}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	proc := filepath.Join(dir, "proc")
	_ = os.MkdirAll(filepath.Join(proc, "net"), 0o755)
	_ = os.WriteFile(filepath.Join(proc, "meminfo"), []byte("MemTotal: 2000 kB\nMemAvailable: 500 kB\n"), 0o644)
	_ = os.WriteFile(filepath.Join(proc, "loadavg"), []byte("0.5 0 0 1/1 1\n"), 0o644)
	tokFile := filepath.Join(dir, "token")
	_ = os.WriteFile(tokFile, []byte(tok+"\n"), 0o600)

	y := "server_url: " + srv.URL + "\nhostname: h1\ntoken_file: " + tokFile + "\nproc_root: " + proc +
		"\nmetrics: {netdata: {enabled: false}}\ntailscale: {socket: " + filepath.Join(dir, "none.sock") + "}\n"
	cfg, err := ParseConfig(strings.NewReader(y))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	a, err := NewAgent(cfg, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := a.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.CollectMetrics(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.ProbeTailscale(ctx); err != nil {
		t.Fatalf("absent tailscaled must not fail: %v", err)
	}

	var hb struct {
		Hostname        string `json:"hostname"`
		NetdataDetected bool   `json:"netdata_detected"`
	}
	var m struct {
		Snapshots []struct {
			Host   string `json:"host"`
			Source string `json:"source"`
			MemU   int64  `json:"mem_used_bytes"`
		} `json:"snapshots"`
	}
	mu.Lock()
	defer mu.Unlock()
	if err := json.Unmarshal(got["/api/v1/agents/heartbeat"], &hb); err != nil || hb.Hostname != "h1" || hb.NetdataDetected {
		t.Fatalf("heartbeat %s %v", got["/api/v1/agents/heartbeat"], err)
	}
	if err := json.Unmarshal(got["/api/v1/ingest/metrics"], &m); err != nil || len(m.Snapshots) != 1 ||
		m.Snapshots[0].Source != "agent_proc" || m.Snapshots[0].MemU != 1500*1024 {
		t.Fatalf("metrics %s %v", got["/api/v1/ingest/metrics"], err)
	}
	if strings.Contains(logs.String(), "testtoken") {
		t.Fatal("token logged")
	}
}

func TestAgentRefusesMissingToken(t *testing.T) {
	t.Setenv(DefaultTokenEnv, "")
	cfg, err := ParseConfig(strings.NewReader("server_url: https://w.example.com\nhostname: h\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAgent(cfg, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("agent started without a token")
	}
}
