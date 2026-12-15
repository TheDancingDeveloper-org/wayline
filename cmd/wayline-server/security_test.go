package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// serveWith runs the server on a free port and returns a GET helper.
func serveWith(t *testing.T, yaml string) (get func(path string) (int, string), stop func()) {
	t.Helper()
	addr := freeAddr(t)
	cfg, err := config.Loader{}.Parse([]byte(fmt.Sprintf("server:\n  listen: %s\nstorage:\n  path: %s\nauth:\n  operator_token: op-SECRET-tok\n%s",
		addr, filepath.Join(t.TempDir(), "w.db"), yaml)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	get = func(path string) (int, string) {
		var lastErr error
		for i := 0; i < 100; i++ {
			req, _ := http.NewRequest("GET", "http://"+addr+path, nil)
			req.Header.Set("Authorization", "Bearer op-SECRET-tok")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				lastErr = err
				time.Sleep(50 * time.Millisecond)
				continue
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return resp.StatusCode, string(b)
		}
		t.Fatalf("server never answered: %v", lastErr)
		return 0, ""
	}
	var once bool
	stop = func() {
		if once {
			return
		}
		once = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serve returned %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("serve did not stop")
		}
	}
	t.Cleanup(stop)
	return get, stop
}

func TestServeSecurityDisabledStillServesReadOnlyAPI(t *testing.T) {
	get, stop := serveWith(t, "")
	code, body := get("/api/v1/security/overview")
	if code != 200 || !strings.Contains(body, `"active_decisions":0`) {
		t.Fatalf("overview = %d %s", code, body)
	}
	if code, body = get("/api/v1/security/rules"); code != 200 || !strings.Contains(body, `"detector_enabled":false`) || !strings.Contains(body, `"rules":[]`) {
		t.Fatalf("rules = %d %s", code, body)
	}
	stop()
}

func TestServeSecurityEnabledSeedsObserveRules(t *testing.T) {
	get, stop := serveWith(t, "security:\n  enabled: true\n  interval: 1h\n  allowlist: [203.0.113.5]\n")
	// Seeding happens on the loop's first pass, shortly after start.
	var body string
	for i := 0; i < 100; i++ {
		_, body = get("/api/v1/security/rules")
		if strings.Contains(body, "multi-domain-scanner") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(body, "multi-domain-scanner") || strings.Contains(body, `"mode":"approve"`) || strings.Contains(body, `"mode":"enforce"`) {
		t.Fatalf("rules = %s", body)
	}
	if _, al := get("/api/v1/security/allowlist"); !strings.Contains(al, "203.0.113.5") || !strings.Contains(al, `"source":"config"`) {
		t.Fatalf("allowlist = %s", al)
	}
	stop()
}
