package pluginsdk_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/api"
	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/store/sqlite"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

var now = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type env struct {
	srv         *httptest.Server
	store       *sqlite.Store
	logs        *syncBuf
	pluginToken string
	agentToken  string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	cfg, err := config.Loader{}.Parse([]byte("auth:\n  operator_token: operator-SECRET-aaaa\n"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "w.db"), sqlite.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logs := &syncBuf{}
	s := api.New(api.Options{Config: cfg, Store: st, Logger: slog.New(slog.NewJSONHandler(logs, nil)), Now: func() time.Time { return now }})
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	plug, _, err := st.CreateToken(context.Background(), plugin.TokenPlugin, "cmdb-push")
	if err != nil {
		t.Fatal(err)
	}
	agent, _, err := st.CreateToken(context.Background(), plugin.TokenAgent, "host-1")
	if err != nil {
		t.Fatal(err)
	}
	return &env{srv: srv, store: st, logs: logs, pluginToken: plug, agentToken: agent}
}

func TestClientRegistersAndPushes(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c, err := pluginsdk.NewClient(e.srv.URL, pluginsdk.NewToken(e.pluginToken))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := c.Register(ctx, pluginsdk.Manifest{Name: "cmdb", Kind: "ingestor", Version: "1.0.0", Capabilities: []string{"entities", "flows", "http", "metrics", "routes"}})
	if err != nil {
		t.Fatal(err)
	}
	// Identity comes from the token, not the manifest.
	if reg.Plugin.ID != "cmdb-push" || reg.Manifest.Version != "1.0.0" {
		t.Fatalf("registration = %+v", reg)
	}
	ts := now.Add(-time.Hour)
	steps := []struct {
		name string
		push func() (int, error)
		want int
	}{
		{"topology", func() (int, error) {
			return c.PushTopology(ctx, plugin.Topology{Entities: []plugin.Entity{
				{ID: "host:db-1", Kind: "host", Name: "db-1", Labels: map[string]string{"annotation.owner": "team-db", "link.runbook": "https://wiki.example.test/db-1"}},
				{ID: "host:db-2", Kind: "host", Name: "db-2"},
			}})
		}, 2},
		{"routes", func() (int, error) {
			return c.PushRoutes(ctx, []plugin.RouteEdge{{ID: "r1", FromEntityID: "host:db-1", ToEntityID: "host:db-2"}})
		}, 1},
		{"flows", func() (int, error) {
			return c.PushFlows(ctx, []plugin.FlowEvent{{Time: ts, Observer: "cmdb", SrcIP: "198.51.100.1", DstIP: "192.0.2.1", Protocol: "tcp", Bytes: 10, Packets: 1}})
		}, 1},
		{"http", func() (int, error) {
			return c.PushHTTP(ctx, []plugin.HttpEvent{{Time: ts, Observer: "edge", Host: "app.example.test", Method: "GET", Path: "/", Status: 200}})
		}, 1},
		{"metrics", func() (int, error) {
			return c.PushMetrics(ctx, []plugin.HostMetricSnapshot{{Time: ts, Host: "db-1", CPUPercent: 5}})
		}, 1},
	}
	for _, s := range steps {
		n, err := s.push()
		if err != nil || n != s.want {
			t.Fatalf("%s: accepted %d, err %v", s.name, n, err)
		}
	}
	es, err := e.store.ListEntities(ctx)
	if err != nil || len(es) != 2 {
		t.Fatalf("entities = %+v, %v", es, err)
	}
	fs, err := e.store.QueryFlows(ctx, plugin.FlowQuery{TimeRange: plugin.TimeRange{From: now.Add(-2 * time.Hour), To: now}})
	if err != nil || len(fs) != 1 {
		t.Fatalf("flows = %+v, %v", fs, err)
	}
	hs, err := e.store.QueryHTTP(ctx, plugin.HTTPQuery{TimeRange: plugin.TimeRange{From: now.Add(-2 * time.Hour), To: now}})
	if err != nil || len(hs) != 1 {
		t.Fatalf("http = %+v, %v", hs, err)
	}
	ps, err := e.store.ListPlugins(ctx)
	if err != nil || len(ps) != 1 || ps[0].ID != "cmdb-push" {
		t.Fatalf("plugins = %+v, %v", ps, err)
	}
	if strings.Contains(e.logs.String(), e.pluginToken) {
		t.Fatal("plugin token logged by the server")
	}
}

func TestClientRejectsWrongScope(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	if _, err := pluginsdk.NewClient(e.srv.URL, pluginsdk.NewToken(e.agentToken)); err == nil {
		t.Fatal("NewClient accepted an agent token")
	}
	// Bypass the constructor's prefix check to prove the server refuses it too.
	c := &pluginsdk.Client{BaseURL: e.srv.URL, Token: pluginsdk.NewToken(e.agentToken)}
	_, err := c.Register(ctx, pluginsdk.Manifest{Name: "x"})
	var ae *pluginsdk.APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusForbidden {
		t.Fatalf("agent token register err = %v, want 403", err)
	}
	bad := &pluginsdk.Client{BaseURL: e.srv.URL, Token: pluginsdk.NewToken("wl_plug_not-a-real-token")}
	_, err = bad.PushFlows(ctx, nil)
	if !errors.As(err, &ae) || ae.Status != http.StatusUnauthorized {
		t.Fatalf("unknown token err = %v, want 401", err)
	}
	if strings.Contains(err.Error(), "not-a-real-token") {
		t.Fatal("token in error")
	}
	good, err := pluginsdk.NewClient(e.srv.URL, pluginsdk.NewToken(e.pluginToken))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := good.Register(ctx, pluginsdk.Manifest{Name: "x", Capabilities: []string{"write-firewall"}}); !errors.As(err, &ae) || ae.Status != http.StatusBadRequest {
		t.Fatalf("unknown capability err = %v, want 400", err)
	}
}

func TestTokenNeverFormats(t *testing.T) {
	tok := pluginsdk.NewToken("wl_plug_SECRET")
	c := &pluginsdk.Client{BaseURL: "https://wayline.example.test", Token: tok}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("x", "token", tok, "client", c)
	for _, s := range []string{fmt.Sprint(tok), fmt.Sprintf("%v %s %q %#v %+v", tok, tok, tok, tok, c), logs.String()} {
		if strings.Contains(s, "SECRET") {
			t.Fatalf("token printed: %s", s)
		}
	}
}

func TestEnricherHandlerAuth(t *testing.T) {
	h := &pluginsdk.EnricherHandler{
		Token:    pluginsdk.NewToken("hook-secret"),
		Enricher: pluginsdk.EnrichFunc(func(context.Context, []plugin.Entity) ([]pluginsdk.Enrichment, error) { return nil, nil }),
	}
	for _, c := range []struct {
		method, path, auth string
		want               int
	}{
		{"POST", "/enrich", "", 401},
		{"POST", "/enrich", "Bearer wrong", 401},
		{"POST", "/enrich", "Bearer hook-secret", 200},
		{"GET", "/enrich", "Bearer hook-secret", 405},
		{"GET", "/sync", "Bearer hook-secret", 404},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(`{"entities":[]}`))
		if c.auth != "" {
			req.Header.Set("Authorization", c.auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s %s %q = %d, want %d", c.method, c.path, c.auth, rec.Code, c.want)
		}
	}
}
