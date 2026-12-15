package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/store/sqlite"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

var now = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

const (
	operatorToken = "operator-SECRET-aaaa"
	connSecret    = "connector-SECRET-bbbb"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type fixture struct {
	h      http.Handler
	store  *sqlite.Store
	logs   *syncBuf
	agent  string
	plugin string
}

func newFixture(t *testing.T, yaml string) *fixture {
	t.Helper()
	if yaml == "" {
		yaml = "auth:\n  operator_token: " + operatorToken + "\n" +
			"connectors:\n  cloudflare:\n    enabled: true\n    api_token_env: WL_CF\n"
	}
	cfg, err := config.Loader{Env: func(k string) (string, bool) { return connSecret, k == "WL_CF" }}.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "w.db"), sqlite.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logs := &syncBuf{}
	s := New(Options{Config: cfg, Store: st, Logger: slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now: func() time.Time { return now }, UI: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ui") })})
	agent, _, err := st.CreateToken(context.Background(), plugin.TokenAgent, "host-1")
	if err != nil {
		t.Fatal(err)
	}
	plug, _, err := st.CreateToken(context.Background(), plugin.TokenPlugin, "cf-sync")
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{h: s.Handler(), store: st, logs: logs, agent: agent, plugin: plug}
}

func (f *fixture) do(method, path, token, body string, hdr ...string) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

var readRoutes = []string{"/api/v1/overview", "/api/v1/entities", "/api/v1/domains", "/api/v1/flows",
	"/api/v1/hosts", "/api/v1/http", "/api/v1/traces", "/api/v1/map", "/api/v1/plugins", "/api/v1/anomalies", "/api/v1/config", "/api/v1/unknown"}

// pluginReadable lists read routes a plugin token may call.
var pluginReadable = map[string]bool{"/api/v1/entities": true, "/api/v1/flows": true, "/api/v1/http": true}

var ingestRoutes = map[string]string{
	"/api/v1/ingest/entities": `{"entities":[{"id":"e1","kind":"host","name":"one"}]}`,
	"/api/v1/ingest/routes":   `{"edges":[{"id":"r1","from_entity_id":"e1","to_entity_id":"e2"}]}`,
	"/api/v1/ingest/flows":    `{"flows":[{"time":"2026-03-10T11:00:00Z","observer":"o","src_ip":"198.51.100.1","dst_ip":"192.0.2.1","protocol":"tcp","bytes":10,"packets":1}]}`,
	"/api/v1/ingest/http":     `{"events":[{"time":"2026-03-10T11:00:00Z","observer":"edge","host":"example.test","method":"GET","path":"/","status":200,"bytes":5}]}`,
	"/api/v1/ingest/metrics":  `{"snapshots":[{"time":"2026-03-10T11:00:00Z","host":"h1","cpu_percent":5}]}`,
}

func TestProbes(t *testing.T) {
	f := newFixture(t, "")
	if r := f.do("GET", "/livez", "", ""); r.Code != 200 {
		t.Fatalf("livez %d", r.Code)
	}
	if r := f.do("GET", "/readyz", "", ""); r.Code != 200 {
		t.Fatalf("readyz %d", r.Code)
	}
	_ = f.store.Close()
	if r := f.do("GET", "/readyz", "", ""); r.Code != 503 {
		t.Fatalf("readyz after close %d", r.Code)
	}
	if r := f.do("GET", "/some/page", "", ""); r.Body.String() != "ui" {
		t.Fatalf("ui fallback %q", r.Body.String())
	}
}

// T4: auth rejection.
func TestT4AuthRejection(t *testing.T) {
	f := newFixture(t, "")
	for _, p := range readRoutes {
		for _, tok := range []string{"", "nope", operatorToken + "x", "wl_agt_forged", "wl_plug_forged"} {
			if r := f.do("GET", p, tok, ""); r.Code != 401 {
				t.Errorf("GET %s with %q: %d; want 401", p, tok, r.Code)
			}
		}
		for _, tok := range []string{f.agent, f.plugin} {
			if tok == f.plugin && pluginReadable[p] {
				continue
			}
			if r := f.do("GET", p, tok, ""); r.Code != 403 {
				t.Errorf("GET %s with scoped token: %d; want 403", p, r.Code)
			}
		}
	}
	for p, body := range ingestRoutes {
		for _, tok := range []string{"", "nope", "wl_agt_forged", "wl_plug_forged"} {
			if r := f.do("POST", p, tok, body); r.Code != 401 {
				t.Errorf("POST %s with %q: %d; want 401", p, tok, r.Code)
			}
		}
		if r := f.do("POST", p, operatorToken, body); r.Code != 403 {
			t.Errorf("POST %s with operator token: %d; want 403", p, r.Code)
		}
		for _, tok := range []string{f.agent, f.plugin} {
			if r := f.do("POST", p, tok, body); r.Code != 202 {
				t.Errorf("POST %s with scoped token: %d %s", p, r.Code, r.Body.String())
			}
		}
	}
	// Heartbeat is agent-only.
	if r := f.do("POST", "/api/v1/agents/heartbeat", f.plugin, `{}`); r.Code != 403 {
		t.Errorf("heartbeat with plugin token: %d", r.Code)
	}
	if r := f.do("POST", "/api/v1/agents/heartbeat", "", `{}`); r.Code != 401 {
		t.Errorf("heartbeat without token: %d", r.Code)
	}
	r := f.do("POST", "/api/v1/agents/heartbeat", f.agent, `{"hostname":"h1","version":"0.1.0","netdata_detected":true,"netdata_url":"http://127.0.0.1:19999"}`)
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"id":"host-1"`) || !strings.Contains(r.Body.String(), `"netdata_detected":true`) {
		t.Errorf("heartbeat: %d %s", r.Code, r.Body.String())
	}
	// A revoked token stops working.
	info, _ := f.store.VerifyToken(context.Background(), f.agent)
	_ = f.store.RevokeToken(context.Background(), info.ID)
	if r := f.do("POST", "/api/v1/ingest/flows", f.agent, ingestRoutes["/api/v1/ingest/flows"]); r.Code != 401 {
		t.Errorf("revoked token: %d", r.Code)
	}
	// Valid operator reads work, and see what was ingested.
	r = f.do("GET", "/api/v1/plugins", operatorToken, "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"cf-sync"`) || !strings.Contains(r.Body.String(), `"host-1"`) {
		t.Errorf("plugins: %d %s", r.Code, r.Body.String())
	}
	r = f.do("GET", "/api/v1/overview?since=2h", operatorToken, "")
	var o plugin.OverviewSummary
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &o) != nil || o.FlowCount != 2 || o.HTTPRequests != 2 {
		t.Errorf("overview: %d %s", r.Code, r.Body.String())
	}
	// The richer overview fields are always present, as empty collections at worst.
	for _, key := range []string{`"direction_totals":{`, `"http_status":{`, `"series":[`, `"top_talkers":[`, `"entity_counts":{`,
		`"ingress_bytes"`, `"avg_duration_ms"`, `"by_source"`, `"by_kind"`, `"flow_bytes"`} {
		if !strings.Contains(r.Body.String(), key) {
			t.Errorf("overview lacks %s: %s", key, r.Body.String())
		}
	}
	if len(o.Series) == 0 || o.HTTPStatus.S2xx+o.HTTPStatus.S3xx+o.HTTPStatus.S4xx+o.HTTPStatus.S5xx != 2 {
		t.Errorf("overview detail: %+v", o)
	}
	r = f.do("GET", "/api/v1/http?since=2h&host=EXAMPLE.test&limit=5", operatorToken, "")
	if r.Code != 200 || strings.Count(r.Body.String(), `"host":"example.test"`) != 2 {
		t.Errorf("http events: %d %s", r.Code, r.Body.String())
	}
	if r := f.do("GET", "/api/v1/http?host=other.test", operatorToken, ""); r.Code != 200 || !strings.Contains(r.Body.String(), `"events":[]`) {
		t.Errorf("http events other host: %d %s", r.Code, r.Body.String())
	}
	if r := f.do("GET", "/api/v1/flows?since=bogus", operatorToken, ""); r.Code != 400 {
		t.Errorf("bad since: %d", r.Code)
	}
	if r := f.do("POST", "/api/v1/ingest/flows", f.plugin, `{"flows":[{"bogus":1}]}`); r.Code != 400 {
		t.Errorf("unknown field: %d", r.Code)
	}
	if r := f.do("POST", "/api/v1/ingest/flows", f.plugin, `{"flows":[{"time":"2026-03-10T11:00:00Z","observer":"o","src_ip":"x","dst_ip":"192.0.2.1"}]}`); r.Code != 400 {
		t.Errorf("invalid flow: %d", r.Code)
	}
}

func TestTrustedProxy(t *testing.T) {
	f := newFixture(t, "auth:\n  trusted_proxy:\n    enabled: true\n    header: X-Auth-User\n    sources: [192.0.2.1/32]\n")
	ok := httptest.NewRequest("GET", "/api/v1/overview", nil)
	ok.RemoteAddr = "192.0.2.1:5555"
	ok.Header.Set("X-Auth-User", "alice")
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, ok)
	if rec.Code != 200 {
		t.Fatalf("trusted proxy: %d", rec.Code)
	}
	// httptest's default RemoteAddr (192.0.2.1:1234) is trusted; any other is not.
	spoof := httptest.NewRequest("GET", "/api/v1/overview", nil)
	spoof.RemoteAddr = "198.51.100.9:5555"
	spoof.Header.Set("X-Auth-User", "alice")
	rec = httptest.NewRecorder()
	f.h.ServeHTTP(rec, spoof)
	if rec.Code != 401 {
		t.Fatalf("untrusted source with header: %d", rec.Code)
	}
	noHeader := httptest.NewRequest("GET", "/api/v1/overview", nil)
	noHeader.RemoteAddr = "192.0.2.1:5555"
	rec = httptest.NewRecorder()
	f.h.ServeHTTP(rec, noHeader)
	if rec.Code != 401 {
		t.Fatalf("trusted source without header: %d", rec.Code)
	}
	// With no operator token configured, no bearer value is accepted.
	if r := f.do("GET", "/api/v1/overview", "anything", "", "X-Auth-User", "alice"); r.Code != 401 {
		t.Fatalf("bearer with no operator token: %d", r.Code)
	}
}

// T4: secret redaction in API responses, error bodies and logs.
func TestT4SecretRedaction(t *testing.T) {
	f := newFixture(t, "")
	var bodies []string
	r := f.do("GET", "/api/v1/config", operatorToken, "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), config.Redaction) {
		t.Fatalf("config: %d %s", r.Code, r.Body.String())
	}
	bodies = append(bodies, r.Body.String())
	for _, p := range readRoutes {
		bodies = append(bodies, f.do("GET", p+"?token="+operatorToken, operatorToken, "").Body.String())
		bodies = append(bodies, f.do("GET", p+"?token="+connSecret, "", "").Body.String())
		bodies = append(bodies, f.do("GET", p, f.agent, "").Body.String())
	}
	for p := range ingestRoutes {
		bodies = append(bodies, f.do("POST", p, f.agent, `{"flows":"`+connSecret+`"}`).Body.String())
		bodies = append(bodies, f.do("POST", p, operatorToken, "{}").Body.String())
	}
	bodies = append(bodies, f.do("GET", "/api/v1/flows?since="+connSecret, operatorToken, "").Body.String())
	all := strings.Join(bodies, "\n") + "\n" + f.logs.String()
	for _, secret := range []string{operatorToken, connSecret, f.agent, f.plugin} {
		if strings.Contains(all, secret) {
			t.Fatalf("secret %q leaked in responses or logs:\n%s", secret[:10], all)
		}
	}
	if !strings.Contains(f.logs.String(), `"path":"/api/v1/config"`) {
		t.Fatal("expected request logs")
	}
}

func TestFlowsDirectionFilter(t *testing.T) {
	f := newFixture(t, "")
	body := `{"flows":[
		{"time":"2026-03-10T11:00:00Z","observer":"fw","src_ip":"10.0.0.1","dst_ip":"198.51.100.1","protocol":"tcp","bytes":10,"packets":1},
		{"time":"2026-03-10T11:00:01Z","observer":"fw","src_ip":"198.51.100.1","dst_ip":"10.0.0.1","protocol":"tcp","bytes":10,"packets":1},
		{"time":"2026-03-10T11:00:02Z","observer":"fw","src_ip":"10.0.0.1","dst_ip":"10.0.0.2","protocol":"tcp","bytes":10,"packets":1}]}`
	if r := f.do("POST", "/api/v1/ingest/flows", f.agent, body); r.Code/100 != 2 {
		t.Fatalf("ingest %d %s", r.Code, r.Body)
	}
	get := func(q string) []map[string]any {
		r := f.do("GET", "/api/v1/flows?since=3h&"+q, operatorToken, "")
		if r.Code != 200 {
			t.Fatalf("%s: %d %s", q, r.Code, r.Body)
		}
		var out struct {
			Flows []map[string]any `json:"flows"`
		}
		if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Flows
	}
	if n := len(get("")); n != 3 {
		t.Fatalf("unfiltered = %d", n)
	}
	eg := get("direction=egress")
	if len(eg) != 1 || eg[0]["dst_ip"] != "198.51.100.1" {
		t.Fatalf("egress = %v", eg)
	}
	if n := len(get("direction=ingress")); n != 1 {
		t.Fatalf("ingress = %d", n)
	}
	if n := len(get("direction=east_west")); n != 1 {
		t.Fatalf("east_west = %d", n)
	}
	if r := f.do("GET", "/api/v1/flows?direction=sideways", operatorToken, ""); r.Code != 400 {
		t.Fatalf("bad direction = %d", r.Code)
	}
}

// A plugin token may read HTTP events; an agent token may not.
func TestPluginTokenReadsHTTPEvents(t *testing.T) {
	f := newFixture(t, "")
	if r := f.do("GET", "/api/v1/http", f.plugin, ""); r.Code != 200 {
		t.Fatalf("plugin token: %d", r.Code)
	}
	if r := f.do("GET", "/api/v1/http", f.agent, ""); r.Code != 403 {
		t.Fatalf("agent token: %d", r.Code)
	}
	if r := f.do("GET", "/api/v1/http", "", ""); r.Code != 401 {
		t.Fatalf("no token: %d", r.Code)
	}
}
