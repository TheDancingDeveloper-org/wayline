package cloudflare

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const token = "cf-SECRET-token-123"

var now = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

// fakeAPI serves a fixture Cloudflare v4 API. The first request to the DNS
// records endpoint is answered 429 to exercise the backoff.
type fakeAPI struct {
	mu       sync.Mutex
	limited  int
	authBad  bool
	requests []string
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.URL.Path)
	if r.Header.Get("Authorization") != "Bearer "+token {
		f.authBad = true
	}
	limit := r.URL.Path == "/client/v4/zones/z1/dns_records" && f.limited == 0
	if limit {
		f.limited++
	}
	f.mu.Unlock()
	if limit {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	var body string
	switch r.URL.Path {
	case "/client/v4/zones":
		body = `{"success":true,"result":[{"id":"z1","name":"example.org"}],"result_info":{"page":1,"total_pages":1}}`
	case "/client/v4/zones/z1/dns_records":
		if r.URL.Query().Get("page") == "1" {
			body = `{"success":true,"result":[
				{"id":"r1","type":"A","name":"www.example.org","content":"203.0.113.10","proxied":true},
				{"id":"r2","type":"CNAME","name":"app.example.org","content":"6f1c2a.cfargotunnel.com","proxied":true}
			],"result_info":{"page":1,"total_pages":2}}`
		} else {
			body = `{"success":true,"result":[
				{"id":"r3","type":"AAAA","name":"v6.example.org","content":"2001:db8::1","proxied":false},
				{"id":"r4","type":"TXT","name":"example.org","content":"v=spf1","proxied":false}
			],"result_info":{"page":2,"total_pages":2}}`
		}
	case "/client/v4/accounts/acct/cfd_tunnel":
		body = `{"success":true,"result":[{"id":"6F1C2A","name":"home","status":"healthy"}],"result_info":{"page":1,"total_pages":1}}`
	case "/client/v4/accounts/acct/cfd_tunnel/6F1C2A/configurations":
		body = `{"success":true,"result":{"config":{"ingress":[
			{"hostname":"app.example.org","service":"http://10.0.0.5:8080"},
			{"service":"http_status:404"}
		]}}}`
	default:
		http.NotFound(w, r)
		return
	}
	_, _ = io.WriteString(w, body)
}

func newConnector(t *testing.T, srv *httptest.Server, sleeps *[]time.Duration) *Connector {
	t.Helper()
	cfg := config.Connector{Enabled: true,
		Settings: map[string]string{"api_base": srv.URL + "/client/v4", "account_id": "acct"},
		Secrets:  map[string]config.Secret{"api_token": config.NewSecret(token)}}
	c, err := New("cloudflare", cfg, WithHTTPClient(srv.Client()), WithClock(func() time.Time { return now }),
		WithSleeper(func(_ context.Context, d time.Duration) error { *sleeps = append(*sleeps, d); return nil }))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type captureSink struct{ got []plugin.Topology }

func (c *captureSink) PutTopology(_ context.Context, t plugin.Topology) error {
	c.got = append(c.got, t)
	return nil
}

// T10: Cloudflare DNS + Tunnel sync into RouteEdge records, with 429 backoff.
func TestT10CloudflareDNSAndTunnelSync(t *testing.T) {
	api := &fakeAPI{}
	srv := httptest.NewServer(api)
	defer srv.Close()
	var sleeps []time.Duration
	c := newConnector(t, srv, &sleeps)
	sink := &captureSink{}
	if err := c.Sync(context.Background(), sink); err != nil {
		t.Fatal(err)
	}
	if len(sink.got) != 1 {
		t.Fatalf("want one topology batch, got %d", len(sink.got))
	}
	topo := sink.got[0]

	if api.authBad {
		t.Error("a request lacked the bearer token")
	}
	if api.limited != 1 || len(sleeps) != 1 {
		t.Fatalf("want one 429 and one backoff sleep, got limited=%d sleeps=%v", api.limited, sleeps)
	}
	if sleeps[0] < time.Second {
		t.Errorf("backoff %v ignored Retry-After of 1s", sleeps[0])
	}

	ents := map[string]plugin.Entity{}
	for _, e := range topo.Entities {
		ents[e.ID] = e
	}
	for id, kind := range map[string]string{
		"domain:www.example.org": "domain", "domain:app.example.org": "domain", "domain:v6.example.org": "domain",
		"ip:203.0.113.10": "address", "ip:2001:db8::1": "address",
		"cf-tunnel:6f1c2a": "tunnel", "upstream:10.0.0.5:8080": "upstream",
	} {
		if ents[id].Kind != kind {
			t.Errorf("entity %s: kind %q, want %q", id, ents[id].Kind, kind)
		}
	}
	if _, ok := ents["domain:example.org"]; ok {
		t.Error("TXT record must not become a domain entity")
	}
	if got := ents["domain:www.example.org"].Labels["cloudflare"]; got != "proxied" {
		t.Errorf("www proxied label = %q", got)
	}
	if got := ents["domain:v6.example.org"].Labels["cloudflare"]; got != "dns_only" {
		t.Errorf("v6 dns_only label = %q", got)
	}

	type edge struct{ from, to, kind string }
	want := map[edge]bool{
		{"domain:www.example.org", "ip:203.0.113.10", "cloudflare_dns"}:           true,
		{"domain:app.example.org", "cf-tunnel:6f1c2a", "cloudflare_dns"}:          true,
		{"domain:v6.example.org", "ip:2001:db8::1", "cloudflare_dns"}:             true,
		{"domain:app.example.org", "upstream:10.0.0.5:8080", "cloudflare_tunnel"}: true,
	}
	if len(topo.Edges) != len(want) {
		t.Errorf("got %d edges, want %d: %+v", len(topo.Edges), len(want), topo.Edges)
	}
	for _, e := range topo.Edges {
		if !want[edge{e.FromEntityID, e.ToEntityID, e.Kind}] {
			t.Errorf("unexpected edge %+v", e)
		}
		if err := e.Validate(); err != nil {
			t.Errorf("edge %s invalid: %v", e.ID, err)
		}
		if e.Kind == "cloudflare_tunnel" && e.Port != 8080 {
			t.Errorf("tunnel edge port = %d", e.Port)
		}
	}
}

func TestBackoffGivesUpAndNeverLeaksToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	var sleeps []time.Duration
	c := newConnector(t, srv, &sleeps)
	_, err := c.Fetch(context.Background())
	if err == nil {
		t.Fatal("want an error after retries")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatal("error leaks the API token")
	}
	if len(sleeps) != 5 {
		t.Errorf("want 5 retries, got %d", len(sleeps))
	}
	for i := 1; i < len(sleeps); i++ {
		if sleeps[i] < sleeps[i-1]/2 {
			t.Errorf("backoff not growing: %v", sleeps)
		}
	}
}

func TestNewRequiresToken(t *testing.T) {
	if _, err := New("cloudflare", config.Connector{}); err == nil {
		t.Fatal("want an error without api_token")
	}
}

// autoAPI serves zones that carry an account id, with the tunnel endpoints
// either working or answering 403.
func autoAPI(tunnelStatus int, zonesWithAccount bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/client/v4/zones":
			acct := ""
			if zonesWithAccount {
				acct = `,"account":{"id":"acct"}`
			}
			_, _ = io.WriteString(w, `{"success":true,"result":[{"id":"z1","name":"example.org"`+acct+`}],"result_info":{"page":1,"total_pages":1}}`)
		case "/client/v4/accounts":
			_, _ = io.WriteString(w, `{"success":true,"result":[{"id":"acct"}],"result_info":{"page":1,"total_pages":1}}`)
		case "/client/v4/zones/z1/dns_records":
			_, _ = io.WriteString(w, `{"success":true,"result":[{"id":"r1","type":"A","name":"www.example.org","content":"203.0.113.10"},
				{"id":"r2","type":"CNAME","name":"app.example.org","content":"6f1c2a.cfargotunnel.com"}],"result_info":{"page":1,"total_pages":1}}`)
		case "/client/v4/accounts/acct/cfd_tunnel":
			if tunnelStatus != http.StatusOK {
				w.WriteHeader(tunnelStatus)
				_, _ = io.WriteString(w, `{"success":false}`)
				return
			}
			_, _ = io.WriteString(w, `{"success":true,"result":[{"id":"6F1C2A","name":"home","status":"healthy"}],"result_info":{"page":1,"total_pages":1}}`)
		case "/client/v4/accounts/acct/cfd_tunnel/6F1C2A/configurations":
			_, _ = io.WriteString(w, `{"success":true,"result":{"config":{"ingress":[{"hostname":"app.example.org","service":"http://10.0.0.5:8080"}]}}}`)
		default:
			http.NotFound(w, r)
		}
	})
}

func autoConnector(t *testing.T, srv *httptest.Server) *Connector {
	t.Helper()
	cfg := config.Connector{Enabled: true,
		Settings: map[string]string{"api_base": srv.URL + "/client/v4"},
		Secrets:  map[string]config.Secret{"api_token": config.NewSecret(token)}}
	c, err := New("cloudflare", cfg, WithHTTPClient(srv.Client()), WithClock(func() time.Time { return now }),
		WithSleeper(func(context.Context, time.Duration) error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func hasEdge(t plugin.Topology, kind, from, to string) bool {
	for _, e := range t.Edges {
		if e.Kind == kind && e.FromEntityID == from && e.ToEntityID == to {
			return true
		}
	}
	return false
}

func TestTunnelsAutoDiscoverAccountFromZones(t *testing.T) {
	srv := httptest.NewServer(autoAPI(http.StatusOK, true))
	defer srv.Close()
	topo, err := autoConnector(t, srv).Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !hasEdge(topo, "cloudflare_tunnel", "domain:app.example.org", "upstream:10.0.0.5:8080") {
		t.Errorf("tunnel ingress not imported without account_id: %+v", topo.Edges)
	}
}

func TestTunnelsAutoDiscoverAccountFromAccountsEndpoint(t *testing.T) {
	srv := httptest.NewServer(autoAPI(http.StatusOK, false))
	defer srv.Close()
	topo, err := autoConnector(t, srv).Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !hasEdge(topo, "cloudflare_tunnel", "domain:app.example.org", "upstream:10.0.0.5:8080") {
		t.Errorf("tunnel ingress not imported via /accounts: %+v", topo.Edges)
	}
}

func TestAutoDiscoveredTunnelForbiddenKeepsDNS(t *testing.T) {
	srv := httptest.NewServer(autoAPI(http.StatusForbidden, true))
	defer srv.Close()
	topo, err := autoConnector(t, srv).Fetch(context.Background())
	if err != nil {
		t.Fatalf("403 on auto-discovered tunnels must not fail the sync: %v", err)
	}
	if !hasEdge(topo, "cloudflare_dns", "domain:www.example.org", "ip:203.0.113.10") {
		t.Errorf("DNS records lost: %+v", topo.Edges)
	}
	if hasEdge(topo, "cloudflare_tunnel", "domain:app.example.org", "upstream:10.0.0.5:8080") {
		t.Error("no tunnel edge expected when listing is forbidden")
	}
}

func TestExplicitAccountTunnelForbiddenFails(t *testing.T) {
	srv := httptest.NewServer(autoAPI(http.StatusForbidden, true))
	defer srv.Close()
	var sleeps []time.Duration
	c := newConnector(t, srv, &sleeps)
	if _, err := c.Fetch(context.Background()); err == nil {
		t.Fatal("explicit account_id with forbidden tunnels should fail loudly")
	}
}
