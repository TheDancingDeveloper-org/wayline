package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

var fixedNow = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

const containersJSON = `[
 {"Id":"0123456789abcdef0123","Names":["/web"],"Image":"nginx:1.27","State":"running",
  "Labels":{"com.docker.compose.project":"site","com.docker.compose.service":"web",
            "org.opencontainers.image.title":"nginx","org.opencontainers.image.version":"1.27",
            "traefik.http.routers.x.rule":"Host(` + "`secret.example.test`" + `)","DB_PASSWORD":"hunter2"},
  "Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":8080,"Type":"tcp"},{"PrivatePort":443,"Type":"tcp"}],
  "HostConfig":{"NetworkMode":"site_default"},
  "NetworkSettings":{"Networks":{"site_default":{"IPAddress":"172.18.0.2","GlobalIPv6Address":"fd00::2","MacAddress":"02:42:ac:12:00:02"}}}},
 {"Id":"fedcba9876543210fedc","Names":["/hostnet"],"Image":"agent:1","State":"running","Labels":{},
  "HostConfig":{"NetworkMode":"host"},
  "NetworkSettings":{"Networks":{"host":{"IPAddress":"192.0.2.10","MacAddress":""}}}},
 {"Id":"aaaaaaaaaaaa1111","Names":["/isolated"],"Image":"x","State":"running","Labels":{},
  "HostConfig":{"NetworkMode":"none"},"NetworkSettings":{"Networks":{"none":{"IPAddress":""}}}}
]`

type dockerServer struct {
	mu       sync.Mutex
	requests []string
	failList bool
	infoName string
}

func (d *dockerServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		d.requests = append(d.requests, r.Method+" "+r.URL.RequestURI())
		fail, name := d.failList, d.infoName
		d.mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/containers/json":
			if fail {
				http.Error(w, "boom DB_PASSWORD", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(containersJSON))
		case r.Method == http.MethodGet && r.URL.Path == "/info":
			_ = json.NewEncoder(w).Encode(map[string]string{"Name": name})
		default:
			http.NotFound(w, r)
		}
	})
}

// newUnixClient starts a real Unix-socket Docker API server.
func newUnixClient(t *testing.T, d *dockerServer) *Client {
	t.Helper()
	dir, err := os.MkdirTemp("", "dk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	srv := httptest.NewUnstartedServer(d.handler())
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	c, err := NewClient(ClientConfig{Host: "unix://" + sock})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newProvider(c Fetcher) *Provider {
	return &Provider{Fetcher: c, TTL: time.Second, Now: func() time.Time { return fixedNow }}
}

func TestSyncOverUnixSocket(t *testing.T) {
	d := &dockerServer{infoName: "node-b"}
	p := newProvider(newUnixClient(t, d))
	topo, err := p.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ents := map[string]plugin.Entity{}
	for _, e := range topo.Entities {
		ents[e.ID] = e
	}
	web, ok := ents["docker:node-b:web"]
	if !ok || web.Kind != "container" || web.Source != "docker" || web.Name != "web" {
		t.Fatalf("entities = %+v", ents)
	}
	l := web.Labels
	if l["docker_host"] != "node-b" || l["container_id"] != "0123456789ab" || l["image"] != "nginx:1.27" ||
		l["state"] != "running" || l["compose_project"] != "site" || l["compose_service"] != "web" ||
		l["networks"] != "site_default" || l["published_ports"] != "8080/tcp" {
		t.Errorf("labels = %v", l)
	}

	// Secret and arbitrary-label safety.
	raw, _ := json.Marshal(topo)
	for _, bad := range []string{"hunter2", "DB_PASSWORD", "secret.example.test", "traefik.http"} {
		if strings.Contains(string(raw), bad) {
			t.Errorf("topology leaks %q", bad)
		}
	}

	// Bindings: bridge v4 + v6 only; host-network and empty IPs skipped.
	ips := map[string]plugin.AddressBinding{}
	for _, b := range topo.Bindings {
		ips[b.IP] = b
		if err := b.Validate(); err != nil {
			t.Errorf("binding invalid: %v", err)
		}
	}
	if len(ips) != 2 {
		t.Fatalf("bindings = %+v", topo.Bindings)
	}
	if b := ips["172.18.0.2"]; b.EntityID != "docker:node-b:web" || b.Priority != 60 || b.Hostname != "web" || b.MAC != "02:42:ac:12:00:02" {
		t.Errorf("v4 binding = %+v", b)
	}
	if _, ok := ips["192.0.2.10"]; ok {
		t.Error("host-network container must not bind the host IP")
	}

	// Published port edge from the host entity.
	if len(topo.Edges) != 1 {
		t.Fatalf("edges = %+v", topo.Edges)
	}
	e := topo.Edges[0]
	if e.Kind != "docker_publish" || e.FromEntityID != "host:node-b" || e.ToEntityID != "docker:node-b:web" ||
		e.Port != 8080 || e.Protocol != "tcp" || e.Observed || e.Validate() != nil {
		t.Errorf("edge = %+v", e)
	}
}

func TestOnlyContainersAndInfoAreRequested(t *testing.T) {
	d := &dockerServer{infoName: "h"}
	p := newProvider(newUnixClient(t, d))
	if _, err := p.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Enrich(context.Background(), []plugin.Entity{{ID: "x", Name: "web"}}); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range d.requests {
		if !strings.HasPrefix(r, "GET /containers/json?all=0") && r != "GET /info" {
			t.Errorf("unexpected request %q", r)
		}
		if strings.Contains(r, "/json") && !strings.HasPrefix(r, "GET /containers/json?") {
			t.Errorf("inspect requested: %q", r)
		}
	}
}

func TestIncludeStopped(t *testing.T) {
	d := &dockerServer{infoName: "h"}
	p := newProvider(newUnixClient(t, d))
	p.IncludeStopped = true
	if _, err := p.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !strings.Contains(strings.Join(d.requests, " "), "all=1") {
		t.Errorf("requests = %v", d.requests)
	}
}

func TestHostNameResolution(t *testing.T) {
	d := &dockerServer{infoName: "from-info"}
	c := newUnixClient(t, d)
	p := newProvider(c)
	p.HostOverride = "override"
	if got := p.Host(context.Background()); got != "override" {
		t.Errorf("override = %q", got)
	}
	d2 := &dockerServer{infoName: ""}
	p2 := newProvider(newUnixClient(t, d2))
	want, _ := os.Hostname()
	if got := p2.Host(context.Background()); got != want {
		t.Errorf("fallback = %q, want %q", got, want)
	}
	if got := pluginName("Node B/1"); got != "docker-Node-B-1" {
		t.Errorf("pluginName = %q", got)
	}
}

func TestEnrich(t *testing.T) {
	d := &dockerServer{infoName: "node-b"}
	p := newProvider(newUnixClient(t, d))
	out, err := p.Enrich(context.Background(), []plugin.Entity{
		{ID: "host:a", Kind: "host", Name: "WEB"}, // by name, case-insensitive
		{ID: "host:b", Kind: "host", Name: "b", Labels: map[string]string{"ip": "172.18.0.2"}},
		{ID: "container:0123456789ab", Kind: "container", Name: "0123456789ab"}, // short id
		{ID: "host:c", Kind: "host", Name: "unrelated"},
		{ID: "host:d", Kind: "host", Name: "d", Labels: map[string]string{"ip": "192.0.2.10"}}, // host-net IP: not a container IP
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 3 {
		t.Fatalf("enrichments = %+v", out)
	}
	for _, e := range out {
		a := e.Annotations
		if a["docker_host"] != "node-b" || a["docker_image"] != "nginx:1.27" || a["docker_state"] != "running" ||
			a["docker_compose_project"] != "site" || a["docker_compose_service"] != "web" {
			t.Errorf("%s annotations = %v", e.EntityID, a)
		}
	}
}

func TestDockerErrorsDegradeAndDoNotLeak(t *testing.T) {
	d := &dockerServer{failList: true, infoName: "h"}
	c := newUnixClient(t, d)
	if _, err := c.Containers(context.Background(), false); err == nil || strings.Contains(err.Error(), "DB_PASSWORD") {
		t.Errorf("err = %v", err)
	}
	p := newProvider(c)
	topo, err := p.Sync(context.Background())
	if err != nil || len(topo.Entities) != 0 {
		t.Errorf("sync = %+v %v", topo, err)
	}
	enr, err := p.Enrich(context.Background(), []plugin.Entity{{ID: "x", Name: "web"}})
	if err != nil || len(enr) != 0 {
		t.Errorf("enrich = %+v %v", enr, err)
	}
	// A missing socket is a transport error that does not echo the path.
	c2, _ := NewClient(ClientConfig{Host: "unix:///nonexistent/secret-dir/docker.sock"})
	if _, err := c2.Containers(context.Background(), false); err == nil || strings.Contains(err.Error(), "secret-dir") {
		t.Errorf("err = %v", err)
	}
}

func TestHTTPSocketProxyUsesToken(t *testing.T) {
	var mu sync.Mutex
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth = append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer proxy-secret" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	c, err := NewClient(ClientConfig{Host: srv.URL, Token: pluginsdk.NewToken("proxy-secret")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Containers(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	bad, _ := NewClient(ClientConfig{Host: srv.URL, Token: pluginsdk.NewToken("wrong-secret")})
	_, err = bad.Containers(context.Background(), false)
	if err == nil || strings.Contains(err.Error(), "wrong-secret") || strings.Contains(err.Error(), srv.URL) {
		t.Errorf("err = %v", err)
	}
	for _, bad := range []string{"ftp://x", "http://user:pw@host"} {
		if _, err := NewClient(ClientConfig{Host: bad}); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	if _, err := NewClient(ClientConfig{Host: "https://proxy.example.test", CAFile: "/nonexistent-ca"}); err == nil {
		t.Error("missing CA must fail")
	}
}

func TestWebhookHandler(t *testing.T) {
	d := &dockerServer{infoName: "node-b"}
	p := newProvider(newUnixClient(t, d))
	srv := httptest.NewServer(&pluginsdk.EnricherHandler{Token: pluginsdk.NewToken("hook"), Syncer: p, Enricher: p})
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/sync", nil)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %v %v", resp, err)
	}
	req.Header.Set("Authorization", "Bearer hook")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("sync: %v %v", resp, err)
	}
	var topo plugin.Topology
	if err := json.NewDecoder(resp.Body).Decode(&topo); err != nil || len(topo.Entities) != 3 {
		t.Fatalf("topology = %+v %v", topo, err)
	}
	_ = resp.Body.Close()
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/enrich", strings.NewReader(`{"entities":[{"id":"h","kind":"host","name":"web"}]}`))
	req.Header.Set("Authorization", "Bearer hook")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("enrich: %v %v", resp, err)
	}
	var er pluginsdk.EnrichResponse
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil || len(er.Enrichments) != 1 {
		t.Fatalf("enrich = %+v %v", er, err)
	}
	_ = resp.Body.Close()
}

type fakePusher struct {
	mu         sync.Mutex
	registered []pluginsdk.Manifest
	pushed     []plugin.Topology
	regErr     error
}

func (f *fakePusher) Register(_ context.Context, m pluginsdk.Manifest) (pluginsdk.Registration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.registered = append(f.registered, m)
	return pluginsdk.Registration{}, f.regErr
}

func (f *fakePusher) PushTopology(_ context.Context, t plugin.Topology) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pushed = append(f.pushed, t)
	return len(t.Entities), nil
}

func TestPushMode(t *testing.T) {
	d := &dockerServer{infoName: "Node B"}
	p := newProvider(newUnixClient(t, d))
	f := &fakePusher{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- push(ctx, f, p, time.Hour) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		n := len(f.pushed)
		f.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no topology pushed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	m := f.registered[0]
	if m.Name != "docker-Node-B" || m.Kind != "topology" || strings.Join(m.Capabilities, ",") != "entities,routes" {
		t.Errorf("manifest = %+v", m)
	}
	if len(f.pushed[0].Entities) != 3 {
		t.Errorf("pushed = %+v", f.pushed[0])
	}
	bad := &fakePusher{regErr: errors.New("nope")}
	if err := push(context.Background(), bad, p, time.Hour); err == nil {
		t.Error("register failure must stop push mode")
	}
}

func TestTokenIsRedactedInFormatting(t *testing.T) {
	tok := pluginsdk.NewToken("proxy-secret")
	if s := tok.String(); strings.Contains(s, "proxy-secret") {
		t.Errorf("token printed: %q", s)
	}
}
