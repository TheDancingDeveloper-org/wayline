package main

import (
	"context"
	"encoding/json"
	"errors"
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

const (
	nodesJSON = `{"items":[{"metadata":{"name":"Node-A"},"status":{"addresses":[{"type":"InternalIP","address":"192.0.2.10"},{"type":"Hostname","address":"node-a"}]}}]}`
	podsJSON  = `{"items":[
	 {"metadata":{"name":"web-1","namespace":"app","ownerReferences":[{"kind":"ReplicaSet","name":"web-abc"}]},"spec":{"nodeName":"Node-A"},"status":{"phase":"Running","podIP":"10.42.0.5"}},
	 {"metadata":{"name":"agent","namespace":"kube-system"},"spec":{"nodeName":"Node-A","hostNetwork":true},"status":{"phase":"Running","podIP":"192.0.2.10"}},
	 {"metadata":{"name":"done","namespace":"app"},"spec":{"nodeName":"Node-A"},"status":{"phase":"Succeeded","podIP":"10.42.0.9"}},
	 {"metadata":{"name":"hidden","namespace":"secret-ns"},"spec":{"nodeName":"Node-A"},"status":{"phase":"Running","podIP":"10.42.0.7"}}]}`
	svcJSON = `{"items":[
	 {"metadata":{"name":"web","namespace":"app"},"spec":{"type":"LoadBalancer","clusterIP":"10.43.0.10","ports":[{"port":80,"protocol":"TCP"}]},"status":{"loadBalancer":{"ingress":[{"ip":"192.0.2.200"}]}}},
	 {"metadata":{"name":"headless","namespace":"app"},"spec":{"type":"ClusterIP","clusterIP":"None","ports":[{"port":9,"protocol":"TCP"}]}}]}`
	sliceJSON = `{"items":[{"metadata":{"name":"web-x","namespace":"app","labels":{"kubernetes.io/service-name":"web"}},
	 "endpoints":[{"addresses":["10.42.0.5"],"targetRef":{"kind":"Pod","name":"web-1","namespace":"app"}}]},
	 {"metadata":{"name":"ip-only","namespace":"app","labels":{"kubernetes.io/service-name":"headless"}},"endpoints":[{"addresses":["10.42.0.5"]}]}]}`
	ingJSON = `{"items":[{"metadata":{"name":"web","namespace":"app"},"spec":{"ingressClassName":"traefik","tls":[{"hosts":["Web.Example.Test"]}],
	 "rules":[{"host":"Web.Example.Test","http":{"paths":[{"backend":{"service":{"name":"web","port":{"number":80}}}}]}},
	          {"host":"plain.example.test","http":{"paths":[{"backend":{"service":{"name":"web","port":{"number":80}}}}]}}]}}]}`
)

type apiServer struct {
	*httptest.Server
	mu    sync.Mutex
	paths []string
	auth  []string
	codes map[string]int
}

func newAPI(t *testing.T) *apiServer {
	t.Helper()
	a := &apiServer{codes: map[string]int{}}
	bodies := map[string]string{
		pathNodes: nodesJSON, pathPods: podsJSON, pathServices: svcJSON,
		pathEndpointSlices: sliceJSON, pathIngresses: ingJSON,
	}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.paths = append(a.paths, r.Method+" "+r.URL.Path)
		a.auth = append(a.auth, r.Header.Get("Authorization"))
		code := a.codes[r.URL.Path]
		a.mu.Unlock()
		if code != 0 {
			http.Error(w, "token=SECRET-VALUE", code)
			return
		}
		b, ok := bodies[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(b))
	}))
	t.Cleanup(a.Close)
	return a
}

func newProvider(t *testing.T, a *apiServer, tokenEnv string) *Provider {
	t.Helper()
	c, err := NewClient(ClientConfig{APIURL: a.URL, TokenEnv: tokenEnv})
	if err != nil {
		t.Fatal(err)
	}
	return &Provider{
		Fetcher: c, Cluster: "estate", Exclude: []string{"secret-ns"}, TTL: time.Second,
		Now: func() time.Time { return fixedNow },
	}
}

func TestSyncTopology(t *testing.T) {
	a := newAPI(t)
	t.Setenv("K8S_TEST_TOKEN", "sa-token-value")
	p := newProvider(t, a, "K8S_TEST_TOKEN")
	topo, err := p.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ents := map[string]plugin.Entity{}
	for _, e := range topo.Entities {
		ents[e.ID] = e
	}
	pod := ents["k8s:estate:pod:app/web-1"]
	if pod.Kind != "pod" || pod.Name != "app/web-1" || pod.Source != "k8s" ||
		pod.Labels["owner_kind"] != "ReplicaSet" || pod.Labels["owner_name"] != "web-abc" || pod.Labels["node"] != "Node-A" {
		t.Fatalf("pod = %+v", pod)
	}
	if _, ok := ents["k8s:estate:pod:app/done"]; ok {
		t.Error("succeeded pod must be skipped")
	}
	if _, ok := ents["k8s:estate:pod:secret-ns/hidden"]; ok {
		t.Error("excluded namespace must be skipped")
	}
	if ents["k8s:estate:svc:app/web"].Labels["ports"] != "80/tcp" {
		t.Errorf("svc = %+v", ents["k8s:estate:svc:app/web"])
	}
	dom := ents["domain:web.example.test"]
	if dom.Kind != "domain" || dom.Labels["ingress_class"] != "traefik" || dom.Labels["k8s_ingress"] != "web" {
		t.Errorf("domain = %+v", dom)
	}

	binds := map[string]plugin.AddressBinding{}
	for _, b := range topo.Bindings {
		binds[b.IP] = b
		if err := b.Validate(); err != nil {
			t.Errorf("binding %+v invalid: %v", b, err)
		}
	}
	if b := binds["10.42.0.5"]; b.EntityID != "k8s:estate:pod:app/web-1" || b.Priority != 65 || b.Hostname != "web-1" {
		t.Errorf("pod binding = %+v", b)
	}
	if _, ok := binds["192.0.2.10"]; ok {
		t.Error("hostNetwork pod must not bind the node's host IP")
	}
	if b := binds["10.43.0.10"]; b.EntityID != "k8s:estate:svc:app/web" || b.Priority != 60 {
		t.Errorf("cluster ip binding = %+v", b)
	}
	if _, ok := binds["192.0.2.200"]; !ok {
		t.Error("load balancer ip missing")
	}
	for ip := range binds {
		if ip == "None" || ip == "" {
			t.Errorf("headless binding %q", ip)
		}
	}

	edges := map[string]plugin.RouteEdge{}
	for _, e := range topo.Edges {
		edges[e.ID] = e
		if err := e.Validate(); err != nil {
			t.Errorf("edge %+v invalid: %v", e, err)
		}
		if e.Observed {
			t.Errorf("edge %s must be declared", e.ID)
		}
	}
	if e, ok := edges["k8s_service:k8s:estate:svc:app/web->k8s:estate:pod:app/web-1"]; !ok || e.Kind != "k8s_service" {
		t.Errorf("service->pod edge missing: %v", edges)
	}
	// IP-only endpoint resolves through the pod IP.
	if _, ok := edges["k8s_service:k8s:estate:svc:app/headless->k8s:estate:pod:app/web-1"]; !ok {
		t.Errorf("ip-matched edge missing: %v", edges)
	}
	https := edges["k8s_ingress:domain:web.example.test->k8s:estate:svc:app/web"]
	if https.Protocol != "https" || https.Port != 80 {
		t.Errorf("https edge = %+v", https)
	}
	if plain := edges["k8s_ingress:domain:plain.example.test->k8s:estate:svc:app/web"]; plain.Protocol != "http" {
		t.Errorf("plain edge = %+v", plain)
	}
}

func TestReadOnlyAndNoSecrets(t *testing.T) {
	a := newAPI(t)
	t.Setenv("K8S_TEST_TOKEN", "sa-token-value")
	p := newProvider(t, a, "K8S_TEST_TOKEN")
	if _, err := p.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	allowed := map[string]bool{
		"GET " + pathNodes: true, "GET " + pathPods: true, "GET " + pathServices: true,
		"GET " + pathEndpointSlices: true, "GET " + pathIngresses: true,
	}
	for _, got := range a.paths {
		if !allowed[got] {
			t.Errorf("unexpected request %q", got)
		}
		if strings.Contains(got, "secrets") {
			t.Errorf("secrets requested: %q", got)
		}
	}
	if len(a.paths) != 5 {
		t.Errorf("paths = %v", a.paths)
	}
	for _, h := range a.auth {
		if h != "Bearer sa-token-value" {
			t.Errorf("auth header = %q", h)
		}
	}
}

func TestHostNetworkPodIsNotBound(t *testing.T) {
	p := &Provider{Cluster: "c", Now: func() time.Time { return fixedNow }}
	var s Snapshot
	var hp pod
	hp.Metadata.Name, hp.Metadata.Namespace = "h", "ns"
	hp.Spec.HostNetwork = true
	hp.Status.Phase, hp.Status.PodIP = "Running", "192.0.2.10"
	s.Pods = []pod{hp}
	topo := p.topology(s)
	if len(topo.Entities) != 1 || len(topo.Bindings) != 0 {
		t.Fatalf("topology = %+v", topo)
	}
}

func TestNamespaceAllowlistUsesNamespacedPaths(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer srv.Close()
	c, err := NewClient(ClientConfig{APIURL: srv.URL, Namespaces: []string{"app"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(paths, " ")
	for _, want := range []string{"/api/v1/namespaces/app/pods", "/api/v1/namespaces/app/services",
		"/apis/discovery.k8s.io/v1/namespaces/app/endpointslices", "/apis/networking.k8s.io/v1/namespaces/app/ingresses"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s in %v", want, paths)
		}
	}
	if strings.Contains(joined, " /api/v1/pods") || strings.HasPrefix(joined, "/api/v1/pods") {
		t.Errorf("cluster-wide pods requested: %v", paths)
	}
}

func TestOptionalResourcesTolerateRBACAndMissingAPIs(t *testing.T) {
	a := newAPI(t)
	a.codes[pathEndpointSlices] = http.StatusForbidden
	a.codes[pathIngresses] = http.StatusNotFound
	p := newProvider(t, a, "")
	topo, err := p.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(topo.Entities) == 0 {
		t.Fatal("expected pods and services without optional APIs")
	}
	for _, e := range topo.Edges {
		t.Errorf("unexpected edge %+v", e)
	}
}

func TestAPIErrorsDoNotLeakAndDegradeGracefully(t *testing.T) {
	a := newAPI(t)
	a.codes[pathPods] = http.StatusForbidden
	t.Setenv("K8S_TEST_TOKEN", "sa-token-value")
	c, err := NewClient(ClientConfig{APIURL: a.URL, TokenEnv: "K8S_TEST_TOKEN"})
	if err != nil {
		t.Fatal(err)
	}
	_, ferr := c.Fetch(context.Background())
	if ferr == nil {
		t.Fatal("expected error")
	}
	for _, bad := range []string{"sa-token-value", "SECRET-VALUE", a.URL} {
		if strings.Contains(ferr.Error(), bad) {
			t.Errorf("error leaks %q: %v", bad, ferr)
		}
	}
	p := &Provider{Fetcher: c, TTL: time.Second}
	topo, err := p.Sync(context.Background())
	if err != nil || len(topo.Entities) != 0 {
		t.Errorf("sync = %+v, %v", topo, err)
	}
	enr, err := p.Enrich(context.Background(), []plugin.Entity{{ID: "host:x", Name: "x"}})
	if err != nil || len(enr) != 0 {
		t.Errorf("enrich = %+v, %v", enr, err)
	}
}

func TestEnrich(t *testing.T) {
	a := newAPI(t)
	p := newProvider(t, a, "")
	out, err := p.Enrich(context.Background(), []plugin.Entity{
		{ID: "host:a", Kind: "host", Name: "node-a"},                                          // node by hostname, case-insensitive
		{ID: "host:b", Kind: "host", Name: "b", Labels: map[string]string{"ip": "10.42.0.5"}}, // pod by IP
		{ID: "svc:c", Kind: "service", Name: "c", Labels: map[string]string{"ip": "10.43.0.10"}},
		{ID: "k8s:estate:pod:app/web-1", Kind: "pod", Name: "app/web-1"},
		{ID: "host:d", Kind: "host", Name: "unrelated"},
		{ID: "host:e", Kind: "host", Name: "e", Labels: map[string]string{"ip": "192.0.2.10"}}, // node IP, not hostNetwork pod
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]string{}
	for _, e := range out {
		got[e.EntityID] = e.Annotations
	}
	if len(got) != 5 {
		t.Fatalf("enrichments = %v", got)
	}
	if got["host:a"]["k8s_node"] != "Node-A" || got["host:a"]["k8s_cluster"] != "estate" {
		t.Errorf("node = %v", got["host:a"])
	}
	pod := got["host:b"]
	if pod["k8s_namespace"] != "app" || pod["k8s_workload"] != "ReplicaSet/web-abc" || pod["k8s_node"] != "Node-A" {
		t.Errorf("pod = %v", pod)
	}
	svc := got["svc:c"]
	if svc["k8s_service"] != "web" || svc["k8s_ingress_class"] != "traefik" {
		t.Errorf("svc = %v", svc)
	}
	if got["host:e"]["k8s_node"] != "Node-A" || got["host:e"]["k8s_namespace"] != "" {
		t.Errorf("host ip must resolve to the node: %v", got["host:e"])
	}
	if got["k8s:estate:pod:app/web-1"]["k8s_namespace"] != "app" {
		t.Errorf("by id = %v", got["k8s:estate:pod:app/web-1"])
	}
}

func TestWebhookHandler(t *testing.T) {
	a := newAPI(t)
	p := newProvider(t, a, "")
	h := &pluginsdk.EnricherHandler{Token: pluginsdk.NewToken("hook"), Syncer: p, Enricher: p}
	srv := httptest.NewServer(h)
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
	if err := json.NewDecoder(resp.Body).Decode(&topo); err != nil || len(topo.Entities) == 0 {
		t.Fatalf("topology = %+v %v", topo, err)
	}
	_ = resp.Body.Close()

	body := strings.NewReader(`{"entities":[{"id":"host:a","kind":"host","name":"node-a"}]}`)
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/enrich", body)
	req.Header.Set("Authorization", "Bearer hook")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("enrich: %v %v", resp, err)
	}
	var er pluginsdk.EnrichResponse
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil || len(er.Enrichments) != 1 {
		t.Fatalf("enrich response = %+v %v", er, err)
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
	a := newAPI(t)
	p := newProvider(t, a, "")
	f := &fakePusher{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- push(ctx, f, p, time.Hour) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("no topology pushed")
		}
		f.mu.Lock()
		n := len(f.pushed)
		f.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	m := f.registered[0]
	if m.Name != "k8s" || m.Kind != "topology" || strings.Join(m.Capabilities, ",") != "entities,routes" {
		t.Errorf("manifest = %+v", m)
	}
	if len(f.pushed[0].Edges) == 0 {
		t.Error("expected route edges in pushed topology")
	}

	bad := &fakePusher{regErr: errors.New("nope")}
	if err := push(context.Background(), bad, p, time.Hour); err == nil {
		t.Error("register failure must stop push mode")
	}
}

func TestPushThroughSDKClient(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	wl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer wl_plug_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/plugins/register":
			_, _ = w.Write([]byte(`{}`))
		case "/api/v1/ingest/entities":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":3}`))
		}
	}))
	defer wl.Close()
	a := newAPI(t)
	p := newProvider(t, a, "")
	c, err := pluginsdk.NewClient(wl.URL, pluginsdk.NewToken("wl_plug_test"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.Register(ctx, pluginsdk.Manifest{Name: "k8s"}); err != nil {
		t.Fatal(err)
	}
	if err := pushOnce(ctx, c, p); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[1] != "/api/v1/ingest/entities" {
		t.Errorf("seen = %v", seen)
	}
}

func TestInClusterConfigAndTokenRotation(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokFile, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newAPI(t)
	c, err := NewClient(ClientConfig{APIURL: a.URL, TokenFile: tokFile})
	if err != nil {
		t.Fatal(err)
	}
	var out struct{}
	if err := c.get(context.Background(), pathNodes, nil, &out); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokFile, []byte("two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.get(context.Background(), pathNodes, nil, &out); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	if a.auth[0] != "Bearer one" || a.auth[1] != "Bearer two" {
		t.Errorf("token not re-read: %v", a.auth)
	}
	a.mu.Unlock()

	// In-cluster defaults: https://host:port, SA token and CA paths.
	ic, err := NewClient(ClientConfig{InClusterHost: "10.43.0.1", InClusterPort: "443", CAFile: ""})
	if err == nil {
		t.Logf("in-cluster base = %s", ic.BaseURL) // CA file absent in the test env
		t.Fatal("expected error reading the missing ServiceAccount CA")
	}
	if strings.Contains(err.Error(), "token") {
		t.Errorf("error = %v", err)
	}
	if _, err := NewClient(ClientConfig{}); err == nil {
		t.Error("no API URL and no in-cluster host must fail")
	}
	if _, err := NewClient(ClientConfig{APIURL: "https://user:pw@example.test"}); err == nil {
		t.Error("credentials in the URL must be refused")
	}
}

func TestTokenFileErrorDoesNotLeakPath(t *testing.T) {
	c, err := NewClient(ClientConfig{APIURL: "http://127.0.0.1:1", TokenFile: "/nonexistent/secret-path/token"})
	if err != nil {
		t.Fatal(err)
	}
	err = c.get(context.Background(), pathNodes, nil, &struct{}{})
	if err == nil || strings.Contains(err.Error(), "secret-path") {
		t.Errorf("err = %v", err)
	}
}
