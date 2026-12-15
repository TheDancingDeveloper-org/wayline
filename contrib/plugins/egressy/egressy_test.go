package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const statusJSON = `{"schema_version":2,"protection":"enforced","availability":"healthy","extra":{"ignored":true},
"clients":[
 {"container_id":"0123456789abcdef","name":"app-one","ipv4_address":"192.0.2.20","compliant":true,"running":true},
 {"container_id":"fedcba9876543210","name":"app-two","ipv4_address":"192.0.2.21","ipv6_address":"2001:db8::21","compliant":false,"compliance_message":"route mismatch"}
]}`

func statusServer(t *testing.T, hits *int, token string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/status" {
			http.NotFound(w, r)
			return
		}
		if hits != nil {
			*hits++
		}
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(statusJSON))
	}))
}

func TestFetchParsesStatus(t *testing.T) {
	srv := statusServer(t, nil, "tok")
	defer srv.Close()
	st, err := HTTPFetcher{BaseURL: srv.URL, Token: pluginsdk.NewToken("tok")}.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Protection != "enforced" || st.Availability != "healthy" || len(st.Clients) != 2 || !st.Clients[0].Compliant {
		t.Fatalf("status = %+v", st)
	}
}

func TestBadgesCompliantAndNonCompliantByIPAndName(t *testing.T) {
	srv := statusServer(t, nil, "")
	defer srv.Close()
	e := &Enricher{Fetcher: HTTPFetcher{BaseURL: srv.URL}, PublicURL: "https://egressy.example.test/", TTL: time.Minute}
	out, err := e.Enrich(context.Background(), []plugin.Entity{
		{ID: "container:abc", Kind: "container", Name: "APP-ONE"},
		{ID: "host:x", Kind: "host", Name: "x", Labels: map[string]string{"ip": "192.0.2.21"}},
		{ID: "host:y", Kind: "host", Name: "y", Labels: map[string]string{"ip": "2001:db8::21"}},
		{ID: "host:other", Kind: "host", Name: "other", Labels: map[string]string{"ip": "192.0.2.99"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 3 {
		t.Fatalf("enrichments = %d, want 3: %+v", len(out), out)
	}
	want := map[string]string{"container:abc": "compliant", "host:x": "non_compliant", "host:y": "non_compliant"}
	for _, en := range out {
		a := en.Annotations
		if a["vpn_compliance"] != want[en.EntityID] || a["vpn_gateway"] != "egressy" || a["vpn_tunnel_status"] != "healthy" {
			t.Errorf("%s annotations = %v", en.EntityID, a)
		}
		if len(en.Links) != 1 || en.Links[0].Label != "egressy" || en.Links[0].URL != "https://egressy.example.test/" {
			t.Errorf("%s links = %+v", en.EntityID, en.Links)
		}
	}
}

func TestUnsafePublicURLOmitted(t *testing.T) {
	for _, raw := range []string{"", "javascript:alert(1)", "https://u:p@egressy.example.test/", "/relative"} {
		if got := safePublicURL(raw); got != "" {
			t.Errorf("safePublicURL(%q) = %q", raw, got)
		}
	}
}

func TestUnreachableDegradesGracefully(t *testing.T) {
	srv := statusServer(t, nil, "")
	url := srv.URL
	srv.Close() // nothing listens any more

	var logs bytes.Buffer
	e := &Enricher{
		Fetcher: HTTPFetcher{BaseURL: url, Token: pluginsdk.NewToken("egressy-secret")},
		TTL:     time.Minute,
		Logger:  slog.New(slog.NewTextHandler(&logs, nil)),
	}
	h := &pluginsdk.EnricherHandler{Enricher: e}
	front := httptest.NewServer(h)
	defer front.Close()

	body, _ := json.Marshal(pluginsdk.EnrichRequest{Entities: []plugin.Entity{{ID: "host:a", Kind: "host", Name: "app-one"}}})
	resp, err := http.Post(front.URL+"/enrich", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var out pluginsdk.EnrichResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || len(out.Enrichments) != 0 {
		t.Fatalf("response = %+v, %v", out, err)
	}
	if strings.Contains(logs.String(), "egressy-secret") || strings.Contains(logs.String(), url) {
		t.Errorf("log leaks token or URL: %s", logs.String())
	}
}

func TestStatusCachedWithinTTL(t *testing.T) {
	hits := 0
	srv := statusServer(t, &hits, "")
	defer srv.Close()
	now := time.Unix(5_000, 0)
	e := &Enricher{Fetcher: HTTPFetcher{BaseURL: srv.URL}, TTL: 10 * time.Second, Now: func() time.Time { return now }}
	ents := []plugin.Entity{{ID: "host:a", Name: "app-one"}}
	for range 3 {
		if _, err := e.Enrich(context.Background(), ents); err != nil {
			t.Fatal(err)
		}
	}
	if hits != 1 {
		t.Fatalf("fetches = %d, want 1", hits)
	}
	now = now.Add(11 * time.Second)
	if _, err := e.Enrich(context.Background(), ents); err != nil || hits != 2 {
		t.Fatalf("after TTL: hits=%d err=%v", hits, err)
	}
}

const v2JSON = `{"schema_version":2,"protection":"enforced","availability":"healthy","clients":{
 "k8s-b":{"container_id":"k8s-bbbbbbbbbbbbbb","usage_id":"ns/b","name":"beta","ipv4_address":"172.30.0.242","ipv6_address":null,"compliant":false,"running":false,"compliance_message":"enrolled pod is not running"},
 "k8s-a":{"container_id":"","usage_id":"ns/a","name":"alpha","ipv4_address":"172.30.0.241","ipv6_address":"2001:db8::1","compliant":true,"running":true}
}}`

type fakeFetcher struct {
	st  Status
	err error
}

func (f fakeFetcher) Fetch(context.Context) (Status, error) { return f.st, f.err }

func TestDecodeV2ClientsMap(t *testing.T) {
	var st Status
	if err := json.Unmarshal([]byte(v2JSON), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Clients) != 2 || st.Clients[0].Name != "alpha" || st.Clients[1].Name != "beta" {
		t.Fatalf("clients = %+v", st.Clients)
	}
	a := st.Clients[0]
	if a.ContainerID != "k8s-a" || a.UsageID != "ns/a" || !a.Running || a.IPv6 != "2001:db8::1" {
		t.Fatalf("alpha = %+v", a)
	}
	if b := st.Clients[1]; b.IPv6 != "" || b.Running || b.ContainerID != "k8s-bbbbbbbbbbbbbb" {
		t.Fatalf("beta = %+v", b)
	}
}

func TestDecodeClientsArrayAndNull(t *testing.T) {
	var st Status
	if err := json.Unmarshal([]byte(statusJSON), &st); err != nil || len(st.Clients) != 2 {
		t.Fatalf("array: %+v %v", st, err)
	}
	st = Status{}
	if err := json.Unmarshal([]byte(`{"clients":null}`), &st); err != nil || len(st.Clients) != 0 {
		t.Fatalf("null: %+v %v", st, err)
	}
	if err := json.Unmarshal([]byte(`{"clients":"x"}`), &st); err == nil {
		t.Fatal("string clients accepted")
	}
}

func TestSyncEmitsEntitiesAndBindings(t *testing.T) {
	var st Status
	if err := json.Unmarshal([]byte(v2JSON), &st); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(10_000, 0)
	e := &Enricher{Fetcher: fakeFetcher{st: st}, PublicURL: "https://egressy.example.test/", TTL: time.Minute, Now: func() time.Time { return now }}
	top, err := e.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(top.Entities) != 2 || len(top.Bindings) != 3 {
		t.Fatalf("topology = %+v", top)
	}
	en := top.Entities[0]
	l := en.Labels
	if en.ID != "egressy:k8s-a" || en.Kind != "container" || en.Name != "alpha" || en.Source != "egressy" ||
		l["vpn_compliance"] != "compliant" || l["vpn_tunnel_status"] != "healthy" || l["vpn_gateway"] != "egressy" ||
		l["running"] != "true" || l["usage_id"] != "ns/a" || l["ipv4_address"] != "172.30.0.241" ||
		l["ipv6_address"] != "2001:db8::1" || l["link.egressy"] != "https://egressy.example.test/" {
		t.Fatalf("entity = %+v", en)
	}
	if _, ok := top.Entities[0].Labels["vpn_compliance_reason"]; ok || l["vpn_running"] != "true" {
		t.Fatalf("alpha reason/running = %v", l)
	}
	if l := top.Entities[1].Labels; l["vpn_compliance"] != "non_compliant" || l["running"] != "false" ||
		l["vpn_running"] != "false" || l["vpn_compliance_reason"] != "enrolled pod is not running" {
		t.Fatalf("beta labels = %v", l)
	}
	if _, ok := top.Entities[1].Labels["ipv6_address"]; ok {
		t.Error("null ipv6 emitted")
	}
	b := top.Bindings[0]
	if b.EntityID != "egressy:k8s-a" || b.IP != "172.30.0.241" || b.Hostname != "alpha" || b.Priority != 55 ||
		!b.FirstSeen.Equal(now) || !b.LastSeen.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("binding = %+v", b)
	}
}

func TestSyncUnreachableIsEmpty(t *testing.T) {
	e := &Enricher{Fetcher: fakeFetcher{err: context.DeadlineExceeded}, TTL: time.Minute}
	top, err := e.Sync(context.Background())
	if err != nil || len(top.Entities) != 0 || len(top.Bindings) != 0 {
		t.Fatalf("top=%+v err=%v", top, err)
	}
}

func TestEnrichMatchesNameUsageIDIPAndContainerPrefix(t *testing.T) {
	var st Status
	if err := json.Unmarshal([]byte(v2JSON), &st); err != nil {
		t.Fatal(err)
	}
	e := &Enricher{Fetcher: fakeFetcher{st: st}, TTL: time.Minute}
	ents := []plugin.Entity{
		{ID: "x:1", Name: "alpha"},
		{ID: "x:2", Name: "n", Labels: map[string]string{"container": "ns/b"}},
		{ID: "x:3", Name: "n", Labels: map[string]string{"ip": "172.30.0.241"}},
		{ID: "x:4", Name: "k8s-bbbbbbbb"},
		{ID: "x:5", Name: "nomatch"},
	}
	out, err := e.Enrich(context.Background(), ents)
	if err != nil || len(out) != 4 {
		t.Fatalf("out=%+v err=%v", out, err)
	}
}

func TestEnrichCarriesComplianceReason(t *testing.T) {
	var st Status
	if err := json.Unmarshal([]byte(v2JSON), &st); err != nil {
		t.Fatal(err)
	}
	e := &Enricher{Fetcher: fakeFetcher{st: st}, TTL: time.Minute}
	out, err := e.Enrich(context.Background(), []plugin.Entity{
		{ID: "x:beta", Name: "beta"}, {ID: "x:alpha", Name: "alpha"},
	})
	if err != nil || len(out) != 2 {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	if a := out[0].Annotations; a["vpn_compliance_reason"] != "enrolled pod is not running" || a["vpn_running"] != "false" {
		t.Fatalf("beta annotations = %v", a)
	}
	if a := out[1].Annotations; a["vpn_running"] != "true" {
		t.Fatalf("alpha annotations = %v", a)
	} else if _, ok := a["vpn_compliance_reason"]; ok {
		t.Fatalf("alpha has reason: %v", a)
	}
}
