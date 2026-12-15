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
