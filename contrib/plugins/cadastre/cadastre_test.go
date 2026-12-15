package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const inventoryJSON = `{"hosts":[{"name":"host-a.example.test","aliases":["host-a","Edge-A"],
"ips":["192.0.2.10"],"role":"edge","site":"site-1","services":["proxy","dns"],
"inventory_url":"https://inventory.example.test/hosts/host-a"},
{"name":"host-b","role":"db","inventory_url":"javascript:alert(1)"}]}`

const inventoryYAML = `
hosts:
  - name: host-a.example.test
    aliases: [host-a, Edge-A]
    ips: [192.0.2.10]
    role: edge
    site: site-1
    services: [proxy, dns]
    inventory_url: https://inventory.example.test/hosts/host-a
  - name: host-b
    role: db
    inventory_url: "javascript:alert(1)"
`

func TestFileLoaderAndAliasMatching(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inv.yaml")
	if err := os.WriteFile(path, []byte(inventoryYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &Plugin{Loader: FileLoader{Path: path}, TTL: time.Minute}
	out, err := p.Enrich(context.Background(), []plugin.Entity{
		{ID: "host:HOST-A", Kind: "host", Name: "HOST-A"},
		{ID: "host:x", Kind: "host", Name: "x", Labels: map[string]string{"ip": "192.0.2.10"}},
		{ID: "host:unknown", Kind: "host", Name: "unknown"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("enrichments = %d, want 2: %+v", len(out), out)
	}
	for _, e := range out {
		a := e.Annotations
		if a["canonical_name"] != "host-a.example.test" || a["role"] != "edge" || a["site"] != "site-1" || a["services"] != "proxy,dns" {
			t.Errorf("annotations = %v", a)
		}
		if len(e.Links) != 1 || e.Links[0].Label != "inventory" || e.Links[0].URL != "https://inventory.example.test/hosts/host-a" {
			t.Errorf("links = %+v", e.Links)
		}
	}
}

func TestUnsafeLinkDropped(t *testing.T) {
	idx := NewIndex(Inventory{Hosts: []Host{
		{Name: "host-b", InventoryURL: "javascript:alert(1)"},
		{Name: "host-c", InventoryURL: "https://user:pw@inventory.example.test/c"},
	}})
	out := idx.Enrich([]plugin.Entity{{ID: "host:host-b", Name: "host-b"}, {ID: "host:host-c", Name: "host-c"}})
	if len(out) != 2 {
		t.Fatalf("enrichments = %d", len(out))
	}
	for _, e := range out {
		if len(e.Links) != 0 {
			t.Errorf("unsafe link kept: %+v", e.Links)
		}
	}
}

func TestHTTPLoaderSendsTokenAndRedactsErrors(t *testing.T) {
	const secret = "s3cr3t-inventory-token"
	var gotAuth string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if status != http.StatusOK {
			http.Error(w, "denied "+secret, status)
			return
		}
		_, _ = w.Write([]byte(inventoryJSON))
	}))
	defer srv.Close()

	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	l := HTTPLoader{URL: srv.URL, Token: pluginsdk.NewToken(secret)}
	inv, err := l.Load(context.Background())
	if err != nil || len(inv.Hosts) != 2 {
		t.Fatalf("load = %+v, %v", inv, err)
	}
	if gotAuth != "Bearer "+secret {
		t.Errorf("Authorization = %q", gotAuth)
	}
	status = http.StatusForbidden
	_, err = l.Load(context.Background())
	if err == nil {
		t.Fatal("want error")
	}
	log.Error("load failed", "err", err, "token", l.Token)
	if strings.Contains(err.Error(), secret) || strings.Contains(logs.String(), secret) {
		t.Errorf("token leaked: %v / %s", err, logs.String())
	}
}

type countingLoader struct {
	calls int
	fail  bool
}

func (c *countingLoader) Load(context.Context) (Inventory, error) {
	c.calls++
	if c.fail {
		return Inventory{}, errors.New("down")
	}
	return Inventory{Hosts: []Host{{Name: "host-a", Role: "edge"}}}, nil
}

func TestCacheTTLAndStaleOnFailure(t *testing.T) {
	now := time.Unix(1_000, 0)
	l := &countingLoader{}
	p := &Plugin{Loader: l, TTL: time.Minute, Now: func() time.Time { return now }}
	e := []plugin.Entity{{ID: "host:host-a", Name: "host-a"}}
	for range 3 {
		if out, err := p.Enrich(context.Background(), e); err != nil || len(out) != 1 {
			t.Fatalf("enrich = %v, %v", out, err)
		}
	}
	if l.calls != 1 {
		t.Fatalf("loads = %d, want 1 within TTL", l.calls)
	}
	now = now.Add(2 * time.Minute)
	l.fail = true
	if out, err := p.Enrich(context.Background(), e); err != nil || len(out) != 1 {
		t.Fatalf("stale enrich = %v, %v", out, err)
	}
	if l.calls != 2 {
		t.Fatalf("loads = %d, want reload after TTL", l.calls)
	}
}

func TestHandlerRequiresToken(t *testing.T) {
	p := &Plugin{Loader: &countingLoader{}, TTL: time.Minute}
	h := &pluginsdk.EnricherHandler{Token: pluginsdk.NewToken("wl-hook"), Syncer: p, Enricher: p}
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/sync")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/sync", nil)
	req.Header.Set("Authorization", "Bearer wl-hook")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("with token: %d", resp.StatusCode)
	}
}
