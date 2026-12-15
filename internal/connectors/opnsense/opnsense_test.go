package opnsense

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

var now = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

// Fixture responses shared with the end-to-end tests.
const (
	FixtureARP     = `[{"mac":"AA-BB-CC-00-11-22","ip":"192.168.1.20","intf":"igb1","hostname":"nas","manufacturer":"Acme","expired":false},{"mac":"aa:bb:cc:00:11:99","ip":"192.168.1.99","intf":"igb1","hostname":"?","expired":true}]`
	FixtureLeases  = `{"rows":[{"address":"192.168.1.21","hwaddr":"aa:bb:cc:00:11:33","hostname":"printer","expire":1773190800,"if":"igb1"}]}`
	FixtureUnbound = `{"rows":[{"enabled":"1","hostname":"grafana","domain":"lan","rr":"A","server":"192.168.1.30"},{"enabled":"0","hostname":"old","domain":"lan","rr":"A","server":"192.168.1.31"}]}`
)

func server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "KEY" || p != "SECRET-xyz" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case pathARP:
			_, _ = io.WriteString(w, FixtureARP)
		case pathDnsmasqLeases:
			_, _ = io.WriteString(w, FixtureLeases)
		case pathUnbound:
			_, _ = io.WriteString(w, FixtureUnbound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchARPLeasesAndOverrides(t *testing.T) {
	srv := server(t)
	c, err := New("opnsense", config.Connector{Settings: map[string]string{"url": srv.URL},
		Secrets: map[string]config.Secret{"api_key": config.NewSecret("KEY"), "api_secret": config.NewSecret("SECRET-xyz")}},
		WithHTTPClient(srv.Client()), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	topo, err := c.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ents := map[string]plugin.Entity{}
	for _, e := range topo.Entities {
		ents[e.ID] = e
	}
	if e := ents["device:aa:bb:cc:00:11:22"]; e.Name != "nas" || e.Labels["vendor"] != "Acme" {
		t.Errorf("nas device: %+v", e)
	}
	if e := ents["device:aa:bb:cc:00:11:33"]; e.Name != "printer" {
		t.Errorf("printer device: %+v", e)
	}
	if _, ok := ents["device:aa:bb:cc:00:11:99"]; ok {
		t.Error("expired ARP entry must be skipped")
	}
	if _, ok := ents["host:grafana.lan"]; !ok {
		t.Error("unbound override missing")
	}
	if _, ok := ents["host:old.lan"]; ok {
		t.Error("disabled override must be skipped")
	}
	byIP := map[string]plugin.AddressBinding{}
	for _, b := range topo.Bindings {
		if err := b.Validate(); err != nil {
			t.Errorf("binding invalid: %v", err)
		}
		byIP[b.IP] = b
	}
	if b := byIP["192.168.1.20"]; b.Priority != PriorityARP || b.MAC != "aa:bb:cc:00:11:22" || b.Hostname != "nas" {
		t.Errorf("arp binding %+v", b)
	}
	if b := byIP["192.168.1.21"]; b.Priority != PriorityDHCP || !b.LastSeen.Equal(time.Unix(1773190800, 0)) {
		t.Errorf("dhcp binding %+v", b)
	}
	if b := byIP["192.168.1.30"]; b.Priority != PriorityUnbound {
		t.Errorf("unbound binding %+v", b)
	}
}

func TestNewValidates(t *testing.T) {
	if _, err := New("o", config.Connector{Settings: map[string]string{"url": "http://x"}}); err == nil {
		t.Error("want error without credentials")
	}
	if _, err := New("o", config.Connector{}); err == nil {
		t.Error("want error without url")
	}
}
