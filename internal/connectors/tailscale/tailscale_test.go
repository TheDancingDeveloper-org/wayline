package tailscale

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
)

var now = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

func TestFetchDevices(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tskey-SECRET" || r.URL.Path != "/api/v2/tailnet/example.com/devices" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"devices":[
			{"id":"1","nodeId":"nAbc","name":"edge.tail1234.ts.net","hostname":"edge","os":"linux",
			 "addresses":["100.64.0.1","fd7a:115c:a1e0::1"],"tags":["tag:server","tag:edge"],
			 "enabledRoutes":["10.0.0.0/24"],"connectedToControl":true},
			{"id":"2","nodeId":"nDef","name":"laptop.tail1234.ts.net","hostname":"laptop","os":"macOS",
			 "addresses":["100.64.0.2"],"connectedToControl":false}]}`)
	}))
	defer srv.Close()
	c, err := New("tailscale", config.Connector{Settings: map[string]string{"api_base": srv.URL, "tailnet": "example.com"},
		Secrets: map[string]config.Secret{"api_key": config.NewSecret("tskey-SECRET")}},
		WithHTTPClient(srv.Client()), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	topo, err := c.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(topo.Entities) != 2 || len(topo.Bindings) != 3 {
		t.Fatalf("got %d entities, %d bindings", len(topo.Entities), len(topo.Bindings))
	}
	e := topo.Entities[0]
	if e.ID != "tailscale:nAbc" || e.Name != "edge" || e.Labels["tags"] != "tag:edge,tag:server" ||
		e.Labels["routes"] != "10.0.0.0/24" || e.Labels["online"] != "true" || e.ZoneID != "tailnet" {
		t.Errorf("edge entity %+v", e)
	}
	if topo.Entities[1].Labels["online"] != "false" {
		t.Errorf("laptop online label %q", topo.Entities[1].Labels["online"])
	}
	for _, b := range topo.Bindings {
		if b.Priority != Priority || b.Validate() != nil {
			t.Errorf("binding %+v", b)
		}
	}
}
