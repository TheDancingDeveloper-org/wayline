package caddy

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

const fixtureConfig = `{"apps":{"http":{"servers":{"srv0":{"routes":[
 {"match":[{"host":["www.example.org"]}],"handle":[{"handler":"subroute","routes":[
   {"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"100.64.0.5:80"}]}]}]}]},
 {"match":[{"host":["*.example.org"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.9:80"}]}]},
 {"match":[{"host":["static.example.org"]}],"handle":[{"handler":"file_server"}]}
]}}}}}`

func TestFetchRoutes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/config/" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, _ = io.WriteString(w, fixtureConfig)
	}))
	defer srv.Close()
	c := New("edge-caddy", config.Connector{Settings: map[string]string{"admin_url": srv.URL}},
		WithHTTPClient(srv.Client()), WithClock(func() time.Time { return now }))
	topo, err := c.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(topo.Edges) != 1 {
		t.Fatalf("want one route (wildcards and file servers skipped), got %+v", topo.Edges)
	}
	e := topo.Edges[0]
	if e.FromEntityID != "domain:www.example.org" || e.ToEntityID != "upstream:100.64.0.5:80" || e.Kind != "proxy_route" ||
		e.Source != "edge-caddy" || e.Port != 80 {
		t.Errorf("edge %+v", e)
	}
}

func TestParseAccessLogStripsQuery(t *testing.T) {
	line := `{"level":"info","ts":1773144000.25,"logger":"http.log.access","msg":"handled request",
	 "request":{"remote_ip":"172.70.1.1","client_ip":"198.51.100.9","host":"WWW.example.org:443","method":"GET",
	  "uri":"/login?token=abc","headers":{"Cf-Ray":["8a1b-LHR"],"Cookie":["s=1"],"Authorization":["Bearer x"]}},
	 "status":200,"size":512,"duration":0.012,"upstream_addr":"100.64.0.5:80"}`
	ev, err := ParseAccessLog([]byte(line), "edge-caddy", "edge")
	if err != nil {
		t.Fatal(err)
	}
	if ev.Path != "/login" || ev.Host != "www.example.org" || ev.CFRay != "8a1b-LHR" || ev.ClientIP != "198.51.100.9" ||
		ev.UpstreamIP != "100.64.0.5" || ev.DurationMS != 12 || ev.Status != 200 {
		t.Errorf("event %+v", ev)
	}
	if !ev.Time.Equal(time.Unix(1773144000, 250000000).UTC()) {
		t.Errorf("time %v", ev.Time)
	}
	if err := ev.Validate(); err != nil {
		t.Error(err)
	}
	if _, err := ParseAccessLog([]byte(`{"msg":"started"}`), "x", ""); err == nil {
		t.Error("want error for a non-access line")
	}
}
