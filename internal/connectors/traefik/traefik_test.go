package traefik

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
)

var now = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

func TestRuleHosts(t *testing.T) {
	got := RuleHosts("Host(`a.example.org`, `b.example.org`) && PathPrefix(`/api`) || Host(`c.example.org`)")
	if !slices.Equal(got, []string{"a.example.org", "b.example.org", "c.example.org"}) {
		t.Errorf("got %v", got)
	}
}

func TestFetchRoutes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/http/routers":
			_, _ = io.WriteString(w, `[
			 {"name":"app@docker","rule":"Host(`+"`app.example.org`"+`)","service":"app","status":"enabled"},
			 {"name":"off@file","rule":"Host(`+"`off.example.org`"+`)","service":"off@file","status":"disabled"}]`)
		case "/api/http/services":
			_, _ = io.WriteString(w, `[{"name":"app@docker","loadBalancer":{"servers":[{"url":"http://10.0.0.5:8080"}]}},
			 {"name":"off@file","loadBalancer":{"servers":[{"url":"http://10.0.0.6"}]}}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := New("traefik", config.Connector{Settings: map[string]string{"api_url": srv.URL}},
		WithHTTPClient(srv.Client()), WithClock(func() time.Time { return now }))
	topo, err := c.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(topo.Edges) != 1 {
		t.Fatalf("edges %+v", topo.Edges)
	}
	if e := topo.Edges[0]; e.FromEntityID != "domain:app.example.org" || e.ToEntityID != "upstream:10.0.0.5:8080" || e.Port != 8080 {
		t.Errorf("edge %+v", e)
	}
}

func TestParseAccessLog(t *testing.T) {
	line := `{"ClientHost":"100.64.0.1","RequestHost":"app.example.org","RequestMethod":"POST","RequestPath":"/api/x?id=1",
	 "DownstreamStatus":201,"DownstreamContentSize":42,"Duration":5000000,"ServiceURL":"http://10.0.0.5:8080",
	 "StartUTC":"2026-03-10T12:00:00.1Z","request_Cf-Ray":"8a1b-LHR","request_X-Request-Id":"rid-1"}`
	ev, err := ParseAccessLog([]byte(line), "internal", "backend")
	if err != nil {
		t.Fatal(err)
	}
	if ev.Path != "/api/x" || ev.UpstreamIP != "10.0.0.5" || ev.DurationMS != 5 || ev.CFRay != "8a1b-LHR" ||
		ev.RequestID != "rid-1" || ev.ClientIP != "100.64.0.1" || ev.Status != 201 {
		t.Errorf("event %+v", ev)
	}
	if err := ev.Validate(); err != nil {
		t.Error(err)
	}
}
