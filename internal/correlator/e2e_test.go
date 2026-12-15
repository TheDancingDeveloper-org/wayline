package correlator_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/netflow"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/netflow/netflowtest"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/opnsense"
	"github.com/TheDancingDeveloper-org/wayline/internal/correlator"
	"github.com/TheDancingDeveloper-org/wayline/internal/store/sqlite"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

var now = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

func openStore(t *testing.T) *sqlite.Store {
	t.Helper()
	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "w.db"), sqlite.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// sink writes connector output to the store, like the server's runner.
type sink struct {
	st      *sqlite.Store
	flowsIn chan int
}

func (s sink) PutTopology(ctx context.Context, t plugin.Topology) error {
	if err := s.st.UpsertZones(ctx, t.Zones); err != nil {
		return err
	}
	if err := s.st.UpsertEntities(ctx, t.Entities); err != nil {
		return err
	}
	if err := s.st.UpsertBindings(ctx, t.Bindings); err != nil {
		return err
	}
	return s.st.UpsertRouteEdges(ctx, t.Edges)
}

func (s sink) PutFlows(ctx context.Context, f []plugin.FlowEvent) error {
	err := s.st.WriteFlows(ctx, f)
	s.flowsIn <- len(f)
	return err
}

func put(t *testing.T, st *sqlite.Store, topo plugin.Topology) {
	t.Helper()
	if err := (sink{st: st}).PutTopology(context.Background(), topo); err != nil {
		t.Fatal(err)
	}
}

// T11: OPNsense ARP/DHCP + NetFlow v9 resolve a flow to the LAN device.
func TestT11OPNsenseLeasesAndNetFlowV9(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/diagnostics/interface/getArp":
			_, _ = io.WriteString(w, `[{"mac":"aa:bb:cc:00:11:22","ip":"192.168.1.20","intf":"igb1","hostname":"nas","expired":false}]`)
		case "/api/dnsmasq/leases/search":
			_, _ = io.WriteString(w, `{"rows":[{"address":"192.168.1.20","hwaddr":"aa:bb:cc:00:11:22","hostname":"nas"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()
	opn, err := opnsense.New("opnsense", config.Connector{Settings: map[string]string{"url": api.URL},
		Secrets: map[string]config.Secret{"api_key": config.NewSecret("k"), "api_secret": config.NewSecret("s")}},
		opnsense.WithHTTPClient(api.Client()), opnsense.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	sk := sink{st: st, flowsIn: make(chan int, 1)}
	if err := opn.Sync(ctx, sk); err != nil {
		t.Fatal(err)
	}

	src := netflow.NewListener("opnsense-netflow", "127.0.0.1:0", "opnsense", nil)
	addr, err := src.Listen()
	if err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- src.Run(rctx, sk) }()
	conn, err := net.Dial("udp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	export := now.Add(time.Minute)
	pkt := netflowtest.V9(export, 100000, 1, 256, true, netflowtest.Flow{Src: "192.168.1.20", Dst: "198.51.100.7",
		SrcPort: 50000, DstPort: 443, Proto: 6, Bytes: 9000, Packets: 10, First: 95000, Last: 99000})
	if _, err := conn.Write(pkt); err != nil {
		t.Fatal(err)
	}
	if n := <-sk.flowsIn; n != 1 {
		t.Fatalf("decoded %d flows", n)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	flows, err := st.QueryFlows(ctx, plugin.FlowQuery{TimeRange: plugin.TimeRange{From: now, To: now.Add(time.Hour)}})
	if err != nil || len(flows) != 1 {
		t.Fatalf("stored flows %v %v", flows, err)
	}
	f := flows[0]
	if f.Observer != "opnsense" || f.Bytes != 9000 {
		t.Errorf("flow %+v", f)
	}
	topo, err := correlator.LoadTopology(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	res, err := correlator.Resolve(ctx, st, topo, f.SrcIP, f.Time)
	if err != nil {
		t.Fatal(err)
	}
	if res.Binding.MAC != "aa:bb:cc:00:11:22" || res.Binding.Hostname != "nas" || res.Entity == nil || res.Entity.Name != "nas" {
		t.Errorf("resolution %+v", res)
	}
	if res.Binding.Priority != opnsense.PriorityDHCP {
		t.Errorf("DHCP lease should outrank ARP, got source %s", res.Binding.Source)
	}
	// Temporal: before the device was seen the address resolves to nobody.
	if _, err := correlator.Resolve(ctx, st, topo, f.SrcIP, now.Add(-time.Hour)); !errors.Is(err, plugin.ErrNotFound) {
		t.Errorf("historical lookup: %v", err)
	}
}

// T12: the same flow from OPNsense NetFlow and a host agent counts once in
// the estate view and keeps both observers.
func TestT12MultiObserverDedup(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	t0 := now.Add(10 * time.Second)
	flows := []plugin.FlowEvent{
		{Time: t0, Observer: "opnsense", SrcIP: "192.168.1.20", DstIP: "198.51.100.7", SrcPort: 50000, DstPort: 443, Protocol: "tcp", Bytes: 9000, Packets: 10},
		// The host agent reports the same connection, from the reply side.
		{Time: t0.Add(2 * time.Second), Observer: "agent:nas", SrcIP: "198.51.100.7", DstIP: "192.168.1.20", SrcPort: 443, DstPort: 50000, Protocol: "tcp", Bytes: 9100, Packets: 11},
		{Time: t0, Observer: "agent:nas", SrcIP: "192.168.1.20", DstIP: "198.51.100.8", SrcPort: 50001, DstPort: 443, Protocol: "tcp", Bytes: 100, Packets: 1},
	}
	if err := st.WriteFlows(ctx, flows); err != nil {
		t.Fatal(err)
	}
	got, err := st.QueryFlows(ctx, plugin.FlowQuery{TimeRange: plugin.TimeRange{From: now, To: now.Add(time.Hour)}})
	if err != nil {
		t.Fatal(err)
	}
	ds := correlator.DeduplicateFlows(got, time.Minute)
	if len(ds) != 2 {
		t.Fatalf("want 2 estate flows, got %d: %+v", len(ds), ds)
	}
	var shared correlator.DedupFlow
	for _, d := range ds {
		if len(d.Observers) == 2 {
			shared = d
		}
	}
	if !slices.Equal(shared.Observers, []string{"agent:nas", "opnsense"}) {
		t.Fatalf("observers %v", shared.Observers)
	}
	if shared.Bytes != 9100 || shared.Packets != 11 {
		t.Errorf("estate total double counted or lost: %+v", shared)
	}
	var estate int64
	for _, d := range ds {
		estate += d.Bytes
	}
	if estate != 9200 {
		t.Errorf("estate bytes %d, want 9200", estate)
	}
	tot := correlator.ObserverTotals(ds)
	if tot["opnsense"].Bytes != 9000 || tot["agent:nas"].Bytes != 9200 || tot["agent:nas"].Flows != 2 {
		t.Errorf("per-observer views %+v", tot)
	}
}

// estate builds the declared topology: Cloudflare DNS -> edge proxy (over
// Tailscale) -> internal proxy -> landing host.
func estate(t *testing.T, st *sqlite.Store) {
	t.Helper()
	ent := func(id, kind, name, source string, labels map[string]string) plugin.Entity {
		return plugin.Entity{ID: id, Kind: kind, Name: name, Source: source, Labels: labels, UpdatedAt: now}
	}
	bind := func(id, ip string, prio int) plugin.AddressBinding {
		return plugin.AddressBinding{EntityID: id, IP: ip, Source: "test", Priority: prio, FirstSeen: now.Add(-time.Hour), LastSeen: now.Add(time.Hour)}
	}
	edge := func(id, from, to, kind, source string) plugin.RouteEdge {
		return plugin.RouteEdge{ID: id, FromEntityID: from, ToEntityID: to, Kind: kind, Source: source, UpdatedAt: now}
	}
	put(t, st, plugin.Topology{
		Entities: []plugin.Entity{
			ent("domain:www.example.org", "domain", "www.example.org", "cloudflare", map[string]string{"zone": "example.org"}),
			ent("ip:203.0.113.10", "address", "203.0.113.10", "cloudflare", map[string]string{"ip": "203.0.113.10"}),
			ent("domain:dangling.example.org", "domain", "dangling.example.org", "cloudflare", map[string]string{"zone": "example.org"}),
			ent("ip:203.0.113.99", "address", "203.0.113.99", "cloudflare", map[string]string{"ip": "203.0.113.99"}),
			ent("domain:gone.example.org", "domain", "gone.example.org", "cloudflare", map[string]string{"zone": "example.org"}),
			ent("upstream:10.0.0.77:80", "upstream", "10.0.0.77:80", "cloudflare", nil),
			ent("tailscale:nEdge", "host", "edge", "tailscale", nil),
			ent("tailscale:nInt", "host", "internal", "tailscale", nil),
			ent("upstream:100.64.0.5:80", "upstream", "100.64.0.5:80", "caddy", map[string]string{"ip": "100.64.0.5"}),
			ent("upstream:10.0.0.5:8080", "upstream", "10.0.0.5:8080", "traefik", map[string]string{"ip": "10.0.0.5"}),
			ent("device:aa:bb:cc:00:11:22", "device", "app-server", "opnsense", nil),
		},
		Bindings: []plugin.AddressBinding{
			bind("tailscale:nEdge", "203.0.113.10", 80),
			bind("tailscale:nInt", "100.64.0.5", 80),
			bind("device:aa:bb:cc:00:11:22", "10.0.0.5", 60),
		},
		Edges: []plugin.RouteEdge{
			edge("cf-dns:r1", "domain:www.example.org", "ip:203.0.113.10", "cloudflare_dns", "cloudflare"),
			edge("cf-dns:r2", "domain:dangling.example.org", "ip:203.0.113.99", "cloudflare_dns", "cloudflare"),
			edge("cf-tunnel:t:gone", "domain:gone.example.org", "upstream:10.0.0.77:80", "cloudflare_tunnel", "cloudflare"),
			edge("edge:www", "domain:www.example.org", "upstream:100.64.0.5:80", "proxy_route", "edge"),
			edge("internal:www", "domain:www.example.org", "upstream:10.0.0.5:8080", "proxy_route", "internal"),
		},
	})
}

func hopsOf(tr plugin.RequestTrace) (ids, joins []string) {
	for _, h := range tr.Hops {
		ids = append(ids, h.EntityID)
		joins = append(joins, h.JoinedBy)
	}
	return ids, joins
}

// T13: a 3-hop CF-Ray request stitches Cloudflare -> edge -> internal ->
// landing, with X-Request-Id and heuristic fallbacks.
func TestT13RequestPathStitching(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	estate(t, st)
	t0 := now.Add(time.Minute)
	ms := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Millisecond) }
	events := []plugin.HttpEvent{
		// Logged at completion: the internal hop finishes first.
		{Time: ms(45), Observer: "internal", Host: "www.example.org", Method: "GET", Path: "/", Status: 200, DurationMS: 30, UpstreamIP: "10.0.0.5", CFRay: "8a1b-LHR"},
		{Time: ms(50), Observer: "edge", Side: "edge", Host: "www.example.org", Method: "GET", Path: "/", Status: 200, DurationMS: 45, UpstreamIP: "100.64.0.5", CFRay: "8a1b-LHR"},
		// X-Request-Id only.
		{Time: ms(5000), Observer: "edge", Side: "edge", Host: "www.example.org", Method: "GET", Path: "/a", Status: 200, DurationMS: 20, UpstreamIP: "100.64.0.5", RequestID: "rid-7"},
		{Time: ms(5010), Observer: "internal", Host: "www.example.org", Method: "GET", Path: "/a", Status: 200, DurationMS: 10, UpstreamIP: "10.0.0.5", RequestID: "rid-7"},
		// No identifiers: heuristic.
		{Time: ms(9000), Observer: "edge", Side: "edge", Host: "www.example.org", Method: "GET", Path: "/b", Status: 404, DurationMS: 20, UpstreamIP: "100.64.0.5"},
		{Time: ms(9500), Observer: "internal", Host: "www.example.org", Method: "GET", Path: "/b", Status: 404, DurationMS: 10, UpstreamIP: "10.0.0.5"},
		// Same shape, outside the window: its own trace.
		{Time: ms(20000), Observer: "internal", Host: "www.example.org", Method: "GET", Path: "/b", Status: 404, DurationMS: 10, UpstreamIP: "10.0.0.5"},
	}
	if err := st.WriteHTTP(ctx, events); err != nil {
		t.Fatal(err)
	}
	stored, err := st.QueryHTTP(ctx, plugin.HTTPQuery{TimeRange: plugin.TimeRange{From: now, To: now.Add(time.Hour)}})
	if err != nil {
		t.Fatal(err)
	}
	topo, err := correlator.LoadTopology(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	traces, err := correlator.StitchTraces(ctx, st, topo, stored, correlator.StitchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(traces) != 4 {
		t.Fatalf("want 4 traces, got %d: %+v", len(traces), traces)
	}
	byID := map[string]plugin.RequestTrace{}
	for _, tr := range traces {
		byID[tr.ID] = tr
	}
	wantPath := []string{"domain:www.example.org", "tailscale:nEdge", "tailscale:nInt", "device:aa:bb:cc:00:11:22"}

	ray := byID["cf_ray:8a1b-LHR"]
	ids, joins := hopsOf(ray)
	if !slices.Equal(ids, wantPath) {
		t.Errorf("cf_ray hops %v, want %v", ids, wantPath)
	}
	if !slices.Equal(joins, []string{"cf_ray", "", "cf_ray", "cf_ray"}) {
		t.Errorf("cf_ray joins %v", joins)
	}
	if ray.Hops[0].Observer != "cloudflare" || ray.Hops[1].Side != "edge" || ray.Hops[3].Side != "landing" {
		t.Errorf("cf_ray hop roles %+v", ray.Hops)
	}

	rid := byID["request_id:rid-7"]
	if ids, joins := hopsOf(rid); !slices.Equal(ids, wantPath) || joins[2] != "request_id" {
		t.Errorf("request_id trace %v %v", ids, joins)
	}

	var heur, lone []plugin.RequestTrace
	for _, tr := range traces {
		if tr.Path == "/b" {
			if len(tr.Hops) == 4 {
				heur = append(heur, tr)
			} else {
				lone = append(lone, tr)
			}
		}
	}
	if len(heur) != 1 || len(lone) != 1 {
		t.Fatalf("heuristic traces %+v / %+v", heur, lone)
	}
	if ids, joins := hopsOf(heur[0]); !slices.Equal(ids, wantPath) || joins[2] != "heuristic" {
		t.Errorf("heuristic trace %v %v", ids, joins)
	}
}

// T14: dangling Cloudflare records and unmapped Host traffic raise
// anomalies, once each.
func TestT14DanglingDNSAndUnmappedHost(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	estate(t, st)
	events := []plugin.HttpEvent{
		{Time: now, Observer: "edge", Host: "www.example.org", Method: "GET", Path: "/", Status: 200},
		{Time: now, Observer: "edge", Host: "unknown.example.org", Method: "GET", Path: "/", Status: 502},
		{Time: now.Add(time.Second), Observer: "edge", Host: "unknown.example.org", Method: "GET", Path: "/x", Status: 502},
	}
	for range 2 { // detection is idempotent
		got, err := correlator.DetectAnomalies(ctx, st, events, now)
		if err != nil {
			t.Fatal(err)
		}
		var subjects []string
		for _, a := range got {
			subjects = append(subjects, a.Kind+":"+a.Subject)
		}
		want := []string{"dangling_dns:dangling.example.org", "dangling_dns:gone.example.org", "unmapped_host:unknown.example.org"}
		if !slices.Equal(subjects, want) {
			t.Errorf("anomalies %v, want %v", subjects, want)
		}
	}
	stored, err := st.ListAnomalies(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 3 {
		t.Errorf("stored %d anomalies, want 3 (deduplicated)", len(stored))
	}
}
