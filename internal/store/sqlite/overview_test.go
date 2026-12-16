package sqlite

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func TestSeriesStep(t *testing.T) {
	for _, c := range []struct {
		span time.Duration
		want time.Duration
	}{
		{15 * time.Minute, time.Minute},
		{30 * time.Minute, time.Minute},
		{time.Hour, 5 * time.Minute},
		{2 * time.Hour, 5 * time.Minute},
		{6 * time.Hour, 15 * time.Minute},
		{12 * time.Hour, 15 * time.Minute},
		{24 * time.Hour, time.Hour},
		{48 * time.Hour, time.Hour},
		{72 * time.Hour, 6 * time.Hour},
		{30 * 24 * time.Hour, 12 * time.Hour},
	} {
		got := seriesStep(c.span)
		if got != c.want {
			t.Errorf("seriesStep(%s) = %s, want %s", c.span, got, c.want)
		}
		if n := int(c.span/got) + 1; n > maxSeriesPoints+1 {
			t.Errorf("seriesStep(%s) gives %d points", c.span, n)
		}
	}
}

func TestOverviewDetail(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	at := base.Add(-20 * time.Minute)
	if err := s.UpsertEntities(ctx, []plugin.Entity{
		{ID: "k8s:web", Kind: "pod", Name: "web-1", Source: "k8s"},
		{ID: "k8s:db", Kind: "pod", Name: "db-1", Source: "k8s"},
		{ID: "docker:cache", Kind: "container", Name: "cache", Source: "docker"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertBindings(ctx, []plugin.AddressBinding{
		{EntityID: "k8s:web", IP: "10.0.0.5", Source: "k8s", FirstSeen: base.Add(-time.Hour), LastSeen: base},
	}); err != nil {
		t.Fatal(err)
	}
	flows := []plugin.FlowEvent{
		{Time: at, Observer: "fw", SrcIP: "203.0.113.9", DstIP: "10.0.0.5", DstPort: 443, Protocol: "tcp", Bytes: 1000, Packets: 10},
		{Time: at, Observer: "fw", SrcIP: "203.0.113.9", DstIP: "10.0.0.5", DstPort: 443, Protocol: "tcp", Bytes: 500, Packets: 5},
		{Time: at.Add(10 * time.Minute), Observer: "fw", SrcIP: "10.0.0.5", DstIP: "198.51.100.7", DstPort: 443, Protocol: "tcp", Bytes: 300, Packets: 3},
		{Time: at, Observer: "fw", SrcIP: "10.0.0.5", DstIP: "10.0.0.6", DstPort: 5432, Protocol: "tcp", Bytes: 200, Packets: 2},
	}
	if err := s.WriteFlows(ctx, flows); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteHTTP(ctx, []plugin.HttpEvent{
		{Time: at, Observer: "edge", Host: "a.example", Method: "GET", Path: "/", Status: 200, DurationMS: 10},
		{Time: at, Observer: "edge", Host: "a.example", Method: "GET", Path: "/", Status: 301, DurationMS: 20},
		{Time: at, Observer: "edge", Host: "a.example", Method: "GET", Path: "/x", Status: 404, DurationMS: 30},
		{Time: at.Add(10 * time.Minute), Observer: "edge", Host: "b.example", Method: "GET", Path: "/", Status: 502, DurationMS: 40},
	}); err != nil {
		t.Fatal(err)
	}
	o, err := s.Overview(ctx, plugin.TimeRange{From: base.Add(-time.Hour), To: base})
	if err != nil {
		t.Fatal(err)
	}
	if o.FlowBytes != 2000 || o.HTTPRequests != 4 || o.HTTPErrors != 1 {
		t.Fatalf("existing fields changed: %+v", o)
	}
	wantDir := plugin.DirectionTotals{IngressBytes: 1500, IngressFlows: 2, EgressBytes: 300, EgressFlows: 1, EastWestBytes: 200, EastWestFlows: 1}
	if o.DirectionTotals != wantDir {
		t.Fatalf("direction totals = %+v, want %+v", o.DirectionTotals, wantDir)
	}
	if o.HTTPStatus != (plugin.HTTPStatusTotals{S2xx: 1, S3xx: 1, S4xx: 1, S5xx: 1, AvgDurationMS: 25}) {
		t.Fatalf("http status = %+v", o.HTTPStatus)
	}
	// One hour at 5m buckets, plus the bucket holding the end.
	if len(o.Series) < 12 || len(o.Series) > 13 {
		t.Fatalf("series has %d points", len(o.Series))
	}
	var fb, ib, eb, hr, he int64
	for _, p := range o.Series {
		fb, ib, eb, hr, he = fb+p.FlowBytes, ib+p.IngressBytes, eb+p.EgressBytes, hr+p.HTTPRequests, he+p.HTTPErrors
	}
	if fb != 2000 || ib != 1500 || eb != 300 || hr != 4 || he != 1 {
		t.Fatalf("series sums = %d %d %d %d %d", fb, ib, eb, hr, he)
	}
	if len(o.TopTalkers) == 0 || o.TopTalkers[0].IP != "10.0.0.5" || o.TopTalkers[0].Bytes != 2000 ||
		o.TopTalkers[0].Name != "web-1" || o.TopTalkers[0].EntityID != "k8s:web" || o.TopTalkers[0].Kind != "pod" ||
		o.TopTalkers[0].Direction != "ingress" || o.TopTalkers[0].Flows != 4 {
		t.Fatalf("top talkers = %+v", o.TopTalkers)
	}
	if len(o.TopTalkers) > 8 {
		t.Fatalf("%d talkers", len(o.TopTalkers))
	}
	if o.EntityCounts.BySource["k8s"] != 2 || o.EntityCounts.BySource["docker"] != 1 ||
		o.EntityCounts.ByKind["pod"] != 2 || o.EntityCounts.ByKind["container"] != 1 {
		t.Fatalf("entity counts = %+v", o.EntityCounts)
	}
	// An empty range still answers with empty collections, never null.
	empty, err := s.Overview(ctx, plugin.TimeRange{From: base.AddDate(0, 0, -400), To: base.AddDate(0, 0, -399)})
	if err != nil || empty.Series == nil || empty.TopTalkers == nil || empty.EntityCounts.BySource == nil {
		t.Fatalf("empty overview = %+v, %v", empty, err)
	}
}

func TestTopTalkerTargetsAndPorts(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	at := base.Add(-20 * time.Minute)
	if err := s.UpsertEntities(ctx, []plugin.Entity{{ID: "host:a", Kind: "host", Name: "host-a", Source: "docker"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertBindings(ctx, []plugin.AddressBinding{
		{EntityID: "host:a", IP: "192.168.1.216", Source: "docker", FirstSeen: base.Add(-time.Hour), LastSeen: base},
	}); err != nil {
		t.Fatal(err)
	}
	// A download: a small request out to the service port, a large return leg
	// whose destination is the client's ephemeral port.
	if err := s.WriteFlows(ctx, []plugin.FlowEvent{
		{Time: at, Observer: "fw", SrcIP: "192.168.1.216", DstIP: "203.0.113.9", DstPort: 563, Protocol: "tcp", Bytes: 100, Packets: 1},
		{Time: at, Observer: "fw", SrcIP: "203.0.113.9", DstIP: "192.168.1.216", DstPort: 59546, Protocol: "tcp", Bytes: 5000, Packets: 5},
	}); err != nil {
		t.Fatal(err)
	}
	o, err := s.Overview(ctx, plugin.TimeRange{From: base.Add(-time.Hour), To: base})
	if err != nil {
		t.Fatal(err)
	}
	var ext *plugin.TopTalker
	for i := range o.TopTalkers {
		if o.TopTalkers[i].IP == "203.0.113.9" {
			ext = &o.TopTalkers[i]
		}
	}
	if ext == nil {
		t.Fatalf("no external talker: %+v", o.TopTalkers)
	}
	if len(ext.Targets) != 1 || ext.Targets[0].IP != "192.168.1.216" || ext.Targets[0].Name != "host-a" ||
		ext.Targets[0].EntityID != "host:a" || ext.Targets[0].Bytes != 5100 || ext.Targets[0].Flows != 2 {
		t.Fatalf("targets = %+v", ext.Targets)
	}
	if len(ext.TopPorts) != 1 || ext.TopPorts[0].Port != "tcp/563" || ext.TopPorts[0].Bytes != 5100 {
		t.Fatalf("top ports = %+v", ext.TopPorts)
	}
	b, err := json.Marshal(ext)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"ip", "direction", "bytes", "flows", "targets", "top_ports"} {
		if _, ok := m[k]; !ok {
			t.Errorf("json missing %q: %s", k, b)
		}
	}
}

// A 24h overview reads the 1h rollups: totals match the 1m view of the same
// events (given hour-aligned data) and the Domains count stays exact.
func TestOverview24hUsesHourRollups(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	at := base.Add(-3 * time.Hour)
	if err := s.WriteFlows(ctx, []plugin.FlowEvent{
		{Time: at, Observer: "fw", SrcIP: "203.0.113.9", DstIP: "10.0.0.5", DstPort: 443, Protocol: "tcp", Bytes: 1000, Packets: 10},
		{Time: at.Add(7 * time.Minute), Observer: "fw", SrcIP: "10.0.0.5", DstIP: "198.51.100.7", DstPort: 443, Protocol: "tcp", Bytes: 300, Packets: 3},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteHTTP(ctx, []plugin.HttpEvent{
		{Time: at, Observer: "edge", Host: "a.example", Method: "GET", Path: "/", Status: 200, DurationMS: 10},
		{Time: at, Observer: "edge", Host: "b.example", Method: "GET", Path: "/", Status: 502, DurationMS: 10},
	}); err != nil {
		t.Fatal(err)
	}
	r := plugin.TimeRange{From: base.Add(-24 * time.Hour), To: base}
	if res, _, _ := overviewBuckets(r); res != "1h" {
		t.Fatalf("24h overview uses %s rollups", res)
	}
	if res, _, _ := overviewBuckets(plugin.TimeRange{From: base.Add(-6 * time.Hour), To: base}); res != "1m" {
		t.Fatalf("6h overview uses %s rollups", res)
	}
	start := time.Now()
	o, err := s.Overview(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("overview took %v", d)
	}
	if o.FlowCount != 2 || o.FlowBytes != 1300 || o.HTTPRequests != 2 || o.HTTPErrors != 1 || o.Domains != 2 {
		t.Fatalf("overview = %+v", o)
	}
	doms, _ := s.Domains(ctx, r)
	if int64(len(doms)) != o.Domains {
		t.Fatalf("domains %d vs overview %d", len(doms), o.Domains)
	}
}
