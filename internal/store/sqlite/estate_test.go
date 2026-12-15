package sqlite

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const (
	wanIP  = "103.85.38.176"
	vpsIP  = "208.76.222.14"
	extIP  = "198.51.100.108"
	cfgIP  = "198.18.5.5"
	threat = "203.0.113.66"
)

func seedEstate(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	if err := s.UpsertEntities(ctx, []plugin.Entity{
		{ID: "opnsense:gw", Kind: "gateway", Name: "router", Source: "opnsense"},
		{ID: "vps:edge", Kind: "host", Name: "edgerouter", Source: "agent"},
		{ID: "ip:" + threat, Kind: "address", Name: threat, Source: "intel"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertBindings(ctx, []plugin.AddressBinding{
		{EntityID: "opnsense:gw", IP: wanIP, Source: "opnsense", FirstSeen: base.Add(-time.Hour), LastSeen: base},
		{EntityID: "vps:edge", IP: vpsIP, Source: "agent", FirstSeen: base.Add(-time.Hour), LastSeen: base},
		{EntityID: "ip:" + threat, IP: threat, Source: "intel", FirstSeen: base.Add(-time.Hour), LastSeen: base},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestEstateDirection(t *testing.T) {
	s := open(t)
	seedEstate(t, s)
	e, err := s.loadEstate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ src, dst, want string }{
		{wanIP, extIP, "egress"},
		{vpsIP, extIP, "egress"},
		{extIP, vpsIP, "ingress"},
		{extIP, wanIP, "ingress"},
		{"10.0.0.5", extIP, "egress"},
		{extIP, "10.0.0.5", "ingress"},
		{wanIP, "10.0.0.5", "east_west"},
		{extIP, threat, ""},
		{threat, extIP, ""}, // threat-intel addresses are not ours
	} {
		if got := e.direction(c.src, c.dst); got != c.want {
			t.Errorf("direction(%s,%s) = %q, want %q", c.src, c.dst, got, c.want)
		}
	}
}

func TestEstateConfiguredNets(t *testing.T) {
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "w.db"), WithClock(func() time.Time { return base }),
		WithEstateNets([]netip.Prefix{netip.MustParsePrefix(cfgIP + "/32"), netip.MustParsePrefix("192.0.2.0/24")}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	e, err := s.loadEstate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if e.direction(cfgIP, extIP) != "egress" || e.direction(extIP, "192.0.2.9") != "ingress" {
		t.Fatal("configured estate nets not honoured")
	}
}

func TestOverviewEstateEgress(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	seedEstate(t, s)
	at := base.Add(-20 * time.Minute)
	if err := s.WriteFlows(ctx, []plugin.FlowEvent{
		{Time: at, Observer: "loki-goflow2", SrcIP: wanIP, DstIP: extIP, DstPort: 563, Protocol: "tcp", Bytes: 4000, Packets: 4},
		{Time: at, Observer: "agent", SrcIP: vpsIP, DstIP: extIP, DstPort: 443, Protocol: "tcp", Bytes: 1000, Packets: 1},
		{Time: at, Observer: "agent", SrcIP: extIP, DstIP: vpsIP, DstPort: 443, Protocol: "tcp", Bytes: 500, Packets: 1},
		{Time: at, Observer: "x", SrcIP: extIP, DstIP: threat, DstPort: 443, Protocol: "tcp", Bytes: 77, Packets: 1},
	}); err != nil {
		t.Fatal(err)
	}
	o, err := s.Overview(ctx, plugin.TimeRange{From: base.Add(-time.Hour), To: base})
	if err != nil {
		t.Fatal(err)
	}
	d := o.DirectionTotals
	if d.EgressBytes != 5000 || d.EgressFlows != 2 || d.IngressBytes != 500 {
		t.Fatalf("totals = %+v", d)
	}
	var eg, in int64
	for _, p := range o.Series {
		eg += p.EgressBytes
		in += p.IngressBytes
	}
	if eg != 5000 || in != 500 {
		t.Fatalf("series egress=%d ingress=%d", eg, in)
	}
	var found bool
	for _, tk := range o.TopTalkers {
		if tk.IP == wanIP {
			found = tk.Direction == "egress" && tk.Bytes == 4000
		}
	}
	if !found {
		t.Fatalf("top talkers missing egressing WAN IP: %+v", o.TopTalkers)
	}
}

func TestQueryFlowsDirection(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	seedEstate(t, s)
	at := base.Add(-30 * time.Minute)
	var fs []plugin.FlowEvent
	for i := 0; i < 30; i++ { // enough ingress/east_west noise to force paging past the limit
		fs = append(fs, plugin.FlowEvent{Time: at.Add(time.Duration(i+10) * time.Second), Observer: "o", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Protocol: "tcp", Bytes: 1, Packets: 1, Direction: "east_west"})
	}
	fs = append(fs,
		plugin.FlowEvent{Time: at, Observer: "loki-goflow2", SrcIP: wanIP, DstIP: extIP, DstPort: 563, Protocol: "tcp", Bytes: 9, Packets: 1},
		plugin.FlowEvent{Time: at.Add(time.Second), Observer: "agent", SrcIP: "10.0.0.1", DstIP: extIP, Protocol: "tcp", Bytes: 9, Packets: 1, Direction: "egress"},
		plugin.FlowEvent{Time: at.Add(2 * time.Second), Observer: "loki-goflow2", SrcIP: extIP, DstIP: vpsIP, Protocol: "tcp", Bytes: 9, Packets: 1},
	)
	if err := s.WriteFlows(ctx, fs); err != nil {
		t.Fatal(err)
	}
	tr := plugin.TimeRange{From: base.Add(-time.Hour), To: base}
	got, err := s.QueryFlows(ctx, plugin.FlowQuery{TimeRange: tr, Direction: "egress", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("egress flows = %+v", got)
	}
	for _, f := range got {
		if f.Direction == "east_west" {
			t.Fatalf("east_west leaked: %+v", f)
		}
	}
	in, _ := s.QueryFlows(ctx, plugin.FlowQuery{TimeRange: tr, Direction: "ingress"})
	if len(in) != 1 || in[0].DstIP != vpsIP {
		t.Fatalf("ingress = %+v", in)
	}
	ew, _ := s.QueryFlows(ctx, plugin.FlowQuery{TimeRange: tr, Direction: "east_west", Limit: 5})
	if len(ew) != 5 {
		t.Fatalf("limit not honoured: %d", len(ew))
	}
	ob, _ := s.QueryFlows(ctx, plugin.FlowQuery{TimeRange: tr, Observer: "agent", Direction: "egress"})
	if len(ob) != 1 {
		t.Fatalf("observer filter = %+v", ob)
	}
}

// TestEstateLargeBindingHistory pins WI-5633: with thousands of bindings the
// estate load, Overview and a direction-filtered flow query stay fast, the
// latest binding of an (entity, ip) pair decides ownership, and the top
// talker's targets and ports come from the bounded per-talker read.
func TestEstateLargeBindingHistory(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	seedEstate(t, s)
	const n = 3000
	ents := make([]plugin.Entity, 0, n)
	binds := make([]plugin.AddressBinding, 0, n+4)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("host:%d", i)
		ents = append(ents, plugin.Entity{ID: id, Kind: "host", Name: id, Source: "agent"})
		binds = append(binds, plugin.AddressBinding{EntityID: id, IP: fmt.Sprintf("10.9.%d.%d", i/250, i%250+1), Source: "agent",
			FirstSeen: base.Add(-time.Hour), LastSeen: base})
	}
	// Moved from an external source to an estate source, and the reverse.
	movedIn, movedOut := "198.51.100.200", "198.51.100.201"
	ents = append(ents, plugin.Entity{ID: "host:mover", Kind: "host", Name: "mover", Source: "agent"})
	binds = append(binds,
		plugin.AddressBinding{EntityID: "host:mover", IP: movedIn, Source: "intel", FirstSeen: base.Add(-3 * time.Hour), LastSeen: base.Add(-2 * time.Hour)},
		plugin.AddressBinding{EntityID: "host:mover", IP: movedIn, Source: "agent", FirstSeen: base.Add(-time.Hour), LastSeen: base},
		plugin.AddressBinding{EntityID: "host:mover", IP: movedOut, Source: "agent", FirstSeen: base.Add(-3 * time.Hour), LastSeen: base.Add(-2 * time.Hour)},
		plugin.AddressBinding{EntityID: "host:mover", IP: movedOut, Source: "intel", FirstSeen: base.Add(-time.Hour), LastSeen: base},
	)
	if err := s.UpsertEntities(ctx, ents); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertBindings(ctx, binds); err != nil {
		t.Fatal(err)
	}
	at := base.Add(-20 * time.Minute)
	if err := s.WriteFlows(ctx, []plugin.FlowEvent{
		{Time: at, Observer: "fw", SrcIP: wanIP, DstIP: extIP, DstPort: 563, Protocol: "tcp", Bytes: 4000, Packets: 4},
		{Time: at, Observer: "fw", SrcIP: extIP, DstIP: wanIP, DstPort: 50000, Protocol: "tcp", Bytes: 9000, Packets: 9},
		{Time: at, Observer: "fw", SrcIP: movedIn, DstIP: extIP, DstPort: 443, Protocol: "tcp", Bytes: 300, Packets: 1},
		{Time: at, Observer: "fw", SrcIP: movedOut, DstIP: extIP, DstPort: 443, Protocol: "tcp", Bytes: 200, Packets: 1},
	}); err != nil {
		t.Fatal(err)
	}
	tr := plugin.TimeRange{From: base.Add(-time.Hour), To: base}

	start := time.Now()
	e, err := s.loadEstate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	o, err := s.Overview(ctx, tr)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.QueryFlows(ctx, plugin.FlowQuery{TimeRange: tr, Direction: "egress", Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > 5*time.Second { // generous: -race slows it ~10x
		t.Errorf("estate load, Overview and egress query took %v", el)
	}

	if !e.ours(movedIn) || e.ours(movedOut) {
		t.Fatalf("latest binding must decide: movedIn=%v movedOut=%v", e.ours(movedIn), e.ours(movedOut))
	}
	if !e.ours("10.9.3.4") || !e.ours(wanIP) {
		t.Fatal("seeded estate addresses missing")
	}
	var srcs []string
	for _, f := range got {
		srcs = append(srcs, f.SrcIP)
	}
	slices.Sort(srcs)
	if want := []string{wanIP, movedIn}; !slices.Equal(srcs, want) {
		t.Fatalf("egress sources = %v, want %v", srcs, want)
	}
	if d := o.DirectionTotals; d.EgressBytes != 4300 || d.IngressBytes != 9000 {
		t.Fatalf("totals = %+v", d)
	}
	var ext *plugin.TopTalker
	for i := range o.TopTalkers {
		if o.TopTalkers[i].IP == extIP {
			ext = &o.TopTalkers[i]
		}
	}
	if ext == nil || len(ext.Targets) == 0 || ext.Targets[0].IP != wanIP || ext.Targets[0].Bytes != 13000 {
		t.Fatalf("top talker targets = %+v", o.TopTalkers)
	}
	if len(ext.TopPorts) == 0 || ext.TopPorts[0].Port != "tcp/563" || ext.TopPorts[0].Bytes != 13000 {
		t.Fatalf("top talker ports = %+v", ext.TopPorts)
	}
}
