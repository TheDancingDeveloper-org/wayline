package correlator_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/correlator"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func mapRange() plugin.TimeRange {
	return plugin.TimeRange{From: now.Add(-time.Hour), To: now.Add(time.Minute)}
}

func node(t *testing.T, m correlator.MapResponse, id string) correlator.MapNode {
	t.Helper()
	for _, n := range m.Nodes {
		if n.ID == id {
			return n
		}
	}
	t.Fatalf("node %q missing; have %v", id, nodeIDs(m))
	return correlator.MapNode{}
}

func nodeIDs(m correlator.MapResponse) []string {
	var out []string
	for _, n := range m.Nodes {
		out = append(out, n.ID)
	}
	return out
}

func findEdge(m correlator.MapResponse, kind, from, to string) (correlator.MapEdge, bool) {
	for _, e := range m.Edges {
		if e.Kind == kind && e.From == from && e.To == to {
			return e, true
		}
	}
	return correlator.MapEdge{}, false
}

func mustEdge(t *testing.T, m correlator.MapResponse, kind, from, to string) correlator.MapEdge {
	t.Helper()
	e, ok := findEdge(m, kind, from, to)
	if !ok {
		var have []string
		for _, e := range m.Edges {
			have = append(have, e.Kind+" "+e.From+"->"+e.To)
		}
		t.Fatalf("edge %s %s->%s missing; have %v", kind, from, to, have)
	}
	return e
}

func ent(id, kind, name, source string, labels map[string]string) plugin.Entity {
	return plugin.Entity{ID: id, Kind: kind, Name: name, Source: source, Labels: labels}
}

func TestEntityTier(t *testing.T) {
	hosts := map[string]bool{"winrarhost": true}
	edges := map[string]bool{"upright": true}
	cases := []struct {
		e    plugin.Entity
		want correlator.MapTier
	}{
		{ent(correlator.InternetNodeID, "internet", "Internet", "", nil), correlator.TierInternet},
		{ent("domain:a.example", "domain", "a.example", "cloudflare", nil), correlator.TierDomain},
		{ent("tunnel:t1", "tunnel", "t1", "cloudflare", nil), correlator.TierEdge},
		{ent("lb:1", "load_balancer", "lb", "", nil), correlator.TierEdge},
		{ent("svc:caddy", "service", "caddy", "caddy", nil), correlator.TierEdge},
		{ent("svc:traefik", "service", "traefik", "traefik", nil), correlator.TierEdge},
		{ent("node:upright", "device", "upright", "opnsense", nil), correlator.TierEdge},
		{ent("host:h1", "host", "h1", "agent", nil), correlator.TierHost},
		{ent("ts:n1", "device", "n1", "tailscale", nil), correlator.TierHost},
		{ent("ts:n2", "device", "n2", "agent-tailscale", nil), correlator.TierHost},
		{ent("dev:wh", "device", "WinrarHost", "opnsense", nil), correlator.TierHost},
		{ent("dev:tv", "device", "tv", "opnsense", nil), correlator.TierWorkload},
		{ent("container:c1", "container", "c1", "egressy", nil), correlator.TierWorkload},
		{ent("upstream:10.0.0.5:80", "upstream", "10.0.0.5:80", "caddy-config", nil), correlator.TierWorkload},
	}
	for _, c := range cases {
		if got := correlator.EntityTier(c.e, hosts, edges); got != c.want {
			t.Errorf("%s: tier %s, want %s", c.e.ID, got, c.want)
		}
	}
}

func TestBuildMapEmptyStore(t *testing.T) {
	st := openStore(t)
	m, err := correlator.BuildMap(context.Background(), st, mapRange())
	if err != nil {
		t.Fatal(err)
	}
	if m.Nodes == nil || m.Edges == nil || len(m.Nodes) != 0 || len(m.Edges) != 0 {
		t.Fatalf("empty store: %+v", m)
	}
	if m.Summary != (correlator.MapSummary{}) {
		t.Fatalf("summary %+v", m.Summary)
	}
}

func TestBuildMapFlowsBindingsAndWAN(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	put(t, st, plugin.Topology{
		Entities: []plugin.Entity{
			ent("dev:nas", "device", "nas", "opnsense", nil),
			ent("dev:old", "device", "old-nas", "opnsense", nil),
			ent("ts:laptop", "device", "laptop", "agent-tailscale", map[string]string{"ipv4_address": "100.100.1.2"}),
		},
		Bindings: []plugin.AddressBinding{
			// The low-priority lease loses to the high-priority static map.
			{EntityID: "dev:old", IP: "192.168.1.10", Source: "dhcp", Priority: 1, FirstSeen: now.Add(-2 * time.Hour), LastSeen: now},
			{EntityID: "dev:nas", IP: "192.168.1.10", Source: "static", Priority: 10, FirstSeen: now.Add(-2 * time.Hour), LastSeen: now},
		},
	})
	bs, err := st.ListCurrentBindings(ctx)
	if err != nil || len(bs) != 2 || bs[0].EntityID != "dev:nas" {
		t.Fatalf("bindings %+v %v", bs, err)
	}
	at := now.Add(-10 * time.Minute)
	if err := st.WriteFlows(ctx, []plugin.FlowEvent{
		// One LAN flow seen by two observers: counted once.
		{Time: at, Observer: "fw", SrcIP: "100.100.1.2", DstIP: "192.168.1.10", SrcPort: 5000, DstPort: 445, Protocol: "tcp", Bytes: 1000, Packets: 10},
		{Time: at, Observer: "sw", SrcIP: "192.168.1.10", DstIP: "100.100.1.2", SrcPort: 445, DstPort: 5000, Protocol: "tcp", Bytes: 1000, Packets: 10},
		// WAN egress from the NAS.
		{Time: at, Observer: "fw", SrcIP: "192.168.1.10", DstIP: "8.8.8.8", SrcPort: 4000, DstPort: 53, Protocol: "udp", Bytes: 300, Packets: 2},
		// Unknown private address on both sides: dropped.
		{Time: at, Observer: "fw", SrcIP: "10.9.9.9", DstIP: "10.9.9.8", DstPort: 22, Protocol: "tcp", Bytes: 5},
	}); err != nil {
		t.Fatal(err)
	}
	m, err := correlator.BuildMap(ctx, st, mapRange())
	if err != nil {
		t.Fatal(err)
	}
	lan := mustEdge(t, m, correlator.EdgeFlow, "ts:laptop", "dev:nas")
	if lan.Bytes != 1000 || lan.Flows != 1 || lan.Packets != 10 || !lan.Observed || lan.Declared {
		t.Fatalf("lan edge %+v", lan)
	}
	if !slices.Equal(lan.Protocols, []string{"tcp"}) || len(lan.TopPorts) == 0 {
		t.Fatalf("lan protocols/ports %+v", lan)
	}
	wan := mustEdge(t, m, correlator.EdgeFlow, correlator.InternetNodeID, "dev:nas")
	if wan.Bytes != 300 || !slices.Equal(wan.TopPorts, []int{53}) {
		t.Fatalf("wan edge %+v", wan)
	}
	if m.Summary.ExternalBytes != 300 || m.Summary.ExternalFlows != 1 {
		t.Fatalf("summary %+v", m.Summary)
	}
	if _, ok := findEdge(m, correlator.EdgeFlow, "ts:laptop", "dev:old"); ok {
		t.Fatal("low-priority binding won")
	}
	if n := node(t, m, "ts:laptop"); n.Tier != correlator.TierHost || !slices.Contains(n.IPs, "100.100.1.2") {
		t.Fatalf("laptop %+v", n)
	}
	if n := node(t, m, correlator.InternetNodeID); n.Tier != correlator.TierInternet || !n.Active {
		t.Fatalf("internet %+v", n)
	}
	if n := node(t, m, "dev:nas"); n.Metrics.Bytes != 1300 || !n.Active || !slices.Contains(n.IPs, "192.168.1.10") {
		t.Fatalf("nas %+v", n)
	}
	if n := node(t, m, "dev:old"); n.Active {
		t.Fatalf("idle device marked active: %+v", n)
	}
}

func TestBuildMapHTTPTraceEdgesHostMetricsAndVPN(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	put(t, st, plugin.Topology{
		Entities: []plugin.Entity{
			ent("domain:app.example.com", "domain", "app.example.com", "cloudflare", nil),
			ent("host:edgebox", "host", "edgebox", "agent", nil),
			ent("upstream:10.0.0.5:8080", "upstream", "10.0.0.5:8080", "caddy-config", map[string]string{"ip": "10.0.0.5"}),
			ent("container:vpn1", "container", "vpn1", "egressy", map[string]string{
				"vpn_gateway": "egressy", "vpn_compliance": "non_compliant", "vpn_tunnel_status": "down",
				"vpn_compliance_reason": "enrolled pod is not running"}),
		},
		Edges: []plugin.RouteEdge{
			{ID: "cf:app", FromEntityID: "domain:app.example.com", ToEntityID: "host:edgebox", Kind: "cloudflare_tunnel", Source: "cloudflare"},
		},
	})
	if err := st.WriteMetrics(ctx, []plugin.HostMetricSnapshot{{Time: now.Add(-time.Minute), Host: "edgebox", CPUPercent: 42,
		MemUsedBytes: 1 << 30, MemTotalBytes: 4 << 30, TCPEstablished: 7, NetdataDetected: true, NetdataURL: "http://edgebox:19999"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAgentHeartbeat(ctx, plugin.AgentRecord{ID: "a1", Name: "a1", Hostname: "lonely", LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	at := now.Add(-5 * time.Minute)
	if err := st.WriteHTTP(ctx, []plugin.HttpEvent{
		{Time: at, Observer: "edgebox", Side: "edge", Host: "app.example.com", Method: "GET", Path: "/", Status: 200, Bytes: 500,
			UpstreamIP: "10.0.0.5", CFRay: "r1"},
		{Time: at.Add(time.Second), Observer: "edgebox", Side: "edge", Host: "app.example.com", Method: "GET", Path: "/x", Status: 502, Bytes: 10,
			UpstreamIP: "10.0.0.5", CFRay: "r2"},
		// An observer no entity names still gets an edge hop.
		{Time: at, Observer: "upright", Side: "edge", Host: "other.example.org", Method: "GET", Path: "/", Status: 200, Bytes: 50},
	}); err != nil {
		t.Fatal(err)
	}
	m, err := correlator.BuildMap(ctx, st, mapRange())
	if err != nil {
		t.Fatal(err)
	}
	e := mustEdge(t, m, correlator.EdgeHTTPTrace, "domain:app.example.com", "host:edgebox")
	if e.Requests != 2 || e.Errors5xx != 1 || e.Bytes != 510 {
		t.Fatalf("domain->edge %+v", e)
	}
	up := mustEdge(t, m, correlator.EdgeHTTPTrace, "host:edgebox", "upstream:10.0.0.5:8080")
	if up.Requests != 2 || up.Errors5xx != 1 {
		t.Fatalf("edge->upstream %+v", up)
	}
	if d := mustEdge(t, m, "cloudflare_tunnel", "domain:app.example.com", "host:edgebox"); !d.Declared || d.ID != "cf:app" {
		t.Fatalf("declared %+v", d)
	}
	mustEdge(t, m, correlator.EdgeHTTPTrace, "domain:other.example.org", "observer:upright")
	mustEdge(t, m, correlator.EdgeHTTPTrace, correlator.InternetNodeID, "domain:app.example.com")
	if n := node(t, m, "domain:other.example.org"); n.Tier != correlator.TierDomain || n.Metrics.Requests != 1 {
		t.Fatalf("synth domain %+v", n)
	}
	if n := node(t, m, "observer:upright"); n.Tier != correlator.TierEdge {
		t.Fatalf("observer %+v", n)
	}
	eb := node(t, m, "host:edgebox")
	if eb.Tier != correlator.TierEdge || eb.HostMetrics == nil || eb.HostMetrics.CPUPercent != 42 ||
		!eb.HostMetrics.NetdataDetected || eb.HostMetrics.NetdataURL != "http://edgebox:19999" || eb.HostMetrics.TCPEstablished != 7 {
		t.Fatalf("edgebox %+v %+v", eb, eb.HostMetrics)
	}
	if eb.Metrics.Requests != 2 || eb.Metrics.Errors5xx != 1 {
		t.Fatalf("edgebox metrics %+v", eb.Metrics)
	}
	vpn := node(t, m, "container:vpn1")
	if vpn.VPN == nil || vpn.VPN.Gateway != "egressy" || vpn.VPN.Compliance != "non_compliant" || vpn.VPN.TunnelStatus != "down" || vpn.VPN.Reason != "enrolled pod is not running" {
		t.Fatalf("vpn %+v", vpn.VPN)
	}
	if up := node(t, m, "upstream:10.0.0.5:8080"); up.Tier != correlator.TierWorkload || !slices.Contains(up.IPs, "10.0.0.5") {
		t.Fatalf("upstream %+v", up)
	}
	if m.Summary.TotalNodes != len(m.Nodes) || m.Summary.TotalEdges != len(m.Edges) || m.Summary.ActiveNodes == 0 {
		t.Fatalf("summary %+v", m.Summary)
	}
	// Nodes come left to right by tier.
	for i := 1; i < len(m.Nodes); i++ {
		if tierIdx(m.Nodes[i-1].Tier) > tierIdx(m.Nodes[i].Tier) {
			t.Fatalf("nodes out of tier order: %v", nodeIDs(m))
		}
	}
}

func tierIdx(t correlator.MapTier) int {
	return slices.Index([]correlator.MapTier{correlator.TierInternet, correlator.TierDomain, correlator.TierEdge,
		correlator.TierHost, correlator.TierWorkload}, t)
}

func TestBuildMapThreatFromDecisionsAndAnnotations(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	put(t, st, plugin.Topology{Entities: []plugin.Entity{
		ent("ip:203.0.113.9", "ip", "203.0.113.9", "x", nil),
		ent("ip:198.51.100.7", "ip", "198.51.100.7", "x", nil),
		ent("dev:lan", "device", "lan", "opnsense", map[string]string{"ip": "192.168.1.4"}),
		ent("ip:192.0.2.5", "ip", "192.0.2.5", "x", map[string]string{
			"annotation.threat_status": "flagged", "annotation.threat_category": "botnet", "annotation.threat_source": "intel-a",
			"annotation.threat_url": "https://intel.example/192.0.2.5", "annotation.threat_expires_at": "2026-03-10T14:00:00Z"}),
		ent("ip:192.0.2.6", "ip", "192.0.2.6", "x", map[string]string{
			"annotation.feedx_status": "banned", "annotation.feedx_category": "scanner", "annotation.feedx_url": "javascript:alert(1)"}),
		// A *_status label that is not a threat verdict is ignored.
		ent("ip:192.0.2.7", "ip", "192.0.2.7", "x", map[string]string{"annotation.vpn_tunnel_status": "down", "annotation.tunnel_status": "up"}),
		ent("ip:192.0.2.8", "ip", "192.0.2.8", "x", nil),
	}})
	exp := now.Add(time.Hour)
	for _, d := range []plugin.SecurityDecision{
		{ID: "d1", Target: "203.0.113.9", Scope: "ip", Action: plugin.ActionWatch, Source: "intel-b", Status: plugin.DecisionActive, CreatedAt: now, ExpiresAt: exp},
		{ID: "d2", Target: "203.0.113.0/24", Scope: "cidr", Action: plugin.ActionBlock, Source: plugin.SourceOperator, Category: "abuse", Simulated: true,
			Status: plugin.DecisionActive, CreatedAt: now, ExpiresAt: exp, ExternalURL: "https://ticket.example/1"},
		{ID: "d3", Target: "198.51.100.7", Scope: "ip", Action: plugin.ActionChallenge, Source: "intel-b", Status: plugin.DecisionActive, CreatedAt: now, ExpiresAt: exp},
		// Expired and revoked decisions never show.
		{ID: "d4", Target: "192.0.2.8", Scope: "ip", Action: plugin.ActionBlock, Source: "x", Status: plugin.DecisionActive, CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)},
		{ID: "d5", Target: "192.0.2.8", Scope: "ip", Action: plugin.ActionBlock, Source: "x", Status: plugin.DecisionRevoked, CreatedAt: now, ExpiresAt: exp},
		// A decision over a private address does not leak onto unrelated nodes.
		{ID: "d6", Target: "192.168.9.9", Scope: "ip", Action: plugin.ActionBlock, Source: "x", Status: plugin.DecisionActive, CreatedAt: now, ExpiresAt: exp},
	} {
		if err := st.PutDecision(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	m, err := correlator.BuildMap(ctx, st, mapRange())
	if err != nil {
		t.Fatal(err)
	}
	a := node(t, m, "ip:203.0.113.9")
	if a.Threat == nil || a.Threat.Status != "blocked" || a.Threat.Action != plugin.ActionBlock || a.Threat.Source != plugin.SourceOperator ||
		!a.Threat.Simulated || a.Threat.Category != "abuse" || a.Threat.URL != "https://ticket.example/1" || a.Threat.ExpiresAt == nil {
		t.Fatalf("strongest decision should win: %+v", a.Threat)
	}
	if c := node(t, m, "ip:198.51.100.7"); c.Threat == nil || c.Threat.Status != "challenged" || c.Threat.Simulated {
		t.Fatalf("challenge: %+v", c.Threat)
	}
	if n := node(t, m, "dev:lan"); n.Threat != nil {
		t.Fatalf("lan node: %+v", n.Threat)
	}
	l := node(t, m, "ip:192.0.2.5")
	if l.Threat == nil || l.Threat.Status != "flagged" || l.Threat.Source != "intel-a" || l.Threat.Category != "botnet" || l.Threat.ExpiresAt == nil ||
		l.Threat.URL != "https://intel.example/192.0.2.5" {
		t.Fatalf("threat_* annotations: %+v", l.Threat)
	}
	g := node(t, m, "ip:192.0.2.6")
	if g.Threat == nil || g.Threat.Status != "banned" || g.Threat.Source != "feedx" || g.Threat.Category != "scanner" || g.Threat.URL != "" {
		t.Fatalf("*_status annotation: %+v", g.Threat)
	}
	if n := node(t, m, "ip:192.0.2.7"); n.Threat != nil {
		t.Fatalf("non-threat status label: %+v", n.Threat)
	}
	if n := node(t, m, "ip:192.0.2.8"); n.Threat != nil {
		t.Fatalf("expired/revoked decision showed: %+v", n.Threat)
	}
	// The JSON omits threat on a clean node.
	b, _ := json.Marshal(node(t, m, "dev:lan"))
	if strings.Contains(string(b), `"threat"`) {
		t.Fatalf("clean node has threat key: %s", b)
	}
}

func TestBuildMapDeclaredEdgesDoNotActivateIdleNodes(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	put(t, st, plugin.Topology{
		Entities: []plugin.Entity{
			ent("svc:idle", "container", "idle-svc", "k8s", nil),
			ent("pod:idle", "container", "idle-pod", "k8s", nil),
			ent("domain:unused.example.com", "domain", "unused.example.com", "cloudflare", nil),
			ent("host:idle-edge", "host", "idle-edge", "cloudflare", nil),
			ent("dev:busy", "device", "busy", "opnsense", nil),
			ent("domain:threat.example.com", "domain", "threat.example.com", "cloudflare", map[string]string{
				"annotation.threat_status": "flagged", "annotation.threat_source": "intel"}),
			ent("host:live", "host", "live", "agent", nil),
		},
		Bindings: []plugin.AddressBinding{
			{EntityID: "dev:busy", IP: "192.168.1.20", Source: "static", Priority: 10, FirstSeen: now.Add(-2 * time.Hour), LastSeen: now},
		},
		Edges: []plugin.RouteEdge{
			{ID: "k8s:1", FromEntityID: "svc:idle", ToEntityID: "pod:idle", Kind: "k8s_service", Source: "k8s"},
			{ID: "cf:dns", FromEntityID: "domain:unused.example.com", ToEntityID: "host:idle-edge", Kind: "cloudflare_dns", Source: "cloudflare"},
			{ID: "cf:live", FromEntityID: "domain:threat.example.com", ToEntityID: "host:live", Kind: "cloudflare_dns", Source: "cloudflare"},
		},
	})
	if err := st.WriteMetrics(ctx, []plugin.HostMetricSnapshot{{Time: now.Add(-time.Minute), Host: "live", CPUPercent: 10}}); err != nil {
		t.Fatal(err)
	}
	if err := st.WriteFlows(ctx, []plugin.FlowEvent{
		{Time: now.Add(-10 * time.Minute), Observer: "fw", SrcIP: "192.168.1.20", DstIP: "8.8.8.8", SrcPort: 4000, DstPort: 53, Protocol: "udp", Bytes: 300, Packets: 2},
	}); err != nil {
		t.Fatal(err)
	}
	m, err := correlator.BuildMap(ctx, st, mapRange())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"svc:idle", "pod:idle", "domain:unused.example.com", "host:idle-edge"} {
		if node(t, m, id).Active {
			t.Errorf("%s: declared-only endpoint must not be active", id)
		}
	}
	// Declared edges themselves stay in the map for Connected and All scopes.
	mustEdge(t, m, "k8s_service", "svc:idle", "pod:idle")
	mustEdge(t, m, "cloudflare_dns", "domain:unused.example.com", "host:idle-edge")
	for _, id := range []string{"dev:busy", "domain:threat.example.com", "host:live", correlator.InternetNodeID} {
		if !node(t, m, id).Active {
			t.Errorf("%s: observed traffic, threat or live host metrics must be active", id)
		}
	}
}
