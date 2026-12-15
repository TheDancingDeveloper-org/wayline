package correlator

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/common"
	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// MapTier is the column a node sits in on the traffic map, left to right.
type MapTier string

// Map tiers, ordered from the public internet to the workloads that serve it.
const (
	TierInternet MapTier = "internet"
	TierDomain   MapTier = "domain"
	TierEdge     MapTier = "edge"
	TierHost     MapTier = "host"
	TierWorkload MapTier = "workload"
)

// Map edge kinds that are not declared route edge kinds.
const (
	EdgeHTTPTrace = "http_trace"
	EdgeFlow      = "flow"
)

// InternetNodeID is the virtual node that stands for every address outside
// the estate.
const InternetNodeID = "internet:wan"

// mapEventLimit bounds the raw flows and HTTP events one map reads.
const mapEventLimit = 10000

func tierRank(t MapTier) int {
	switch t {
	case TierInternet:
		return 0
	case TierDomain:
		return 1
	case TierEdge:
		return 2
	case TierHost:
		return 3
	}
	return 4
}

// MapMetrics is the traffic a node or edge carried in the time range.
type MapMetrics struct {
	Requests  int64 `json:"requests"`
	Errors5xx int64 `json:"errors_5xx"`
	Bytes     int64 `json:"bytes"`
	Flows     int64 `json:"flows"`
	Packets   int64 `json:"packets"`
}

func (m MapMetrics) any() bool {
	return m.Requests > 0 || m.Errors5xx > 0 || m.Bytes > 0 || m.Flows > 0 || m.Packets > 0
}

// MapHostMetrics is the latest host snapshot joined onto a host node.
type MapHostMetrics struct {
	CPUPercent      float64 `json:"cpu_percent"`
	MemUsedBytes    int64   `json:"mem_used_bytes"`
	MemTotalBytes   int64   `json:"mem_total_bytes"`
	NetdataDetected bool    `json:"netdata_detected"`
	NetdataURL      string  `json:"netdata_url,omitempty"`
	TCPEstablished  int64   `json:"tcp_established"`
}

// MapVPN is the VPN gateway state an entity reports (for example Egressy).
type MapVPN struct {
	Gateway      string `json:"gateway"`
	Compliance   string `json:"compliance,omitempty"`
	TunnelStatus string `json:"tunnel_status,omitempty"`
	// Reason is the human-readable explanation for Compliance, when reported.
	Reason string `json:"reason,omitempty"`
}

// MapNode is one entity on the traffic map.
type MapNode struct {
	ID     string   `json:"id"`
	Kind   string   `json:"kind"`
	Name   string   `json:"name"`
	Source string   `json:"source,omitempty"`
	ZoneID string   `json:"zone_id,omitempty"`
	Tier   MapTier  `json:"tier"`
	IPs    []string `json:"ips"`
	// Hostname is a reverse-DNS name for an address node with no richer name.
	Hostname    string            `json:"hostname,omitempty"`
	Labels      map[string]string `json:"labels"`
	Metrics     MapMetrics        `json:"metrics"`
	HostMetrics *MapHostMetrics   `json:"host_metrics,omitempty"`
	VPN         *MapVPN           `json:"vpn,omitempty"`
	Threat      *MapThreat        `json:"threat,omitempty"`
	Active      bool              `json:"active"`
}

// MapEdge is one link on the traffic map: a declared route or observed
// traffic between two nodes.
type MapEdge struct {
	ID        string   `json:"id"`
	From      string   `json:"from"`
	To        string   `json:"to"`
	Kind      string   `json:"kind"`
	Declared  bool     `json:"declared"`
	Observed  bool     `json:"observed"`
	Requests  int64    `json:"requests"`
	Errors5xx int64    `json:"errors_5xx"`
	Bytes     int64    `json:"bytes"`
	Flows     int64    `json:"flows"`
	Packets   int64    `json:"packets"`
	Protocols []string `json:"protocols,omitempty"`
	TopPorts  []int    `json:"top_ports,omitempty"`
}

// MapSummary totals the map.
type MapSummary struct {
	TotalNodes    int   `json:"total_nodes"`
	ActiveNodes   int   `json:"active_nodes"`
	TotalEdges    int   `json:"total_edges"`
	ExternalFlows int64 `json:"external_flows"`
	ExternalBytes int64 `json:"external_bytes"`
}

// MapResponse is the whole traffic map for a time range.
type MapResponse struct {
	Since   time.Time  `json:"since"`
	Until   time.Time  `json:"until"`
	Nodes   []MapNode  `json:"nodes"`
	Edges   []MapEdge  `json:"edges"`
	Summary MapSummary `json:"summary"`
}

// MapReader is the part of plugin.Store the traffic map reads.
type MapReader interface {
	Reader
	ListCurrentBindings(ctx context.Context) ([]plugin.AddressBinding, error)
	QueryFlows(ctx context.Context, q plugin.FlowQuery) ([]plugin.FlowEvent, error)
	QueryHTTP(ctx context.Context, q plugin.HTTPQuery) ([]plugin.HttpEvent, error)
	Domains(ctx context.Context, r plugin.TimeRange) ([]plugin.DomainSummary, error)
	Hosts(ctx context.Context) ([]plugin.HostSummary, error)
	ListAgents(ctx context.Context) ([]plugin.AgentRecord, error)
}

// EntityTier assigns an entity its map tier. hostNames holds the lowercased
// names of hosts known from metrics or agents; edgeObservers the lowercased
// observers that log side="edge" HTTP events.
func EntityTier(e plugin.Entity, hostNames, edgeObservers map[string]bool) MapTier {
	if e.ID == InternetNodeID {
		return TierInternet
	}
	switch e.Kind {
	case "domain":
		return TierDomain
	case "tunnel", "proxy", "load_balancer", "gateway":
		return TierEdge
	}
	switch e.Source {
	case "caddy", "traefik":
		return TierEdge
	}
	for _, n := range entityNames(e) {
		if edgeObservers[n] {
			return TierEdge
		}
	}
	if e.Kind == "host" || e.Source == "tailscale" || e.Source == "agent-tailscale" {
		return TierHost
	}
	for _, n := range entityNames(e) {
		if hostNames[n] {
			return TierHost
		}
	}
	return TierWorkload
}

func entityNames(e plugin.Entity) []string {
	var out []string
	for _, n := range []string{e.ID, e.Name, e.Labels["hostname"], e.Labels["fqdn"]} {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// labelAny returns the first non-empty label among keys.
func labelAny(labels map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := labels[k]; v != "" {
			return v
		}
	}
	return ""
}

func vpnFrom(labels map[string]string) *MapVPN {
	get := func(k string) string {
		return labelAny(labels, "vpn_"+k, "annotation.vpn_"+k, "plugin.egressy."+k, "annotation.plugin.egressy."+k)
	}
	gw, comp, tun := get("gateway"), get("compliance"), get("tunnel_status")
	reason := labelAny(labels, "vpn_compliance_reason", "annotation.vpn_compliance_reason",
		"plugin.egressy.compliance_reason", "annotation.plugin.egressy.compliance_reason")
	if gw == "" && comp == "" && tun == "" {
		return nil
	}
	if gw == "" {
		gw = "egressy"
	}
	return &MapVPN{Gateway: gw, Compliance: comp, TunnelStatus: tun, Reason: reason}
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// isExternal reports whether ip is a public internet address.
func isExternal(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	// Carrier-grade NAT (RFC 6598), which includes the Tailscale range.
	if cgnat.Contains(a) {
		return false
	}
	return true
}

type mapBuilder struct {
	nodes    map[string]*MapNode
	edges    map[string]*MapEdge
	ports    map[string]map[int]int64
	hostSet  map[string]bool
	edgeObs  map[string]bool
	ipOwner  map[string]string
	byName   map[string]string
	external MapMetrics
}

func (b *mapBuilder) addEntity(e plugin.Entity) *MapNode {
	if n, ok := b.nodes[e.ID]; ok {
		return n
	}
	labels := map[string]string{}
	for k, v := range e.Labels {
		labels[k] = v
	}
	name := e.Name
	if name == "" {
		name = e.ID
	}
	n := &MapNode{ID: e.ID, Kind: e.Kind, Name: name, Source: e.Source, ZoneID: e.ZoneID,
		Tier: EntityTier(e, b.hostSet, b.edgeObs), IPs: []string{}, Labels: labels, VPN: vpnFrom(e.Labels)}
	b.nodes[e.ID] = n
	for _, nm := range entityNames(e) {
		if _, ok := b.byName[nm]; !ok {
			b.byName[nm] = e.ID
		}
	}
	return n
}

func (n *MapNode) addIP(ip string) {
	ip = model.NormalizeIP(strings.TrimSpace(ip))
	if ip == "" || slices.Contains(n.IPs, ip) {
		return
	}
	n.IPs = append(n.IPs, ip)
}

// ensure returns the node id, synthesizing a node from the id's prefix when
// the topology does not hold it.
func (b *mapBuilder) ensure(id string) *MapNode {
	if n, ok := b.nodes[id]; ok {
		return n
	}
	kind, name, _ := strings.Cut(id, ":")
	if name == "" {
		kind, name = "address", id
	}
	switch kind {
	case "ip":
		kind = "address"
	case "observer":
		kind = "host"
	}
	n := b.addEntity(plugin.Entity{ID: id, Kind: kind, Name: name, Source: "wayline"})
	if kind == "address" {
		n.addIP(name)
	}
	return n
}

// observerNode maps an HTTP observer to its node, creating one when no
// entity carries that name.
func (b *mapBuilder) observerNode(t *Topology, observer string) string {
	if id := t.ObserverEntity(observer); id != "" {
		return id
	}
	if id, ok := b.byName[strings.ToLower(observer)]; ok {
		return id
	}
	id := "observer:" + strings.ToLower(observer)
	b.ensure(id)
	return id
}

func (b *mapBuilder) edge(kind, from, to string) *MapEdge {
	id := kind + ":" + from + "->" + to
	if e, ok := b.edges[id]; ok {
		return e
	}
	b.ensure(from)
	b.ensure(to)
	e := &MapEdge{ID: id, From: from, To: to, Kind: kind}
	b.edges[id] = e
	return e
}

// orient orders two nodes left to right across tiers, then by id.
func (b *mapBuilder) orient(x, y string) (string, string) {
	rx, ry := tierRank(b.nodes[x].Tier), tierRank(b.nodes[y].Tier)
	if rx > ry || (rx == ry && x > y) {
		return y, x
	}
	return x, y
}

func (b *mapBuilder) resolveIP(ip string) string {
	return b.ipOwner[model.NormalizeIP(ip)]
}

// BuildMap computes the traffic map for r from the store: every entity
// tiered into a column, declared route edges, stitched HTTP traces and
// deduplicated flows aggregated into edges, and host and VPN state joined
// onto the nodes.
func BuildMap(ctx context.Context, st MapReader, r plugin.TimeRange) (MapResponse, error) {
	entities, err := st.ListEntities(ctx)
	if err != nil {
		return MapResponse{}, err
	}
	routes, err := st.ListRouteEdges(ctx)
	if err != nil {
		return MapResponse{}, err
	}
	bindings, err := st.ListCurrentBindings(ctx)
	if err != nil {
		return MapResponse{}, err
	}
	hosts, err := st.Hosts(ctx)
	if err != nil {
		return MapResponse{}, err
	}
	agents, err := st.ListAgents(ctx)
	if err != nil {
		return MapResponse{}, err
	}
	domains, err := st.Domains(ctx, r)
	if err != nil {
		return MapResponse{}, err
	}
	events, err := st.QueryHTTP(ctx, plugin.HTTPQuery{TimeRange: r, Limit: mapEventLimit})
	if err != nil {
		return MapResponse{}, err
	}
	flows, err := st.QueryFlows(ctx, plugin.FlowQuery{TimeRange: r, Limit: mapEventLimit})
	if err != nil {
		return MapResponse{}, err
	}

	b := &mapBuilder{nodes: map[string]*MapNode{}, edges: map[string]*MapEdge{}, ports: map[string]map[int]int64{},
		hostSet: map[string]bool{}, edgeObs: map[string]bool{}, ipOwner: map[string]string{}, byName: map[string]string{}}

	snaps := map[string]plugin.HostMetricSnapshot{}
	for _, h := range hosts {
		n := strings.ToLower(h.Latest.Host)
		b.hostSet[n] = true
		snaps[n] = h.Latest
	}
	type agentInfo struct {
		detected bool
		url      string
	}
	agentByName := map[string]agentInfo{}
	for _, a := range agents {
		for _, n := range []string{a.Hostname, a.Name} {
			if n = strings.ToLower(n); n != "" {
				b.hostSet[n] = true
				if _, ok := agentByName[n]; !ok {
					agentByName[n] = agentInfo{a.NetdataDetected, a.NetdataURL}
				}
			}
		}
	}
	for _, e := range events {
		if e.Side == "edge" && e.Observer != "" {
			b.edgeObs[strings.ToLower(e.Observer)] = true
		}
	}

	for _, e := range entities {
		n := b.addEntity(e)
		if ip, ok := strings.CutPrefix(e.ID, "ip:"); ok {
			n.addIP(ip)
		}
		for _, k := range []string{"ip", "ipv4_address", "ipv6_address"} {
			n.addIP(e.Labels[k])
		}
	}
	// Bindings arrive highest priority first, so the first owner of an
	// address wins.
	for _, bd := range bindings {
		if _, ok := b.nodes[bd.EntityID]; !ok {
			continue
		}
		b.nodes[bd.EntityID].addIP(bd.IP)
		ip := model.NormalizeIP(bd.IP)
		if _, ok := b.ipOwner[ip]; !ok {
			b.ipOwner[ip] = bd.EntityID
		}
	}
	for _, id := range sortedKeys(b.nodes) {
		for _, ip := range b.nodes[id].IPs {
			if _, ok := b.ipOwner[ip]; !ok {
				b.ipOwner[ip] = id
			}
		}
	}

	// Observed HTTP hosts that no connector declared become domain nodes.
	internetNeeded := false
	for _, d := range domains {
		if d.Host == "" {
			continue
		}
		id := common.DomainID(d.Host)
		n := b.nodes[id]
		if n == nil {
			n = b.addEntity(plugin.Entity{ID: id, Kind: "domain", Name: common.NormalizeHost(d.Host), Source: "http"})
		}
		n.Metrics.Requests += d.Requests
		n.Metrics.Errors5xx += d.Status5xx
		n.Metrics.Bytes += d.Bytes
	}

	for _, re := range routes {
		e := b.edge(re.Kind, re.FromEntityID, re.ToEntityID)
		e.ID = re.ID
		e.Declared = true
		e.Observed = e.Observed || re.Observed
		if re.Kind == common.EdgeCloudflareDNS || re.Kind == common.EdgeCloudflareTunnel {
			internetNeeded = true
		}
	}
	// Re-key declared edges by their own route ids.
	rekeyed := make(map[string]*MapEdge, len(b.edges))
	for _, e := range b.edges {
		rekeyed[e.ID] = e
	}
	b.edges = rekeyed

	if err := b.addTraces(ctx, st, entities, routes, events); err != nil {
		return MapResponse{}, err
	}
	if len(events) > 0 {
		internetNeeded = true
	}
	b.addFlows(flows)
	if b.external.Flows > 0 || b.external.Bytes > 0 {
		internetNeeded = true
	}
	if internetNeeded {
		b.addEntity(plugin.Entity{ID: InternetNodeID, Kind: "internet", Name: "Internet", Source: "wayline"})
		b.linkInternetToDomains()
	}

	// Join host metrics, agent state and activity.
	for _, n := range b.nodes {
		if n.Tier != TierHost && n.Tier != TierEdge {
			continue
		}
		names := append(entityNames(plugin.Entity{ID: n.ID, Name: n.Name, Labels: n.Labels}),
			strings.ToLower(strings.TrimPrefix(n.ID, "observer:")))
		for _, nm := range names {
			if s, ok := snaps[nm]; ok {
				n.HostMetrics = &MapHostMetrics{CPUPercent: s.CPUPercent, MemUsedBytes: s.MemUsedBytes, MemTotalBytes: s.MemTotalBytes,
					NetdataDetected: s.NetdataDetected, NetdataURL: s.NetdataURL, TCPEstablished: s.TCPEstablished}
				break
			}
		}
		for _, nm := range names {
			if a, ok := agentByName[nm]; ok {
				if n.HostMetrics == nil {
					n.HostMetrics = &MapHostMetrics{}
				}
				n.HostMetrics.NetdataDetected = n.HostMetrics.NetdataDetected || a.detected
				if n.HostMetrics.NetdataURL == "" {
					n.HostMetrics.NetdataURL = a.url
				}
				break
			}
		}
	}

	// Threat verdicts: active security decisions, else generic annotations.
	var decisions []plugin.SecurityDecision
	if tr, ok := st.(ThreatReader); ok {
		if decisions, err = tr.ActiveDecisions(ctx); err != nil {
			return MapResponse{}, err
		}
	}
	attachThreats(b.nodes, decisions)

	out := MapResponse{Since: r.From, Until: r.To, Nodes: []MapNode{}, Edges: []MapEdge{}}
	touched := map[string]bool{}
	for _, e := range b.edges {
		if p := b.ports[e.ID]; len(p) > 0 {
			ports := sortedKeys(p)
			slices.SortStableFunc(ports, func(x, y int) int { return cmp.Compare(p[y], p[x]) })
			e.TopPorts = ports[:min(5, len(ports))]
		}
		slices.Sort(e.Protocols)
		if e.Observed {
			touched[e.From], touched[e.To] = true, true
		}
		out.Edges = append(out.Edges, *e)
	}
	for _, n := range b.nodes {
		n.Active = n.Metrics.any() || touched[n.ID] || (n.HostMetrics != nil && n.HostMetrics.isLive()) || n.Threat != nil
		slices.Sort(n.IPs)
		out.Nodes = append(out.Nodes, *n)
		out.Summary.TotalNodes++
		if n.Active {
			out.Summary.ActiveNodes++
		}
	}
	slices.SortFunc(out.Nodes, func(x, y MapNode) int {
		return cmp.Or(cmp.Compare(tierRank(x.Tier), tierRank(y.Tier)), cmp.Compare(x.ID, y.ID))
	})
	slices.SortFunc(out.Edges, func(x, y MapEdge) int { return cmp.Compare(x.ID, y.ID) })
	out.Summary.TotalEdges = len(out.Edges)
	out.Summary.ExternalFlows = b.external.Flows
	out.Summary.ExternalBytes = b.external.Bytes
	return out, nil
}

func (h *MapHostMetrics) isLive() bool {
	return h.CPUPercent > 0 || h.MemUsedBytes > 0 || h.TCPEstablished > 0
}

// addTraces stitches HTTP events into traces and aggregates consecutive
// hops into http_trace edges.
func (b *mapBuilder) addTraces(ctx context.Context, st MapReader, entities []plugin.Entity, routes []plugin.RouteEdge, events []plugin.HttpEvent) error {
	if len(events) == 0 {
		return nil
	}
	topo := NewTopology(entities, routes)
	traces, err := StitchTraces(ctx, st, topo, events, StitchOptions{})
	if err != nil {
		return err
	}
	type evKey struct {
		observer string
		at       int64
	}
	bytesAt := map[evKey]int64{}
	for _, e := range events {
		k := evKey{e.Observer, e.Time.UnixNano()}
		bytesAt[k] = max(bytesAt[k], e.Bytes)
	}
	for _, tr := range traces {
		var path []string
		var bytes int64
		failed := false
		for _, h := range tr.Hops {
			if h.Status >= 500 {
				failed = true
			}
			if h.Side != "domain" && h.Side != "landing" {
				bytes = max(bytes, bytesAt[evKey{h.Observer, h.Time.UnixNano()}])
			}
			id := h.EntityID
			if id == "" {
				switch h.Side {
				case "domain":
					if tr.Host != "" {
						id = common.DomainID(tr.Host)
					}
				case "landing":
				default:
					id = b.observerNode(topo, h.Observer)
				}
			}
			if ip, ok := strings.CutPrefix(id, "ip:"); ok {
				if _, known := b.nodes[id]; !known {
					if owner := b.resolveIP(ip); owner != "" {
						id = owner
					}
				}
			}
			if id == "" || (len(path) > 0 && path[len(path)-1] == id) {
				continue
			}
			b.ensure(id)
			path = append(path, id)
		}
		// Every request enters through its public name.
		if tr.Host != "" {
			dom := common.DomainID(tr.Host)
			if len(path) == 0 || path[0] != dom {
				b.ensure(dom)
				path = append([]string{dom}, path...)
			}
		}
		var errs int64
		if failed {
			errs = 1
		}
		for _, id := range path {
			n := b.nodes[id]
			if n.Tier == TierDomain {
				// Domain totals come from the HTTP rollups.
				if n.Source == "wayline" {
					n.Metrics.Requests++
					n.Metrics.Errors5xx += errs
					n.Metrics.Bytes += bytes
				}
				continue
			}
			n.Metrics.Requests++
			n.Metrics.Errors5xx += errs
			n.Metrics.Bytes += bytes
		}
		for i := 0; i+1 < len(path); i++ {
			e := b.edge(EdgeHTTPTrace, path[i], path[i+1])
			e.Observed = true
			e.Requests++
			e.Errors5xx += errs
			e.Bytes += bytes
		}
	}
	return nil
}

// addFlows deduplicates flows across observers and aggregates them into
// flow edges between estate entities, or between an entity and the internet.
func (b *mapBuilder) addFlows(flows []plugin.FlowEvent) {
	for _, f := range DeduplicateFlows(flows, DefaultDedupBucket) {
		var n int64
		for _, v := range f.PerObserver {
			n = max(n, v.Flows)
		}
		src, dst := b.resolveIP(f.SrcIP), b.resolveIP(f.DstIP)
		var from, to string
		switch {
		case src != "" && dst != "" && src != dst:
			from, to = b.orient(src, dst)
		case src != "" && dst == "" && isExternal(f.DstIP):
			from, to = InternetNodeID, src
		case dst != "" && src == "" && isExternal(f.SrcIP):
			from, to = InternetNodeID, dst
		default:
			continue
		}
		if from == InternetNodeID {
			b.addEntity(plugin.Entity{ID: InternetNodeID, Kind: "internet", Name: "Internet", Source: "wayline"})
			b.external.Flows += n
			b.external.Bytes += f.Bytes
		}
		e := b.edge(EdgeFlow, from, to)
		e.Observed = true
		e.Flows += n
		e.Bytes += f.Bytes
		e.Packets += f.Packets
		if p := strings.ToLower(f.Protocol); p != "" && !slices.Contains(e.Protocols, p) {
			e.Protocols = append(e.Protocols, p)
		}
		if f.DstPort > 0 {
			if b.ports[e.ID] == nil {
				b.ports[e.ID] = map[int]int64{}
			}
			b.ports[e.ID][f.DstPort] += max(f.Bytes, 1)
		}
		for _, id := range []string{from, to} {
			m := &b.nodes[id].Metrics
			m.Flows += n
			m.Bytes += f.Bytes
			m.Packets += f.Packets
		}
	}
}

// linkInternetToDomains adds the public ingress edge to each domain that has
// observed requests: every HTTP request starts on the internet.
func (b *mapBuilder) linkInternetToDomains() {
	for _, id := range sortedKeys(b.nodes) {
		n := b.nodes[id]
		if n.Tier != TierDomain || n.Metrics.Requests == 0 {
			continue
		}
		e := b.edge(EdgeHTTPTrace, InternetNodeID, id)
		e.Observed = true
		e.Requests = n.Metrics.Requests
		e.Errors5xx = n.Metrics.Errors5xx
		e.Bytes = n.Metrics.Bytes
	}
	inet := b.nodes[InternetNodeID]
	for _, e := range b.edges {
		if e.From == InternetNodeID && e.Kind == EdgeHTTPTrace {
			inet.Metrics.Requests += e.Requests
			inet.Metrics.Errors5xx += e.Errors5xx
		}
	}
}

func sortedKeys[K cmp.Ordered, V any](m map[K]V) []K {
	out := make([]K, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
