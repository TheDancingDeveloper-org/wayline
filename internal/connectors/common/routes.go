package common

import (
	"net/netip"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// RouteBuilder collects a reverse proxy's vhost -> upstream routes as
// domain and upstream entities joined by proxy_route edges.
type RouteBuilder struct {
	id, source string
	now        time.Time
	entities   map[string]plugin.Entity
	edges      map[string]plugin.RouteEdge
}

// NewRouteBuilder starts a builder for proxy connector id.
func NewRouteBuilder(id, source string, now time.Time) *RouteBuilder {
	return &RouteBuilder{id: id, source: source, now: now, entities: map[string]plugin.Entity{}, edges: map[string]plugin.RouteEdge{}}
}

// Route records that host is proxied to upstream.
func (b *RouteBuilder) Route(host, upstream string) {
	host = NormalizeHost(host)
	if host == "" || strings.ContainsAny(host, "*{") || upstream == "" {
		return // wildcards and placeholders name no single domain
	}
	dom, up := DomainID(host), UpstreamID(upstream)
	if _, ok := b.entities[dom]; !ok {
		b.entities[dom] = plugin.Entity{ID: dom, Kind: KindDomain, Name: host, Source: b.source,
			Labels: map[string]string{"proxy": b.id}, UpdatedAt: b.now}
	}
	if _, ok := b.entities[up]; !ok {
		labels := map[string]string{"proxy": b.id}
		if ip := IPOnly(UpstreamHost(upstream)); ip != "" {
			labels["ip"] = ip
		}
		b.entities[up] = plugin.Entity{ID: up, Kind: KindUpstream, Name: UpstreamHostPort(upstream), Source: b.source,
			Labels: labels, UpdatedAt: b.now}
	}
	eid := b.id + ":" + host + "->" + UpstreamHostPort(upstream)
	b.edges[eid] = plugin.RouteEdge{ID: eid, FromEntityID: dom, ToEntityID: up, Kind: EdgeProxyRoute,
		Protocol: "http", Port: UpstreamPort(upstream), Source: b.id, UpdatedAt: b.now}
}

// Topology returns the collected routes in a stable order.
func (b *RouteBuilder) Topology() plugin.Topology {
	var t plugin.Topology
	for _, e := range b.entities {
		t.Entities = append(t.Entities, e)
	}
	for _, e := range b.edges {
		t.Edges = append(t.Edges, e)
	}
	SortTopology(&t)
	return t
}

// IPOnly returns s as a canonical IP when it is one (with or without a
// port), else "".
func IPOnly(s string) string {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().String()
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return a.Unmap().String()
	}
	return ""
}
