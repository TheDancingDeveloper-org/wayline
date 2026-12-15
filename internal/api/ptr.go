package api

import (
	"context"
	"net/netip"
	"strings"

	"github.com/TheDancingDeveloper-org/wayline/internal/correlator"
	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// ptrNamer adds reverse-DNS names to the addresses one response serves.
// Names from discovery (an address bound to an entity) always win, so a bound
// address gets no PTR name. Lookups never block: a miss queues the address
// and a later poll shows the name.
type ptrNamer struct {
	s     *Server
	bound map[string]bool
	ready bool
}

// ptr returns a namer for one request, or nil when PTR names are off.
func (s *Server) ptr() *ptrNamer {
	if s.ptrCache == nil {
		return nil
	}
	return &ptrNamer{s: s}
}

func (p *ptrNamer) load(ctx context.Context) {
	if p.ready {
		return
	}
	p.ready = true
	p.bound = map[string]bool{}
	bs, err := p.s.store.ListCurrentBindings(ctx)
	if err != nil {
		// Without the bindings we cannot tell discovered addresses apart,
		// so add no PTR names rather than shadow authoritative ones.
		p.bound = nil
		return
	}
	for _, b := range bs {
		p.bound[model.NormalizeIP(b.IP)] = true
	}
}

// host returns the PTR name for ip, or "" when ip is discovered, unresolved
// or not an address.
func (p *ptrNamer) host(ctx context.Context, ip string) string {
	if p == nil || ip == "" {
		return ""
	}
	p.load(ctx)
	if p.bound == nil || p.bound[model.NormalizeIP(ip)] {
		return ""
	}
	return p.s.ptrCache.Lookup(ip)
}

// target returns the PTR name for a target that is a single address.
func (p *ptrNamer) target(ctx context.Context, t string) string {
	if a, ok := singleAddr(t); ok {
		return p.host(ctx, a)
	}
	return ""
}

func singleAddr(t string) (string, bool) {
	t = strings.TrimSpace(t)
	if pre, err := netip.ParsePrefix(t); err == nil {
		if pre.Bits() != pre.Addr().BitLen() {
			return "", false
		}
		return pre.Addr().String(), true
	}
	if a, err := netip.ParseAddr(t); err == nil {
		return a.String(), true
	}
	return "", false
}

func (p *ptrNamer) flows(ctx context.Context, fs []plugin.FlowEvent) {
	if p == nil {
		return
	}
	for i := range fs {
		fs[i].SrcHost = p.host(ctx, fs[i].SrcIP)
		fs[i].DstHost = p.host(ctx, fs[i].DstIP)
	}
}

func (p *ptrNamer) dedup(ctx context.Context, fs []correlator.DedupFlow) {
	if p == nil {
		return
	}
	for i := range fs {
		fs[i].SrcHost = p.host(ctx, fs[i].SrcIP)
		fs[i].DstHost = p.host(ctx, fs[i].DstIP)
	}
}

func (p *ptrNamer) overview(ctx context.Context, o *plugin.OverviewSummary) {
	if p == nil {
		return
	}
	for i := range o.TopTalkers {
		t := &o.TopTalkers[i]
		if t.Name == "" {
			t.Hostname = p.host(ctx, t.IP)
		}
		for j := range t.Targets {
			if t.Targets[j].Name == "" {
				t.Targets[j].Hostname = p.host(ctx, t.Targets[j].IP)
			}
		}
	}
}

func (p *ptrNamer) mapNodes(ctx context.Context, m *correlator.MapResponse) {
	if p == nil {
		return
	}
	for i := range m.Nodes {
		n := &m.Nodes[i]
		if n.Kind == "address" && len(n.IPs) == 1 && (n.Name == "" || n.Name == n.IPs[0]) {
			// An address node named by its own address has no richer name,
			// even when a binding lists the address.
			n.Hostname = p.s.ptrCache.Lookup(n.IPs[0])
		}
	}
}

func (p *ptrNamer) incidents(ctx context.Context, is []plugin.SecurityIncident) {
	if p == nil {
		return
	}
	for i := range is {
		is[i].TargetHost = p.target(ctx, is[i].Target)
	}
}

func (p *ptrNamer) decisions(ctx context.Context, ds []plugin.SecurityDecision) {
	if p == nil {
		return
	}
	for i := range ds {
		ds[i].TargetHost = p.target(ctx, ds[i].Target)
	}
}

func (p *ptrNamer) allowlist(ctx context.Context, es []plugin.AllowlistEntry) {
	if p == nil {
		return
	}
	for i := range es {
		es[i].Host = p.target(ctx, es[i].CIDR)
	}
}
