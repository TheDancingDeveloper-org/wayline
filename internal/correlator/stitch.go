package correlator

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/common"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Join reasons recorded on trace hops.
const (
	JoinCFRay     = "cf_ray"
	JoinRequestID = "request_id"
	JoinHeuristic = "heuristic"
	JoinDeclared  = "declared"
)

// DefaultHeuristicWindow bounds how far apart two hops may start when no
// identifier joins them.
const DefaultHeuristicWindow = 2 * time.Second

// StitchOptions tunes StitchTraces.
type StitchOptions struct {
	// HeuristicWindow; zero uses DefaultHeuristicWindow, negative disables
	// heuristic joins.
	HeuristicWindow time.Duration
}

type dsu struct{ p []int }

func (d *dsu) find(i int) int {
	for d.p[i] != i {
		d.p[i] = d.p[d.p[i]]
		i = d.p[i]
	}
	return i
}

func (d *dsu) union(a, b int) { d.p[d.find(a)] = d.find(b) }

func start(e plugin.HttpEvent) time.Time {
	return e.Time.Add(-time.Duration(e.DurationMS) * time.Millisecond)
}

func sideRank(s string) int {
	switch s {
	case "edge":
		return 0
	case "backend":
		return 2
	}
	return 1
}

// StitchTraces groups HTTP events that belong to one request and orders them
// into end-to-end traces: Cloudflare domain -> edge proxy -> internal hops ->
// landing host or service. Events are joined by CF-Ray, then X-Request-Id,
// then a bounded heuristic (same host, method, path and status, a different
// observer, starts within the window). Declared route edges supply the
// domain hop and, when no upstream IP was logged, the landing hop.
func StitchTraces(ctx context.Context, r Reader, t *Topology, events []plugin.HttpEvent, o StitchOptions) ([]plugin.RequestTrace, error) {
	window := o.HeuristicWindow
	if window == 0 {
		window = DefaultHeuristicWindow
	}
	ev := slices.Clone(events)
	slices.SortStableFunc(ev, func(a, b plugin.HttpEvent) int {
		return cmp.Or(start(a).Compare(start(b)), cmp.Compare(sideRank(a.Side), sideRank(b.Side)))
	})
	n := len(ev)
	d := &dsu{p: make([]int, n)}
	for i := range d.p {
		d.p[i] = i
	}
	reason := make([]string, n)
	byRay, byRID := map[string]int{}, map[string]int{}
	for i, e := range ev {
		if e.CFRay != "" {
			if j, ok := byRay[e.CFRay]; ok {
				d.union(i, j)
				reason[i] = JoinCFRay
			} else {
				byRay[e.CFRay] = i
			}
		}
		if e.RequestID != "" {
			if j, ok := byRID[e.RequestID]; ok {
				if d.find(i) != d.find(j) {
					d.union(i, j)
				}
				if reason[i] == "" {
					reason[i] = JoinRequestID
				}
			} else {
				byRID[e.RequestID] = i
			}
		}
	}
	if window > 0 {
		for i, e := range ev {
			if reason[i] != "" || e.CFRay != "" || e.RequestID != "" {
				continue
			}
			for j := i - 1; j >= 0; j-- {
				p := ev[j]
				if start(e).Sub(start(p)) > window {
					break
				}
				if p.Observer == e.Observer || p.Host != e.Host || p.Method != e.Method || p.Path != e.Path || p.Status != e.Status {
					continue
				}
				if groupHas(ev, d, j, e.Observer) {
					continue
				}
				d.union(i, j)
				reason[i] = JoinHeuristic
				break
			}
		}
	}

	groups := map[int][]int{}
	var roots []int
	for i := range ev {
		root := d.find(i)
		if _, ok := groups[root]; !ok {
			roots = append(roots, root)
		}
		groups[root] = append(groups[root], i)
	}
	out := make([]plugin.RequestTrace, 0, len(roots))
	for _, root := range roots {
		tr, err := buildTrace(ctx, r, t, ev, groups[root], reason)
		if err != nil {
			return nil, err
		}
		out = append(out, tr)
	}
	return out, nil
}

func groupHas(ev []plugin.HttpEvent, d *dsu, j int, observer string) bool {
	root := d.find(j)
	for k := range ev {
		if d.find(k) == root && ev[k].Observer == observer {
			return true
		}
	}
	return false
}

func buildTrace(ctx context.Context, r Reader, t *Topology, ev []plugin.HttpEvent, idx []int, reason []string) (plugin.RequestTrace, error) {
	first := ev[idx[0]]
	tr := plugin.RequestTrace{Host: first.Host, Path: first.Path}
	var ray, rid string
	for _, i := range idx {
		if ray == "" {
			ray = ev[i].CFRay
		}
		if rid == "" {
			rid = ev[i].RequestID
		}
	}
	switch {
	case ray != "":
		tr.ID = "cf_ray:" + ray
	case rid != "":
		tr.ID = "request_id:" + rid
	case len(idx) > 1:
		tr.ID = "heuristic:" + first.Observer + ":" + strconv.FormatInt(first.Time.UnixNano(), 10)
	default:
		tr.ID = "event:" + first.Observer + ":" + strconv.FormatInt(first.Time.UnixNano(), 10)
	}

	dom := common.DomainID(first.Host)
	_, declared := t.Entities[dom]
	viaCF := ray != ""
	for _, e := range t.EdgesFrom(dom) {
		if e.Kind == common.EdgeCloudflareDNS || e.Kind == common.EdgeCloudflareTunnel {
			viaCF = true
		}
	}
	if declared || viaCF {
		hop := plugin.TraceHop{Observer: "dns", Side: "domain", Time: start(first)}
		if declared {
			hop.EntityID = dom
		}
		if viaCF {
			hop.Observer = "cloudflare"
		}
		if ray != "" {
			hop.JoinedBy = JoinCFRay
		}
		tr.Hops = append(tr.Hops, hop)
	}
	for _, i := range idx {
		e := ev[i]
		tr.Hops = append(tr.Hops, plugin.TraceHop{EntityID: t.ObserverEntity(e.Observer), Observer: e.Observer,
			Side: e.Side, Time: e.Time, Status: e.Status, JoinedBy: reason[i]})
	}

	last := ev[idx[len(idx)-1]]
	landing := plugin.TraceHop{Observer: last.Observer, Side: "landing", Time: last.Time, Status: last.Status}
	if last.UpstreamIP != "" {
		id, err := resolveEntity(ctx, r, t, last.UpstreamIP, start(last))
		if err != nil {
			return tr, err
		}
		if id == "" {
			id = upstreamByIP(t, last.UpstreamIP)
		}
		if id == "" {
			id = common.AddressID(last.UpstreamIP)
		}
		landing.EntityID = id
		landing.JoinedBy = reason[idx[len(idx)-1]]
	} else {
		for _, e := range t.EdgesFrom(dom) {
			if e.Kind == common.EdgeProxyRoute && (e.Source == last.Observer || t.ObserverEntity(last.Observer) == "") {
				landing.EntityID = e.ToEntityID
				landing.JoinedBy = JoinDeclared
				break
			}
		}
	}
	if landing.EntityID != "" {
		tr.Hops = append(tr.Hops, landing)
	}
	return tr, nil
}

func upstreamByIP(t *Topology, ip string) string {
	for _, e := range t.Edges {
		if e.Kind != common.EdgeProxyRoute {
			continue
		}
		if ent, ok := t.Entities[e.ToEntityID]; ok && ent.Labels["ip"] == ip {
			return ent.ID
		}
	}
	return ""
}
