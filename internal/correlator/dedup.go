package correlator

import (
	"cmp"
	"slices"
	"strconv"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// DefaultDedupBucket is the time bucket flows are matched in.
const DefaultDedupBucket = time.Minute

// ObserverView is one observer's own account of a deduplicated flow.
type ObserverView struct {
	Observer string `json:"observer"`
	Flows    int64  `json:"flows"`
	Bytes    int64  `json:"bytes"`
	Packets  int64  `json:"packets"`
}

// DedupFlow is one flow as the estate saw it, however many observers
// reported it. Bytes and Packets are the estate total: the largest single
// observer's count, since every observer saw the same traffic.
type DedupFlow struct {
	Bucket      time.Time      `json:"bucket"`
	SrcIP       string         `json:"src_ip"`
	DstIP       string         `json:"dst_ip"`
	SrcHost     string         `json:"src_host,omitempty"`
	DstHost     string         `json:"dst_host,omitempty"`
	SrcPort     int            `json:"src_port,omitempty"`
	DstPort     int            `json:"dst_port,omitempty"`
	Protocol    string         `json:"protocol"`
	Bytes       int64          `json:"bytes"`
	Packets     int64          `json:"packets"`
	Observers   []string       `json:"observers"`
	PerObserver []ObserverView `json:"per_observer"`
}

type endpoint struct {
	ip   string
	port int
}

func (e endpoint) less(o endpoint) bool {
	if e.ip != o.ip {
		return e.ip < o.ip
	}
	return e.port < o.port
}

type flowKey struct {
	bucket int64
	proto  string
	a, b   endpoint
}

// DeduplicateFlows merges flows that share a canonical 5-tuple (direction
// independent) within the same time bucket. Each observer's view is kept,
// and the estate total does not double-count. bucket <= 0 uses
// DefaultDedupBucket. The result is ordered by bucket, then 5-tuple.
func DeduplicateFlows(flows []plugin.FlowEvent, bucket time.Duration) []DedupFlow {
	if bucket <= 0 {
		bucket = DefaultDedupBucket
	}
	type acc struct {
		out  *DedupFlow
		view map[string]*ObserverView
	}
	groups := map[flowKey]*acc{}
	var order []flowKey
	for _, f := range flows {
		src := endpoint{model.NormalizeIP(f.SrcIP), f.SrcPort}
		dst := endpoint{model.NormalizeIP(f.DstIP), f.DstPort}
		a, b := src, dst
		if b.less(a) {
			a, b = b, a
		}
		bt := f.Time.UTC().Truncate(bucket)
		k := flowKey{bucket: bt.UnixNano(), proto: f.Protocol, a: a, b: b}
		g, ok := groups[k]
		if !ok {
			g = &acc{out: &DedupFlow{Bucket: bt, SrcIP: src.ip, DstIP: dst.ip, SrcPort: src.port, DstPort: dst.port,
				Protocol: f.Protocol}, view: map[string]*ObserverView{}}
			groups[k] = g
			order = append(order, k)
		}
		v, ok := g.view[f.Observer]
		if !ok {
			v = &ObserverView{Observer: f.Observer}
			g.view[f.Observer] = v
		}
		n := f.ConnCount
		if n <= 0 {
			n = 1
		}
		v.Flows += n
		v.Bytes += f.Bytes
		v.Packets += f.Packets
	}
	out := make([]DedupFlow, 0, len(order))
	for _, k := range order {
		g := groups[k]
		d := g.out
		for _, v := range g.view {
			d.Observers = append(d.Observers, v.Observer)
			d.PerObserver = append(d.PerObserver, *v)
			d.Bytes = max(d.Bytes, v.Bytes)
			d.Packets = max(d.Packets, v.Packets)
		}
		slices.Sort(d.Observers)
		slices.SortFunc(d.PerObserver, func(a, b ObserverView) int { return cmp.Compare(a.Observer, b.Observer) })
		out = append(out, *d)
	}
	slices.SortStableFunc(out, func(a, b DedupFlow) int {
		return cmp.Or(a.Bucket.Compare(b.Bucket), cmp.Compare(tupleKey(a), tupleKey(b)))
	})
	return out
}

func tupleKey(d DedupFlow) string {
	return d.Protocol + "|" + d.SrcIP + ":" + strconv.Itoa(d.SrcPort) + "|" + d.DstIP + ":" + strconv.Itoa(d.DstPort)
}

// ObserverTotals sums each observer's own view across deduplicated flows,
// for per-observer reporting next to the estate total.
func ObserverTotals(flows []DedupFlow) map[string]ObserverView {
	out := map[string]ObserverView{}
	for _, f := range flows {
		for _, v := range f.PerObserver {
			t := out[v.Observer]
			t.Observer = v.Observer
			t.Flows += v.Flows
			t.Bytes += v.Bytes
			t.Packets += v.Packets
			out[v.Observer] = t
		}
	}
	return out
}
