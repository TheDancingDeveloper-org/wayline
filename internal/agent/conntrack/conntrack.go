// Package conntrack aggregates L3/L4 flows on a Linux host into fixed
// windows. It reads /proc/net/nf_conntrack, falling back to the socket tables
// in /proc/net/{tcp,tcp6,udp,udp6}, classifies each flow as ingress, egress
// or east_west, and caps the number of distinct tuples per window so a port
// scan cannot grow memory without bound: tuples past the cap collapse into
// synthetic scan_rollup buckets that keep the byte, packet and connection
// totals.
package conntrack

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// ProtocolScanRollup marks a synthetic bucket holding tuples over the cap.
const ProtocolScanRollup = "scan_rollup"

// Defaults.
const (
	DefaultWindow    = 10 * time.Second
	DefaultMaxTuples = 4096
	DefaultMaxRollup = 64
)

// Tuple is one observed connection and its counter deltas for this window.
type Tuple struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort int
	Protocol         string
	Bytes, Packets   int64
	New              bool // first time this connection was seen
}

// Classifier decides a flow's direction from which addresses are internal.
type Classifier struct {
	local    map[netip.Addr]bool
	internal []netip.Prefix
}

// DefaultInternal are the generic private ranges used when none are
// configured: RFC 1918, RFC 6598 (CGNAT, used by many overlays), loopback,
// link-local and IPv6 ULA.
var DefaultInternal = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
	"127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"}

// NewClassifier builds a classifier from local addresses and the LAN and
// overlay CIDRs. With no CIDRs it uses DefaultInternal.
func NewClassifier(local []netip.Addr, lan, overlay []string) (*Classifier, error) {
	c := &Classifier{local: map[netip.Addr]bool{}}
	for _, a := range local {
		c.local[a.Unmap()] = true
	}
	cidrs := append(append([]string{}, lan...), overlay...)
	if len(cidrs) == 0 {
		cidrs = DefaultInternal
	}
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, err
		}
		c.internal = append(c.internal, p.Masked())
	}
	return c, nil
}

// Internal reports whether a is local or inside an internal CIDR.
func (c *Classifier) Internal(a netip.Addr) bool {
	a = a.Unmap()
	if c.local[a] {
		return true
	}
	for _, p := range c.internal {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Direction classifies a flow from its initiator src to its responder dst.
func (c *Classifier) Direction(src, dst netip.Addr) string {
	si, di := c.Internal(src), c.Internal(dst)
	switch {
	case si && di:
		return model.DirectionEastWest
	case !si && di:
		return model.DirectionIngress
	case si && !di:
		return model.DirectionEgress
	}
	return "" // transit between two external addresses
}

type key struct {
	src, dst netip.Addr
	dport    int
	proto    string
}

type rkey struct {
	src, dst netip.Addr
}

type bucket struct {
	sport                 int
	bytes, packets, conns int64
}

// Aggregator folds tuples into one window's flows under a cardinality cap.
// It is not safe for concurrent use.
type Aggregator struct {
	observer  string
	cls       *Classifier
	maxTuples int
	maxRollup int

	flows    map[key]*bucket
	rollups  map[rkey]*bucket
	overflow *bucket
}

// NewAggregator builds an Aggregator. maxTuples and maxRollup default when <= 0.
func NewAggregator(observer string, cls *Classifier, maxTuples, maxRollup int) *Aggregator {
	if maxTuples <= 0 {
		maxTuples = DefaultMaxTuples
	}
	if maxRollup <= 0 {
		maxRollup = DefaultMaxRollup
	}
	a := &Aggregator{observer: observer, cls: cls, maxTuples: maxTuples, maxRollup: maxRollup}
	a.reset()
	return a
}

func (a *Aggregator) reset() {
	a.flows = map[key]*bucket{}
	a.rollups = map[rkey]*bucket{}
	a.overflow = nil
}

// Len is the number of buckets held, rollups included.
func (a *Aggregator) Len() int {
	n := len(a.flows) + len(a.rollups)
	if a.overflow != nil {
		n++
	}
	return n
}

// Add folds one tuple into the window.
func (a *Aggregator) Add(t Tuple) {
	if !t.New && t.Bytes == 0 && t.Packets == 0 {
		return // idle existing connection
	}
	var conns int64
	if t.New {
		conns = 1
	}
	k := key{src: t.Src.Unmap(), dst: t.Dst.Unmap(), dport: t.DstPort, proto: t.Protocol}
	b, ok := a.flows[k]
	if !ok {
		if len(a.flows) >= a.maxTuples {
			a.addRollup(k, t.Bytes, t.Packets, conns)
			return
		}
		b = &bucket{sport: t.SrcPort}
		a.flows[k] = b
	} else if b.sport != t.SrcPort {
		b.sport = 0 // many source ports: not meaningful
	}
	b.bytes += t.Bytes
	b.packets += t.Packets
	b.conns += conns
}

func (a *Aggregator) addRollup(k key, bytes, packets, conns int64) {
	rk := rkey{src: k.src, dst: k.dst}
	b, ok := a.rollups[rk]
	if !ok {
		if len(a.rollups) >= a.maxRollup {
			if a.overflow == nil {
				a.overflow = &bucket{}
			}
			b = a.overflow
		} else {
			b = &bucket{}
			a.rollups[rk] = b
		}
	}
	b.bytes += bytes
	b.packets += packets
	if conns == 0 {
		conns = 1 // a rollup counts every tuple it absorbs
	}
	b.conns += conns
}

// Flush returns the window's flows stamped with at, and starts a new window.
func (a *Aggregator) Flush(at time.Time, window time.Duration) []plugin.FlowEvent {
	out := make([]plugin.FlowEvent, 0, a.Len())
	ms := window.Milliseconds()
	for k, b := range a.flows {
		out = append(out, plugin.FlowEvent{Time: at, Observer: a.observer, SrcIP: k.src.String(), DstIP: k.dst.String(),
			SrcPort: b.sport, DstPort: k.dport, Protocol: k.proto, Bytes: b.bytes, Packets: b.packets,
			DurationMS: ms, Direction: a.cls.Direction(k.src, k.dst), ConnCount: b.conns})
	}
	for k, b := range a.rollups {
		out = append(out, plugin.FlowEvent{Time: at, Observer: a.observer, SrcIP: k.src.String(), DstIP: k.dst.String(),
			Protocol: ProtocolScanRollup, Bytes: b.bytes, Packets: b.packets, DurationMS: ms,
			Direction: a.cls.Direction(k.src, k.dst), ConnCount: b.conns})
	}
	if b := a.overflow; b != nil {
		out = append(out, plugin.FlowEvent{Time: at, Observer: a.observer, SrcIP: "0.0.0.0", DstIP: "0.0.0.0",
			Protocol: ProtocolScanRollup, Bytes: b.bytes, Packets: b.packets, DurationMS: ms, ConnCount: b.conns})
	}
	a.reset()
	return out
}

// --- table readers ---

// connID identifies one connection across polls.
type connID struct {
	src, dst     netip.Addr
	sport, dport int
	proto        string
}

type counters struct{ bytes, packets int64 }

type entry struct {
	id  connID
	ctr counters
}

// ParseConntrack parses /proc/net/nf_conntrack. Counters are the sum of both
// directions and are zero when nf_conntrack_acct is off.
func ParseConntrack(r io.Reader) []entry {
	var out []entry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 6 {
			continue
		}
		proto := fs[2]
		var e entry
		e.id.proto = proto
		seenSrc := 0
		for _, f := range fs[3:] {
			k, v, ok := strings.Cut(f, "=")
			if !ok {
				continue
			}
			switch k {
			case "src":
				seenSrc++
				if seenSrc == 1 {
					e.id.src, _ = netip.ParseAddr(v)
				}
			case "dst":
				if seenSrc == 1 {
					e.id.dst, _ = netip.ParseAddr(v)
				}
			case "sport":
				if seenSrc == 1 {
					e.id.sport, _ = strconv.Atoi(v)
				}
			case "dport":
				if seenSrc == 1 {
					e.id.dport, _ = strconv.Atoi(v)
				}
			case "bytes":
				n, _ := strconv.ParseInt(v, 10, 64)
				e.ctr.bytes += n
			case "packets":
				n, _ := strconv.ParseInt(v, 10, 64)
				e.ctr.packets += n
			}
		}
		if e.id.src.IsValid() && e.id.dst.IsValid() {
			out = append(out, e)
		}
	}
	return out
}

// parseHexAddr decodes /proc/net/{tcp,udp}[6] "ADDR:PORT".
func parseHexAddr(s string) (netip.Addr, int, error) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, errors.New("bad address")
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	raw, err := hex.DecodeString(h)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.Addr{}, 0, errors.New("bad address")
	}
	// Each 32-bit word is in host (little-endian) order.
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	a, _ := netip.AddrFromSlice(raw)
	return a.Unmap(), int(port), nil
}

// ParseSockets parses one /proc/net socket table. Sockets whose local port is
// listening are oriented remote→local (ingress side); others local→remote.
// The tables carry no counters.
func ParseSockets(r io.Reader, proto string) []entry {
	type row struct {
		l, rm         netip.Addr
		lp, rp, state int
	}
	var rows []row
	listen := map[int]bool{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 4 || fs[0] == "sl" {
			continue
		}
		l, lp, err1 := parseHexAddr(fs[1])
		rm, rp, err2 := parseHexAddr(fs[2])
		st, err3 := strconv.ParseUint(fs[3], 16, 8)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		if (proto == "tcp" && st == 0x0A) || (proto == "udp" && rp == 0) {
			listen[lp] = true
			continue
		}
		rows = append(rows, row{l, rm, lp, rp, int(st)})
	}
	out := make([]entry, 0, len(rows))
	for _, x := range rows {
		id := connID{src: x.l, dst: x.rm, sport: x.lp, dport: x.rp, proto: proto}
		if listen[x.lp] {
			id = connID{src: x.rm, dst: x.l, sport: x.rp, dport: x.lp, proto: proto}
		}
		out = append(out, entry{id: id})
	}
	return out
}

// --- collector ---

// Options configures a Collector.
type Options struct {
	Observer  string
	ProcRoot  string        // "/proc" by default
	Window    time.Duration // DefaultWindow by default
	MaxTuples int
	MaxRollup int
	Class     *Classifier      // required
	Now       func() time.Time // optional clock
}

// Collector polls the connection table once per window and emits flows.
// It implements plugin.FlowSource.
type Collector struct {
	o    Options
	agg  *Aggregator
	prev map[connID]counters
}

// New builds a Collector.
func New(o Options) *Collector {
	if o.ProcRoot == "" {
		o.ProcRoot = "/proc"
	}
	if o.Window <= 0 {
		o.Window = DefaultWindow
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Collector{o: o, agg: NewAggregator(o.Observer, o.Class, o.MaxTuples, o.MaxRollup), prev: map[connID]counters{}}
}

// ID implements plugin.FlowSource.
func (c *Collector) ID() string { return "agent-conntrack" }

func (c *Collector) read() ([]entry, error) {
	if f, err := os.Open(filepath.Join(c.o.ProcRoot, "net", "nf_conntrack")); err == nil {
		defer func() { _ = f.Close() }()
		return ParseConntrack(f), nil
	}
	var all []entry
	var found bool
	for _, t := range []struct{ file, proto string }{{"tcp", "tcp"}, {"tcp6", "tcp"}, {"udp", "udp"}, {"udp6", "udp"}} {
		f, err := os.Open(filepath.Join(c.o.ProcRoot, "net", t.file))
		if err != nil {
			continue
		}
		found = true
		all = append(all, ParseSockets(f, t.proto)...)
		_ = f.Close()
	}
	if !found {
		return nil, errors.New("conntrack: no connection table readable")
	}
	return all, nil
}

// Poll reads the table, folds counter deltas into the window and returns the
// window's flows.
func (c *Collector) Poll() ([]plugin.FlowEvent, error) {
	es, err := c.read()
	if err != nil {
		return nil, err
	}
	next := make(map[connID]counters, len(es))
	for _, e := range es {
		p, seen := c.prev[e.id]
		db, dp := e.ctr.bytes-p.bytes, e.ctr.packets-p.packets
		if db < 0 || dp < 0 { // counters reset: a reused tuple
			db, dp, seen = e.ctr.bytes, e.ctr.packets, false
		}
		next[e.id] = e.ctr
		c.agg.Add(Tuple{Src: e.id.src, Dst: e.id.dst, SrcPort: e.id.sport, DstPort: e.id.dport,
			Protocol: e.id.proto, Bytes: db, Packets: dp, New: !seen})
	}
	c.prev = next
	return c.agg.Flush(c.o.Now().UTC(), c.o.Window), nil
}

// Run polls every window until ctx is done.
func (c *Collector) Run(ctx context.Context, sink plugin.FlowSink) error {
	t := time.NewTicker(c.o.Window)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
		fs, err := c.Poll()
		if err != nil {
			return err
		}
		if len(fs) > 0 {
			// The sink spools on failure; keep collecting either way.
			_ = sink.PutFlows(ctx, fs)
		}
	}
}
