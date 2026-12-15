// Package netflow is the opt-in generic flow receiver. It listens on UDP and
// decodes NetFlow v5, NetFlow v9 and IPFIX (v10) in pure Go, emitting
// normalized flow events.
package netflow

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/common"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// DefaultListen is the conventional NetFlow port.
const DefaultListen = ":2055"

// ErrMalformed marks a packet that cannot be decoded.
var ErrMalformed = errors.New("netflow: malformed packet")

// Field types shared by NetFlow v9 and IPFIX.
const (
	fInBytes      = 1
	fInPkts       = 2
	fProtocol     = 4
	fSrcPort      = 7
	fSrcAddr4     = 8
	fDstPort      = 11
	fDstAddr4     = 12
	fLastSwitch   = 21
	fFirstSwitch  = 22
	fSrcAddr6     = 27
	fDstAddr6     = 28
	fStartSeconds = 150
	fEndSeconds   = 151
	fStartMillis  = 152
	fEndMillis    = 153
)

type field struct{ typ, length uint16 }

type templateKey struct {
	exporter string
	domain   uint32
	id       uint16
}

// Decoder decodes packets, caching v9/IPFIX templates per exporter and
// observation domain. It is safe for concurrent use.
type Decoder struct {
	Observer string
	mu       sync.Mutex
	tmpl     map[templateKey][]field
}

// NewDecoder returns a decoder that tags flows with observer.
func NewDecoder(observer string) *Decoder {
	return &Decoder{Observer: observer, tmpl: map[templateKey][]field{}}
}

// Decode decodes one UDP payload from exporter. Data flowsets whose template
// has not been seen yet are skipped (the exporter re-sends templates).
func (d *Decoder) Decode(exporter string, b []byte) ([]plugin.FlowEvent, error) {
	if len(b) < 2 {
		return nil, ErrMalformed
	}
	switch v := binary.BigEndian.Uint16(b); v {
	case 5:
		return d.decodeV5(b)
	case 9:
		return d.decodeV9(exporter, b)
	case 10:
		return d.decodeIPFIX(exporter, b)
	default:
		return nil, fmt.Errorf("netflow: unsupported version %d", v)
	}
}

func protoName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmpv6"
	}
	return strconv.Itoa(int(p))
}

func (d *Decoder) decodeV5(b []byte) ([]plugin.FlowEvent, error) {
	const hdr, rec = 24, 48
	if len(b) < hdr {
		return nil, ErrMalformed
	}
	count := int(binary.BigEndian.Uint16(b[2:]))
	uptime := binary.BigEndian.Uint32(b[4:])
	export := time.Unix(int64(binary.BigEndian.Uint32(b[8:])), int64(binary.BigEndian.Uint32(b[12:]))).UTC()
	if len(b) < hdr+count*rec {
		return nil, ErrMalformed
	}
	out := make([]plugin.FlowEvent, 0, count)
	for i := range count {
		r := b[hdr+i*rec:]
		first, last := binary.BigEndian.Uint32(r[24:]), binary.BigEndian.Uint32(r[28:])
		out = append(out, plugin.FlowEvent{
			Time:       switched(export, uptime, first),
			Observer:   d.Observer,
			SrcIP:      netip.AddrFrom4([4]byte(r[0:4])).String(),
			DstIP:      netip.AddrFrom4([4]byte(r[4:8])).String(),
			Packets:    int64(binary.BigEndian.Uint32(r[16:])),
			Bytes:      int64(binary.BigEndian.Uint32(r[20:])),
			SrcPort:    int(binary.BigEndian.Uint16(r[32:])),
			DstPort:    int(binary.BigEndian.Uint16(r[34:])),
			Protocol:   protoName(r[38]),
			DurationMS: durMS(first, last),
			ConnCount:  1,
		})
	}
	return out, nil
}

// switched converts a sysUptime-relative timestamp to wall time.
func switched(export time.Time, uptime, at uint32) time.Time {
	return export.Add(-time.Duration(uptime-at) * time.Millisecond)
}

func durMS(first, last uint32) int64 {
	if last < first {
		return 0
	}
	return int64(last - first)
}

func (d *Decoder) decodeV9(exporter string, b []byte) ([]plugin.FlowEvent, error) {
	const hdr = 20
	if len(b) < hdr {
		return nil, ErrMalformed
	}
	uptime := binary.BigEndian.Uint32(b[4:])
	export := time.Unix(int64(binary.BigEndian.Uint32(b[8:])), 0).UTC()
	domain := binary.BigEndian.Uint32(b[16:])
	return d.sets(exporter, domain, b[hdr:], 0, 1, func(f flowFields) time.Time {
		if f.has(fFirstSwitch) {
			return switched(export, uptime, uint32(f.u(fFirstSwitch)))
		}
		return export
	})
}

func (d *Decoder) decodeIPFIX(exporter string, b []byte) ([]plugin.FlowEvent, error) {
	const hdr = 16
	if len(b) < hdr {
		return nil, ErrMalformed
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n < hdr || n > len(b) {
		return nil, ErrMalformed
	}
	export := time.Unix(int64(binary.BigEndian.Uint32(b[4:])), 0).UTC()
	domain := binary.BigEndian.Uint32(b[12:])
	return d.sets(exporter, domain, b[hdr:n], 2, 3, func(f flowFields) time.Time {
		switch {
		case f.has(fStartMillis):
			return time.UnixMilli(int64(f.u(fStartMillis))).UTC()
		case f.has(fStartSeconds):
			return time.Unix(int64(f.u(fStartSeconds)), 0).UTC()
		}
		return export
	})
}

// sets walks flowsets: templateSet and optionsSet are the set IDs for
// template and options-template sets; IDs >= 256 are data.
func (d *Decoder) sets(exporter string, domain uint32, b []byte, templateSet, optionsSet uint16, when func(flowFields) time.Time) ([]plugin.FlowEvent, error) {
	var out []plugin.FlowEvent
	for len(b) >= 4 {
		id, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if n < 4 || n > len(b) {
			return out, ErrMalformed
		}
		body := b[4:n]
		b = b[n:]
		switch {
		case id == templateSet:
			if err := d.templates(exporter, domain, body, templateSet == 2); err != nil {
				return out, err
			}
		case id == optionsSet:
			// Options templates describe exporter metadata, not flows.
		case id >= 256:
			d.mu.Lock()
			fs := d.tmpl[templateKey{exporter, domain, id}]
			d.mu.Unlock()
			if fs == nil {
				continue
			}
			out = append(out, d.records(fs, body, when)...)
		}
	}
	return out, nil
}

func (d *Decoder) templates(exporter string, domain uint32, b []byte, ipfix bool) error {
	for len(b) >= 4 {
		id, count := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		b = b[4:]
		if id < 256 {
			return ErrMalformed
		}
		fs := make([]field, 0, count)
		for range count {
			if len(b) < 4 {
				return ErrMalformed
			}
			f := field{typ: binary.BigEndian.Uint16(b), length: binary.BigEndian.Uint16(b[2:])}
			b = b[4:]
			if ipfix && f.typ&0x8000 != 0 { // enterprise-specific: skip its number
				if len(b) < 4 {
					return ErrMalformed
				}
				b = b[4:]
				f.typ = 0 // never matches a known field
			}
			if f.length == 0xFFFF { // variable length is not used by flow fields we read
				return ErrMalformed
			}
			fs = append(fs, f)
		}
		d.mu.Lock()
		d.tmpl[templateKey{exporter, domain, id}] = fs
		d.mu.Unlock()
	}
	return nil
}

type flowFields map[uint16][]byte

func (f flowFields) has(t uint16) bool { _, ok := f[t]; return ok }

func (f flowFields) u(t uint16) uint64 {
	var v uint64
	for _, c := range f[t] {
		v = v<<8 | uint64(c)
	}
	return v
}

func (f flowFields) addr(v4, v6 uint16) string {
	if b, ok := f[v4]; ok && len(b) == 4 {
		return netip.AddrFrom4([4]byte(b)).String()
	}
	if b, ok := f[v6]; ok && len(b) == 16 {
		return netip.AddrFrom16([16]byte(b)).Unmap().String()
	}
	return ""
}

func (d *Decoder) records(fs []field, b []byte, when func(flowFields) time.Time) []plugin.FlowEvent {
	size := 0
	for _, f := range fs {
		size += int(f.length)
	}
	if size == 0 {
		return nil
	}
	var out []plugin.FlowEvent
	for len(b) >= size {
		rec := flowFields{}
		off := 0
		for _, f := range fs {
			rec[f.typ] = b[off : off+int(f.length)]
			off += int(f.length)
		}
		b = b[size:]
		src, dst := rec.addr(fSrcAddr4, fSrcAddr6), rec.addr(fDstAddr4, fDstAddr6)
		if src == "" || dst == "" {
			continue
		}
		ev := plugin.FlowEvent{
			Time:      when(rec),
			Observer:  d.Observer,
			SrcIP:     src,
			DstIP:     dst,
			SrcPort:   int(rec.u(fSrcPort)),
			DstPort:   int(rec.u(fDstPort)),
			Protocol:  protoName(uint8(rec.u(fProtocol))),
			Bytes:     int64(rec.u(fInBytes)),
			Packets:   int64(rec.u(fInPkts)),
			ConnCount: 1,
		}
		switch {
		case rec.has(fFirstSwitch) && rec.has(fLastSwitch):
			ev.DurationMS = durMS(uint32(rec.u(fFirstSwitch)), uint32(rec.u(fLastSwitch)))
		case rec.has(fStartMillis) && rec.has(fEndMillis) && rec.u(fEndMillis) >= rec.u(fStartMillis):
			ev.DurationMS = int64(rec.u(fEndMillis) - rec.u(fStartMillis))
		}
		out = append(out, ev)
	}
	return out
}

// Source receives flows over UDP.
type Source struct {
	id     string
	listen string
	dec    *Decoder
	log    *slog.Logger

	mu   sync.Mutex
	conn *net.UDPConn
}

// New builds a flow source. Settings: listen (default :2055), observer
// (default the connector id).
func New(id string, cfg config.Connector, log *slog.Logger) *Source {
	if log == nil {
		log = slog.Default()
	}
	return &Source{id: id, listen: common.Setting(cfg, "listen", DefaultListen),
		dec: NewDecoder(common.Setting(cfg, "observer", id)), log: log}
}

// NewListener builds a source with an explicit address and observer.
func NewListener(id, listen, observer string, log *slog.Logger) *Source {
	return New(id, config.Connector{Settings: map[string]string{"listen": listen, "observer": observer}}, log)
}

// ID implements plugin.FlowSource.
func (s *Source) ID() string { return s.id }

// Listen binds the UDP socket and returns its address. Run calls it when it
// has not been called.
func (s *Source) Listen() (net.Addr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		return s.conn.LocalAddr(), nil
	}
	addr, err := net.ResolveUDPAddr("udp", s.listen)
	if err != nil {
		return nil, fmt.Errorf("netflow: listen address: %w", err)
	}
	c, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("netflow: listen: %w", err)
	}
	_ = c.SetReadBuffer(4 << 20)
	s.conn = c
	return c.LocalAddr(), nil
}

// Run implements plugin.FlowSource: it decodes packets until ctx is done,
// handing each packet's flows to sink.
func (s *Source) Run(ctx context.Context, sink plugin.FlowSink) error {
	if _, err := s.Listen(); err != nil {
		return err
	}
	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer func() { _ = conn.Close() }()
	buf := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("netflow: read: %w", err)
		}
		flows, err := s.dec.Decode(from.Addr().Unmap().String(), buf[:n])
		if err != nil {
			s.log.Debug("netflow: dropped packet", "exporter", from.Addr().String(), "err", err)
		}
		if len(flows) == 0 {
			continue
		}
		if err := sink.PutFlows(ctx, flows); err != nil && ctx.Err() == nil {
			s.log.Warn("netflow: store flows failed", "err", err)
		}
	}
}
