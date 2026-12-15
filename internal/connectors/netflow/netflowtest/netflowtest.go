// Package netflowtest builds NetFlow v5, v9 and IPFIX packets for tests.
package netflowtest

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// Flow is one IPv4 flow record.
type Flow struct {
	Src, Dst         string
	SrcPort, DstPort uint16
	Proto            uint8
	Bytes, Packets   uint32
	// First and Last are sysUptime milliseconds (v5/v9).
	First, Last uint32
}

func be16(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }
func be32(b []byte, v uint32) []byte { return binary.BigEndian.AppendUint32(b, v) }

func ip4(s string) []byte {
	a := netip.MustParseAddr(s).As4()
	return a[:]
}

// V9 field types in the template, in order: IN_BYTES(1,4) IN_PKTS(2,4)
// PROTOCOL(4,1) L4_SRC_PORT(7,2) IPV4_SRC_ADDR(8,4) L4_DST_PORT(11,2)
// IPV4_DST_ADDR(12,4) LAST_SWITCHED(21,4) FIRST_SWITCHED(22,4).
var v9Fields = [][2]uint16{{1, 4}, {2, 4}, {4, 1}, {7, 2}, {8, 4}, {11, 2}, {12, 4}, {21, 4}, {22, 4}}

func v9Record(f Flow) []byte {
	var b []byte
	b = be32(b, f.Bytes)
	b = be32(b, f.Packets)
	b = append(b, f.Proto)
	b = be16(b, f.SrcPort)
	b = append(b, ip4(f.Src)...)
	b = be16(b, f.DstPort)
	b = append(b, ip4(f.Dst)...)
	b = be32(b, f.Last)
	b = be32(b, f.First)
	return b
}

// V9 builds a NetFlow v9 packet. With template set, it carries template
// templateID before the data flowset.
func V9(export time.Time, uptime, sourceID uint32, templateID uint16, template bool, flows ...Flow) []byte {
	var b []byte
	count := uint16(len(flows))
	if template {
		count++
	}
	b = be16(b, 9)
	b = be16(b, count)
	b = be32(b, uptime)
	b = be32(b, uint32(export.Unix()))
	b = be32(b, 1)
	b = be32(b, sourceID)
	if template {
		var t []byte
		t = be16(t, templateID)
		t = be16(t, uint16(len(v9Fields)))
		for _, f := range v9Fields {
			t = be16(t, f[0])
			t = be16(t, f[1])
		}
		b = be16(b, 0)
		b = be16(b, uint16(4+len(t)))
		b = append(b, t...)
	}
	if len(flows) > 0 {
		var d []byte
		for _, f := range flows {
			d = append(d, v9Record(f)...)
		}
		for len(d)%4 != 0 {
			d = append(d, 0)
		}
		b = be16(b, templateID)
		b = be16(b, uint16(4+len(d)))
		b = append(b, d...)
	}
	return b
}

// IPFIX builds an IPFIX (v10) packet with a template set and one data set;
// flow times use flowStartMilliseconds/flowEndMilliseconds.
func IPFIX(export time.Time, domain uint32, templateID uint16, start time.Time, flows ...Flow) []byte {
	fields := [][2]uint16{{1, 8}, {2, 8}, {4, 1}, {7, 2}, {8, 4}, {11, 2}, {12, 4}, {152, 8}, {153, 8}}
	var t []byte
	t = be16(t, templateID)
	t = be16(t, uint16(len(fields)+1))
	for _, f := range fields {
		t = be16(t, f[0])
		t = be16(t, f[1])
	}
	// An enterprise-specific field (bit 15 set) the decoder must skip.
	t = be16(t, 0x8000|100)
	t = be16(t, 2)
	t = be32(t, 29305)
	var d []byte
	for _, f := range flows {
		d = binary.BigEndian.AppendUint64(d, uint64(f.Bytes))
		d = binary.BigEndian.AppendUint64(d, uint64(f.Packets))
		d = append(d, f.Proto)
		d = be16(d, f.SrcPort)
		d = append(d, ip4(f.Src)...)
		d = be16(d, f.DstPort)
		d = append(d, ip4(f.Dst)...)
		d = binary.BigEndian.AppendUint64(d, uint64(start.UnixMilli()))
		d = binary.BigEndian.AppendUint64(d, uint64(start.UnixMilli())+uint64(f.Last-f.First))
		d = be16(d, 0)
	}
	var sets []byte
	sets = be16(sets, 2)
	sets = be16(sets, uint16(4+len(t)))
	sets = append(sets, t...)
	sets = be16(sets, templateID)
	sets = be16(sets, uint16(4+len(d)))
	sets = append(sets, d...)
	var b []byte
	b = be16(b, 10)
	b = be16(b, uint16(16+len(sets)))
	b = be32(b, uint32(export.Unix()))
	b = be32(b, 1)
	b = be32(b, domain)
	return append(b, sets...)
}

// V5 builds a NetFlow v5 packet.
func V5(export time.Time, uptime uint32, flows ...Flow) []byte {
	var b []byte
	b = be16(b, 5)
	b = be16(b, uint16(len(flows)))
	b = be32(b, uptime)
	b = be32(b, uint32(export.Unix()))
	b = be32(b, 0)
	b = be32(b, 1)
	b = append(b, 0, 0, 0, 0)
	for _, f := range flows {
		b = append(b, ip4(f.Src)...)
		b = append(b, ip4(f.Dst)...)
		b = append(b, 0, 0, 0, 0)
		b = be16(b, 1)
		b = be16(b, 2)
		b = be32(b, f.Packets)
		b = be32(b, f.Bytes)
		b = be32(b, f.First)
		b = be32(b, f.Last)
		b = be16(b, f.SrcPort)
		b = be16(b, f.DstPort)
		b = append(b, 0, 0, f.Proto, 0)
		b = be16(b, 0)
		b = be16(b, 0)
		b = append(b, 0, 0, 0, 0)
	}
	return b
}
