package geoip

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// u128 is an address as a 128-bit number. IPv4 addresses use the low 32 bits
// and live in their own table, so the two families never mix.
type u128 struct{ hi, lo uint64 }

func (a u128) less(b u128) bool { return a.hi < b.hi || (a.hi == b.hi && a.lo < b.lo) }

func (a u128) inc() (u128, bool) {
	a.lo++
	if a.lo == 0 {
		a.hi++
		if a.hi == 0 {
			return u128{}, false
		}
	}
	return a, true
}

func (a u128) dec() u128 {
	if a.lo == 0 {
		a.hi--
	}
	a.lo--
	return a
}

func fromAddr(ip netip.Addr) u128 {
	if ip.Is4() {
		b := ip.As4()
		return u128{lo: uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])}
	}
	b := ip.As16()
	var hi, lo uint64
	for i := 0; i < 8; i++ {
		hi = hi<<8 | uint64(b[i])
		lo = lo<<8 | uint64(b[8+i])
	}
	return u128{hi, lo}
}

type rec struct {
	lo, hi u128
	info   uint32 // index into Table.infos
}

type seg = rec

// Table is an immutable prefix table. Lookups binary-search disjoint,
// pre-flattened ranges (O(log n), no allocation); where prefixes overlap the
// most specific one wins.
type Table struct {
	infos []Info
	v4    []seg
	v6    []seg
}

var _ Reader = (*Table)(nil)

// Len reports the number of disjoint ranges held, across both families.
func (t *Table) Len() int { return len(t.v4) + len(t.v6) }

// Lookup implements [Reader].
func (t *Table) Lookup(ip netip.Addr) (Info, bool) {
	ip = ip.Unmap()
	if !Public(ip) {
		return Info{}, false
	}
	segs := t.v6
	if ip.Is4() {
		segs = t.v4
	}
	k := fromAddr(ip)
	lo, hi := 0, len(segs)
	for lo < hi { // first segment whose lo is beyond k
		m := int(uint(lo+hi) >> 1)
		if k.less(segs[m].lo) {
			hi = m
		} else {
			lo = m + 1
		}
	}
	if lo == 0 {
		return Info{}, false
	}
	s := &segs[lo-1]
	if s.hi.less(k) {
		return Info{}, false
	}
	return t.infos[s.info], true
}

// ParseTable reads a prefix table. The delimiter (tab or comma) is detected
// from the first data line; blank lines, '#' comments and one leading header
// row are skipped. Three layouts are recognised by field count and shape, each
// for IPv4 and IPv6:
//
//	cidr,asn,country,org                    first field contains '/'
//	start,end,asn,org                       DB-IP "IP to ASN" style (4 fields)
//	start end asn country org               IPtoASN style (5+ fields)
//
// ASN may carry an "AS" prefix. A country of "None" or "-" is treated as
// unknown, and an ASN of 0 with no country (unrouted space) is dropped.
func ParseTable(r io.Reader) (*Table, error) {
	// Sniff the delimiter without losing the first line.
	br := newPeeker(r)
	first, err := br.peekDataLine()
	if err != nil {
		return nil, err
	}
	cr := csv.NewReader(br)
	cr.Comma = ','
	if strings.Contains(first, "\t") {
		cr.Comma = '\t'
	}
	cr.Comment = '#'
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.TrimLeadingSpace = true
	cr.ReuseRecord = true

	var (
		recs4, recs6 []rec
		infos        []Info
		intern       = map[Info]uint32{}
		line         int
		sawData      bool
	)
	for {
		f, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		line++
		if len(f) == 0 || (len(f) == 1 && strings.TrimSpace(f[0]) == "") {
			continue
		}
		lo, hi, info, err := parseRecord(f)
		if err != nil {
			if !sawData && isHeader(f) {
				continue
			}
			l, _ := cr.FieldPos(0)
			return nil, fmt.Errorf("line %d: %w", l, err)
		}
		sawData = true
		if info.ASN == 0 && info.Country == "" {
			continue
		}
		idx, ok := intern[info]
		if !ok {
			idx = uint32(len(infos))
			infos = append(infos, info)
			intern[info] = idx
		}
		r := rec{lo: fromAddr(lo), hi: fromAddr(hi), info: idx}
		if lo.Is4() {
			recs4 = append(recs4, r)
		} else {
			recs6 = append(recs6, r)
		}
	}
	return &Table{infos: infos, v4: flatten(recs4), v6: flatten(recs6)}, nil
}

func isHeader(f []string) bool {
	_, e1 := netip.ParseAddr(strings.TrimSpace(f[0]))
	_, e2 := netip.ParsePrefix(strings.TrimSpace(f[0]))
	return e1 != nil && e2 != nil
}

func parseRecord(f []string) (lo, hi netip.Addr, info Info, err error) {
	for i := range f {
		f[i] = strings.TrimSpace(f[i])
	}
	if strings.Contains(f[0], "/") { // cidr,asn,country,org
		if len(f) < 2 {
			return lo, hi, info, errors.New("cidr row needs at least cidr,asn")
		}
		p, perr := netip.ParsePrefix(f[0])
		if perr != nil {
			return lo, hi, info, perr
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			return lo, hi, info, errors.New("IPv4-mapped prefixes are not supported; use the IPv4 form")
		}
		lo, hi = p.Addr(), lastAddr(p)
		info.ASN, err = parseASN(f[1])
		if len(f) > 2 {
			info.Country = parseCountry(f[2])
		}
		if len(f) > 3 {
			info.ASOrg = f[3]
		}
		return lo, hi, info, err
	}
	if len(f) < 4 {
		return lo, hi, info, errors.New("range row needs start, end, asn and a name")
	}
	if lo, err = netip.ParseAddr(f[0]); err != nil {
		return lo, hi, info, err
	}
	if hi, err = netip.ParseAddr(f[1]); err != nil {
		return lo, hi, info, err
	}
	lo, hi = lo.Unmap(), hi.Unmap()
	if lo.Is4() != hi.Is4() || hi.Less(lo) {
		return lo, hi, info, errors.New("range ends are not an ordered pair of one family")
	}
	if info.ASN, err = parseASN(f[2]); err != nil {
		return lo, hi, info, err
	}
	if len(f) == 4 { // start,end,asn,org
		info.ASOrg = f[3]
	} else { // start end asn country org
		info.Country = parseCountry(f[3])
		info.ASOrg = f[4]
	}
	return lo, hi, info, nil
}

func parseASN(s string) (uint32, error) {
	s = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "AS"), "as")
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("bad ASN %q", s)
	}
	return uint32(n), nil
}

func parseCountry(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) != 2 || s == "ZZ" {
		return ""
	}
	return s
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Addr()
	if a.Is4() {
		b := a.As4()
		for i := p.Bits(); i < 32; i++ {
			b[i/8] |= 0x80 >> (i % 8)
		}
		return netip.AddrFrom4(b)
	}
	b := a.As16()
	for i := p.Bits(); i < 128; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom16(b)
}

// flatten turns possibly nested ranges into sorted, disjoint segments where
// the innermost (most specific) range owns the overlap. Ranges that overlap
// without nesting are clipped to the earlier range's end.
func flatten(in []rec) []seg {
	sort.Slice(in, func(i, j int) bool {
		if in[i].lo != in[j].lo {
			return in[i].lo.less(in[j].lo)
		}
		return in[j].hi.less(in[i].hi) // wider first
	})
	var (
		out   = make([]seg, 0, len(in))
		stack []rec
		cur   u128
	)
	emit := func(r rec, from, to u128) {
		if !to.less(from) {
			out = append(out, seg{lo: from, hi: to, info: r.info})
		}
	}
	// popTo closes every open range that ends before limit.
	popTo := func(limit u128, bounded bool) {
		for len(stack) > 0 {
			top := stack[len(stack)-1]
			if bounded && !top.hi.less(limit) {
				return
			}
			emit(top, cur, top.hi)
			stack = stack[:len(stack)-1]
			if n, ok := top.hi.inc(); ok {
				cur = n
			}
		}
	}
	for _, r := range in {
		popTo(r.lo, true)
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			if cur.less(r.lo) {
				emit(top, cur, r.lo.dec())
			}
			if top.hi.less(r.hi) {
				r.hi = top.hi
			}
		}
		cur = r.lo
		stack = append(stack, r)
	}
	popTo(u128{}, false)
	return out
}
