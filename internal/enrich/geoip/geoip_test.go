package geoip

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func mustTable(t *testing.T, src string) *Table {
	t.Helper()
	tab, err := ParseTable(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseTable: %v", err)
	}
	return tab
}

const cidrCSV = `# documentation ranges only
cidr,asn,country,org
198.51.100.0/24,64500,NL,Example Transit
198.51.100.128/25,64501,de,"Example, More Specific"
203.0.113.0/24,AS64502,US,Example Net
2001:db8::/32,64503,SE,Example v6
2001:db8:1::/48,64504,NO,Example v6 inner
`

func TestCIDRLookupIPv4AndLongestPrefix(t *testing.T) {
	tab := mustTable(t, cidrCSV)
	cases := []struct {
		ip      string
		asn     uint32
		country string
		org     string
		ok      bool
	}{
		{"198.51.100.1", 64500, "NL", "Example Transit", true},
		{"198.51.100.127", 64500, "NL", "Example Transit", true},
		{"198.51.100.128", 64501, "DE", "Example, More Specific", true}, // inner prefix wins
		{"198.51.100.255", 64501, "DE", "Example, More Specific", true},
		{"203.0.113.9", 64502, "US", "Example Net", true},
		{"198.51.101.1", 0, "", "", false}, // gap
		{"8.8.8.8", 0, "", "", false},      // below any range after the last
	}
	for _, c := range cases {
		got, ok := tab.Lookup(ip(c.ip))
		if ok != c.ok || got.ASN != c.asn || got.Country != c.country || got.ASOrg != c.org {
			t.Errorf("%s = %+v, %v; want asn=%d cc=%q org=%q ok=%v", c.ip, got, ok, c.asn, c.country, c.org, c.ok)
		}
	}
}

func TestIPv6AndMappedAddresses(t *testing.T) {
	tab := mustTable(t, cidrCSV)
	if got, ok := tab.Lookup(ip("2001:db8:1::5")); !ok || got.ASN != 64504 {
		t.Errorf("inner v6 = %+v, %v", got, ok)
	}
	if got, ok := tab.Lookup(ip("2001:db8:2::5")); !ok || got.ASN != 64503 {
		t.Errorf("outer v6 = %+v, %v", got, ok)
	}
	if got, ok := tab.Lookup(ip("2001:db8:1:ffff:ffff:ffff:ffff:ffff")); !ok || got.ASN != 64504 {
		t.Errorf("inner v6 last = %+v, %v", got, ok)
	}
	if got, ok := tab.Lookup(ip("2001:db9::1")); ok {
		t.Errorf("outside v6 = %+v", got)
	}
	// An IPv4-mapped IPv6 address resolves as the IPv4 address.
	if got, ok := tab.Lookup(ip("::ffff:203.0.113.9")); !ok || got.ASN != 64502 {
		t.Errorf("mapped = %+v, %v", got, ok)
	}
}

func TestRangeFormats(t *testing.T) {
	dbip := "\"198.51.100.0\",\"198.51.100.255\",\"64500\",\"Example Transit\"\n" +
		"2001:db8::,2001:db8::ffff,64503,Example v6\n"
	tab := mustTable(t, dbip)
	if got, ok := tab.Lookup(ip("198.51.100.77")); !ok || got.ASN != 64500 || got.ASOrg != "Example Transit" || got.Country != "" {
		t.Errorf("dbip v4 = %+v, %v", got, ok)
	}
	if got, ok := tab.Lookup(ip("2001:db8::10")); !ok || got.ASN != 64503 {
		t.Errorf("dbip v6 = %+v, %v", got, ok)
	}

	// IPtoASN: start end asn country org, tab separated; ASN 0 is unrouted.
	tsv := "0.0.0.0\t0.255.255.255\t0\tNone\tNot routed\n" +
		"198.51.100.0\t198.51.100.255\t64500\tnl\tExample Transit\n"
	tab = mustTable(t, tsv)
	if got, ok := tab.Lookup(ip("198.51.100.5")); !ok || got.Country != "NL" || got.ASOrg != "Example Transit" {
		t.Errorf("iptoasn = %+v, %v", got, ok)
	}
	if tab.Len() != 1 {
		t.Errorf("unrouted row kept: %d segments", tab.Len())
	}
}

func TestOverlapWithoutNestingIsClipped(t *testing.T) {
	tab := mustTable(t, "198.51.100.0,198.51.100.99,64500,A\n198.51.100.50,198.51.100.199,64501,B\n")
	if got, _ := tab.Lookup(ip("198.51.100.40")); got.ASN != 64500 {
		t.Errorf(".40 = %+v", got)
	}
	if got, _ := tab.Lookup(ip("198.51.100.60")); got.ASN != 64501 {
		t.Errorf(".60 = %+v", got)
	}
	// The clipped tail of the later range is dropped, not guessed at.
	if got, ok := tab.Lookup(ip("198.51.100.150")); ok {
		t.Errorf(".150 = %+v", got)
	}
}

func TestNonPublicAddressesAreNeverAnnotated(t *testing.T) {
	// A dataset that (wrongly) covers private space must not annotate it.
	tab := mustTable(t, "10.0.0.0/8,64500,ZZ,Private\n192.168.0.0/16,64500,ZZ,Private\n127.0.0.0/8,64500,ZZ,Loop\n")
	for _, s := range []string{"10.1.2.3", "192.168.1.1", "172.16.0.9", "127.0.0.1", "169.254.1.1", "100.64.1.1", "::1", "fe80::1", "fd00::1", "224.0.0.1", "0.0.0.0", "::"} {
		if got, ok := tab.Lookup(ip(s)); ok {
			t.Errorf("%s annotated: %+v", s, got)
		}
	}
	if Public(netip.Addr{}) {
		t.Error("invalid address reported public")
	}
	if !Public(ip("8.8.8.8")) || !Public(ip("2606:4700::1111")) {
		t.Error("public address rejected")
	}
}

func TestBadRowsReportLine(t *testing.T) {
	_, err := ParseTable(strings.NewReader("198.51.100.0/24,64500,NL,Ok\nnot-an-ip,1,NL,Bad\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("err = %v; want a line 2 error", err)
	}
	if _, err := ParseTable(strings.NewReader("198.51.100.0/24,notanumber,NL,X\n")); err == nil {
		t.Fatal("bad ASN accepted")
	}
	if _, err := ParseTable(strings.NewReader("198.51.100.9,198.51.100.1,64500,X\n")); err == nil {
		t.Fatal("reversed range accepted")
	}
	empty, err := ParseTable(strings.NewReader("# nothing\n\n"))
	if err != nil || empty.Len() != 0 {
		t.Fatalf("empty = %v, %d", err, empty.Len())
	}
}

func TestTopOfAddressSpaceDoesNotOverflow(t *testing.T) {
	tab := mustTable(t, "255.255.255.0,255.255.255.255,64500,Top\n")
	if got, ok := tab.Lookup(ip("255.255.255.255")); !ok || got.ASN != 64500 {
		t.Errorf("top = %+v, %v", got, ok)
	}
}

func TestUnconfiguredAndMissingFallBackToNoop(t *testing.T) {
	r, err := Open("")
	if err != nil || !IsNoop(r) {
		t.Fatalf("Open(\"\") = %T, %v", r, err)
	}
	if _, ok := r.Lookup(ip("8.8.8.8")); ok {
		t.Error("noop resolved an address")
	}

	missing := filepath.Join(t.TempDir(), "absent.csv")
	if _, err := Open(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Open(missing) err = %v", err)
	}
	r, err = OpenOrNoop(missing)
	if err == nil || !IsNoop(r) {
		t.Fatalf("OpenOrNoop(missing) = %T, %v; want Noop and the reason", r, err)
	}
	if strings.Contains(err.Error(), filepath.Dir(missing)) {
		t.Errorf("error leaks the directory: %v", err)
	}

	r, err = OpenOrNoop("")
	if err != nil || !IsNoop(r) {
		t.Fatalf("OpenOrNoop(\"\") = %T, %v", r, err)
	}
}

func TestOpenLoadsFileAndMMDBAdapter(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "asn.csv")
	if err := os.WriteFile(p, []byte(cidrCSV), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := LookupString(r, " 203.0.113.9 "); !ok || got.ASN != 64502 {
		t.Errorf("LookupString = %+v, %v", got, ok)
	}
	if _, ok := LookupString(r, "not an ip"); ok {
		t.Error("garbage resolved")
	}
	if _, ok := LookupString(nil, "8.8.8.8"); ok {
		t.Error("nil reader resolved")
	}

	m := filepath.Join(dir, "GeoLite2-ASN.mmdb")
	if _, err := Open(m); !errors.Is(err, ErrMMDBUnsupported) {
		t.Fatalf("mmdb without adapter: %v", err)
	}
	fake := staticReader{Info{ASN: 64999, Country: "FR"}}
	r, err = Open(m, WithMMDB(func(string) (Reader, error) { return fake, nil }))
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := r.Lookup(ip("8.8.8.8")); !ok || got.ASN != 64999 {
		t.Errorf("adapter = %+v, %v", got, ok)
	}
	_, err = Open(m, WithMMDB(func(string) (Reader, error) { return nil, errors.New("corrupt") }))
	if err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Errorf("adapter error = %v", err)
	}
}

type staticReader struct{ info Info }

func (s staticReader) Lookup(netip.Addr) (Info, bool) { return s.info, true }

func TestLookupDoesNotAllocate(t *testing.T) {
	tab := mustTable(t, cidrCSV)
	a := ip("198.51.100.200")
	if n := testing.AllocsPerRun(100, func() { _, _ = tab.Lookup(a) }); n != 0 {
		t.Errorf("Lookup allocated %v times", n)
	}
}

func BenchmarkLookup(b *testing.B) {
	var sb strings.Builder
	for i := 0; i < 50_000; i++ {
		sb.WriteString(netip.AddrFrom4([4]byte{byte(1 + i>>16), byte(i >> 8), byte(i), 0}).String())
		sb.WriteString("/24,64500,NL,Bench\n")
	}
	tab, err := ParseTable(strings.NewReader(sb.String()))
	if err != nil {
		b.Fatal(err)
	}
	a := ip("1.0.200.9")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = tab.Lookup(a)
	}
}
