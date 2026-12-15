package conntrack

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/model"
)

var at = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

func mustCls(t *testing.T) *Classifier {
	t.Helper()
	c, err := NewClassifier([]netip.Addr{netip.MustParseAddr("203.0.113.10")}, []string{"192.168.1.0/24"}, []string{"100.64.0.0/10"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

// T6: window aggregation, direction classification and the scan cap.
func TestT6ScanCapAndClassification(t *testing.T) {
	const cap, rollupCap = 256, 8
	a := NewAggregator("agent-1", mustCls(t), cap, rollupCap)

	// Normal traffic, classified.
	a.Add(Tuple{Src: ip("198.51.100.7"), Dst: ip("203.0.113.10"), SrcPort: 40000, DstPort: 443, Protocol: "tcp", Bytes: 1000, Packets: 10, New: true})
	a.Add(Tuple{Src: ip("192.168.1.5"), Dst: ip("1.1.1.1"), SrcPort: 50000, DstPort: 53, Protocol: "udp", Bytes: 100, Packets: 2, New: true})
	a.Add(Tuple{Src: ip("192.168.1.5"), Dst: ip("100.100.1.2"), SrcPort: 50001, DstPort: 22, Protocol: "tcp", Bytes: 50, Packets: 1, New: true})
	// Same tuple, second connection: merges.
	a.Add(Tuple{Src: ip("198.51.100.7"), Dst: ip("203.0.113.10"), SrcPort: 40001, DstPort: 443, Protocol: "tcp", Bytes: 500, Packets: 5, New: true})

	// 20,000-tuple port scan from many sources across every port.
	var wantBytes, wantPkts, wantConns int64 = 1650, 18, 4
	for i := range 20000 {
		src := netip.AddrFrom4([4]byte{198, 18, byte(i / 2000), byte(i % 250)})
		a.Add(Tuple{Src: src, Dst: ip("203.0.113.10"), SrcPort: 60000, DstPort: 1 + i%65535, Protocol: "tcp", Bytes: 60, Packets: 1, New: true})
		wantBytes += 60
		wantPkts++
		wantConns++
	}
	if a.Len() > cap+rollupCap+1 {
		t.Fatalf("buckets %d exceed bound %d", a.Len(), cap+rollupCap+1)
	}
	flows := a.Flush(at, DefaultWindow)
	if len(flows) > cap+rollupCap+1 {
		t.Fatalf("emitted %d flows, bound %d", len(flows), cap+rollupCap+1)
	}

	var gotBytes, gotPkts, gotConns int64
	var rollups int
	dirs := map[string]string{}
	for _, f := range flows {
		if err := f.Validate(); err != nil {
			t.Fatalf("invalid flow %+v: %v", f, err)
		}
		if !f.Time.Equal(at) || f.DurationMS != 10000 {
			t.Fatalf("window stamp wrong: %+v", f)
		}
		gotBytes += f.Bytes
		gotPkts += f.Packets
		gotConns += f.ConnCount
		if f.Protocol == ProtocolScanRollup {
			rollups++
		}
		dirs[f.SrcIP+">"+f.DstIP] = f.Direction
		if f.SrcIP == "198.51.100.7" && (f.Bytes != 1500 || f.ConnCount != 2 || f.SrcPort != 0) {
			t.Fatalf("merged flow wrong: %+v", f)
		}
	}
	if gotBytes != wantBytes || gotPkts != wantPkts || gotConns != wantConns {
		t.Fatalf("totals bytes=%d/%d pkts=%d/%d conns=%d/%d", gotBytes, wantBytes, gotPkts, wantPkts, gotConns, wantConns)
	}
	if rollups == 0 || rollups > rollupCap+1 {
		t.Fatalf("rollups = %d", rollups)
	}
	for k, want := range map[string]string{
		"198.51.100.7>203.0.113.10": model.DirectionIngress,
		"192.168.1.5>1.1.1.1":       model.DirectionEgress,
		"192.168.1.5>100.100.1.2":   model.DirectionEastWest,
	} {
		if dirs[k] != want {
			t.Errorf("direction %s = %q, want %q", k, dirs[k], want)
		}
	}
	if a.Len() != 0 {
		t.Fatal("flush did not reset the window")
	}
}

func TestDefaultClassifier(t *testing.T) {
	c, err := NewClassifier(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Direction(ip("10.0.0.1"), ip("172.16.0.1")) != model.DirectionEastWest || c.Direction(ip("8.8.8.8"), ip("::ffff:10.0.0.1")) != model.DirectionIngress {
		t.Fatal("default classification wrong")
	}
	if _, err := NewClassifier(nil, []string{"nope"}, nil); err == nil {
		t.Fatal("bad CIDR accepted")
	}
}

const ctTable = `ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.5 dst=93.184.216.34 sport=50000 dport=443 packets=10 bytes=1000 src=93.184.216.34 dst=192.168.1.5 sport=443 dport=50000 packets=8 bytes=4000 [ASSURED] mark=0 use=1
ipv4     2 udp      17 29 src=198.51.100.9 dst=203.0.113.10 sport=5353 dport=53 packets=1 bytes=60 [UNREPLIED] src=203.0.113.10 dst=198.51.100.9 sport=53 dport=5353 packets=0 bytes=0 mark=0 use=1
`

func TestPollConntrackDeltas(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "net", "nf_conntrack")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(ctTable)
	c := New(Options{Observer: "a", ProcRoot: root, Class: mustCls(t), Now: func() time.Time { return at }})
	fs, err := c.Poll()
	if err != nil || len(fs) != 2 {
		t.Fatalf("poll 1: %v %+v", err, fs)
	}
	for _, f := range fs {
		if f.DstPort == 443 && (f.Bytes != 5000 || f.Packets != 18 || f.ConnCount != 1 || f.Direction != model.DirectionEgress) {
			t.Fatalf("tcp flow: %+v", f)
		}
		if f.DstPort == 53 && f.Direction != model.DirectionIngress {
			t.Fatalf("udp flow: %+v", f)
		}
	}
	// The TCP connection grows, the UDP one is idle: only a delta is emitted.
	write(strings.Replace(ctTable, "packets=8 bytes=4000", "packets=9 bytes=4500", 1))
	fs, err = c.Poll()
	if err != nil || len(fs) != 1 || fs[0].Bytes != 500 || fs[0].Packets != 1 || fs[0].ConnCount != 0 {
		t.Fatalf("poll 2: %v %+v", err, fs)
	}
}

func TestSocketFallback(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Listening on 0.0.0.0:22; an inbound from 198.51.100.7:40000; an
	// outbound from 192.168.1.5:50000 to 1.1.1.1:443.
	tcp := `  sl  local_address rem_address   st tx_queue rx_queue
   0: 00000000:0016 00000000:0000 0A 00000000:00000000
   1: 0501A8C0:0016 076433C6:9C40 01 00000000:00000000
   2: 0501A8C0:C350 01010101:01BB 01 00000000:00000000
`
	tcp6 := `  sl  local_address                         remote_address                        st
   0: 0000000000000000FFFF00000501A8C0:C351 0000000000000000FFFF000001010101:01BB 01
`
	for n, b := range map[string]string{"tcp": tcp, "tcp6": tcp6} {
		if err := os.WriteFile(filepath.Join(root, "net", n), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c := New(Options{Observer: "a", ProcRoot: root, Class: mustCls(t), Now: func() time.Time { return at }})
	fs, err := c.Poll()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range fs {
		got[f.SrcIP+">"+f.DstIP+":"+strconv.Itoa(f.DstPort)] = f.Direction
	}
	if got["198.51.100.7>192.168.1.5:22"] != model.DirectionIngress || got["192.168.1.5>1.1.1.1:443"] != model.DirectionEgress || len(got) != 2 {
		t.Fatalf("socket fallback flows: %v", got)
	}
	// No new connections and no counters: nothing to emit.
	if fs, _ = c.Poll(); len(fs) != 0 {
		t.Fatalf("idle poll emitted %+v", fs)
	}
	if _, err := New(Options{ProcRoot: t.TempDir(), Class: mustCls(t)}).Poll(); err == nil {
		t.Fatal("expected error without tables")
	}
}
