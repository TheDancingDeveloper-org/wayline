package netdata

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

const promBody = `# netdata
netdata_system_cpu_percentage_average{chart="system.cpu",family="cpu",dimension="user"} 10.0 1700000000000
netdata_system_cpu_percentage_average{chart="system.cpu",family="cpu",dimension="system"} 5.0 1700000000000
netdata_system_cpu_percentage_average{chart="system.cpu",family="cpu",dimension="idle"} 85.0 1700000000000
netdata_system_ram_MiB_average{chart="system.ram",family="ram",dimension="used"} 1024 1700000000000
netdata_system_ram_MiB_average{chart="system.ram",family="ram",dimension="free"} 3072 1700000000000
netdata_system_load_load_average{chart="system.load",family="load",dimension="load1"} 0.75 1700000000000
netdata_system_net_kilobits_persec_average{chart="system.net",family="network",dimension="received"} 120.5 1700000000000
netdata_system_net_kilobits_persec_average{chart="system.net",family="network",dimension="sent"} -60.25 1700000000000
netdata_net_kilobits_persec_average{chart="net.eth0",family="eth0",dimension="received"} 100 1700000000000
netdata_netfilter_conntrack_sockets_active_connections_average{chart="netfilter.conntrack_sockets",family="connections",dimension="connections"} 321 1700000000000
netdata_ipv4_tcpsock_active_connections_average{chart="ipv4.tcpsock",family="tcp",dimension="connections"} 42 1700000000000
`

func writeProc(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"stat":     "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 100 0 100 800 0 0 0 0 0 0\n",
		"meminfo":  "MemTotal:       4000 kB\nMemFree:        1000 kB\nMemAvailable:   3000 kB\n",
		"loadavg":  "1.50 1.00 0.50 1/100 1234\n",
		"net/dev":  "Inter-|   Receive |  Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets\n    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n  eth0: 5000 10 0 0 0 0 0 0 7000 12 0 0 0 0 0 0\n",
		"net/tcp":  "  sl  local_address rem_address   st\n   0: 0100007F:1F90 00000000:0000 0A\n   1: 0100007F:1F90 0100007F:D431 01\n",
		"net/tcp6": "  sl  local_address rem_address   st\n",
	}
	for p, body := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

type fakeNetdata struct {
	healthy atomic.Bool
	srv     *httptest.Server
}

func newFake(t *testing.T) *fakeNetdata {
	f := &fakeNetdata{}
	f.healthy.Store(true)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !f.healthy.Load() {
			http.Error(w, "restarting", http.StatusInternalServerError)
			return
		}
		switch r.URL.Path {
		case "/api/v1/info":
			_, _ = w.Write([]byte(`{"version":"v2.0.0","uid":"abc"}`))
		case "/api/v1/allmetrics":
			if r.URL.Query().Get("format") != "prometheus" {
				http.Error(w, "bad format", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(promBody))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

var fixed = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

// T5: Netdata auto-detect and /proc fallback.
func TestT5NetdataDetectAndFallback(t *testing.T) {
	f := newFake(t)
	c := New(Options{Host: "h1", URLs: []string{f.srv.URL}, ProcRoot: writeProc(t), Now: func() time.Time { return fixed }})
	ctx := context.Background()

	if got := c.Detect(ctx); got != f.srv.URL {
		t.Fatalf("Detect = %q, want %q", got, f.srv.URL)
	}
	s, err := c.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !s.NetdataDetected || s.Source != SourceNetdata || s.NetdataURL != f.srv.URL {
		t.Fatalf("netdata snapshot wrong: %+v", s)
	}
	if s.CPUPercent != 15 || s.Load1 != 0.75 || s.ConntrackActive != 321 || s.TCPEstablished != 42 {
		t.Fatalf("netdata values wrong: %+v", s)
	}
	if s.MemUsedBytes != 1024<<20 || s.MemTotalBytes != 4096<<20 {
		t.Fatalf("netdata mem wrong: %d/%d", s.MemUsedBytes, s.MemTotalBytes)
	}
	if s.Extra["net_tx_kbps"] != 60.25 || s.Extra["iface.eth0.received_kbps"] != 100 {
		t.Fatalf("netdata extra wrong: %v", s.Extra)
	}

	// Netdata restarting: 500s.
	f.healthy.Store(false)
	s, err = c.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.NetdataDetected || s.Source != SourceProc || s.NetdataURL != "" {
		t.Fatalf("fallback snapshot wrong: %+v", s)
	}
	if s.MemTotalBytes != 4000*1024 || s.MemUsedBytes != 1000*1024 || s.Load1 != 1.5 {
		t.Fatalf("proc values wrong: %+v", s)
	}
	if s.NetRxBytes != 5000 || s.NetTxBytes != 7000 || s.TCPEstablished != 1 {
		t.Fatalf("proc net wrong: %+v", s)
	}
	if c.Detect(ctx) != "" {
		t.Fatal("Detect should be empty while netdata is unhealthy")
	}

	// Netdata recovers.
	f.healthy.Store(true)
	if s, _ = c.Snapshot(ctx); s.Source != SourceNetdata {
		t.Fatalf("did not return to netdata: %+v", s)
	}

	// Netdata absent entirely.
	f.srv.Close()
	if s, err = c.Snapshot(ctx); err != nil || s.Source != SourceProc || s.NetdataDetected {
		t.Fatalf("absent netdata: %+v %v", s, err)
	}
}

func TestProcCPUDelta(t *testing.T) {
	root := writeProc(t)
	c := New(Options{Host: "h", Disable: true, ProcRoot: root, Now: func() time.Time { return fixed }})
	if _, err := c.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	// +100 busy, +100 idle → 50%.
	if err := os.WriteFile(filepath.Join(root, "stat"), []byte("cpu  150 0 150 900 0 0 0 0 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := c.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.CPUPercent != 50 {
		t.Fatalf("cpu = %v", s.CPUPercent)
	}
}

func TestProcMissingErrors(t *testing.T) {
	c := New(Options{Host: "h", Disable: true, ProcRoot: t.TempDir()})
	if _, err := c.Snapshot(context.Background()); err == nil {
		t.Fatal("expected error with empty procfs")
	}
}

func TestParsePrometheusEscapes(t *testing.T) {
	s := ParsePrometheus(`m{a="x\"y",b="z"} 3` + "\nbad line\nplain 4\n")
	if len(s) != 2 || s[0].Labels["a"] != `x"y` || s[0].Labels["b"] != "z" || s[1].Value != 4 {
		t.Fatalf("%+v", s)
	}
}
