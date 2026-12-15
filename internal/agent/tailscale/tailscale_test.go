package tailscale

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const statusJSON = `{
 "BackendState": "Running",
 "Self": {"ID":"n1","HostName":"self","TailscaleIPs":["100.64.0.1","fd7a::1"],"Online":true,"Tags":["tag:server"]},
 "Peer": {
  "k1": {"ID":"n2","HostName":"direct-peer","TailscaleIPs":["100.64.0.2"],"Online":true,"CurAddr":"198.51.100.7:41641","Relay":"syd","RxBytes":10,"TxBytes":20},
  "k2": {"ID":"n3","HostName":"relayed-peer","TailscaleIPs":["100.64.0.3"],"Online":true,"CurAddr":"","Relay":"fra","Tags":["tag:k8s"]},
  "k3": {"ID":"n4","HostName":"offline-peer","TailscaleIPs":["100.64.0.4"],"Online":false}
 }
}`

func serveSocket(t *testing.T, h http.Handler) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ts") // short path: sun_path is limited to ~108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "tailscaled.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// T9: local socket probe and graceful absence.
func TestT9StatusAndAbsence(t *testing.T) {
	sock := serveSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/localapi/v0/status" {
			http.Error(w, "no", http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(statusJSON))
	}))
	st, err := New(sock).Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.BackendState != "Running" || st.Self.HostName != "self" || len(st.Self.TailscaleIP) != 2 || st.Self.Tags[0] != "tag:server" {
		t.Fatalf("self: %+v", st)
	}
	if len(st.Peers) != 3 {
		t.Fatalf("peers: %+v", st.Peers)
	}
	byName := map[string]Node{}
	for _, p := range st.Peers {
		byName[p.HostName] = p
	}
	if d := byName["direct-peer"]; !d.Direct || d.CurAddr == "" || d.RxBytes != 10 {
		t.Fatalf("direct peer: %+v", d)
	}
	if r := byName["relayed-peer"]; r.Direct || r.Relay != "fra" || r.Tags[0] != "tag:k8s" {
		t.Fatalf("relayed peer: %+v", r)
	}
	if o := byName["offline-peer"]; o.Online {
		t.Fatalf("offline peer: %+v", o)
	}

	topo := st.Topology(time.Unix(1, 0))
	if len(topo.Entities) != 4 || len(topo.Bindings) != 5 {
		t.Fatalf("topology: %+v", topo)
	}
	for _, e := range topo.Entities {
		if err := e.Validate(); err != nil {
			t.Fatal(err)
		}
		if e.Name == "relayed-peer" && e.Labels["path"] != "derp" {
			t.Fatalf("relayed label: %v", e.Labels)
		}
	}
	for _, b := range topo.Bindings {
		if err := b.Validate(); err != nil {
			t.Fatal(err)
		}
	}

	// Absent socket: a clean, recognisable error.
	_, err = New(filepath.Join(t.TempDir(), "missing.sock")).Status(context.Background())
	if !errors.Is(err, ErrAbsent) {
		t.Fatalf("absent: %v", err)
	}
}

func TestStatusServerError(t *testing.T) {
	sock := serveSocket(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	if _, err := New(sock).Status(context.Background()); err == nil || errors.Is(err, ErrAbsent) {
		t.Fatalf("want non-absent error, got %v", err)
	}
}
