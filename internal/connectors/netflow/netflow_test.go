package netflow

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/connectors/netflow/netflowtest"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

var export = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

var flow = netflowtest.Flow{Src: "192.168.1.20", Dst: "198.51.100.7", SrcPort: 51515, DstPort: 443,
	Proto: 6, Bytes: 4096, Packets: 12, First: 95000, Last: 99000}

func check(t *testing.T, got plugin.FlowEvent, wantTime time.Time) {
	t.Helper()
	if got.SrcIP != "192.168.1.20" || got.DstIP != "198.51.100.7" || got.SrcPort != 51515 || got.DstPort != 443 ||
		got.Protocol != "tcp" || got.Bytes != 4096 || got.Packets != 12 || got.Observer != "router" {
		t.Errorf("decoded %+v", got)
	}
	if !got.Time.Equal(wantTime) {
		t.Errorf("time %v, want %v", got.Time, wantTime)
	}
	if got.DurationMS != 4000 {
		t.Errorf("duration %d", got.DurationMS)
	}
	if err := got.Validate(); err != nil {
		t.Error(err)
	}
}

func TestDecodeV9TemplateThenData(t *testing.T) {
	d := NewDecoder("router")
	// Data before its template is skipped, not an error.
	got, err := d.Decode("10.0.0.1", netflowtest.V9(export, 100000, 7, 300, false, flow))
	if err != nil || len(got) != 0 {
		t.Fatalf("data without template: %v %v", got, err)
	}
	got, err = d.Decode("10.0.0.1", netflowtest.V9(export, 100000, 7, 300, true, flow))
	if err != nil || len(got) != 1 {
		t.Fatalf("template+data: %v %v", got, err)
	}
	// first switched 95000 with uptime 100000: 5s before export.
	check(t, got[0], export.Add(-5*time.Second))
	// The cached template decodes a later data-only packet.
	got, err = d.Decode("10.0.0.1", netflowtest.V9(export, 100000, 7, 300, false, flow, flow))
	if err != nil || len(got) != 2 {
		t.Fatalf("cached template: %v %v", got, err)
	}
	// Templates are per exporter.
	if got, _ := d.Decode("10.0.0.2", netflowtest.V9(export, 100000, 7, 300, false, flow)); len(got) != 0 {
		t.Fatal("template leaked across exporters")
	}
}

func TestDecodeV5AndIPFIX(t *testing.T) {
	d := NewDecoder("router")
	got, err := d.Decode("10.0.0.1", netflowtest.V5(export, 100000, flow))
	if err != nil || len(got) != 1 {
		t.Fatalf("v5: %v %v", got, err)
	}
	check(t, got[0], export.Add(-5*time.Second))

	start := export.Add(-3 * time.Second)
	got, err = d.Decode("10.0.0.1", netflowtest.IPFIX(export, 1, 256, start, flow))
	if err != nil || len(got) != 1 {
		t.Fatalf("ipfix: %v %v", got, err)
	}
	check(t, got[0], start)
}

func TestDecodeRejectsMalformed(t *testing.T) {
	d := NewDecoder("router")
	for _, b := range [][]byte{nil, {0, 9, 0}, {0, 5, 0, 3}, {0, 99}, netflowtest.V9(export, 1, 1, 300, true, flow)[:30]} {
		if _, err := d.Decode("x", b); err == nil {
			t.Errorf("want error for %x", b)
		}
	}
}

type flowSink struct {
	mu  sync.Mutex
	got []plugin.FlowEvent
	ch  chan struct{}
}

func (s *flowSink) PutFlows(_ context.Context, f []plugin.FlowEvent) error {
	s.mu.Lock()
	s.got = append(s.got, f...)
	s.mu.Unlock()
	s.ch <- struct{}{}
	return nil
}

func TestRunReceivesUDP(t *testing.T) {
	src := NewListener("netflow", "127.0.0.1:0", "router", nil)
	addr, err := src.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	sink := &flowSink{ch: make(chan struct{}, 1)}
	done := make(chan error, 1)
	go func() { done <- src.Run(ctx, sink) }()

	conn, err := net.Dial("udp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write(netflowtest.V9(export, 100000, 7, 300, true, flow)); err != nil {
		t.Fatal(err)
	}
	<-sink.ch
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run returned %v after cancel", err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.got) != 1 {
		t.Fatalf("got %d flows", len(sink.got))
	}
	check(t, sink.got[0], export.Add(-5*time.Second))
}
