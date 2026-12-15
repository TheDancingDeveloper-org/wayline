package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// fakeLoki serves query_range from an in-memory list of (ts, line), honouring
// start and limit like Loki does with direction=forward.
type fakeLoki struct {
	mu      sync.Mutex
	entries []Entry
	starts  []int64
	auth    string
	query   string
}

func (f *fakeLoki) add(ts time.Time, line string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries = append(f.entries, Entry{TS: ts, Line: line})
}

func (f *fakeLoki) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path != "/loki/api/v1/query_range" {
		http.NotFound(w, r)
		return
	}
	f.auth = r.Header.Get("Authorization")
	f.query = r.URL.Query().Get("query")
	start, _ := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	f.starts = append(f.starts, start)
	var values [][]string
	for _, e := range f.entries {
		if e.TS.UnixNano() >= start && len(values) < limit {
			values = append(values, []string{strconv.FormatInt(e.TS.UnixNano(), 10), e.Line})
		}
	}
	// Two streams, to prove entries are merged by time.
	var a, b [][]string
	for i, v := range values {
		if i%2 == 0 {
			a = append(a, v)
		} else {
			b = append(b, v)
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "success",
		"data": map[string]any{"resultType": "streams", "result": []any{
			map[string]any{"stream": map[string]string{"job": "x"}, "values": a},
			map[string]any{"stream": map[string]string{"job": "x"}, "values": b},
		}},
	})
}

func flowLine(src, dst string, proto, bytes, inBytes, packets, inPackets int) string {
	return fmt.Sprintf(`{"src_addr":%q,"dst_addr":%q,"src_port":40000,"dst_port":443,"proto":%d,`+
		`"bytes":%d,"in_bytes":%d,"packets":%d,"in_packets":%d,"sampler_address":"192.0.2.1"}`,
		src, dst, proto, bytes, inBytes, packets, inPackets)
}

func TestParseFlowFallsBackToInCounters(t *testing.T) {
	f, err := ParseFlow(flowLine("192.0.2.10", "198.51.100.7", 6, 0, 1500, 0, 3), t0, "obs")
	if err != nil {
		t.Fatal(err)
	}
	if f.Bytes != 1500 || f.Packets != 3 {
		t.Errorf("bytes/packets = %d/%d, want 1500/3", f.Bytes, f.Packets)
	}
	f, err = ParseFlow(flowLine("192.0.2.10", "198.51.100.7", 6, 900, 1500, 2, 3), t0, "obs")
	if err != nil {
		t.Fatal(err)
	}
	if f.Bytes != 900 || f.Packets != 2 {
		t.Errorf("non-zero bytes/packets must win: %d/%d", f.Bytes, f.Packets)
	}
	if f.Observer != "192.0.2.1" || !f.Time.Equal(t0) {
		t.Errorf("observer/time = %q %v", f.Observer, f.Time)
	}
}

func TestParseFlowProtocolsAndAddresses(t *testing.T) {
	for proto, want := range map[int]string{6: "tcp", 17: "udp", 1: "icmp", 58: "icmpv6"} {
		f, err := ParseFlow(flowLine("192.0.2.10", "198.51.100.7", proto, 1, 0, 1, 0), t0, "o")
		if err != nil || f.Protocol != want {
			t.Errorf("proto %d = %q, %v; want %q", proto, f.Protocol, err, want)
		}
	}
	line := `{"src_addr":"2001:db8::1","dst_addr":"::ffff:192.0.2.9","proto":"17","bytes":"10","packets":"1"}`
	f, err := ParseFlow(line, t0, "o")
	if err != nil {
		t.Fatal(err)
	}
	if f.SrcIP != "2001:db8::1" || f.DstIP != "192.0.2.9" || f.Protocol != "udp" || f.Bytes != 10 {
		t.Errorf("flow = %+v", f)
	}
	for _, bad := range []string{`not json`, `{"src_addr":"nope","dst_addr":"192.0.2.1"}`} {
		if _, err := ParseFlow(bad, t0, "o"); err == nil {
			t.Errorf("want error for %q", bad)
		}
	}
}

type recorder struct {
	flows []plugin.FlowEvent
	fail  bool
}

func (r *recorder) PushFlows(_ context.Context, fs []plugin.FlowEvent) (int, error) {
	if r.fail {
		return 0, fmt.Errorf("push failed")
	}
	r.flows = append(r.flows, fs...)
	return len(fs), nil
}

func TestWatermarkNeverRepushes(t *testing.T) {
	fl := &fakeLoki{}
	srv := httptest.NewServer(fl)
	defer srv.Close()
	for i := range 3 {
		fl.add(t0.Add(time.Duration(i)*time.Second), flowLine("192.0.2.10", "198.51.100.7", 6, 0, 100+i, 0, 1))
	}
	rec := &recorder{}
	p := &Poller{
		Source:    &LokiClient{BaseURL: srv.URL, Query: defaultQuery},
		Pusher:    rec,
		Observer:  "o",
		Watermark: t0.Add(-time.Minute),
	}
	if n, err := p.Poll(context.Background()); err != nil || n != 3 {
		t.Fatalf("poll 1 = %d, %v", n, err)
	}
	if n, err := p.Poll(context.Background()); err != nil || n != 0 {
		t.Fatalf("poll 2 = %d, %v (must not re-push)", n, err)
	}
	last := t0.Add(2 * time.Second)
	if !p.Watermark.Equal(last) {
		t.Errorf("watermark = %v, want %v", p.Watermark, last)
	}
	if got := fl.starts[len(fl.starts)-1]; got != last.UnixNano()+1 {
		t.Errorf("second poll start = %d, want lastTS+1ns = %d", got, last.UnixNano()+1)
	}
	fl.add(last.Add(time.Nanosecond), flowLine("192.0.2.11", "198.51.100.8", 17, 5, 0, 1, 0))
	if n, err := p.Poll(context.Background()); err != nil || n != 1 {
		t.Fatalf("poll 3 = %d, %v", n, err)
	}
	if len(rec.flows) != 4 {
		t.Fatalf("pushed %d flows, want 4", len(rec.flows))
	}
	if fl.query != defaultQuery {
		t.Errorf("query = %q", fl.query)
	}
}

func TestPagingAndPushFailureKeepsWatermark(t *testing.T) {
	fl := &fakeLoki{}
	srv := httptest.NewServer(fl)
	defer srv.Close()
	for i := range 5 {
		fl.add(t0.Add(time.Duration(i)*time.Millisecond), flowLine("192.0.2.10", "198.51.100.7", 6, 1, 0, 1, 0))
	}
	rec := &recorder{fail: true}
	start := t0.Add(-time.Second)
	p := &Poller{Source: &LokiClient{BaseURL: srv.URL}, Pusher: rec, Observer: "o", Limit: 2, Watermark: start}
	if _, err := p.Poll(context.Background()); err == nil {
		t.Fatal("want push error")
	}
	if !p.Watermark.Equal(start) {
		t.Fatalf("watermark advanced on failure: %v", p.Watermark)
	}
	rec.fail = false
	if n, err := p.Poll(context.Background()); err != nil || n != 5 {
		t.Fatalf("poll = %d, %v; want 5 over several pages", n, err)
	}
	seen := map[int64]bool{}
	for _, f := range rec.flows {
		if seen[f.Time.UnixNano()] {
			t.Errorf("duplicate flow at %v", f.Time)
		}
		seen[f.Time.UnixNano()] = true
	}
}

func TestBearerTokenSentButNeverLeaked(t *testing.T) {
	const secret = "loki-secret-token"
	fl := &fakeLoki{}
	srv := httptest.NewServer(fl)
	defer srv.Close()
	c := &LokiClient{BaseURL: srv.URL, Query: defaultQuery, Token: pluginsdk.NewToken(secret)}
	if _, err := c.QueryRange(context.Background(), t0, 10); err != nil {
		t.Fatal(err)
	}
	if fl.auth != "Bearer "+secret {
		t.Errorf("Authorization = %q", fl.auth)
	}
	var logs bytes.Buffer
	slog.New(slog.NewTextHandler(&logs, nil)).Info("cfg", "client", c, "token", c.Token)
	if strings.Contains(logs.String(), secret) {
		t.Errorf("token leaked into logs: %s", logs.String())
	}
	bad := &LokiClient{BaseURL: srv.URL + "/missing", Token: pluginsdk.NewToken(secret)}
	_, err := bad.QueryRange(context.Background(), t0, 10)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("error = %v", err)
	}
}

// TestEndToEndIntoWaylineIngest registers and pushes through the real SDK
// client into a mock wayline-server.
func TestEndToEndIntoWaylineIngest(t *testing.T) {
	const token = "wl_plug_test_token"
	var mu sync.Mutex
	var registered pluginsdk.Manifest
	var got []plugin.FlowEvent
	wl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/plugins/register":
			_ = json.NewDecoder(r.Body).Decode(&registered)
			_ = json.NewEncoder(w).Encode(map[string]any{"plugin": map[string]any{}, "manifest": registered})
		case "/api/v1/ingest/flows":
			var body struct {
				Flows []plugin.FlowEvent `json:"flows"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			got = append(got, body.Flows...)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]int{"accepted": len(body.Flows)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer wl.Close()

	fl := &fakeLoki{}
	loki := httptest.NewServer(fl)
	defer loki.Close()
	fl.add(t0, flowLine("192.0.2.10", "198.51.100.7", 6, 0, 4096, 0, 7))
	fl.add(t0.Add(time.Second), flowLine("192.0.2.11", "198.51.100.8", 17, 0, 512, 0, 2))

	client, err := pluginsdk.NewClient(wl.URL, pluginsdk.NewToken(token))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Register(context.Background(), pluginsdk.Manifest{Name: "loki-goflow2", Capabilities: []string{"flows"}}); err != nil {
		t.Fatal(err)
	}
	p := &Poller{Source: &LokiClient{BaseURL: loki.URL}, Pusher: client, Observer: "o", Watermark: t0.Add(-time.Minute)}
	if n, err := p.Poll(context.Background()); err != nil || n != 2 {
		t.Fatalf("poll = %d, %v", n, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if registered.Name != "loki-goflow2" || len(got) != 2 {
		t.Fatalf("registered %+v, flows %d", registered, len(got))
	}
	if got[0].Bytes != 4096 || got[0].Packets != 7 || got[0].Protocol != "tcp" || got[1].Protocol != "udp" {
		t.Errorf("flows = %+v", got)
	}
}
