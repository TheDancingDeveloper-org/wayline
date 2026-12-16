package logbuf

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRingWraparound(t *testing.T) {
	b := NewBuffer(3)
	for i := 1; i <= 5; i++ {
		b.Append(Entry{Level: "info", Msg: fmt.Sprint("m", i)})
	}
	got := b.Recent(Filter{})
	if len(got) != 3 || got[0].Msg != "m3" || got[2].Msg != "m5" || got[0].Seq != 3 || got[2].Seq != 5 {
		t.Fatalf("got %+v", got)
	}
	if b.LastSeq() != 5 {
		t.Fatalf("LastSeq = %d", b.LastSeq())
	}
	if got := b.Recent(Filter{Limit: 2}); len(got) != 2 || got[0].Msg != "m4" || got[1].Msg != "m5" {
		t.Fatalf("limit: %+v", got)
	}
}

func TestFilter(t *testing.T) {
	b := NewBuffer(10)
	b.Append(Entry{Level: "debug", Msg: "d"})
	b.Append(Entry{Level: "info", Msg: "hello World"})
	b.Append(Entry{Level: "warn", Msg: "w", Attrs: map[string]any{"host": "Alpha"}})
	b.Append(Entry{Level: "error", Msg: "e", Attrs: map[string]any{"Special": 1}})
	b.Append(Entry{Level: "info", Msg: "request", Attrs: map[string]any{"path": "/api/v1/ingest/flows"}})
	b.Append(Entry{Level: "info", Msg: "request", Attrs: map[string]any{"path": "/readyz"}})
	b.Append(Entry{Level: "info", Msg: "request", Attrs: map[string]any{"path": "/api/v1/map"}})
	msgs := func(f Filter) string {
		var s []string
		for _, e := range b.Recent(f) {
			s = append(s, e.Msg)
		}
		return strings.Join(s, ",")
	}
	if got := msgs(Filter{Level: "warn"}); got != "w,e" {
		t.Errorf("level: %q", got)
	}
	if got := msgs(Filter{Query: "WORLD"}); got != "hello World" {
		t.Errorf("q msg: %q", got)
	}
	if got := msgs(Filter{Query: "alpha"}); got != "w" {
		t.Errorf("q value: %q", got)
	}
	if got := msgs(Filter{Query: "special"}); got != "e" {
		t.Errorf("q key: %q", got)
	}
	if got := msgs(Filter{Level: "info", ExcludeIngest: true}); got != "hello World,w,e,request" {
		t.Errorf("exclude_ingest: %q", got)
	}
}

func TestSlowSubscriberDoesNotBlock(t *testing.T) {
	b := NewBuffer(10)
	slow, cancelSlow := b.Subscribe(1)
	fast, cancelFast := b.Subscribe(100)
	defer cancelFast()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 50; i++ {
			b.Append(Entry{Level: "info", Msg: "x"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Append blocked on a slow subscriber")
	}
	if len(slow) != 1 {
		t.Errorf("slow subscriber should hold 1 entry, has %d", len(slow))
	}
	if len(fast) != 50 {
		t.Errorf("fast subscriber got %d entries", len(fast))
	}
	cancelSlow()
	cancelSlow() // idempotent
	<-slow       // the one buffered entry
	if _, ok := <-slow; ok {
		t.Error("slow channel should be closed after unsubscribe")
	}
	b.Append(Entry{Msg: "after unsubscribe"})
}

func TestConcurrentAppend(t *testing.T) {
	b := NewBuffer(100)
	ch, cancel := b.Subscribe(10)
	defer cancel()
	go func() {
		for range ch {
		}
	}()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				b.Append(Entry{Level: "info", Msg: "x"})
				b.Recent(Filter{Limit: 5})
			}
		}()
	}
	wg.Wait()
	if b.LastSeq() != 1600 {
		t.Fatalf("LastSeq = %d", b.LastSeq())
	}
}

func TestTeeHandler(t *testing.T) {
	var out bytes.Buffer
	buf := NewBuffer(10)
	log := slog.New(TeeHandler(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelInfo}), buf))

	log.Debug("dropped by next")
	l2 := log.With("svc", "api", "api_token", "t0k").WithGroup("req").With("id", 7)
	l2.Warn("hello", "path", "/x", "Password", "hunter2", slog.Group("g", "n", 1, "client_secret", "s"),
		"err", fmt.Errorf("boom"), "dur", 1500*time.Millisecond)

	got := buf.Recent(Filter{})
	if len(got) != 1 {
		t.Fatalf("captured %d entries, want 1 (debug is disabled)", len(got))
	}
	e := got[0]
	if e.Level != "warn" || e.Msg != "hello" || e.Seq != 1 || e.Time.IsZero() {
		t.Fatalf("entry %+v", e)
	}
	want := map[string]any{
		"svc": "api", "api_token": redacted, "req.id": int64(7), "req.path": "/x",
		"req.Password": redacted, "req.g.n": int64(1), "req.g.client_secret": redacted,
		"req.err": "boom", "req.dur": "1.5s",
	}
	for k, v := range want {
		if e.Attrs[k] != v {
			t.Errorf("attr %q = %#v, want %#v", k, e.Attrs[k], v)
		}
	}
	if len(e.Attrs) != len(want) {
		t.Errorf("attrs %v", e.Attrs)
	}
	if _, err := json.Marshal(e); err != nil {
		t.Fatal(err)
	}
	// The wrapped handler still gets everything, with real values and groups.
	var rec map[string]any
	if err := json.Unmarshal(out.Bytes(), &rec); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	if rec["msg"] != "hello" || rec["req"].(map[string]any)["path"] != "/x" {
		t.Errorf("underlying output: %s", out.String())
	}
	if strings.Contains(fmt.Sprint(e), "hunter2") || strings.Contains(fmt.Sprint(e), "t0k") {
		t.Errorf("secret leaked into entry: %+v", e)
	}
	if !log.Handler().Enabled(context.Background(), slog.LevelInfo) || log.Handler().Enabled(context.Background(), slog.LevelDebug) {
		t.Error("Enabled should follow the wrapped handler")
	}
}
