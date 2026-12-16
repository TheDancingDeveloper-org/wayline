package api

import (
	"bufio"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/logbuf"
	"github.com/TheDancingDeveloper-org/wayline/internal/store/sqlite"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

type logsFixture struct {
	srv   *Server
	h     http.Handler
	buf   *logbuf.Buffer
	log   *slog.Logger
	agent string
}

func newLogsFixture(t *testing.T) *logsFixture {
	t.Helper()
	cfg, err := config.Loader{}.Parse([]byte("auth:\n  operator_token: " + operatorToken + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	agent, _, err := st.CreateToken(context.Background(), plugin.TokenAgent, "host-1")
	if err != nil {
		t.Fatal(err)
	}
	buf := logbuf.NewBuffer(100)
	log := slog.New(logbuf.TeeHandler(slog.NewJSONHandler(&syncBuf{}, nil), buf))
	s := New(Options{Config: cfg, Store: st, Logger: log, Logs: buf})
	s.logKeepalive = 40 * time.Millisecond
	return &logsFixture{srv: s, h: s.Handler(), buf: buf, log: log, agent: agent}
}

func (f *logsFixture) get(path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func decodeEntries(t *testing.T, body string) []logbuf.Entry {
	t.Helper()
	var out struct {
		Entries []logbuf.Entry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return out.Entries
}

func TestLogsAuth(t *testing.T) {
	f := newLogsFixture(t)
	for _, p := range []string{"/api/v1/logs", "/api/v1/logs/stream"} {
		if r := f.get(p, ""); r.Code != 401 {
			t.Errorf("%s no auth: %d", p, r.Code)
		}
		if r := f.get(p, "wrong"); r.Code != 401 {
			t.Errorf("%s bad token: %d", p, r.Code)
		}
		if r := f.get(p, f.agent); r.Code != 403 {
			t.Errorf("%s agent token: %d", p, r.Code)
		}
	}
}

func TestLogsList(t *testing.T) {
	f := newLogsFixture(t)
	f.log.Debug("not captured")
	f.log.Info("first", "host", "alpha")
	f.log.Warn("second", "host", "beta", "api_token", "SECRET-VALUE")
	f.log.Error("third")
	f.log.Info("request", "path", "/api/v1/ingest/flows", "status", 202)
	f.log.Info("request", "path", "/api/v1/map", "status", 200)

	list := func(q string) []logbuf.Entry {
		t.Helper()
		r := f.get("/api/v1/logs"+q, operatorToken)
		if r.Code != 200 {
			t.Fatalf("%s: %d %s", q, r.Code, r.Body)
		}
		return decodeEntries(t, r.Body.String())
	}
	msgs := func(es []logbuf.Entry) string {
		var s []string
		for _, e := range es {
			s = append(s, e.Msg)
		}
		return strings.Join(s, ",")
	}
	if got := msgs(list("")); got != "first,second,third,request,request" {
		t.Errorf("all (chronological): %q", got)
	}
	if got := msgs(list("?level=warn")); got != "second,third" {
		t.Errorf("level: %q", got)
	}
	if got := msgs(list("?q=ALPHA")); got != "first" {
		t.Errorf("q: %q", got)
	}
	// Later calls see the API's own request logs too, so scope by query.
	if got := msgs(list("?limit=2&q=request")); got != "request,request" || len(list("?limit=2")) != 2 {
		t.Errorf("limit: %q", got)
	}
	if got := list("?q=/api/v1/ingest/"); len(got) != 1 || got[0].Attrs["status"] != int64(202) && got[0].Attrs["status"] != float64(202) {
		t.Errorf("ingest entry before exclusion: %+v", got)
	}
	if got := list("?exclude_ingest=true&q=request&level=info"); len(got) == 0 {
		t.Error("exclude_ingest dropped everything")
	} else {
		for _, e := range got {
			if p, _ := e.Attrs["path"].(string); strings.HasPrefix(p, "/api/v1/ingest/") {
				t.Errorf("ingest request not excluded: %+v", e)
			}
		}
	}
	// The request-logging middleware also records these calls.
	if r := f.get("/api/v1/logs?q=SECRET-VALUE", operatorToken); strings.Contains(r.Body.String(), "SECRET-VALUE") {
		t.Errorf("secret value served: %s", r.Body)
	}
	for _, q := range []string{"?level=loud", "?limit=0", "?limit=x", "?exclude_ingest=maybe"} {
		if r := f.get("/api/v1/logs"+q, operatorToken); r.Code != 400 {
			t.Errorf("%s: %d", q, r.Code)
		}
	}
}

func TestLogsUnavailable(t *testing.T) {
	f := newFixture(t, "") // no log buffer configured
	r := f.do("GET", "/api/v1/logs", operatorToken, "")
	if r.Code != 200 || strings.ReplaceAll(strings.TrimSpace(r.Body.String()), " ", "") != `{"entries":[]}` {
		t.Errorf("list without buffer: %d %s", r.Code, r.Body)
	}
	if r := f.do("GET", "/api/v1/logs/stream", operatorToken, ""); r.Code != 503 {
		t.Errorf("stream without buffer: %d", r.Code)
	}
}

// readEvents parses SSE frames from body and sends each log entry on out.
func readEvents(t *testing.T, sc *bufio.Scanner, entries chan<- logbuf.Entry, keepalives chan<- struct{}) {
	defer close(entries)
	var ev, data string
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == ": keepalive":
			select {
			case keepalives <- struct{}{}:
			default:
			}
		case strings.HasPrefix(line, "event: "):
			ev = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			data = strings.TrimPrefix(line, "data: ")
		case line == "":
			if ev == "log" {
				var e logbuf.Entry
				if err := json.Unmarshal([]byte(data), &e); err != nil {
					t.Errorf("bad data %q: %v", data, err)
					return
				}
				entries <- e
			}
			ev, data = "", ""
		}
	}
}

func TestLogsStream(t *testing.T) {
	f := newLogsFixture(t)
	f.log.Info("old1")
	f.log.Info("old2")
	f.log.Warn("old3")

	// A real server exercises Flush and SetWriteDeadline through the whole
	// handler chain, including the request-logging wrapper.
	ts := httptest.NewUnstartedServer(f.srv.Handler())
	ts.Config.WriteTimeout = 200 * time.Millisecond
	ts.Start()
	defer ts.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/v1/logs/stream?tail=2&level=info", nil)
	req.Header.Set("Authorization", "Bearer "+operatorToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" ||
		resp.Header.Get("Cache-Control") != "no-cache" || resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("status %d headers %v", resp.StatusCode, resp.Header)
	}
	entries := make(chan logbuf.Entry, 16)
	keepalives := make(chan struct{}, 4)
	done := make(chan struct{})
	go func() {
		readEvents(t, bufio.NewScanner(resp.Body), entries, keepalives)
		close(done)
	}()
	next := func() logbuf.Entry {
		t.Helper()
		select {
		case e, ok := <-entries:
			if !ok {
				t.Fatal("stream ended early")
			}
			return e
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for entry")
		}
		return logbuf.Entry{}
	}
	if e := next(); e.Msg != "old2" {
		t.Errorf("backfill[0] = %+v", e)
	}
	if e := next(); e.Msg != "old3" || e.Level != "warn" {
		t.Errorf("backfill[1] = %+v", e)
	}
	f.log.Debug("filtered out") // not captured at all by the JSON handler default level
	f.log.Info("live one", "k", "v")
	if e := next(); e.Msg != "live one" || e.Attrs["k"] != "v" {
		t.Errorf("live = %+v", e)
	}
	// Outlive the 200ms WriteTimeout: keepalives must still arrive, and then
	// a later entry.
	time.Sleep(300 * time.Millisecond)
	select {
	case <-keepalives:
	case <-time.After(2 * time.Second):
		t.Fatal("no keepalive")
	}
	f.log.Info("after timeout")
	if e := next(); e.Msg != "after timeout" {
		t.Errorf("post-timeout = %+v", e)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("stream did not end after client cancel")
	}
	// The handler returned and unsubscribed: only the request log remains.
	deadline := time.Now().Add(3 * time.Second)
	for {
		found := false
		for _, e := range f.buf.Recent(logbuf.Filter{Query: "logs/stream"}) {
			found = found || e.Msg == "request"
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("handler did not finish after disconnect (no request log)")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLogsStreamBadParams(t *testing.T) {
	f := newLogsFixture(t)
	for _, q := range []string{"?tail=-1", "?tail=x", "?level=nope", "?exclude_ingest=zz"} {
		if r := f.get("/api/v1/logs/stream"+q, operatorToken); r.Code != 400 {
			t.Errorf("%s: %d", q, r.Code)
		}
	}
}

func TestLogsStreamTailZero(t *testing.T) {
	f := newLogsFixture(t)
	f.log.Info("old1")
	f.log.Info("old2")
	ts := httptest.NewServer(f.srv.Handler())
	defer ts.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/v1/logs/stream?tail=0", nil)
	req.Header.Set("Authorization", "Bearer "+operatorToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("tail=0: status %d", resp.StatusCode)
	}
	entries := make(chan logbuf.Entry, 16)
	go readEvents(t, bufio.NewScanner(resp.Body), entries, make(chan struct{}, 4))
	f.log.Info("live only")
	select {
	case e, ok := <-entries:
		if !ok || e.Msg != "live only" {
			t.Fatalf("first event = %+v (ok=%v), want the live entry with no backfill", e, ok)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no live entry")
	}
}
