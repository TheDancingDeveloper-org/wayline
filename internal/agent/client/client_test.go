package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const secretToken = "wl_agt_supersecretvalue"

// fakeServer records accepted flow batches by the window time they carry.
type fakeServer struct {
	mode atomic.Int32 // 0 up, 1 503, 2 400
	mu   sync.Mutex
	got  []int64 // unix seconds of each accepted flow, in arrival order
	auth []string
	srv  *httptest.Server
}

func newFakeServer(t *testing.T) *fakeServer {
	f := &fakeServer{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		f.mu.Unlock()
		switch f.mode.Load() {
		case 1:
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		case 2:
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case PathFlows:
			var body struct {
				Flows []plugin.FlowEvent `json:"flows"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, "bad", http.StatusBadRequest)
				return
			}
			f.mu.Lock()
			for _, fl := range body.Flows {
				f.got = append(f.got, fl.Time.Unix())
			}
			f.mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		case PathHeartbeat:
			_, _ = w.Write([]byte(`{"agent":{"id":"a1","name":"a1"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func flowAt(sec int64) []plugin.FlowEvent {
	return []plugin.FlowEvent{{Time: time.Unix(sec, 0).UTC(), Observer: "a1", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Protocol: "tcp"}}
}

func spools(t *testing.T, lim Limits) map[string]func() Spool {
	return map[string]func() Spool{
		"mem": func() Spool { return NewMemSpool(lim) },
		"dir": func() Spool {
			s, err := OpenDirSpool(filepath.Join(t.TempDir(), "spool"), lim)
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
	}
}

// T8: bounded spool during an outage and duplicate-free replay.
func TestT8SpoolBoundsAndReplay(t *testing.T) {
	for name, mk := range spools(t, Limits{MaxBatches: 5, MaxBytes: 1 << 20}) {
		t.Run(name, func(t *testing.T) {
			f := newFakeServer(t)
			var logs bytes.Buffer
			tok, _ := ParseToken(secretToken)
			c, err := New(Options{BaseURL: f.srv.URL, Token: tok, Spool: mk(), Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()

			// Up: delivered at once.
			if err := c.PutFlows(ctx, flowAt(1)); err != nil {
				t.Fatal(err)
			}
			// Outage: 12 batches into a 5-batch spool.
			f.mode.Store(1)
			for i := int64(2); i <= 13; i++ {
				if err := c.PutFlows(ctx, flowAt(i)); err != nil {
					t.Fatal(err)
				}
			}
			st := c.Stats()
			if st.Spooled != 5 || st.Evicted != 7 || st.Sent != 1 {
				t.Fatalf("during outage: %+v", st)
			}
			if err := c.Flush(ctx); err == nil {
				t.Fatal("flush should fail while down")
			}

			// Recovery: oldest survivors replay once each, in order.
			f.mode.Store(0)
			if _, err := c.SendHeartbeat(ctx, Heartbeat{Hostname: "h"}); err != nil {
				t.Fatal(err)
			}
			if err := c.Flush(ctx); err != nil { // a second flush must not resend
				t.Fatal(err)
			}
			if err := c.PutFlows(ctx, flowAt(14)); err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			got := fmt.Sprint(f.got)
			auths := f.auth
			f.mu.Unlock()
			if got != "[1 9 10 11 12 13 14]" {
				t.Fatalf("delivered %s", got)
			}
			if st := c.Stats(); st.Spooled != 0 || st.SpooledBytes != 0 || st.Sent != 7 {
				t.Fatalf("after replay: %+v", st)
			}
			for _, a := range auths {
				if a != "Bearer "+secretToken {
					t.Fatalf("auth header %q", a)
				}
			}
			if strings.Contains(logs.String(), "supersecret") {
				t.Fatal("token logged")
			}
		})
	}
}

func TestByteBoundAndRejectedBatch(t *testing.T) {
	s := NewMemSpool(Limits{MaxBatches: 100, MaxBytes: 300})
	body := bytes.Repeat([]byte("x"), 100)
	for range 10 {
		if _, err := s.Push(PathFlows, body); err != nil {
			t.Fatal(err)
		}
		if s.Bytes() > 300 {
			t.Fatalf("bytes %d over bound", s.Bytes())
		}
	}
	if s.Len() != 2 {
		t.Fatalf("len %d", s.Len())
	}
	if _, err := s.Push(PathFlows, bytes.Repeat([]byte("x"), 400)); err == nil {
		t.Fatal("oversize batch accepted")
	}

	// A 400 drops the poisoned batch instead of blocking the queue forever.
	f := newFakeServer(t)
	tok, _ := ParseToken(secretToken)
	c, _ := New(Options{BaseURL: f.srv.URL, Token: tok, Logger: slog.New(slog.DiscardHandler)})
	f.mode.Store(2)
	_ = c.PutFlows(context.Background(), flowAt(1))
	if st := c.Stats(); st.Spooled != 0 || st.Rejected != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestDirSpoolSurvivesRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s, err := OpenDirSpool(dir, Limits{MaxBatches: 3})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		if _, err := s.Push(PathFlows, []byte(fmt.Sprintf(`{"n":%d}`, i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "junk.tmp"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenDirSpool(dir, Limits{MaxBatches: 3})
	if err != nil {
		t.Fatal(err)
	}
	b, ok := s2.Peek()
	if !ok || s2.Len() != 3 || string(b.Body) != `{"n":1}` {
		t.Fatalf("reopened: len=%d %s", s2.Len(), b.Body)
	}
	_ = s2.Remove(b.Seq)
	_, _ = s2.Push(PathFlows, []byte(`{}`))
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if fi, _ := e.Info(); fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v", e.Name(), fi.Mode())
		}
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatal("stale tmp kept")
		}
	}
}

func TestToken(t *testing.T) {
	if _, err := ParseToken("wl_plug_x"); err == nil {
		t.Fatal("plugin token accepted")
	}
	p := filepath.Join(t.TempDir(), "tok")
	if err := os.WriteFile(p, []byte(secretToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok, err := LoadToken(p, "")
	if err != nil || !tok.IsSet() {
		t.Fatal(err)
	}
	if s := fmt.Sprintf("%v %s %+v", tok, tok, tok); strings.Contains(s, "secret") {
		t.Fatalf("token printed: %s", s)
	}
	t.Setenv("WL_TEST_TOKEN", secretToken)
	if _, err := LoadToken("", "WL_TEST_TOKEN"); err != nil {
		t.Fatal(err)
	}
}
