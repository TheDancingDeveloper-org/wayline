package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/logbuf"
)

const (
	logsDefaultLimit = 200
	logsMaxLimit     = 2000
	logsDefaultTail  = 100
	logsMaxTail      = 1000
	logsKeepalive    = 15 * time.Second
)

// logFilter reads level, q and exclude_ingest. The caller sets Limit.
func logFilter(r *http.Request) (logbuf.Filter, string) {
	q := r.URL.Query()
	f := logbuf.Filter{Level: strings.ToLower(q.Get("level")), Query: q.Get("q")}
	if f.Level != "" && !logbuf.ValidLevel(f.Level) {
		return f, "level must be debug, info, warn or error"
	}
	if v := q.Get("exclude_ingest"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return f, "exclude_ingest must be a boolean"
		}
		f.ExcludeIngest = b
	}
	return f, ""
}

// intParam reads an integer query value of at least lo, clamped to max.
func intParam(r *http.Request, name string, def, lo, max int) (int, string) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, ""
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo {
		if lo == 0 {
			return 0, name + " must be a non-negative integer"
		}
		return 0, name + " must be a positive integer"
	}
	return min(n, max), ""
}

// logsList serves recent server log entries, oldest first.
func (s *Server) logsList(w http.ResponseWriter, r *http.Request) {
	f, msg := logFilter(r)
	if msg == "" {
		f.Limit, msg = intParam(r, "limit", logsDefaultLimit, 1, logsMaxLimit)
	}
	if msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	entries := []logbuf.Entry{}
	if s.logs != nil {
		if got := s.logs.Recent(f); got != nil {
			entries = got
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// logsStream streams server log entries as server-sent events: a backfill of
// the last tail matches, then each new entry, with periodic keepalives.
func (s *Server) logsStream(w http.ResponseWriter, r *http.Request) {
	if s.logs == nil {
		writeError(w, http.StatusServiceUnavailable, "log buffer unavailable")
		return
	}
	f, msg := logFilter(r)
	var tail int
	if msg == "" {
		tail, msg = intParam(r, "tail", logsDefaultTail, 0, logsMaxTail)
	}
	if msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	rc := http.NewResponseController(w)
	// The server's WriteTimeout would otherwise end a live stream. Not every
	// writer supports deadlines (httptest recorders), which is fine.
	_ = rc.SetWriteDeadline(time.Time{})

	// Subscribe before reading the backfill so nothing falls in the gap;
	// entries at or below lastSeq are already covered by the backfill.
	live, cancel := s.logs.Subscribe(256)
	defer cancel()
	lastSeq := s.logs.LastSeq()
	var backfill []logbuf.Entry
	if tail > 0 { // a zero Limit means unlimited, so tail=0 skips the backfill
		f.Limit = tail
		backfill = s.logs.Recent(f)
		f.Limit = 0
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	send := func(e logbuf.Entry) bool {
		b, err := json.Marshal(e)
		if err != nil {
			return true // skip an unencodable entry, keep streaming
		}
		if _, err := fmt.Fprintf(w, "id: %d\nevent: log\ndata: %s\n\n", e.Seq, b); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if err := rc.Flush(); err != nil {
		return
	}
	for _, e := range backfill {
		if !send(e) {
			return
		}
	}

	every := s.logKeepalive
	if every <= 0 {
		every = logsKeepalive
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e, ok := <-live:
			if !ok {
				return
			}
			if e.Seq <= lastSeq || !f.Match(e) {
				continue
			}
			if !send(e) {
				return
			}
		case <-tick.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil || rc.Flush() != nil {
				return
			}
		}
	}
}
