// Package logbuf keeps a bounded, in-memory ring of recent structured log
// entries and fans new entries out to live subscribers. TeeHandler feeds it
// from a slog.Handler without changing what the wrapped handler writes.
package logbuf

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// DefaultCapacity is the ring size used when NewBuffer gets a non-positive one.
const DefaultCapacity = 2000

// Entry is one captured log record.
type Entry struct {
	Seq   uint64         `json:"seq"`
	Time  time.Time      `json:"time"`
	Level string         `json:"level"` // debug, info, warn or error
	Msg   string         `json:"msg"`
	Attrs map[string]any `json:"attrs,omitempty"`
}

// Filter selects entries. The zero value matches everything.
type Filter struct {
	Level         string // minimum level: debug, info, warn or error; empty matches all
	Query         string // case-insensitive substring of msg, attr keys or attr values
	ExcludeIngest bool   // drop noisy "request" entries for ingest, heartbeat and probe paths
	Limit         int    // newest N matches; zero or less means no limit
}

var levelRank = map[string]int{"debug": 0, "info": 1, "warn": 2, "error": 3}

// ValidLevel reports whether s is a level name Filter.Level accepts.
func ValidLevel(s string) bool { _, ok := levelRank[s]; return ok }

var noisyPrefixes = []string{"/api/v1/ingest/", "/api/v1/agents/heartbeat", "/readyz", "/livez"}

// Match reports whether e passes the filter (Limit is not considered).
func (f Filter) Match(e Entry) bool {
	if f.Level != "" && levelRank[e.Level] < levelRank[f.Level] {
		return false
	}
	if f.ExcludeIngest && e.Msg == "request" {
		if p, ok := e.Attrs["path"].(string); ok {
			for _, pre := range noisyPrefixes {
				if strings.HasPrefix(p, pre) {
					return false
				}
			}
		}
	}
	if f.Query != "" {
		q := strings.ToLower(f.Query)
		if !strings.Contains(strings.ToLower(e.Msg), q) && !attrsContain(e.Attrs, q) {
			return false
		}
	}
	return true
}

func attrsContain(attrs map[string]any, q string) bool {
	for k, v := range attrs {
		if strings.Contains(strings.ToLower(k), q) || strings.Contains(strings.ToLower(fmt.Sprint(v)), q) {
			return true
		}
	}
	return false
}

// Buffer is a thread-safe ring of the most recent entries.
type Buffer struct {
	mu   sync.Mutex
	ring []Entry
	n    int    // entries held
	head int    // index of the oldest entry
	seq  uint64 // last assigned sequence number
	subs map[*subscriber]struct{}
}

type subscriber struct{ ch chan Entry }

// NewBuffer returns a Buffer holding up to capacity entries.
func NewBuffer(capacity int) *Buffer {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Buffer{ring: make([]Entry, capacity), subs: map[*subscriber]struct{}{}}
}

// Append stores e, assigning its Seq, and offers it to every subscriber
// without blocking: a subscriber whose channel is full misses the entry.
func (b *Buffer) Append(e Entry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seq++
	e.Seq = b.seq
	if b.n < len(b.ring) {
		b.ring[(b.head+b.n)%len(b.ring)] = e
		b.n++
	} else {
		b.ring[b.head] = e
		b.head = (b.head + 1) % len(b.ring)
	}
	for s := range b.subs {
		select {
		case s.ch <- e:
		default:
		}
	}
}

// LastSeq is the sequence number of the newest entry ever appended.
func (b *Buffer) LastSeq() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.seq
}

// Recent returns the entries matching f, oldest first. With a Limit it keeps
// the newest Limit matches.
func (b *Buffer) Recent(f Filter) []Entry {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Entry
	for i := b.n - 1; i >= 0; i-- {
		e := b.ring[(b.head+i)%len(b.ring)]
		if !f.Match(e) {
			continue
		}
		out = append(out, e)
		if f.Limit > 0 && len(out) >= f.Limit {
			break
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// Subscribe returns a channel of entries appended from now on and a function
// that unsubscribes and closes the channel. The function is safe to call more
// than once.
func (b *Buffer) Subscribe(bufferSize int) (<-chan Entry, func()) {
	if bufferSize < 1 {
		bufferSize = 1
	}
	s := &subscriber{ch: make(chan Entry, bufferSize)}
	b.mu.Lock()
	b.subs[s] = struct{}{}
	b.mu.Unlock()
	var once sync.Once
	return s.ch, func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, s)
			close(s.ch)
			b.mu.Unlock()
		})
	}
}
