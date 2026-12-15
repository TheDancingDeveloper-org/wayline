package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Batch is one request body waiting to be delivered.
type Batch struct {
	Seq  uint64          `json:"seq"`
	Path string          `json:"path"` // API path, e.g. /api/v1/ingest/flows
	Body json.RawMessage `json:"body"`
}

func (b Batch) size() int64 { return int64(len(b.Body) + len(b.Path)) }

// Spool is a bounded FIFO of undelivered batches. When full, the oldest
// batches are evicted to make room.
type Spool interface {
	// Push appends a batch, assigning its sequence number, and returns how
	// many old batches were evicted.
	Push(path string, body []byte) (evicted int, err error)
	// Peek returns the oldest batch, or false when empty.
	Peek() (Batch, bool)
	// Remove drops the batch with seq once it is delivered.
	Remove(seq uint64) error
	// Len and Bytes report the current contents.
	Len() int
	Bytes() int64
}

// Limits bound a spool. Zero values take defaults.
type Limits struct {
	MaxBatches int
	MaxBytes   int64
}

func (l Limits) withDefaults() Limits {
	if l.MaxBatches <= 0 {
		l.MaxBatches = 1000
	}
	if l.MaxBytes <= 0 {
		l.MaxBytes = 64 << 20
	}
	return l
}

// MemSpool is an in-memory Spool.
type MemSpool struct {
	mu    sync.Mutex
	lim   Limits
	q     []Batch
	bytes int64
	next  uint64
}

// NewMemSpool builds a MemSpool.
func NewMemSpool(l Limits) *MemSpool { return &MemSpool{lim: l.withDefaults(), next: 1} }

// Push implements Spool.
func (s *MemSpool) Push(path string, body []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := Batch{Seq: s.next, Path: path, Body: append(json.RawMessage(nil), body...)}
	if b.size() > s.lim.MaxBytes {
		return 0, errors.New("spool: batch larger than the spool")
	}
	s.next++
	evicted := 0
	for len(s.q) > 0 && (len(s.q)+1 > s.lim.MaxBatches || s.bytes+b.size() > s.lim.MaxBytes) {
		s.bytes -= s.q[0].size()
		s.q = s.q[1:]
		evicted++
	}
	s.q = append(s.q, b)
	s.bytes += b.size()
	return evicted, nil
}

// Peek implements Spool.
func (s *MemSpool) Peek() (Batch, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.q) == 0 {
		return Batch{}, false
	}
	return s.q[0], true
}

// Remove implements Spool.
func (s *MemSpool) Remove(seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, b := range s.q {
		if b.Seq == seq {
			s.bytes -= b.size()
			s.q = append(s.q[:i], s.q[i+1:]...)
			return nil
		}
	}
	return nil
}

// Len implements Spool.
func (s *MemSpool) Len() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.q) }

// Bytes implements Spool.
func (s *MemSpool) Bytes() int64 { s.mu.Lock(); defer s.mu.Unlock(); return s.bytes }

// DirSpool is a Spool kept as one file per batch in a directory, so batches
// survive an agent restart. Files are written atomically with mode 0600.
type DirSpool struct {
	mu    sync.Mutex
	dir   string
	lim   Limits
	q     []Batch // index only: Body is loaded on Peek
	sizes map[uint64]int64
	bytes int64
	next  uint64
}

const spoolExt = ".batch"

// OpenDirSpool opens (creating) dir and indexes the batches already there.
func OpenDirSpool(dir string, l Limits) (*DirSpool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &DirSpool{dir: dir, lim: l.withDefaults(), sizes: map[uint64]int64{}, next: 1}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		name := e.Name()
		if strings.HasSuffix(name, ".tmp") {
			_ = os.Remove(filepath.Join(dir, name)) // an interrupted write
			continue
		}
		if !strings.HasSuffix(name, spoolExt) {
			continue
		}
		seq, err := strconv.ParseUint(strings.TrimSuffix(name, spoolExt), 10, 64)
		if err != nil {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		s.q = append(s.q, Batch{Seq: seq})
		s.sizes[seq] = fi.Size()
		s.bytes += fi.Size()
		if seq >= s.next {
			s.next = seq + 1
		}
	}
	sort.Slice(s.q, func(i, j int) bool { return s.q[i].Seq < s.q[j].Seq })
	return s, nil
}

func (s *DirSpool) file(seq uint64) string {
	return filepath.Join(s.dir, fmt.Sprintf("%020d%s", seq, spoolExt))
}

// Push implements Spool.
func (s *DirSpool) Push(path string, body []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := Batch{Seq: s.next, Path: path, Body: body}
	data, err := json.Marshal(b)
	if err != nil {
		return 0, err
	}
	size := int64(len(data))
	if size > s.lim.MaxBytes {
		return 0, errors.New("spool: batch larger than the spool")
	}
	evicted := 0
	for len(s.q) > 0 && (len(s.q)+1 > s.lim.MaxBatches || s.bytes+size > s.lim.MaxBytes) {
		s.dropLocked(s.q[0].Seq)
		evicted++
	}
	tmp := s.file(b.Seq) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return evicted, err
	}
	if err := os.Rename(tmp, s.file(b.Seq)); err != nil {
		_ = os.Remove(tmp)
		return evicted, err
	}
	s.next++
	s.q = append(s.q, Batch{Seq: b.Seq})
	s.sizes[b.Seq] = size
	s.bytes += size
	return evicted, nil
}

func (s *DirSpool) dropLocked(seq uint64) {
	for i, b := range s.q {
		if b.Seq == seq {
			s.q = append(s.q[:i], s.q[i+1:]...)
			break
		}
	}
	s.bytes -= s.sizes[seq]
	delete(s.sizes, seq)
	_ = os.Remove(s.file(seq))
}

// Peek implements Spool. A corrupt file is dropped and the next one tried.
func (s *DirSpool) Peek() (Batch, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.q) > 0 {
		seq := s.q[0].Seq
		data, err := os.ReadFile(s.file(seq))
		var b Batch
		if err == nil {
			err = json.Unmarshal(data, &b)
		}
		if err != nil || b.Seq != seq {
			s.dropLocked(seq)
			continue
		}
		return b, true
	}
	return Batch{}, false
}

// Remove implements Spool.
func (s *DirSpool) Remove(seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropLocked(seq)
	return nil
}

// Len implements Spool.
func (s *DirSpool) Len() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.q) }

// Bytes implements Spool.
func (s *DirSpool) Bytes() int64 { s.mu.Lock(); defer s.mu.Unlock(); return s.bytes }
