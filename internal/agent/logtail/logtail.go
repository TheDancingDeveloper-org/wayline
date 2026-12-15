// Package logtail follows reverse-proxy JSON access logs (Caddy, Traefik,
// Nginx) across rotation and truncation and turns each line into an
// HttpEvent.
//
// Privacy is enforced at the edge: lines are decoded into structs that name
// only the fields Wayline uses, so the Authorization, Cookie and Set-Cookie
// headers are never read into memory as values, and every path loses its
// query string and fragment before an event is built.
package logtail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Formats.
const (
	FormatAuto    = ""
	FormatCaddy   = "caddy"
	FormatTraefik = "traefik"
	FormatNginx   = "nginx"
)

const maxLine = 1 << 20

// ScrubPath drops the query string and fragment from a request URI.
func ScrubPath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		p = "/"
	}
	return p
}

// hostIP returns the IP of "ip" or "ip:port", or "".
func hostIP(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	// Nginx upstream_addr may list several: take the last one tried.
	if i := strings.LastIndexAny(s, ", "); i >= 0 {
		return hostIP(s[i+1:])
	}
	n := model.NormalizeIP(s)
	if net.ParseIP(n) == nil {
		return ""
	}
	return n
}

func stripPort(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

// Only these headers are ever decoded. JSON keys match case-insensitively.
type safeHeaders struct {
	XRequestID []string `json:"X-Request-Id"`
	CFRay      []string `json:"Cf-Ray"`
}

func first(v []string) string {
	if len(v) > 0 {
		return v[0]
	}
	return ""
}

// flexNum accepts a JSON number or numeric string.
type flexNum float64

func (n *flexNum) UnmarshalJSON(b []byte) error {
	b = bytes.Trim(b, `"`)
	if len(b) == 0 || string(b) == "-" || string(b) == "null" {
		return nil
	}
	v, err := strconv.ParseFloat(string(b), 64)
	if err != nil {
		return nil // tolerate odd values rather than drop the line
	}
	*n = flexNum(v)
	return nil
}

// line is the union of the fields read from all three formats.
type line struct {
	// Caddy.
	TS      flexNum `json:"ts"`
	Request *struct {
		RemoteIP string      `json:"remote_ip"`
		ClientIP string      `json:"client_ip"`
		Host     string      `json:"host"`
		Method   string      `json:"method"`
		URI      string      `json:"uri"`
		Headers  safeHeaders `json:"headers"`
	} `json:"request"`
	Duration flexNum `json:"duration"` // seconds
	Size     flexNum `json:"size"`
	Status   flexNum `json:"status"` // Caddy and Nginx

	// Traefik.
	StartUTC              string  `json:"StartUTC"`
	ClientHost            string  `json:"ClientHost"`
	RequestHost           string  `json:"RequestHost"`
	RequestMethod         string  `json:"RequestMethod"`
	RequestPath           string  `json:"RequestPath"`
	DownstreamStatus      flexNum `json:"DownstreamStatus"`
	DownstreamContentSize flexNum `json:"DownstreamContentSize"`
	TraefikDuration       flexNum `json:"Duration"` // nanoseconds
	ServiceAddr           string  `json:"ServiceAddr"`
	TReqID                string  `json:"request_X-Request-Id"`
	TCFRay                string  `json:"request_Cf-Ray"`

	// Nginx (common json log_format field names).
	Time          string  `json:"time"`
	TimeISO       string  `json:"time_iso8601"`
	TimeLocal     string  `json:"time_local"`
	RemoteAddr    string  `json:"remote_addr"`
	XFF           string  `json:"http_x_forwarded_for"`
	NHost         string  `json:"host"`
	NMethod       string  `json:"request_method"`
	NURI          string  `json:"request_uri"`
	BodyBytesSent flexNum `json:"body_bytes_sent"`
	BytesSent     flexNum `json:"bytes_sent"`
	RequestTime   flexNum `json:"request_time"` // seconds
	UpstreamAddr  string  `json:"upstream_addr"`
	NReqID        string  `json:"request_id"`
	NCFRay        string  `json:"http_cf_ray"`
}

// Parse turns one JSON access-log line into a scrubbed HttpEvent. format may
// be FormatAuto. now stamps lines that carry no usable time.
func Parse(raw []byte, format, observer, side string, now time.Time) (plugin.HttpEvent, error) {
	var l line
	if err := json.Unmarshal(raw, &l); err != nil {
		return plugin.HttpEvent{}, err
	}
	if format == FormatAuto {
		switch {
		case l.Request != nil && l.Request.Method != "":
			format = FormatCaddy
		case l.RequestMethod != "":
			format = FormatTraefik
		case l.NMethod != "":
			format = FormatNginx
		default:
			return plugin.HttpEvent{}, errors.New("logtail: unrecognised access log line")
		}
	}
	e := plugin.HttpEvent{Observer: observer, Side: side, Time: now}
	switch format {
	case FormatCaddy:
		if l.Request == nil {
			return plugin.HttpEvent{}, errors.New("logtail: caddy line without request")
		}
		r := l.Request
		if l.TS > 0 {
			sec, frac := math.Modf(float64(l.TS))
			e.Time = time.Unix(int64(sec), int64(frac*1e9))
		}
		e.Host, e.Method, e.Path = stripPort(r.Host), r.Method, r.URI
		e.Status, e.Bytes = int(l.Status), int64(l.Size)
		e.DurationMS = int64(float64(l.Duration) * 1000)
		e.ClientIP = hostIP(r.ClientIP)
		if e.ClientIP == "" {
			e.ClientIP = hostIP(r.RemoteIP)
		}
		e.RequestID, e.CFRay = first(r.Headers.XRequestID), first(r.Headers.CFRay)
	case FormatTraefik:
		if t, err := time.Parse(time.RFC3339Nano, l.StartUTC); err == nil {
			e.Time = t
		}
		e.Host, e.Method, e.Path = stripPort(l.RequestHost), l.RequestMethod, l.RequestPath
		e.Status, e.Bytes = int(l.DownstreamStatus), int64(l.DownstreamContentSize)
		e.DurationMS = int64(l.TraefikDuration) / int64(time.Millisecond)
		e.ClientIP, e.UpstreamIP = hostIP(l.ClientHost), hostIP(l.ServiceAddr)
		if u := l.ServiceAddr; u != "" && e.UpstreamIP == "" {
			if i := strings.Index(u, "://"); i >= 0 {
				e.UpstreamIP = hostIP(strings.SplitN(u[i+3:], "/", 2)[0])
			}
		}
		e.RequestID, e.CFRay = l.TReqID, l.TCFRay
	case FormatNginx:
		for _, ts := range []string{l.TimeISO, l.Time} {
			if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
				e.Time = t
				break
			}
		}
		if t, err := time.Parse("02/Jan/2006:15:04:05 -0700", l.TimeLocal); err == nil && l.TimeISO == "" && l.Time == "" {
			e.Time = t
		}
		e.Host, e.Method, e.Path = stripPort(l.NHost), l.NMethod, l.NURI
		e.Status = int(l.Status)
		e.Bytes = int64(l.BodyBytesSent)
		if e.Bytes == 0 {
			e.Bytes = int64(l.BytesSent)
		}
		e.DurationMS = int64(float64(l.RequestTime) * 1000)
		e.ClientIP, e.UpstreamIP = hostIP(l.RemoteAddr), hostIP(l.UpstreamAddr)
		e.RequestID, e.CFRay = l.NReqID, l.NCFRay
	default:
		return plugin.HttpEvent{}, errors.New("logtail: unknown format " + format)
	}
	e.Time = e.Time.UTC()
	e.Path = ScrubPath(e.Path)
	if e.RequestID == "-" {
		e.RequestID = ""
	}
	if e.CFRay == "-" {
		e.CFRay = ""
	}
	if err := e.Validate(); err != nil {
		return plugin.HttpEvent{}, err
	}
	return e, nil
}

// --- tailer ---

// Tailer follows one file by path, surviving rename-rotation, copy-truncate
// and the file being briefly absent. It is not safe for concurrent use.
type Tailer struct {
	path    string
	f       *os.File
	info    os.FileInfo
	off     int64
	partial []byte
	head    []byte // the file's first bytes, to spot copy-truncate
	fromEnd bool
}

const headLen = 64

// NewTailer follows path. With fromEnd, the file present at the first poll
// is read from its end; files that appear later are read from the start.
func NewTailer(path string, fromEnd bool) *Tailer {
	return &Tailer{path: path, fromEnd: fromEnd}
}

// Close releases the open file.
func (t *Tailer) Close() error {
	if t.f == nil {
		return nil
	}
	err := t.f.Close()
	t.f = nil
	return err
}

// Poll returns every complete line appended since the last poll.
func (t *Tailer) Poll() ([][]byte, error) {
	var lines [][]byte
	cur, err := os.Stat(t.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if t.f != nil && (cur == nil || !os.SameFile(t.info, cur)) {
		// Rotated away: finish the old file, then switch.
		lines = t.readAvailable(lines)
		t.flushPartial(&lines)
		_ = t.Close()
	}
	if cur == nil {
		t.fromEnd = false
		return lines, nil
	}
	if t.f == nil {
		f, err := os.Open(t.path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return lines, nil
			}
			return lines, err
		}
		fi, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return lines, err
		}
		t.f, t.info, t.off, t.partial, t.head = f, fi, 0, nil, nil
		if t.fromEnd {
			t.off = fi.Size()
		}
		t.fromEnd = false
	}
	if t.truncated() {
		t.off, t.partial, t.head = 0, nil, nil
	}
	lines = t.readAvailable(lines)
	if len(t.head) < headLen && t.off > 0 {
		t.head = t.readHead()
	}
	return lines, nil
}

func (t *Tailer) readHead() []byte {
	b := make([]byte, headLen)
	n, _ := t.f.ReadAt(b, 0)
	return b[:n]
}

// truncated reports a copy-truncate: the file shrank below the offset, or it
// was truncated and rewritten past it (its first bytes changed).
func (t *Tailer) truncated() bool {
	fi, err := t.f.Stat()
	if err != nil {
		return false
	}
	if fi.Size() < t.off {
		return true
	}
	return len(t.head) > 0 && !bytes.HasPrefix(t.readHead(), t.head)
}

func (t *Tailer) readAvailable(lines [][]byte) [][]byte {
	buf := make([]byte, 64<<10)
	for {
		n, err := t.f.ReadAt(buf, t.off)
		if n > 0 {
			t.off += int64(n)
			lines = t.split(lines, buf[:n])
		}
		if err != nil || n == 0 { // io.EOF or a read error: retry next poll
			return lines
		}
	}
}

func (t *Tailer) split(lines [][]byte, chunk []byte) [][]byte {
	for len(chunk) > 0 {
		i := bytes.IndexByte(chunk, '\n')
		if i < 0 {
			if len(t.partial)+len(chunk) > maxLine {
				t.partial = t.partial[:0] // drop an overlong line
				return lines
			}
			t.partial = append(t.partial, chunk...)
			return lines
		}
		t.partial = append(t.partial, chunk[:i]...)
		l := t.partial
		t.partial = nil
		if l = bytes.TrimSpace(l); len(l) > 0 && len(l) <= maxLine {
			lines = append(lines, bytes.Clone(l))
		}
		chunk = chunk[i+1:]
	}
	return lines
}

// flushPartial emits a final unterminated line of a rotated-away file.
func (t *Tailer) flushPartial(lines *[][]byte) {
	if l := bytes.TrimSpace(t.partial); len(l) > 0 {
		*lines = append(*lines, bytes.Clone(l))
	}
	t.partial = nil
}

// --- source ---

// FileSpec is one log file to follow.
type FileSpec struct {
	Path   string `yaml:"path"`
	Format string `yaml:"format"` // caddy, traefik, nginx or empty for auto
	Side   string `yaml:"side"`   // edge (default) or backend
}

// Source tails several files and emits HttpEvents. It implements
// plugin.HttpLogSource.
type Source struct {
	Observer string
	Files    []FileSpec
	Interval time.Duration    // 1s by default
	FromEnd  bool             // skip what is already in the files at start
	Now      func() time.Time // optional clock

	tailers []*Tailer
}

// ID implements plugin.HttpLogSource.
func (s *Source) ID() string { return "agent-logtail" }

// PollOnce reads every file once and returns the parsed events.
func (s *Source) PollOnce() []plugin.HttpEvent {
	if s.tailers == nil {
		for _, f := range s.Files {
			s.tailers = append(s.tailers, NewTailer(f.Path, s.FromEnd))
		}
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	var out []plugin.HttpEvent
	for i, t := range s.tailers {
		lines, _ := t.Poll() // a missing or unreadable file is retried next poll
		spec := s.Files[i]
		side := spec.Side
		if side == "" {
			side = "edge"
		}
		for _, l := range lines {
			if e, err := Parse(l, spec.Format, s.Observer, side, now()); err == nil {
				out = append(out, e)
			}
		}
	}
	return out
}

// Run polls until ctx is done.
func (s *Source) Run(ctx context.Context, sink plugin.HttpSink) error {
	iv := s.Interval
	if iv <= 0 {
		iv = time.Second
	}
	tk := time.NewTicker(iv)
	defer tk.Stop()
	defer func() {
		for _, t := range s.tailers {
			_ = t.Close()
		}
	}()
	for {
		if es := s.PollOnce(); len(es) > 0 {
			_ = sink.PutHTTP(ctx, es) // the sink spools on failure
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tk.C:
		}
	}
}
