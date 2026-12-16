package logbuf

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

const redacted = "[redacted]"

var secretWords = []string{"token", "secret", "password", "authorization", "api_key"}

func sensitive(key string) bool {
	k := strings.ToLower(key)
	for _, w := range secretWords {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}

// TeeHandler forwards every record to next and also captures it in buf.
// Attributes are flattened to dotted keys (group.key); any attribute whose
// key mentions a token, secret, password, authorization or api_key is stored
// as "[redacted]". The wrapped handler still sees the original values.
func TeeHandler(next slog.Handler, buf *Buffer) slog.Handler {
	return &tee{next: next, buf: buf}
}

type tee struct {
	next   slog.Handler
	buf    *Buffer
	attrs  map[string]any // from WithAttrs, keys already group-prefixed
	prefix string         // "g1.g2." from WithGroup
}

func (h *tee) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h *tee) Handle(ctx context.Context, r slog.Record) error {
	e := Entry{Time: r.Time, Level: levelName(r.Level), Msg: r.Message}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	if len(h.attrs) > 0 || r.NumAttrs() > 0 {
		e.Attrs = make(map[string]any, len(h.attrs)+r.NumAttrs())
		for k, v := range h.attrs {
			e.Attrs[k] = v
		}
		r.Attrs(func(a slog.Attr) bool {
			flatten(e.Attrs, h.prefix, a)
			return true
		})
	}
	h.buf.Append(e)
	return h.next.Handle(ctx, r)
}

func (h *tee) WithAttrs(as []slog.Attr) slog.Handler {
	if len(as) == 0 {
		return h
	}
	n := *h
	n.attrs = make(map[string]any, len(h.attrs)+len(as))
	for k, v := range h.attrs {
		n.attrs[k] = v
	}
	for _, a := range as {
		flatten(n.attrs, h.prefix, a)
	}
	n.next = h.next.WithAttrs(as)
	return &n
}

func (h *tee) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	n := *h
	n.prefix = h.prefix + name + "."
	n.next = h.next.WithGroup(name)
	return &n
}

func levelName(l slog.Level) string {
	switch {
	case l < slog.LevelInfo:
		return "debug"
	case l < slog.LevelWarn:
		return "info"
	case l < slog.LevelError:
		return "warn"
	default:
		return "error"
	}
}

func flatten(dst map[string]any, prefix string, a slog.Attr) {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		p := prefix
		if a.Key != "" {
			p += a.Key + "."
		}
		for _, ga := range v.Group() {
			flatten(dst, p, ga)
		}
		return
	}
	if a.Equal(slog.Attr{}) {
		return
	}
	key := prefix + a.Key
	if sensitive(key) {
		dst[key] = redacted
		return
	}
	dst[key] = jsonSafe(v)
}

// jsonSafe turns v into a value encoding/json always accepts.
func jsonSafe(v slog.Value) any {
	switch v.Kind() {
	case slog.KindString:
		return v.String()
	case slog.KindInt64:
		return v.Int64()
	case slog.KindUint64:
		return v.Uint64()
	case slog.KindFloat64:
		return v.Float64()
	case slog.KindBool:
		return v.Bool()
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time().Format(time.RFC3339Nano)
	}
	x := v.Any()
	switch t := x.(type) {
	case nil:
		return nil
	case error:
		return t.Error()
	case fmt.Stringer:
		return t.String()
	case bool, string, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return t
	}
	return fmt.Sprint(x)
}
