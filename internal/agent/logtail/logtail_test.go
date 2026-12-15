package logtail

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

const (
	caddyLine   = `{"level":"info","ts":1765792800.5,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"198.51.100.7","remote_port":"5555","client_ip":"198.51.100.8","proto":"HTTP/2.0","method":"GET","host":"app.example.com:443","uri":"/login?token=secret&x=1#frag","headers":{"Authorization":["Bearer secret-auth"],"Cookie":["session=secret-cookie"],"X-Request-Id":["req-1"],"Cf-Ray":["ray-1"]}},"duration":0.0125,"size":512,"status":200,"resp_headers":{"Set-Cookie":["session=secret-set"]}}`
	traefikLine = `{"ClientHost":"198.51.100.9","RequestHost":"api.example.com","RequestMethod":"POST","RequestPath":"/v1/items?api_key=secret","DownstreamStatus":201,"DownstreamContentSize":64,"Duration":3000000,"StartUTC":"2026-12-15T09:00:00.25Z","ServiceAddr":"10.0.0.5:8080","request_Authorization":"Basic secret-auth","request_Cookie":"a=secret-cookie","downstream_Set-Cookie":"b=secret-set","request_X-Request-Id":"req-2"}`
	nginxLine   = `{"time_iso8601":"2026-12-15T09:30:00+00:00","remote_addr":"203.0.113.4","host":"www.example.com","request_method":"GET","request_uri":"/a/b?q=secret","status":"404","body_bytes_sent":"10","request_time":"0.200","upstream_addr":"10.0.0.6:80","request_id":"req-3","http_cf_ray":"-","http_authorization":"secret-auth","http_cookie":"secret-cookie"}`
)

var secrets = []string{"secret", "Bearer", "Basic", "session=", "token=", "api_key"}

func assertClean(t *testing.T, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	for _, s := range secrets {
		if strings.Contains(string(b), s) {
			t.Fatalf("emitted %q leaks %q", b, s)
		}
	}
}

func TestParseFormats(t *testing.T) {
	c, err := Parse([]byte(caddyLine), FormatAuto, "agent-1", "edge", now)
	if err != nil {
		t.Fatal(err)
	}
	if c.Host != "app.example.com" || c.Path != "/login" || c.Status != 200 || c.Bytes != 512 || c.DurationMS != 12 ||
		c.ClientIP != "198.51.100.8" || c.RequestID != "req-1" || c.CFRay != "ray-1" || !c.Time.Equal(time.Unix(1765792800, 5e8)) {
		t.Fatalf("caddy: %+v", c)
	}
	tr, err := Parse([]byte(traefikLine), FormatAuto, "agent-1", "edge", now)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Host != "api.example.com" || tr.Path != "/v1/items" || tr.Status != 201 || tr.DurationMS != 3 || tr.UpstreamIP != "10.0.0.5" || tr.RequestID != "req-2" {
		t.Fatalf("traefik: %+v", tr)
	}
	n, err := Parse([]byte(nginxLine), FormatNginx, "agent-1", "backend", now)
	if err != nil {
		t.Fatal(err)
	}
	if n.Path != "/a/b" || n.Status != 404 || n.Bytes != 10 || n.DurationMS != 200 || n.UpstreamIP != "10.0.0.6" || n.CFRay != "" || n.Side != "backend" {
		t.Fatalf("nginx: %+v", n)
	}
	for _, e := range []any{c, tr, n} {
		assertClean(t, e)
	}
	if _, err := Parse([]byte(`{"msg":"hello"}`), FormatAuto, "a", "edge", now); err == nil {
		t.Fatal("non-access line accepted")
	}
}

func appendTo(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func withHost(line, host string) string {
	return strings.Replace(strings.Replace(line, "app.example.com", host, 1), "api.example.com", host, 1)
}

// T7: rotation (rename and copy-truncate) and edge scrubbing.
func TestT7RotationAndScrubbing(t *testing.T) {
	dir := t.TempDir()
	caddy := filepath.Join(dir, "caddy.log")
	traefik := filepath.Join(dir, "traefik.log")
	src := &Source{Observer: "agent-1", Files: []FileSpec{{Path: caddy, Format: FormatCaddy}, {Path: traefik}}, Now: func() time.Time { return now }}

	var hosts []string
	collect := func() {
		for _, e := range src.PollOnce() {
			assertClean(t, e)
			if strings.Contains(e.Path, "?") {
				t.Fatalf("query string survived: %q", e.Path)
			}
			hosts = append(hosts, e.Host)
		}
	}

	// Traefik's file does not exist yet: no error, no events.
	appendTo(t, caddy, withHost(caddyLine, "c1"), withHost(caddyLine, "c2"))
	collect()

	// A partial line is held until its newline arrives.
	f, _ := os.OpenFile(caddy, os.O_APPEND|os.O_WRONLY, 0o644)
	full := withHost(caddyLine, "c3")
	_, _ = f.WriteString(full[:40])
	_ = f.Close()
	appendTo(t, traefik, withHost(traefikLine, "t1"))
	collect()
	f, _ = os.OpenFile(caddy, os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = f.WriteString(full[40:] + "\n")
	_ = f.Close()

	// Rename rotation: one more line lands in the old file after the rename
	// (the writer still holds it), then the new file starts.
	if err := os.Rename(caddy, caddy+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, caddy+".1", withHost(caddyLine, "c4"))
	appendTo(t, caddy, withHost(caddyLine, "c5"))
	collect()

	// Copy-truncate rotation on the traefik file.
	if err := os.Truncate(traefik, 0); err != nil {
		t.Fatal(err)
	}
	appendTo(t, traefik, withHost(traefikLine, "t2"))
	collect()

	// File briefly absent, then recreated.
	if err := os.Remove(caddy); err != nil {
		t.Fatal(err)
	}
	collect()
	appendTo(t, caddy, withHost(caddyLine, "c6"), "not json", withHost(caddyLine, "c7"))
	collect()

	want := "c1 c2 t1 c3 c4 c5 t2 c6 c7"
	if got := strings.Join(hosts, " "); got != want {
		t.Fatalf("hosts = %q, want %q", got, want)
	}
}

func TestFromEndSkipsBacklog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	appendTo(t, p, caddyLine)
	tl := NewTailer(p, true)
	defer func() { _ = tl.Close() }()
	if ls, _ := tl.Poll(); len(ls) != 0 {
		t.Fatalf("backlog read: %d", len(ls))
	}
	appendTo(t, p, caddyLine)
	if ls, _ := tl.Poll(); len(ls) != 1 {
		t.Fatalf("new line: %d", len(ls))
	}
}

func TestScrubPath(t *testing.T) {
	for in, want := range map[string]string{"/a?b": "/a", "/a#b": "/a", "?x": "/", "": "/", "/p": "/p"} {
		if got := ScrubPath(in); got != want {
			t.Errorf("ScrubPath(%q) = %q", in, got)
		}
	}
}
