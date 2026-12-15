package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/enrich/geoip"
	"github.com/TheDancingDeveloper-org/wayline/internal/model"
)

var t0 = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

type recorder struct {
	mu   sync.Mutex
	got  []Alert
	fail error
}

func (r *recorder) Name() string { return "rec" }
func (r *recorder) Notify(_ context.Context, a Alert) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return r.fail
	}
	r.got = append(r.got, a)
	return nil
}
func (r *recorder) count() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.got) }

func dns(subject string) Alert {
	return Alert{Kind: KindDanglingDNS, Subject: subject, Detail: "CNAME target gone"}
}

func TestCooldownSuppressesRepeatsThenReAlerts(t *testing.T) {
	clk := &fakeClock{t: t0}
	rec := &recorder{}
	d := NewDispatcher(time.Hour, []Notifier{rec}, WithClock(clk.now))
	ctx := context.Background()

	if ok, err := d.Dispatch(ctx, dns("old.example.test")); !ok || err != nil {
		t.Fatalf("first = %v, %v", ok, err)
	}
	clk.advance(59 * time.Minute)
	if ok, _ := d.Dispatch(ctx, dns("old.example.test")); ok {
		t.Fatal("repeat inside the cooldown was delivered")
	}
	// A different subject, or a different kind for the same subject, is independent.
	if ok, _ := d.Dispatch(ctx, dns("other.example.test")); !ok {
		t.Fatal("other subject suppressed")
	}
	if ok, _ := d.Dispatch(ctx, Alert{Kind: KindUnmappedProxyHost, Subject: "old.example.test"}); !ok {
		t.Fatal("other kind suppressed")
	}
	clk.advance(2 * time.Minute) // 61 minutes after the first
	if ok, _ := d.Dispatch(ctx, dns("old.example.test")); !ok {
		t.Fatal("no re-alert after the cooldown expired")
	}
	if rec.count() != 4 {
		t.Fatalf("delivered %d; want 4", rec.count())
	}
	if s := d.Stats(); s.Sent != 4 || s.Suppressed != 1 || s.Failed != 0 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestExactCooldownBoundaryReAlerts(t *testing.T) {
	clk := &fakeClock{t: t0}
	rec := &recorder{}
	d := NewDispatcher(time.Minute, []Notifier{rec}, WithClock(clk.now))
	_, _ = d.Dispatch(context.Background(), dns("a"))
	clk.advance(time.Minute)
	if ok, _ := d.Dispatch(context.Background(), dns("a")); !ok {
		t.Fatal("alert at exactly the cooldown was suppressed")
	}
}

func TestFailedDeliveryDoesNotStartCooldown(t *testing.T) {
	clk := &fakeClock{t: t0}
	rec := &recorder{fail: errors.New("boom")}
	d := NewDispatcher(time.Hour, []Notifier{rec}, WithClock(clk.now))
	ok, err := d.Dispatch(context.Background(), dns("a"))
	if ok || err == nil || !strings.Contains(err.Error(), "rec: boom") {
		t.Fatalf("failed dispatch = %v, %v", ok, err)
	}
	rec.fail = nil
	if ok, err := d.Dispatch(context.Background(), dns("a")); !ok || err != nil {
		t.Fatalf("retry after failure = %v, %v", ok, err)
	}
	if s := d.Stats(); s.Failed != 1 || s.Sent != 1 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestPartialFailureStillCountsAsDelivered(t *testing.T) {
	good, bad := &recorder{}, &recorder{fail: errors.New("down")}
	d := NewDispatcher(time.Hour, []Notifier{bad, good}, WithClock((&fakeClock{t: t0}).now))
	ok, err := d.Dispatch(context.Background(), dns("a"))
	if !ok || err == nil {
		t.Fatalf("partial = %v, %v; want delivered with the failure reported", ok, err)
	}
	if ok, _ := d.Dispatch(context.Background(), dns("a")); ok {
		t.Fatal("cooldown not started after a partial delivery")
	}
}

func TestDispatchDefaultsAndValidation(t *testing.T) {
	clk := &fakeClock{t: t0}
	rec := &recorder{}
	d := NewDispatcher(0, []Notifier{rec}, WithClock(clk.now))
	if _, err := d.Dispatch(context.Background(), Alert{Kind: KindDanglingDNS}); err == nil {
		t.Fatal("alert without subject accepted")
	}
	for i := 0; i < 3; i++ { // cooldown 0 disables suppression
		if ok, _ := d.Dispatch(context.Background(), dns("a")); !ok {
			t.Fatal("suppressed with cooldown disabled")
		}
	}
	if got := rec.got[0]; !got.At.Equal(t0) || got.Severity != SeverityWarning {
		t.Fatalf("defaults = %+v", got)
	}
	if _, err := NewDispatcher(time.Hour, nil).Dispatch(context.Background(), dns("a")); err == nil {
		t.Fatal("no notifiers should be an error")
	}
}

func TestDispatchAllAndSweep(t *testing.T) {
	clk := &fakeClock{t: t0}
	rec := &recorder{}
	d := NewDispatcher(time.Minute, []Notifier{rec}, WithClock(clk.now))
	n, err := d.DispatchAll(context.Background(), []Alert{dns("a"), dns("b"), dns("a")})
	if n != 2 || err != nil {
		t.Fatalf("DispatchAll = %d, %v", n, err)
	}
	clk.advance(time.Hour)
	for i := 0; i <= maxTracked; i++ {
		d.mu.Lock()
		d.last[key{KindAgentOffline, string(rune(i + 0x100))}] = clk.t.Add(-time.Hour)
		d.mu.Unlock()
	}
	_, _ = d.Dispatch(context.Background(), dns("c"))
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.last) > 2 {
		t.Fatalf("expired entries not swept: %d left", len(d.last))
	}
}

func TestConcurrentDuplicatesDeliverOnce(t *testing.T) {
	rec := &recorder{}
	d := NewDispatcher(time.Hour, []Notifier{rec}, WithClock((&fakeClock{t: t0}).now))
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = d.Dispatch(context.Background(), dns("a")) }()
	}
	wg.Wait()
	if rec.count() != 1 {
		t.Fatalf("delivered %d times", rec.count())
	}
}

func TestWebhookPayloadAndAuth(t *testing.T) {
	var (
		gotBody []byte
		gotAuth string
		gotType string
		gotPath string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotAuth, gotType, gotPath = r.Header.Get("Authorization"), r.Header.Get("Content-Type"), r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	w, err := NewWebhook(srv.URL+"/hook", "s3cret", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	a := Alert{Kind: KindHTTP5xxSpike, Subject: "app.example.test", Detail: "9 of 20 requests returned 5xx", Severity: SeverityCritical, At: t0}
	if err := w.Notify(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/hook" || gotType != "application/json" || gotAuth != "Bearer s3cret" {
		t.Fatalf("path=%q type=%q auth=%q", gotPath, gotType, gotAuth)
	}
	var m map[string]any
	if err := json.Unmarshal(gotBody, &m); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"version": float64(1), "source": "wayline", "kind": "http_5xx_spike",
		"subject": "app.example.test", "severity": "critical", "detail": "9 of 20 requests returned 5xx",
		"time": "2026-12-15T09:00:00Z"}
	if len(m) != len(want) {
		t.Fatalf("payload = %v", m)
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("payload[%s] = %v; want %v", k, m[k], v)
		}
	}

	// No token configured: no Authorization header.
	w2, _ := NewWebhook(srv.URL, "", srv.Client())
	if err := w2.Notify(context.Background(), a); err != nil || gotAuth != "" {
		t.Fatalf("anonymous webhook: err=%v auth=%q", err, gotAuth)
	}
}

func TestWebhookErrorsNeverLeakSecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope s3cret", http.StatusInternalServerError)
	}))
	url := srv.URL + "/hook?key=urlsecret"
	w, _ := NewWebhook(url, "s3cret", srv.Client())
	err := w.Notify(context.Background(), dns("a"))
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("status error = %v", err)
	}
	for _, leak := range []string{"s3cret", "urlsecret"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error leaks %q: %v", leak, err)
		}
	}

	srv.Close() // connection refused: net/http would embed the URL in the error
	err = w.Notify(context.Background(), dns("a"))
	if err == nil {
		t.Fatal("expected a connection error")
	}
	for _, leak := range []string{"s3cret", "urlsecret", "/hook"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("transport error leaks %q: %v", leak, err)
		}
	}
}

func TestWebhookDoesNotFollowRedirects(t *testing.T) {
	var hits int
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	w, _ := NewWebhook(srv.URL, "s3cret", nil)
	if err := w.Notify(context.Background(), dns("a")); err == nil {
		t.Fatal("redirect treated as success")
	}
	if hits != 0 {
		t.Fatal("redirect followed with the bearer token")
	}
}

func TestConstructorsValidate(t *testing.T) {
	for _, bad := range []string{"", "ftp://x", "/relative", "http://"} {
		if _, err := NewWebhook(bad, "", nil); err == nil {
			t.Errorf("NewWebhook(%q) accepted", bad)
		}
	}
	if _, err := NewTelegram("", "", "1", nil); err == nil {
		t.Error("telegram without token accepted")
	}
	if _, err := NewTelegram("", "tok", "", nil); err == nil {
		t.Error("telegram without chat accepted")
	}
	tg, err := NewTelegram("", "tok", "1", nil)
	if err != nil || tg.base != DefaultTelegramAPI {
		t.Errorf("default base = %v, %v", tg, err)
	}
}

func TestFormatTelegram(t *testing.T) {
	got := formatTelegram(Alert{Kind: KindDanglingDNS, Subject: "old.example.test", Detail: "CNAME <gone> & more", Severity: SeverityCritical, At: t0})
	for _, want := range []string{"🚨", "<b>Dangling Cloudflare DNS</b>", "<code>old.example.test</code>", "CNAME &lt;gone&gt; &amp; more", "2026-12-15 09:00 UTC"} {
		if !strings.Contains(got, want) {
			t.Errorf("message missing %q:\n%s", want, got)
		}
	}
	got = formatTelegram(Alert{Kind: "custom_kind", Subject: "<b>x</b>", At: t0})
	if !strings.Contains(got, "<b>custom_kind</b>") || !strings.Contains(got, "&lt;b&gt;x&lt;/b&gt;") || !strings.Contains(got, "⚠️") {
		t.Errorf("fallback format:\n%s", got)
	}
}

func TestTelegramRequestShape(t *testing.T) {
	var (
		path string
		body map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	tg, err := NewTelegram(srv.URL+"/", "123:ABC", "-1001", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	a := Alert{Kind: KindAgentOffline, Subject: "edge-01", Detail: "no heartbeat", Severity: SeverityWarning, At: t0}
	if err := tg.Notify(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if path != "/bot123:ABC/sendMessage" {
		t.Fatalf("path = %q", path)
	}
	if body["chat_id"] != "-1001" || body["parse_mode"] != "HTML" || body["text"] != formatTelegram(a) {
		t.Fatalf("body = %v", body)
	}
}

func TestTelegramErrorsRedactTheBotToken(t *testing.T) {
	const token = "123456:SECRET-bot-token"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"ok":false}`, http.StatusUnauthorized)
	}))
	tg, _ := NewTelegram(srv.URL, token, "1", srv.Client())
	err := tg.Notify(context.Background(), dns("a"))
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("status error = %v", err)
	}
	srv.Close()
	err = tg.Notify(context.Background(), dns("a"))
	if err == nil {
		t.Fatal("expected a connection error")
	}
	if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "bot123456") {
		t.Fatalf("transport error leaks the token: %v", err)
	}

	// scrub also masks a token that reaches an error some other way.
	if got := scrub(errors.New("failed for "+token), token); strings.Contains(got.Error(), "SECRET") {
		t.Fatalf("scrub = %v", got)
	}
	if scrub(nil) != nil {
		t.Fatal("scrub(nil) != nil")
	}
}

func TestEndToEndDispatcherToWebhook(t *testing.T) {
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { n++ }))
	defer srv.Close()
	w, _ := NewWebhook(srv.URL, "", srv.Client())
	clk := &fakeClock{t: t0}
	d := NewDispatcher(time.Hour, []Notifier{w}, WithClock(clk.now))
	for i := 0; i < 5; i++ {
		_, _ = d.Dispatch(context.Background(), dns("old.example.test"))
	}
	if n != 1 {
		t.Fatalf("webhook hit %d times for one anomaly", n)
	}
}

// ---- rules ----

func TestFromAnomaly(t *testing.T) {
	a := FromAnomaly(model.Anomaly{Kind: model.AnomalyDanglingDNS, Subject: "old.example.test", Detail: "d", Severity: "warning", DetectedAt: t0})
	if a.Kind != KindDanglingDNS || a.Subject != "old.example.test" || a.Severity != SeverityWarning || !a.At.Equal(t0) {
		t.Fatalf("dangling = %+v", a)
	}
	if got := FromAnomaly(model.Anomaly{Kind: model.AnomalyUnmappedHost, Subject: "192.0.2.199"}); got.Kind != KindUnmappedProxyHost {
		t.Fatalf("unmapped = %+v", got)
	}
	if got := FromAnomaly(model.Anomaly{Kind: "future_kind", Subject: "x"}); got.Kind != "future_kind" {
		t.Fatalf("passthrough = %+v", got)
	}
}

func TestSpike5xx(t *testing.T) {
	got := Spike5xx([]HostErrors{
		{Host: "quiet.example.test", Requests: 5, Errors: 5},      // below MinRequests
		{Host: "healthy.example.test", Requests: 1000, Errors: 9}, // 0.9%
		{Host: "b.example.test", Requests: 100, Errors: 10},       // exactly the ratio
		{Host: "a.example.test", Requests: 100, Errors: 60},       // critical
		{Host: "zero.example.test", Requests: 0},
	}, SpikeConfig{})
	if len(got) != 2 || got[0].Subject != "a.example.test" || got[1].Subject != "b.example.test" {
		t.Fatalf("spikes = %+v", got)
	}
	if got[0].Severity != SeverityCritical || got[1].Severity != SeverityWarning {
		t.Fatalf("severities = %v %v", got[0].Severity, got[1].Severity)
	}
	if !strings.Contains(got[0].Detail, "60 of 100") {
		t.Fatalf("detail = %q", got[0].Detail)
	}
	custom := Spike5xx([]HostErrors{{Host: "x", Requests: 10, Errors: 3}}, SpikeConfig{MinRequests: 10, Ratio: 0.25})
	if len(custom) != 1 {
		t.Fatalf("custom threshold = %+v", custom)
	}
}

func TestOfflineAgents(t *testing.T) {
	agents := []model.AgentRecord{
		{ID: "a1", Name: "edge-01", LastSeen: t0.Add(-10 * time.Minute)},
		{ID: "a2", Name: "app-01", LastSeen: t0.Add(-30 * time.Second)},
		{ID: "a3", LastSeen: t0.Add(-time.Hour)}, // falls back to the id
	}
	got := OfflineAgents(agents, t0, 5*time.Minute)
	if len(got) != 2 || got[0].Subject != "a3" || got[1].Subject != "edge-01" {
		t.Fatalf("offline = %+v", got)
	}
	if !strings.Contains(got[1].Detail, "10m0s") {
		t.Fatalf("detail = %q", got[1].Detail)
	}
}

func TestUnexpectedEgressASN(t *testing.T) {
	tab, err := geoip.ParseTable(strings.NewReader("203.0.113.0/24,64502,US,Example Net\n198.51.100.0/24,64500,NL,Example Transit\n"))
	if err != nil {
		t.Fatal(err)
	}
	policy := EgressPolicy{AllowedASNs: map[uint32]bool{64500: true}}

	a, ok := UnexpectedEgressASN(tab, policy, netip.MustParseAddr("203.0.113.9"), "living-room-tv")
	if !ok || a.Kind != KindUnexpectedEgressASN || a.Subject != "AS64502 Example Net" ||
		!strings.Contains(a.Detail, "living-room-tv sent traffic to 203.0.113.9 (US)") {
		t.Fatalf("alert = %+v, %v", a, ok)
	}
	for name, c := range map[string]struct {
		r  geoip.Reader
		p  EgressPolicy
		ip string
	}{
		"allowed ASN":  {tab, policy, "198.51.100.5"},
		"unknown addr": {tab, policy, "8.8.8.8"},
		"private addr": {tab, policy, "192.168.1.5"},
		"no baseline":  {tab, EgressPolicy{}, "203.0.113.9"},
		"no dataset":   {geoip.Noop(), policy, "203.0.113.9"},
		"nil reader":   {nil, policy, "203.0.113.9"},
	} {
		if _, ok := UnexpectedEgressASN(c.r, c.p, netip.MustParseAddr(c.ip), "x"); ok {
			t.Errorf("%s alerted", name)
		}
	}
}
