package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const (
	machinePW  = "machine-password-xyz"
	machineJWT = "jwt-secret-abc"
)

type lapiCall struct {
	Method, Path, Query, Body, Auth string
}

// fakeLAPI is a minimal CrowdSec LAPI watcher API.
type fakeLAPI struct {
	mu        sync.Mutex
	calls     []lapiCall
	logins    int
	expire    time.Time
	reject401 int32 // number of authenticated calls to answer 401
	alertBody map[string]any
	decisions map[string]bool
	delStatus int
}

func newFakeLAPI() *fakeLAPI {
	return &fakeLAPI{expire: time.Now().Add(time.Hour), decisions: map[string]bool{"77": true}}
}

func (f *fakeLAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, lapiCall{r.Method, r.URL.Path, r.URL.RawQuery, string(b), r.Header.Get("Authorization")})
	js := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.URL.Path == "/v1/watchers/login" {
		var in struct {
			MachineID string `json:"machine_id"`
			Password  string `json:"password"`
		}
		_ = json.Unmarshal(b, &in)
		if in.MachineID != "wayline-m" || in.Password != machinePW {
			js(401, map[string]string{"message": "bad creds"})
			return
		}
		f.logins++
		js(200, map[string]any{"code": 200, "token": machineJWT, "expire": f.expire.UTC().Format(time.RFC3339)})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+machineJWT {
		js(401, map[string]string{"message": "unauthorized"})
		return
	}
	if atomic.AddInt32(&f.reject401, -1) >= 0 {
		js(401, map[string]string{"message": "expired"})
		return
	}
	switch {
	case r.Method == "POST" && r.URL.Path == "/v1/alerts":
		var in []map[string]any
		_ = json.Unmarshal(b, &in)
		f.alertBody = in[0]
		js(201, []string{"12"})
	case r.Method == "GET" && r.URL.Path == "/v1/alerts/12":
		js(200, map[string]any{"id": 12, "decisions": []map[string]any{{"id": 77}}})
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/v1/decisions/"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/decisions/")
		switch {
		case f.delStatus != 0:
			js(f.delStatus, nil)
		case f.decisions[id]:
			delete(f.decisions, id)
			js(200, map[string]string{"nbDeleted": "1"})
		default:
			js(404, map[string]string{"message": "not found"})
		}
	case r.Method == "DELETE" && r.URL.Path == "/v1/decisions":
		js(200, map[string]string{"nbDeleted": "1"})
	default:
		js(404, nil)
	}
}

func (f *fakeLAPI) writes() []lapiCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var w []lapiCall
	for _, c := range f.calls {
		if c.Method != "GET" && c.Path != "/v1/watchers/login" {
			w = append(w, c)
		}
	}
	return w
}

func newEnforcer(t *testing.T, f *fakeLAPI) *LAPIEnforcer {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	hc, err := NewHTTPClient("", false)
	if err != nil {
		t.Fatal(err)
	}
	return &LAPIEnforcer{BaseURL: srv.URL, Login: "wayline-m", Password: pluginsdk.NewToken(machinePW), HTTP: hc,
		Now: func() time.Time { return time.Unix(1_700_000_000, 0).Add(-time.Hour * 24 * 365 * 40) }}
}

func req(target, action string) plugin.EnforceRequest {
	_, scope, _ := plugin.ParseTarget(target)
	return plugin.EnforceRequest{DecisionID: "dec-1", Target: target, Scope: scope, Action: action, TTLSec: 3600, Reason: "scanner", Category: "multi-domain-scanner"}
}

func TestEnforceCreatesAlertWithDecision(t *testing.T) {
	f := newFakeLAPI()
	e := newEnforcer(t, f)
	e.Simulated = true
	e.Now = nil
	resp, err := e.Enforce(context.Background(), req("203.0.113.9", plugin.ActionBlock))
	if err != nil || !resp.Applied || resp.ExternalID != "77" || resp.ExpiresAt == nil || resp.DryRun {
		t.Fatalf("resp = %+v, %v", resp, err)
	}
	a := f.alertBody
	if a["scenario"] != "wayline/multi-domain-scanner" || a["simulated"] != true || a["events_count"] != float64(1) {
		t.Errorf("alert = %v", a)
	}
	src := a["source"].(map[string]any)
	if src["scope"] != "Ip" || src["value"] != "203.0.113.9" {
		t.Errorf("source = %v", src)
	}
	d := a["decisions"].([]any)[0].(map[string]any)
	if d["origin"] != "wayline" || d["type"] != "ban" || d["scope"] != "Ip" || d["value"] != "203.0.113.9" ||
		d["duration"] != "1h0m0s" || d["simulated"] != true || d["scenario"] != "wayline/multi-domain-scanner" {
		t.Errorf("decision = %v", d)
	}

	// A challenge on a range becomes a captcha on scope Range.
	if _, err := e.Enforce(context.Background(), req("198.51.100.0/24", plugin.ActionChallenge)); err != nil {
		t.Fatal(err)
	}
	d = f.alertBody["decisions"].([]any)[0].(map[string]any)
	if d["type"] != "captcha" || d["scope"] != "Range" || d["value"] != "198.51.100.0/24" {
		t.Errorf("range decision = %v", d)
	}
	for _, c := range f.calls {
		if strings.Contains(c.Body+c.Query+c.Path, machineJWT) {
			t.Error("JWT in a request body")
		}
	}
}

func TestEnforceDryRunWritesNothing(t *testing.T) {
	f := newFakeLAPI()
	e := newEnforcer(t, f)
	r := req("203.0.113.9", plugin.ActionBlock)
	r.DryRun = true
	resp, err := e.Enforce(context.Background(), r)
	if err != nil || resp.Applied || !resp.DryRun {
		t.Fatalf("resp = %+v, %v", resp, err)
	}
	if len(f.calls) != 0 {
		t.Errorf("dry run called the LAPI: %v", f.calls)
	}
}

func TestEnforceRefusesUnsafeTargetsBeforeAnyCall(t *testing.T) {
	f := newFakeLAPI()
	e := newEnforcer(t, f)
	for _, tgt := range []string{"10.0.0.1", "192.168.1.1", "172.16.0.9", "100.64.1.1", "127.0.0.1", "169.254.0.1",
		"224.0.0.1", "fe80::1", "fc00::1", "::1", "203.0.113.0/23", "2001:db8::/32", "0.0.0.0/0", "10.0.0.0/24"} {
		r := plugin.EnforceRequest{DecisionID: "d", Target: tgt, Action: plugin.ActionBlock, TTLSec: 60}
		if _, err := e.Enforce(context.Background(), r); err == nil {
			t.Errorf("%s accepted", tgt)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("LAPI called: %v", f.calls)
	}
	if _, err := e.Enforce(context.Background(), req("203.0.113.9", plugin.ActionWatch)); err == nil {
		t.Error("watch accepted")
	}
}

func TestJWTIsCachedAndRefreshedOnExpiryAnd401(t *testing.T) {
	f := newFakeLAPI()
	e := newEnforcer(t, f)
	e.Now = nil
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := e.Enforce(ctx, req("203.0.113.9", plugin.ActionBlock)); err != nil {
			t.Fatal(err)
		}
	}
	if f.logins != 1 {
		t.Errorf("logins = %d, want 1 (cached)", f.logins)
	}
	// A 401 triggers one re-login and a retry.
	atomic.StoreInt32(&f.reject401, 1)
	if _, err := e.Enforce(ctx, req("203.0.113.9", plugin.ActionBlock)); err != nil {
		t.Fatal(err)
	}
	if f.logins != 2 {
		t.Errorf("logins after 401 = %d, want 2", f.logins)
	}
	// An expiring token is refreshed before use.
	e.mu.Lock()
	e.jwtExp = time.Now().Add(5 * time.Second)
	e.mu.Unlock()
	if _, err := e.Enforce(ctx, req("203.0.113.9", plugin.ActionBlock)); err != nil {
		t.Fatal(err)
	}
	if f.logins != 3 {
		t.Errorf("logins after expiry = %d, want 3", f.logins)
	}
	// A persistent 401 fails after one retry, with no loop.
	atomic.StoreInt32(&f.reject401, 100)
	if _, err := e.Enforce(ctx, req("203.0.113.9", plugin.ActionBlock)); err == nil {
		t.Error("persistent 401 succeeded")
	}
}

func TestBadCredentialsAndErrorsNeverLeak(t *testing.T) {
	f := newFakeLAPI()
	e := newEnforcer(t, f)
	e.Password = pluginsdk.NewToken("wrong-password-123")
	_, err := e.Enforce(context.Background(), req("203.0.113.9", plugin.ActionBlock))
	if err == nil || strings.Contains(err.Error(), "wrong-password-123") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("err = %v", err)
	}
	if st, err := e.Status(context.Background()); err == nil || st.Healthy {
		t.Errorf("status with bad creds = %+v, %v", st, err)
	}
	e.BaseURL = "http://127.0.0.1:1"
	if _, err := e.Status(context.Background()); err == nil || strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("transport err = %v", err)
	}
}

func TestRevoke(t *testing.T) {
	f := newFakeLAPI()
	e := newEnforcer(t, f)
	ctx := context.Background()
	r, err := e.Revoke(ctx, plugin.RevokeRequest{DecisionID: "d", Target: "203.0.113.9", ExternalID: "77"})
	if err != nil || !r.Revoked || f.decisions["77"] {
		t.Fatalf("revoke = %+v, %v", r, err)
	}
	// Already gone (404) is revoked.
	if r, err = e.Revoke(ctx, plugin.RevokeRequest{DecisionID: "d", Target: "203.0.113.9", ExternalID: "77"}); err != nil || !r.Revoked {
		t.Fatalf("404 revoke = %+v, %v", r, err)
	}
	// No external id: delete by target, restricted to Wayline's own origin.
	if r, err = e.Revoke(ctx, plugin.RevokeRequest{DecisionID: "d", Target: "203.0.113.9"}); err != nil || !r.Revoked {
		t.Fatalf("fallback revoke = %+v, %v", r, err)
	}
	last := f.writes()[len(f.writes())-1]
	if last.Path != "/v1/decisions" || !strings.Contains(last.Query, "ip=203.0.113.9") || !strings.Contains(last.Query, "origin=wayline") {
		t.Errorf("fallback call = %+v", last)
	}
	if _, err = e.Revoke(ctx, plugin.RevokeRequest{DecisionID: "d", Target: "198.51.100.0/24"}); err != nil {
		t.Fatal(err)
	}
	if last = f.writes()[len(f.writes())-1]; !strings.Contains(last.Query, "range=198.51.100.0%2F24") {
		t.Errorf("range call = %+v", last)
	}
	// Server error is surfaced, not swallowed.
	f.delStatus = 500
	if _, err = e.Revoke(ctx, plugin.RevokeRequest{DecisionID: "d", Target: "203.0.113.9", ExternalID: "78"}); err == nil {
		t.Error("500 treated as revoked")
	}
}

func TestStatus(t *testing.T) {
	f := newFakeLAPI()
	e := newEnforcer(t, f)
	e.Active = func(context.Context) int { return 4 }
	st, err := e.Status(context.Background())
	if err != nil || !st.Healthy || st.ActiveCount != 4 || len(st.Actions) != 2 || len(st.Scopes) != 2 {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if st.Description != "CrowdSec LAPI bans (origin: wayline)" {
		t.Errorf("description = %q", st.Description)
	}
}

func handlerServer(t *testing.T, p *Plugin, enf pluginsdk.Enforcer, tok string) *httptest.Server {
	srv := httptest.NewServer(NewHandler(p, enf, pluginsdk.NewToken(tok)))
	t.Cleanup(srv.Close)
	return srv
}

func doReq(t *testing.T, srv *httptest.Server, method, path, auth, body string) (int, string) {
	t.Helper()
	r, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

const enforceBody = `{"decision_id":"d1","target":"203.0.113.9","scope":"ip","action":"block","ttl_sec":60}`

func TestReadOnlyByDefaultRoutes(t *testing.T) {
	src := &fakeSource{ds: parse(t, decisionsJSON)}
	srv := handlerServer(t, newPlugin(src), nil, "tok")
	if c, _ := doReq(t, srv, "GET", "/status", "", ""); c != 401 {
		t.Errorf("unauthenticated status = %d", c)
	}
	if c, b := doReq(t, srv, "GET", "/status", "Bearer tok", ""); c != 200 || !strings.Contains(b, `"healthy":true`) || strings.Contains(b, "actions") {
		t.Errorf("status = %d %s", c, b)
	}
	for _, path := range []string{"/enforce", "/revoke"} {
		if c, b := doReq(t, srv, "POST", path, "Bearer tok", enforceBody); c != http.StatusNotImplemented || !strings.Contains(b, "read-only") {
			t.Errorf("%s = %d %s", path, c, b)
		}
		if c, _ := doReq(t, srv, "POST", path, "", enforceBody); c != 401 {
			t.Errorf("%s unauthenticated = %d", path, c)
		}
	}
	// /sync and /enrich are unchanged.
	if c, b := doReq(t, srv, "GET", "/sync", "Bearer tok", ""); c != 200 || !strings.Contains(b, "crowdsec:ip:") {
		t.Errorf("sync = %d", c)
	}
	// No token configured: enforcer routes stay closed.
	open := handlerServer(t, newPlugin(src), nil, "")
	if c, _ := doReq(t, open, "GET", "/status", "", ""); c != 401 {
		t.Errorf("tokenless status = %d", c)
	}
	if c, _ := doReq(t, open, "GET", "/sync", "", ""); c != 200 {
		t.Errorf("tokenless sync = %d (existing behaviour)", c)
	}
}

func TestEnabledServesEnforcerAlongsideSyncAndEnrich(t *testing.T) {
	f := newFakeLAPI()
	e := newEnforcer(t, f)
	p := newPlugin(&fakeSource{ds: parse(t, decisionsJSON)})
	srv := handlerServer(t, p, e, "tok")
	if c, b := doReq(t, srv, "POST", "/enforce", "Bearer tok", enforceBody); c != 200 || !strings.Contains(b, `"external_id":"77"`) {
		t.Errorf("enforce = %d %s", c, b)
	}
	if c, b := doReq(t, srv, "POST", "/revoke", "Bearer tok", `{"decision_id":"d1","target":"203.0.113.9","external_id":"77"}`); c != 200 || !strings.Contains(b, `"revoked":true`) {
		t.Errorf("revoke = %d %s", c, b)
	}
	if c, b := doReq(t, srv, "GET", "/status", "Bearer tok", ""); c != 200 || !strings.Contains(b, `"healthy":true`) || !strings.Contains(b, "block") {
		t.Errorf("status = %d %s", c, b)
	}
	if c, _ := doReq(t, srv, "GET", "/sync", "Bearer tok", ""); c != 200 {
		t.Errorf("sync = %d", c)
	}
	if c, _ := doReq(t, srv, "POST", "/enrich", "Bearer tok", `{"entities":[]}`); c != 200 {
		t.Errorf("enrich = %d", c)
	}
	if c, _ := doReq(t, srv, "POST", "/enforce", "", enforceBody); c != 401 {
		t.Errorf("unauthenticated enforce = %d", c)
	}
	if c, _ := doReq(t, srv, "POST", "/enforce", "Bearer tok",
		`{"decision_id":"d1","target":"10.0.0.1","scope":"ip","action":"block","ttl_sec":60}`); c != 500 {
		t.Errorf("unsafe enforce = %d", c)
	}
}

func TestWaylineActiveCountsOwnOrigin(t *testing.T) {
	p := newPlugin(&fakeSource{ds: []Decision{
		{ID: 1, Origin: "wayline", Type: "ban", Scope: "Ip", Value: "203.0.113.9", Duration: "1h"},
		{ID: 2, Origin: "wayline", Type: "ban", Scope: "Range", Value: "198.51.100.0/24", Duration: "1h"},
		{ID: 3, Origin: "crowdsec", Type: "ban", Scope: "Ip", Value: "203.0.113.10", Duration: "1h"},
	}})
	if n := p.waylineActive(context.Background()); n != 2 {
		t.Errorf("active = %d", n)
	}
}

// ---- decisions feed ----

func TestSecurityDecisionsMapping(t *testing.T) {
	p := newPlugin(&fakeSource{ds: parse(t, decisionsJSON)})
	p.PublicURL = "https://crowdsec.example.test"
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	p.Now = func() time.Time { return now }
	ds := p.SecurityDecisions(context.Background())
	// Country scope is dropped; the duplicate IP collapses to the local one.
	if len(ds) != 4 {
		t.Fatalf("got %d decisions: %+v", len(ds), ds)
	}
	by := map[string]plugin.SecurityDecision{}
	for _, d := range ds {
		by[d.Target] = d
		if d.Source != "crowdsec" || d.Status != plugin.DecisionActive || d.Receipts == nil || d.ExternalURL != "https://crowdsec.example.test" {
			t.Errorf("decision = %+v", d)
		}
		if !d.ExpiresAt.After(now) {
			t.Errorf("expiry %v", d.ExpiresAt)
		}
	}
	ip := by["203.0.113.9"]
	if ip.Action != plugin.ActionBlock || ip.Scope != plugin.ScopeIP || ip.Category != "crowdsecurity/http-probing" ||
		!ip.ExpiresAt.Equal(now.Add(4*time.Hour)) || !strings.Contains(ip.Reason, "crowdsec: crowdsecurity/http-probing") {
		t.Errorf("ip = %+v", ip)
	}
	if c := by["2001:db8::5"]; c.Action != plugin.ActionChallenge {
		t.Errorf("captcha = %+v", c)
	}
	if r := by["198.51.100.0/24"]; r.Scope != plugin.ScopeCIDR || r.Action != plugin.ActionBlock {
		t.Errorf("range = %+v", r)
	}
	if s := by["198.51.100.128/25"]; !s.Simulated {
		t.Errorf("simulated flag lost: %+v", s)
	}
}

func TestSecurityDecisionsCapLocalFirstAndSkipsWaylineOrigin(t *testing.T) {
	p := newPlugin(&fakeSource{ds: []Decision{
		{ID: 1, Origin: "CAPI", Type: "ban", Scope: "Ip", Value: "203.0.113.1", Duration: "1h"},
		{ID: 2, Origin: "crowdsec", Type: "ban", Scope: "Ip", Value: "203.0.113.2", Duration: "1h"},
		{ID: 3, Origin: "wayline", Type: "ban", Scope: "Ip", Value: "203.0.113.3", Duration: "1h"},
		{ID: 4, Origin: "lists", Type: "throttle", Scope: "Ip", Value: "203.0.113.4", Duration: "bogus"},
	}})
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	p.Now = func() time.Time { return fixed }
	p.MaxEntities = 2
	ds := p.SecurityDecisions(context.Background())
	if len(ds) != 2 || ds[0].Target != "203.0.113.2" {
		t.Fatalf("capped = %+v", ds)
	}
	p.MaxEntities = 10
	for _, d := range p.SecurityDecisions(context.Background()) {
		if d.Target == "203.0.113.3" {
			t.Error("wayline-origin decision was fed back")
		}
		if d.Target == "203.0.113.4" && (d.Action != plugin.ActionWatch || d.ExpiresAt.Sub(p.now()) != time.Hour) {
			t.Errorf("throttle = %+v", d)
		}
	}
	p.MaxEntities = 0
	if got := p.SecurityDecisions(context.Background()); len(got) != 0 {
		t.Errorf("cap 0 = %d", len(got))
	}
}

func TestDecisionTTLBounds(t *testing.T) {
	if decisionTTL("999999h") != plugin.MaxDecisionTTL || decisionTTL("") != time.Hour || decisionTTL("-5s") != time.Hour ||
		decisionTTL("167h59m57.123s") < 167*time.Hour {
		t.Error("ttl bounds")
	}
}

type fakeDP struct {
	mu      sync.Mutex
	batches [][]plugin.SecurityDecision
	err     error
}

func (f *fakeDP) PushDecisions(_ context.Context, ds []plugin.SecurityDecision) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	f.batches = append(f.batches, ds)
	return len(ds), nil
}

func TestPushDecisionsOnceBatches(t *testing.T) {
	var ds []Decision
	for i := 0; i < 2500; i++ {
		ds = append(ds, Decision{ID: int64(i), Origin: "crowdsec", Type: "ban", Scope: "Ip", Value: fmt.Sprintf("198.51.%d.%d", i/250, i%250+1), Duration: "1h"})
	}
	p := newPlugin(&fakeSource{ds: ds})
	p.MaxEntities = 5000
	c := &fakeDP{}
	n, err := PushDecisionsOnce(context.Background(), p, c)
	if err != nil || n != 2500 || len(c.batches) != 3 || len(c.batches[0]) != 1000 {
		t.Fatalf("n=%d err=%v batches=%d", n, err, len(c.batches))
	}
	// Nothing active: no call at all.
	empty := &fakeDP{}
	if n, err := PushDecisionsOnce(context.Background(), newPlugin(&fakeSource{}), empty); n != 0 || err != nil || len(empty.batches) != 0 {
		t.Errorf("empty push = %d %v %d", n, err, len(empty.batches))
	}
	bad := &fakeDP{err: fmt.Errorf("down")}
	if _, err := PushDecisionsOnce(context.Background(), p, bad); err == nil {
		t.Error("push error swallowed")
	}
}

func TestPushDecisionsOverHTTPViaSDKClient(t *testing.T) {
	var mu sync.Mutex
	var got struct {
		Decisions []plugin.SecurityDecision `json:"decisions"`
	}
	var auth string
	wl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		auth = r.Header.Get("Authorization")
		if r.URL.Path != "/api/v1/ingest/decisions" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"accepted":%d}`, len(got.Decisions))
	}))
	defer wl.Close()
	client, err := pluginsdk.NewClient(wl.URL, pluginsdk.NewToken("wl_plug_secret"))
	if err != nil {
		t.Fatal(err)
	}
	p := newPlugin(&fakeSource{ds: parse(t, decisionsJSON)})
	n, err := PushDecisionsOnce(context.Background(), p, client)
	mu.Lock()
	defer mu.Unlock()
	if err != nil || n != 4 || len(got.Decisions) != 4 || auth != "Bearer wl_plug_secret" {
		t.Fatalf("n=%d err=%v got=%d auth=%q", n, err, len(got.Decisions), auth)
	}
}

func TestRunDecisionPushStopsOnCancel(t *testing.T) {
	p := newPlugin(&fakeSource{ds: parse(t, decisionsJSON)})
	c := &fakeDP{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		RunDecisionPush(ctx, p, c, time.Hour, slogDiscard())
		close(done)
	}()
	deadline := time.After(5 * time.Second)
	for {
		c.mu.Lock()
		n := len(c.batches)
		c.mu.Unlock()
		if n > 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("no push")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop")
	}
}

// ---- config ----

func TestEnforceConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	base := map[string]string{"CROWDSEC_LAPI_URL": "http://crowdsec.svc:8080", "CROWDSEC_API_KEY": testKey}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	cfg, err := LoadConfig(env(base))
	if err != nil || cfg.EnforceEnabled || cfg.Simulated {
		t.Fatalf("default = %+v, %v", cfg, err)
	}
	if e, err := NewEnforcer(cfg, nil); e != nil || err != nil {
		t.Errorf("disabled enforcer = %v, %v", e, err)
	}
	// Machine credentials are not needed (or read) while disabled.
	if _, err := LoadConfig(env(with("CROWDSEC_MACHINE_LOGIN", "x"))); err != nil {
		t.Errorf("disabled with login: %v", err)
	}
	pwFile := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pwFile, []byte(machinePW+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadConfig(env(with("CROWDSEC_ENFORCE_ENABLED", "true", "CROWDSEC_MACHINE_LOGIN", "m", "CROWDSEC_MACHINE_PASSWORD_FILE", pwFile, "CROWDSEC_SIMULATED", "true")))
	if err != nil || !cfg.EnforceEnabled || !cfg.Simulated || cfg.MachineLogin != "m" || cfg.MachinePassword.Reveal() != machinePW {
		t.Fatalf("enabled = %+v, %v", cfg, err)
	}
	if strings.Contains(fmt.Sprintf("%v %+v", cfg.MachinePassword, cfg), machinePW) {
		t.Error("password printed")
	}
	if e, err := NewEnforcer(cfg, newPlugin(&fakeSource{})); e == nil || err != nil || e.Active == nil {
		t.Errorf("enforcer = %v, %v", e, err)
	}
	cfg, err = LoadConfig(env(with("CROWDSEC_ENFORCE_ENABLED", "1", "CROWDSEC_MACHINE_LOGIN", "m", "CROWDSEC_MACHINE_PASSWORD_ENV", "MPW", "MPW", "envpw")))
	if err != nil || cfg.MachinePassword.Reveal() != "envpw" {
		t.Errorf("env password: %v", err)
	}
	for name, m := range map[string]map[string]string{
		"no login":      with("CROWDSEC_ENFORCE_ENABLED", "true", "CROWDSEC_MACHINE_PASSWORD", "p"),
		"no password":   with("CROWDSEC_ENFORCE_ENABLED", "true", "CROWDSEC_MACHINE_LOGIN", "m"),
		"bad bool":      with("CROWDSEC_ENFORCE_ENABLED", "yes please"),
		"bad simulated": with("CROWDSEC_SIMULATED", "x"),
		"missing file":  with("CROWDSEC_ENFORCE_ENABLED", "true", "CROWDSEC_MACHINE_LOGIN", "m", "CROWDSEC_MACHINE_PASSWORD_FILE", "/nonexistent/pw"),
	} {
		if _, err := LoadConfig(env(m)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCheckTarget(t *testing.T) {
	for _, s := range []string{"203.0.113.9", "198.51.100.0/24", "2001:db8::1", "2001:db8:1::/48"} {
		if err := CheckTarget(s); err != nil {
			t.Errorf("CheckTarget(%q) = %v", s, err)
		}
	}
	for _, s := range []string{"", "x", "10.1.1.1", "100.100.100.100", "100.64.0.0/24", "::1", "::", "ff02::1", "fe80::2",
		"203.0.113.0/16", "2001:db8::/47", "0.0.0.0", "240.0.0.1", "::ffff:192.168.0.1"} {
		if err := CheckTarget(s); err == nil {
			t.Errorf("CheckTarget(%q) accepted", s)
		}
	}
}

func slogDiscard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestEnforcePermanentSendsTenYearDuration(t *testing.T) {
	f := newFakeLAPI()
	e := newEnforcer(t, f)
	r := req("203.0.113.9", plugin.ActionBlock)
	r.TTLSec = 0
	resp, err := e.Enforce(context.Background(), r)
	if err != nil || !resp.Applied || resp.ExpiresAt != nil {
		t.Fatalf("resp = %+v, %v", resp, err)
	}
	d := f.alertBody["decisions"].([]any)[0].(map[string]any)
	if d["duration"] != "87600h" {
		t.Errorf("duration = %v", d["duration"])
	}
	// stop_at is ten years out, so the LAPI keeps the ban until Wayline revokes it.
	start, _ := time.Parse(time.RFC3339, d["start_at"].(string))
	stop, _ := time.Parse(time.RFC3339, d["stop_at"].(string))
	if got := stop.Sub(start); got != PermanentDuration {
		t.Errorf("stop-start = %s", got)
	}
	r.DryRun = true
	if resp, err = e.Enforce(context.Background(), r); err != nil || !resp.DryRun || resp.ExpiresAt != nil {
		t.Fatalf("dry run = %+v, %v", resp, err)
	}
}
