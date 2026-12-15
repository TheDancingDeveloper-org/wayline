package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const testKey = "bouncer-secret-key-123"

const decisionsJSON = `[
 {"id":1,"origin":"CAPI","type":"ban","scope":"Ip","value":"203.0.113.9","duration":"100h","scenario":"crowdsecurity/ssh-bf","simulated":false},
 {"id":2,"origin":"crowdsec","type":"ban","scope":"Ip","value":"203.0.113.9","duration":"4h","scenario":"crowdsecurity/http-probing","simulated":false},
 {"id":3,"origin":"cscli","type":"captcha","scope":"Ip","value":"2001:db8::5","duration":"1h","scenario":"manual","simulated":false},
 {"id":4,"origin":"lists","type":"ban","scope":"Range","value":"198.51.100.0/24","duration":"10h","scenario":"firehol/botscout","simulated":false},
 {"id":5,"origin":"crowdsec","type":"ban","scope":"Range","value":"198.51.100.128/25","duration":"2h","scenario":"crowdsecurity/http-crawl","simulated":true},
 {"id":6,"origin":"crowdsec","type":"ban","scope":"Country","value":"XX","duration":"1h","scenario":"geo"}
]`

type fakeSource struct {
	mu  sync.Mutex
	ds  []Decision
	err error
	n   int
}

func (f *fakeSource) Decisions(context.Context) ([]Decision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	if f.err != nil {
		return nil, f.err
	}
	return f.ds, nil
}

func parse(t *testing.T, s string) []Decision {
	t.Helper()
	var ds []Decision
	if err := json.Unmarshal([]byte(s), &ds); err != nil {
		t.Fatal(err)
	}
	return ds
}

func newPlugin(src Source) *Plugin {
	return &Plugin{Source: src, TTL: time.Minute, IncludeSimulate: true, MaxEntities: 500,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func lapi(t *testing.T, body string, status int) (*httptest.Server, *atomic.Value) {
	t.Helper()
	var gotKey atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/decisions" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		gotKey.Store(r.Header.Get("X-Api-Key"))
		if r.Header.Get("X-Api-Key") != testKey {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &gotKey
}

func TestLAPISendsKeyAndParses(t *testing.T) {
	srv, key := lapi(t, decisionsJSON, 200)
	c := &LAPIClient{BaseURL: srv.URL + "/", Key: pluginsdk.NewToken(testKey)}
	ds, err := c.Decisions(context.Background())
	if err != nil || len(ds) != 6 {
		t.Fatalf("ds=%d err=%v", len(ds), err)
	}
	if key.Load() != testKey {
		t.Fatalf("X-Api-Key = %v", key.Load())
	}
}

func TestLAPINullMeansNoDecisions(t *testing.T) {
	srv, _ := lapi(t, "null", 200)
	c := &LAPIClient{BaseURL: srv.URL, Key: pluginsdk.NewToken(testKey)}
	ds, err := c.Decisions(context.Background())
	if err != nil || len(ds) != 0 {
		t.Fatalf("ds=%v err=%v", ds, err)
	}
	p := newPlugin(c)
	topo, err := p.Sync(context.Background())
	if err != nil || len(topo.Entities) != 0 {
		t.Fatalf("topo=%+v err=%v", topo, err)
	}
	out, err := p.Enrich(context.Background(), []plugin.Entity{{ID: "ip:203.0.113.9"}})
	if err != nil || len(out) != 0 {
		t.Fatalf("out=%v err=%v", out, err)
	}
}

func TestLAPIErrorsNeverLeakKey(t *testing.T) {
	// Wrong key -> 403.
	srv, _ := lapi(t, "[]", 200)
	c := &LAPIClient{BaseURL: srv.URL, Key: pluginsdk.NewToken("wrong-" + testKey)}
	_, err := c.Decisions(context.Background())
	if err == nil || strings.Contains(err.Error(), testKey) || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v", err)
	}
	// Transport failure and bad JSON.
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	_, err = (&LAPIClient{BaseURL: url, Key: pluginsdk.NewToken(testKey)}).Decisions(context.Background())
	if err == nil || strings.Contains(err.Error(), testKey) || strings.Contains(err.Error(), url) {
		t.Fatalf("transport err = %v", err)
	}
	bad, _ := lapi(t, "{not json", 200)
	_, err = (&LAPIClient{BaseURL: bad.URL, Key: pluginsdk.NewToken(testKey)}).Decisions(context.Background())
	if err == nil || strings.Contains(err.Error(), testKey) {
		t.Fatalf("json err = %v", err)
	}
	tok := pluginsdk.NewToken(testKey)
	if s := fmt.Sprintf("%v %s %+v", tok, tok, tok); strings.Contains(s, testKey) {
		t.Fatalf("token printed: %s", s)
	}
}

func TestLAPIDoesNotFollowRedirects(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store(true)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer srv.Close()
	hc, err := NewHTTPClient("", false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = (&LAPIClient{BaseURL: srv.URL, Key: pluginsdk.NewToken(testKey), HTTP: hc}).Decisions(context.Background())
	if err == nil || leaked.Load() {
		t.Fatalf("err=%v leaked=%v", err, leaked.Load())
	}
}

func enrichOne(t *testing.T, p *Plugin, en plugin.Entity) map[string]string {
	t.Helper()
	out, err := p.Enrich(context.Background(), []plugin.Entity{en})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		return nil
	}
	if out[0].EntityID != en.ID {
		t.Fatalf("entity id = %s", out[0].EntityID)
	}
	return out[0].Annotations
}

func TestEnrichExactCIDRAndPrecedence(t *testing.T) {
	p := newPlugin(&fakeSource{ds: parse(t, decisionsJSON)})
	// Local beats CAPI for the same IP.
	a := enrichOne(t, p, plugin.Entity{ID: "ip:203.0.113.9"})
	if a["crowdsec_origin"] != "crowdsec" || a["crowdsec_status"] != "ban" ||
		a["crowdsec_scenario"] != "crowdsecurity/http-probing" || a["crowdsec_scope"] != "Ip" ||
		a["crowdsec_duration"] != "4h" || a["crowdsec_simulated"] != "false" {
		t.Fatalf("annotations = %v", a)
	}
	// IPv6 exact, via label.
	a = enrichOne(t, p, plugin.Entity{ID: "host:v6", Labels: map[string]string{"ipv6": "2001:DB8:0::5"}})
	if a["crowdsec_status"] != "captcha" || a["crowdsec_origin"] != "cscli" {
		t.Fatalf("v6 = %v", a)
	}
	// Most-specific prefix wins (/25 simulated over /24).
	a = enrichOne(t, p, plugin.Entity{ID: "x", Name: "198.51.100.200"})
	if a["crowdsec_scope"] != "Range" || a["crowdsec_origin"] != "crowdsec" || a["crowdsec_simulated"] != "true" {
		t.Fatalf("/25 = %v", a)
	}
	a = enrichOne(t, p, plugin.Entity{ID: "x", Labels: map[string]string{"address": "198.51.100.10"}})
	if a["crowdsec_origin"] != "lists" {
		t.Fatalf("/24 = %v", a)
	}
	// IPv4-mapped IPv6 form matches too; non-matches and non-IPs do not.
	if a = enrichOne(t, p, plugin.Entity{ID: "ip:::ffff:203.0.113.9"}); a == nil {
		t.Fatal("mapped address not matched")
	}
	for _, en := range []plugin.Entity{
		{ID: "ip:192.0.2.1"}, {ID: "host:web", Name: "web"}, {ID: "ip:not-an-ip"},
		{ID: "c", Labels: map[string]string{"ip": "198.51.101.1"}},
	} {
		if a = enrichOne(t, p, en); a != nil {
			t.Errorf("%+v matched: %v", en, a)
		}
	}
	// Country-scoped decisions are ignored.
	if s := p.current(context.Background()); s.nAddr != 2 || s.nPrefix != 2 {
		t.Fatalf("index = %d ips, %d prefixes", s.nAddr, s.nPrefix)
	}
}

func TestSyncCapPrioritizesLocalButEnrichSeesAll(t *testing.T) {
	var ds []Decision
	for i := 1; i <= 30; i++ {
		ds = append(ds, Decision{Origin: "CAPI", Type: "ban", Scope: "Ip", Value: fmt.Sprintf("10.0.0.%d", i), Scenario: "capi"})
	}
	ds = append(ds,
		Decision{Origin: "crowdsec", Type: "ban", Scope: "Ip", Value: "192.0.2.77", Scenario: "local-a"},
		Decision{Origin: "cscli", Type: "ban", Scope: "Range", Value: "192.0.2.0/28", Scenario: "local-b"})
	p := newPlugin(&fakeSource{ds: ds})
	p.MaxEntities = 5
	topo, err := p.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(topo.Entities) != 5 {
		t.Fatalf("entities = %d", len(topo.Entities))
	}
	ids := map[string]bool{}
	for _, e := range topo.Entities {
		ids[e.ID] = true
	}
	if !ids["crowdsec:ip:192.0.2.77"] || !ids["crowdsec:range:192.0.2.0/28"] {
		t.Fatalf("local decisions not prioritised: %v", ids)
	}
	// Deterministic.
	again, _ := p.Sync(context.Background())
	for i := range topo.Entities {
		if topo.Entities[i].ID != again.Entities[i].ID {
			t.Fatal("sync order not deterministic")
		}
	}
	// Enrich is not capped.
	if a := enrichOne(t, p, plugin.Entity{ID: "ip:10.0.0.30"}); a["crowdsec_origin"] != "CAPI" {
		t.Fatalf("beyond cap not enriched: %v", a)
	}
	p.MaxEntities = 0
	if topo, _ = p.Sync(context.Background()); len(topo.Entities) != 0 {
		t.Fatal("MaxEntities=0 should emit none")
	}
}

func TestSyncShape(t *testing.T) {
	p := newPlugin(&fakeSource{ds: parse(t, decisionsJSON)})
	p.PublicURL = "https://app.crowdsec.example/"
	topo, err := p.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// 2 IPs + 2 ranges.
	if len(topo.Entities) != 4 || len(topo.Bindings) != 2 {
		t.Fatalf("entities=%d bindings=%d", len(topo.Entities), len(topo.Bindings))
	}
	byID := map[string]plugin.Entity{}
	for _, e := range topo.Entities {
		byID[e.ID] = e
		if e.Kind != "address" || e.Source != "crowdsec" || e.Name == "" {
			t.Errorf("entity = %+v", e)
		}
		for k := range e.Labels {
			if strings.HasPrefix(k, "annotation.") || strings.HasPrefix(k, "link.") {
				t.Errorf("sync must not set %s", k)
			}
		}
	}
	e := byID["crowdsec:ip:203.0.113.9"]
	if e.Labels["ip"] != "203.0.113.9" || e.Labels["crowdsec_decision"] != "ban" || e.Labels["crowdsec_origin"] != "crowdsec" ||
		e.Labels["crowdsec_scenario"] != "crowdsecurity/http-probing" || e.Labels["crowdsec_scope"] != "Ip" ||
		e.Labels["crowdsec_duration"] != "4h" || e.Labels["crowdsec_simulated"] != "false" {
		t.Fatalf("labels = %v", e.Labels)
	}
	r := byID["crowdsec:range:198.51.100.0/24"]
	if _, has := r.Labels["ip"]; has || r.Labels["crowdsec_scope"] != "Range" {
		t.Fatalf("range labels = %v", r.Labels)
	}
	for _, b := range topo.Bindings {
		if b.Priority != 30 || b.Source != "crowdsec" || b.EntityID != "crowdsec:ip:"+b.IP {
			t.Errorf("binding = %+v", b)
		}
	}
}

func TestFilters(t *testing.T) {
	ds := parse(t, decisionsJSON)
	// Origins only restrict /sync, not /enrich.
	p := newPlugin(&fakeSource{ds: ds})
	p.Origins = []string{"crowdsec", "cscli"}
	topo, _ := p.Sync(context.Background())
	for _, e := range topo.Entities {
		if o := e.Labels["crowdsec_origin"]; o != "crowdsec" && o != "cscli" {
			t.Errorf("origin %s leaked into sync", o)
		}
	}
	if len(topo.Entities) != 3 {
		t.Fatalf("entities = %d", len(topo.Entities))
	}
	if a := enrichOne(t, p, plugin.Entity{ID: "ip:198.51.100.10"}); a["crowdsec_origin"] != "lists" {
		t.Fatalf("origins must not limit enrich: %v", a)
	}
	// Scenario substring filter, case-insensitive.
	p = newPlugin(&fakeSource{ds: ds})
	p.Scenarios = []string{"HTTP-"}
	topo, _ = p.Sync(context.Background())
	if len(topo.Entities) != 2 {
		t.Fatalf("scenario-filtered entities = %d", len(topo.Entities))
	}
	if a := enrichOne(t, p, plugin.Entity{ID: "ip:2001:db8::5"}); a != nil {
		t.Fatalf("filtered-out scenario enriched: %v", a)
	}
	// Simulated excluded.
	p = newPlugin(&fakeSource{ds: ds})
	p.IncludeSimulate = false
	if a := enrichOne(t, p, plugin.Entity{ID: "ip:198.51.100.200"}); a["crowdsec_origin"] != "lists" || a["crowdsec_simulated"] != "false" {
		t.Fatalf("simulated not excluded: %v", a)
	}
	topo, _ = p.Sync(context.Background())
	if len(topo.Entities) != 3 {
		t.Fatalf("entities without simulated = %d", len(topo.Entities))
	}
}

func TestPublicURLLinkValidation(t *testing.T) {
	for raw, want := range map[string]string{
		"https://app.crowdsec.net/":      "https://app.crowdsec.net/",
		"javascript:alert(1)":            "",
		"https://user:pw@evil.example/":  "",
		"ftp://x.example":                "",
		"":                               "",
		"//no-scheme.example":            "",
		"http://crowdsec.int.example/ui": "http://crowdsec.int.example/ui",
	} {
		if got := safePublicURL(raw); got != want {
			t.Errorf("safePublicURL(%q) = %q, want %q", raw, got, want)
		}
		p := newPlugin(&fakeSource{ds: parse(t, decisionsJSON)})
		p.PublicURL = raw
		out, _ := p.Enrich(context.Background(), []plugin.Entity{{ID: "ip:203.0.113.9"}})
		if want == "" && len(out[0].Links) != 0 {
			t.Errorf("link emitted for %q", raw)
		}
		if want != "" && (len(out[0].Links) != 1 || out[0].Links[0] != (pluginsdk.Link{Label: "crowdsec", URL: want})) {
			t.Errorf("links for %q = %+v", raw, out[0].Links)
		}
	}
}

func TestResilienceStaleAndCold(t *testing.T) {
	src := &fakeSource{err: errors.New("lapi down")}
	now := time.Unix(1000, 0)
	p := newPlugin(src)
	p.Now = func() time.Time { return now }
	// Cold failure: empty, no error.
	topo, err := p.Sync(context.Background())
	if err != nil || len(topo.Entities) != 0 {
		t.Fatalf("cold: %+v %v", topo, err)
	}
	if out, err := p.Enrich(context.Background(), []plugin.Entity{{ID: "ip:203.0.113.9"}}); err != nil || len(out) != 0 {
		t.Fatalf("cold enrich: %v %v", out, err)
	}
	// Failed fetches are retried only after the TTL.
	if src.n != 1 {
		t.Fatalf("fetches = %d, want 1", src.n)
	}
	// Recovery.
	src.err, src.ds = nil, parse(t, decisionsJSON)
	now = now.Add(2 * time.Minute)
	if a := enrichOne(t, p, plugin.Entity{ID: "ip:203.0.113.9"}); a == nil {
		t.Fatal("no recovery")
	}
	// Cached within TTL.
	n := src.n
	enrichOne(t, p, plugin.Entity{ID: "ip:203.0.113.9"})
	if src.n != n {
		t.Fatal("cache not used")
	}
	// Stale kept when a refresh fails.
	src.err = errors.New("lapi down")
	now = now.Add(2 * time.Minute)
	if a := enrichOne(t, p, plugin.Entity{ID: "ip:203.0.113.9"}); a == nil {
		t.Fatal("stale snapshot dropped")
	}
	if topo, _ = p.Sync(context.Background()); len(topo.Entities) != 4 {
		t.Fatalf("stale sync entities = %d", len(topo.Entities))
	}
}

func serve(t *testing.T, p *Plugin, token string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(&pluginsdk.EnricherHandler{Token: pluginsdk.NewToken(token), Syncer: p, Enricher: p})
	t.Cleanup(srv.Close)
	return srv
}

func TestWebhookRequiresBearerAndServesBoth(t *testing.T) {
	lapiSrv, _ := lapi(t, decisionsJSON, 200)
	p := newPlugin(&LAPIClient{BaseURL: lapiSrv.URL, Key: pluginsdk.NewToken(testKey)})
	srv := serve(t, p, "wl-bearer")
	do := func(method, path, auth string, body []byte) (*http.Response, []byte) {
		req, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	if r, _ := do("GET", "/sync", "", nil); r.StatusCode != 401 {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	if r, _ := do("POST", "/enrich", "Bearer nope", []byte(`{}`)); r.StatusCode != 401 {
		t.Fatalf("wrong token: %d", r.StatusCode)
	}
	r, b := do("GET", "/sync", "Bearer wl-bearer", nil)
	var topo plugin.Topology
	if r.StatusCode != 200 || json.Unmarshal(b, &topo) != nil || len(topo.Entities) != 4 {
		t.Fatalf("sync: %d %s", r.StatusCode, b)
	}
	body, _ := json.Marshal(pluginsdk.EnrichRequest{Entities: []plugin.Entity{{ID: "ip:203.0.113.9"}, {ID: "ip:192.0.2.1"}}})
	r, b = do("POST", "/enrich", "Bearer wl-bearer", body)
	var resp pluginsdk.EnrichResponse
	if r.StatusCode != 200 || json.Unmarshal(b, &resp) != nil || len(resp.Enrichments) != 1 ||
		resp.Enrichments[0].Annotations["crowdsec_status"] != "ban" {
		t.Fatalf("enrich: %d %s", r.StatusCode, b)
	}
	if strings.Contains(string(b), testKey) {
		t.Fatal("LAPI key in response")
	}
}

func TestPushModeRegistersAndPushesTopology(t *testing.T) {
	var mu sync.Mutex
	var manifest pluginsdk.Manifest
	var pushed plugin.Topology
	var auths []string
	wl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		auths = append(auths, r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/api/v1/plugins/register":
			_ = json.NewDecoder(r.Body).Decode(&manifest)
			_, _ = w.Write([]byte(`{"plugin":{},"manifest":{}}`))
		case "/api/v1/ingest/entities":
			_ = json.NewDecoder(r.Body).Decode(&pushed)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(fmt.Sprintf(`{"accepted":%d}`, len(pushed.Entities))))
		default:
			http.NotFound(w, r)
		}
	}))
	defer wl.Close()
	client, err := pluginsdk.NewClient(wl.URL, pluginsdk.NewToken("wl_plug_abc"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Register(context.Background(), pluginsdk.Manifest{
		Name: "crowdsec", Kind: "enricher", Version: "1.0.0", Capabilities: []string{"entities"},
	}); err != nil {
		t.Fatal(err)
	}
	p := newPlugin(&fakeSource{ds: parse(t, decisionsJSON)})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		RunPush(ctx, p, client, time.Hour, slog.New(slog.NewTextHandler(io.Discard, nil)))
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(pushed.Entities)
		mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if manifest.Name != "crowdsec" || manifest.Kind != "enricher" || len(manifest.Capabilities) != 1 || manifest.Capabilities[0] != "entities" {
		t.Fatalf("manifest = %+v", manifest)
	}
	if len(pushed.Entities) != 4 || len(pushed.Bindings) != 2 {
		t.Fatalf("pushed = %d entities, %d bindings", len(pushed.Entities), len(pushed.Bindings))
	}
	for _, a := range auths {
		if a != "Bearer wl_plug_abc" {
			t.Errorf("auth = %q", a)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	base := map[string]string{"CROWDSEC_LAPI_URL": "http://crowdsec.svc:8080", "CROWDSEC_API_KEY": testKey}
	cfg, err := LoadConfig(env(base))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TTL != 30*time.Second || cfg.Interval != time.Minute || cfg.MaxEntities != 500 ||
		!cfg.IncludeSimulate || cfg.Insecure || cfg.Key.Reveal() != testKey {
		t.Fatalf("defaults = %+v", cfg)
	}
	if strings.Contains(fmt.Sprintf("%+v", cfg), testKey) {
		t.Fatal("config prints key")
	}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}
	cfg, err = LoadConfig(env(with("CROWDSEC_ORIGINS", " crowdsec, cscli ,")))
	if err != nil || len(cfg.Origins) != 2 || cfg.Origins[1] != "cscli" {
		t.Fatalf("origins = %v %v", cfg.Origins, err)
	}
	for k, v := range map[string]string{
		"CROWDSEC_LAPI_URL":             "http://u:p@host",
		"CROWDSEC_INSECURE_SKIP_VERIFY": "maybe",
		"CROWDSEC_TTL":                  "-1s",
		"CROWDSEC_MAX_ENTITIES":         "lots",
		"CROWDSEC_PUBLIC_URL":           "javascript:alert(1)",
	} {
		if _, err := LoadConfig(env(with(k, v))); err == nil {
			t.Errorf("%s=%q accepted", k, v)
		}
	}
	if _, err := LoadConfig(env(map[string]string{"CROWDSEC_LAPI_URL": "http://h"})); err == nil {
		t.Error("missing key accepted")
	}
	// A key error never carries the key file path content.
	_, err = LoadConfig(env(map[string]string{"CROWDSEC_LAPI_URL": "http://h", "CROWDSEC_API_KEY_FILE": "/nonexistent/key"}))
	if err == nil || strings.Contains(err.Error(), testKey) {
		t.Fatalf("err = %v", err)
	}
}
