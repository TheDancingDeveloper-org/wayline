package pluginsdk_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

type fakeEnforcer struct {
	statusErr, enforceErr, revokeErr error
	enforced                         []plugin.EnforceRequest
	revoked                          []plugin.RevokeRequest
}

func (f *fakeEnforcer) Status(context.Context) (plugin.EnforcerStatusResponse, error) {
	return plugin.EnforcerStatusResponse{Healthy: true, Scopes: []string{"ip"}, Actions: []string{"block"}, ActiveCount: 2, Version: "1"}, f.statusErr
}

func (f *fakeEnforcer) Enforce(_ context.Context, r plugin.EnforceRequest) (plugin.EnforceResponse, error) {
	f.enforced = append(f.enforced, r)
	return plugin.EnforceResponse{Applied: !r.DryRun, DryRun: r.DryRun, ExternalID: "ext-1"}, f.enforceErr
}

func (f *fakeEnforcer) Revoke(_ context.Context, r plugin.RevokeRequest) (plugin.RevokeResponse, error) {
	f.revoked = append(f.revoked, r)
	return plugin.RevokeResponse{Revoked: true}, f.revokeErr
}

const enfToken = "enforcer-SECRET-token"

func serve(t *testing.T, f *fakeEnforcer) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(&pluginsdk.EnforcerHandler{Enforcer: f, Token: pluginsdk.NewToken(enfToken)})
	t.Cleanup(srv.Close)
	return srv
}

func call(t *testing.T, srv *httptest.Server, method, path, token, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp.StatusCode, sb.String()
}

const goodEnforce = `{"decision_id":"dec_1","target":"203.0.113.9","scope":"ip","action":"block","ttl_sec":600,"reason":"scan"}`

func TestEnforcerHandlerAuth(t *testing.T) {
	f := &fakeEnforcer{}
	srv := serve(t, f)
	for _, tok := range []string{"", "wrong", enfToken + "x"} {
		if code, _ := call(t, srv, "GET", "/status", tok, ""); code != http.StatusUnauthorized {
			t.Errorf("token %q: status %d", tok, code)
		}
	}
	if code, _ := call(t, srv, "POST", "/enforce", "", goodEnforce); code != http.StatusUnauthorized || len(f.enforced) != 0 {
		t.Fatalf("unauthenticated enforce reached the enforcer: %d", code)
	}
	if code, _ := call(t, srv, "GET", "/status", enfToken, ""); code != http.StatusOK {
		t.Fatalf("authenticated status %d", code)
	}
	// An unset token fails closed.
	open := httptest.NewServer(&pluginsdk.EnforcerHandler{Enforcer: f})
	defer open.Close()
	if code, _ := call(t, open, "GET", "/status", "", ""); code != http.StatusUnauthorized {
		t.Fatalf("unset token served: %d", code)
	}
}

func TestEnforcerHandlerRoutes(t *testing.T) {
	f := &fakeEnforcer{}
	srv := serve(t, f)
	code, body := call(t, srv, "GET", "/status", enfToken, "")
	var st plugin.EnforcerStatusResponse
	if code != 200 || json.Unmarshal([]byte(body), &st) != nil || !st.Healthy || st.ActiveCount != 2 {
		t.Fatalf("status = %d %s", code, body)
	}
	code, body = call(t, srv, "POST", "/enforce", enfToken, goodEnforce)
	var er plugin.EnforceResponse
	if code != 200 || json.Unmarshal([]byte(body), &er) != nil || !er.Applied || er.ExternalID != "ext-1" {
		t.Fatalf("enforce = %d %s", code, body)
	}
	if len(f.enforced) != 1 || f.enforced[0].Target != "203.0.113.9" {
		t.Fatalf("enforced = %+v", f.enforced)
	}
	code, body = call(t, srv, "POST", "/revoke", enfToken, `{"decision_id":"dec_1","target":"203.0.113.9","external_id":"ext-1"}`)
	var rr plugin.RevokeResponse
	if code != 200 || json.Unmarshal([]byte(body), &rr) != nil || !rr.Revoked || len(f.revoked) != 1 {
		t.Fatalf("revoke = %d %s", code, body)
	}
	if code, _ := call(t, srv, "GET", "/nope", enfToken, ""); code != 404 {
		t.Fatalf("unknown path %d", code)
	}
}

func TestEnforcerHandlerMethodChecks(t *testing.T) {
	srv := serve(t, &fakeEnforcer{})
	for _, c := range []struct{ method, path string }{{"POST", "/status"}, {"GET", "/enforce"}, {"PUT", "/enforce"}, {"GET", "/revoke"}, {"DELETE", "/revoke"}} {
		if code, _ := call(t, srv, c.method, c.path, enfToken, "{}"); code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: %d", c.method, c.path, code)
		}
	}
}

func TestEnforcerHandlerStrictBodies(t *testing.T) {
	f := &fakeEnforcer{}
	srv := serve(t, f)
	bad := map[string]string{
		"unknown field":   `{"decision_id":"d","target":"203.0.113.9","scope":"ip","action":"block","ttl_sec":60,"extra":1}`,
		"not json":        `nope`,
		"trailing":        goodEnforce + `{}`,
		"empty":           ``,
		"no decision":     `{"target":"203.0.113.9","scope":"ip","action":"block","ttl_sec":60}`,
		"bad target":      `{"decision_id":"d","target":"not-an-ip","scope":"ip","action":"block","ttl_sec":60}`,
		"scope mismatch":  `{"decision_id":"d","target":"203.0.113.0/24","scope":"ip","action":"block","ttl_sec":60}`,
		"non canonical":   `{"decision_id":"d","target":"203.0.113.9/32","scope":"ip","action":"block","ttl_sec":60}`,
		"bad action":      `{"decision_id":"d","target":"203.0.113.9","scope":"ip","action":"watch","ttl_sec":60}`,
		"negative ttl":    `{"decision_id":"d","target":"203.0.113.9","scope":"ip","action":"block","ttl_sec":-1}`,
		"huge ttl":        `{"decision_id":"d","target":"203.0.113.9","scope":"ip","action":"block","ttl_sec":99999999}`,
		"long reason":     `{"decision_id":"d","target":"203.0.113.9","scope":"ip","action":"block","ttl_sec":60,"reason":"` + strings.Repeat("x", 2000) + `"}`,
		"wrong type":      `{"decision_id":5,"target":"203.0.113.9","scope":"ip","action":"block","ttl_sec":60}`,
		"revoke-shaped":   `{"decision_id":"d","target":"203.0.113.9"}`,
		"huge body":       `{"decision_id":"` + strings.Repeat("a", 70<<10) + `"}`,
		"non-object json": `[1,2]`,
	}
	for name, body := range bad {
		code, _ := call(t, srv, "POST", "/enforce", enfToken, body)
		want := http.StatusBadRequest
		if name == "huge body" {
			want = http.StatusRequestEntityTooLarge
		}
		if code != want {
			t.Errorf("%s: status %d, want %d", name, code, want)
		}
	}
	if len(f.enforced) != 0 {
		t.Fatalf("invalid requests reached the enforcer: %+v", f.enforced)
	}
	if code, _ := call(t, srv, "POST", "/revoke", enfToken, `{"decision_id":"d","target":"x"}`); code != 400 {
		t.Errorf("bad revoke target: %d", code)
	}
	if code, _ := call(t, srv, "POST", "/revoke", enfToken, `{"decision_id":"d","target":"203.0.113.9","bogus":1}`); code != 400 {
		t.Errorf("unknown revoke field: %d", code)
	}
}

func TestEnforcerHandlerErrorsAreGeneric(t *testing.T) {
	f := &fakeEnforcer{statusErr: errors.New("secret backend detail"), enforceErr: errors.New("secret backend detail"), revokeErr: errors.New("secret backend detail")}
	srv := serve(t, f)
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/status", ""}, {"POST", "/enforce", goodEnforce},
		{"POST", "/revoke", `{"decision_id":"d","target":"203.0.113.9"}`},
	} {
		code, body := call(t, srv, c.method, c.path, enfToken, c.body)
		if code != 500 || strings.Contains(body, "secret backend") {
			t.Errorf("%s: %d %s", c.path, code, body)
		}
	}
}

func TestClientPushDecisions(t *testing.T) {
	var got struct {
		Decisions []plugin.SecurityDecision `json:"decisions"`
	}
	var auth, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, path = r.Header.Get("Authorization"), r.Method+" "+r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"accepted":%d}`, len(got.Decisions))
	}))
	defer srv.Close()
	c, err := pluginsdk.NewClient(srv.URL, pluginsdk.NewToken("wl_plug_abc"))
	if err != nil {
		t.Fatal(err)
	}
	n, err := c.PushDecisions(context.Background(), []plugin.SecurityDecision{{Target: "203.0.113.9", Scope: "ip", Action: "block", ExpiresAt: time.Now().Add(time.Hour)}})
	if err != nil || n != 1 {
		t.Fatalf("push = %d, %v", n, err)
	}
	if path != "POST /api/v1/ingest/decisions" || auth != "Bearer wl_plug_abc" || got.Decisions[0].Target != "203.0.113.9" {
		t.Fatalf("request: %s %s %+v", path, auth, got)
	}
}

func TestClientPushDecisionsErrorHidesToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprint(w, `{"error":"bad decision"}`)
	}))
	defer srv.Close()
	c, _ := pluginsdk.NewClient(srv.URL, pluginsdk.NewToken("wl_plug_SECRETVALUE"))
	_, err := c.PushDecisions(context.Background(), nil)
	var ae *pluginsdk.APIError
	if !errors.As(err, &ae) || ae.Status != 400 || strings.Contains(err.Error(), "SECRETVALUE") {
		t.Fatalf("err = %v", err)
	}
}

func TestClientPushRules(t *testing.T) {
	var got struct {
		Rules []plugin.ExternalSecurityRule `json:"rules"`
	}
	var auth, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, path = r.Header.Get("Authorization"), r.Method+" "+r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = fmt.Fprintf(w, `{"accepted":%d}`, len(got.Rules))
	}))
	defer srv.Close()
	c, err := pluginsdk.NewClient(srv.URL, pluginsdk.NewToken("wl_plug_abc"))
	if err != nil {
		t.Fatal(err)
	}
	n, err := c.PushRules(context.Background(), []plugin.ExternalSecurityRule{{ID: "a", Collection: "c", Enabled: true}})
	if err != nil || n != 1 {
		t.Fatalf("push = %d, %v", n, err)
	}
	if path != "POST /api/v1/plugins/rules" || auth != "Bearer wl_plug_abc" || got.Rules[0].Collection != "c" {
		t.Fatalf("request: %s %s %+v", path, auth, got)
	}
}

func TestClientPushIncidentsSplitsBatches(t *testing.T) {
	var sizes []int
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		if r.Method+" "+r.URL.Path != "POST /api/v1/ingest/incidents" {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		var b struct {
			Incidents []plugin.SecurityIncident `json:"incidents"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		sizes = append(sizes, len(b.Incidents))
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"accepted":%d,"created":0}`, len(b.Incidents))
	}))
	defer srv.Close()
	c, _ := pluginsdk.NewClient(srv.URL, pluginsdk.NewToken("wl_plug_abc"))
	n, err := c.PushIncidents(context.Background(), make([]plugin.SecurityIncident, 1100))
	if err != nil || n != 1100 || len(sizes) != 3 || sizes[0] != 500 || sizes[2] != 100 || auth != "Bearer wl_plug_abc" {
		t.Fatalf("push = %d, %v, sizes %v", n, err, sizes)
	}
}

func TestClientListFlowsAndEntities(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.RequestURI())
		if r.Header.Get("Authorization") != "Bearer wl_plug_abc" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/flows":
			_, _ = fmt.Fprint(w, `{"flows":[{"time":"2026-03-10T11:00:00Z","observer":"o","src_ip":"10.0.0.1","dst_ip":"169.254.169.254","dst_port":80,"protocol":"tcp"}]}`)
		case "/api/v1/entities":
			_, _ = fmt.Fprint(w, `{"entities":[{"id":"e1","kind":"pod","name":"p"}],"edges":[],"bindings":[{"entity_id":"e1","ip":"10.0.0.1"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c, _ := pluginsdk.NewClient(srv.URL, pluginsdk.NewToken("wl_plug_abc"))
	fs, err := c.ListFlows(context.Background(), "5m", 100)
	if err != nil || len(fs) != 1 || fs[0].DstPort != 80 {
		t.Fatalf("flows = %+v, %v", fs, err)
	}
	es, bs, err := c.ListEntities(context.Background())
	if err != nil || len(es) != 1 || es[0].Kind != "pod" || len(bs) != 1 || bs[0].IP != "10.0.0.1" {
		t.Fatalf("entities = %+v %+v, %v", es, bs, err)
	}
	if paths[0] != "GET /api/v1/flows?limit=100&since=5m" || paths[1] != "GET /api/v1/entities" {
		t.Fatalf("paths = %v", paths)
	}
	bad, _ := pluginsdk.NewClient(srv.URL, pluginsdk.NewToken("wl_plug_other"))
	var apiErr *pluginsdk.APIError
	if _, err := bad.ListFlows(context.Background(), "", 0); !errors.As(err, &apiErr) || apiErr.Status != 401 {
		t.Fatalf("err = %v", err)
	}
}

func TestClientListHTTPEvents(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.Method + " " + r.URL.RequestURI()
		if r.Header.Get("Authorization") != "Bearer wl_plug_abc" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprint(w, `{"events":[{"time":"2026-03-10T11:00:00Z","observer":"edge","host":"example.test","method":"GET","path":"/a?b=1","status":404,"client_ip":"198.51.100.9"}]}`)
	}))
	defer srv.Close()
	c, _ := pluginsdk.NewClient(srv.URL, pluginsdk.NewToken("wl_plug_abc"))
	es, err := c.ListHTTPEvents(context.Background(), "5m", 50)
	if err != nil || len(es) != 1 || es[0].Status != 404 || es[0].ClientIP != "198.51.100.9" {
		t.Fatalf("events = %+v, %v", es, err)
	}
	if path != "GET /api/v1/http?limit=50&since=5m" {
		t.Fatalf("path = %q", path)
	}
	bad, _ := pluginsdk.NewClient(srv.URL, pluginsdk.NewToken("wl_plug_other"))
	var apiErr *pluginsdk.APIError
	if _, err := bad.ListHTTPEvents(context.Background(), "", 0); !errors.As(err, &apiErr) || apiErr.Status != 401 {
		t.Fatalf("err = %v", err)
	}
}
