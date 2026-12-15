package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const (
	acct    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	zone    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	listID  = "cccccccccccccccccccccccccccccccc"
	secret  = "cf-secret-token-value"
	itemOne = "dddddddddddddddddddddddddddddddd"
)

type call struct {
	Method, Path, Query, Body, Auth string
}

// fakeCF is a minimal Cloudflare API v4 fake.
type fakeCF struct {
	mu    sync.Mutex
	calls []call
	items map[string]string // list item id -> ip
	rules map[string]accessRule
	mode  map[string]string // rule id -> cf mode
	seq   int
	// behaviours
	asyncItems bool // POST items does not list the item immediately
	fail       int  // when non-zero, respond with this status
	listKind   string
}

func newFake() *fakeCF {
	return &fakeCF{items: map[string]string{}, rules: map[string]accessRule{}, mode: map[string]string{}, listKind: "ip"}
}

func (f *fakeCF) writes() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var w []call
	for _, c := range f.calls {
		if c.Method != http.MethodGet {
			w = append(w, c)
		}
	}
	return w
}

func reply(w http.ResponseWriter, status int, result any, total int, errs ...string) {
	env := map[string]any{"success": len(errs) == 0, "errors": []map[string]any{}, "result": result,
		"result_info": map[string]any{"total_count": total}}
	if len(errs) > 0 {
		env["errors"] = []map[string]any{{"code": 10009, "message": errs[0]}}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(env)
}

func (f *fakeCF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _ := io.ReadAll(r.Body)
	f.calls = append(f.calls, call{r.Method, r.URL.Path, r.URL.RawQuery, string(b), r.Header.Get("Authorization")})
	if f.fail != 0 {
		reply(w, f.fail, nil, 0, "boom")
		return
	}
	p := r.URL.Path
	switch {
	case p == "/accounts/"+acct+"/rules/lists":
		reply(w, 200, []map[string]any{
			{"id": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "name": "other", "kind": "ip"},
			{"id": listID, "name": "wayline", "kind": "ip"}}, 2)
	case p == "/accounts/"+acct+"/rules/lists/"+listID:
		reply(w, 200, map[string]any{"id": listID, "kind": f.listKind, "num_items": len(f.items)}, 0)
	case p == "/accounts/"+acct+"/rules/lists/"+listID+"/items":
		f.listItems(w, r, b)
	case strings.HasSuffix(p, "/firewall/access_rules/rules") || strings.Contains(p, "/firewall/access_rules/rules/"):
		f.accessRules(w, r, b)
	default:
		reply(w, 404, nil, 0, "no route")
	}
}

func (f *fakeCF) listItems(w http.ResponseWriter, r *http.Request, b []byte) {
	switch r.Method {
	case http.MethodGet:
		search := r.URL.Query().Get("search")
		out := []map[string]any{}
		for id, ip := range f.items {
			if strings.HasPrefix(ip, search) {
				out = append(out, map[string]any{"id": id, "ip": ip})
			}
		}
		reply(w, 200, out, len(out))
	case http.MethodPost:
		var in []map[string]string
		_ = json.Unmarshal(b, &in)
		for _, it := range in {
			f.seq++
			id := fmt.Sprintf("%032x", f.seq)
			if f.asyncItems {
				continue
			}
			f.items[id] = it["ip"]
		}
		reply(w, 200, map[string]string{"operation_id": "op"}, 0)
	case http.MethodDelete:
		var in struct {
			Items []struct{ ID string } `json:"items"`
		}
		_ = json.Unmarshal(b, &in)
		for _, it := range in.Items {
			delete(f.items, it.ID)
		}
		reply(w, 200, map[string]string{"operation_id": "op"}, 0)
	}
}

func (f *fakeCF) accessRules(w http.ResponseWriter, r *http.Request, b []byte) {
	base := "/firewall/access_rules/rules"
	_, id, hasID := strings.Cut(r.URL.Path, base+"/")
	switch {
	case r.Method == http.MethodGet:
		val := r.URL.Query().Get("configuration.value")
		out := []accessRule{}
		for _, ru := range f.rules {
			if val == "" || ru.Conf.Value == val {
				out = append(out, ru)
			}
		}
		reply(w, 200, out, len(f.rules))
	case r.Method == http.MethodPost:
		var in struct {
			Mode  string                         `json:"mode"`
			Notes string                         `json:"notes"`
			Conf  struct{ Target, Value string } `json:"configuration"`
		}
		_ = json.Unmarshal(b, &in)
		for _, ru := range f.rules {
			if ru.Conf.Value == in.Conf.Value {
				reply(w, 400, nil, 0, "duplicate_of_existing")
				return
			}
		}
		f.seq++
		ru := accessRule{ID: fmt.Sprintf("%032x", f.seq), Notes: in.Notes}
		ru.Conf.Value = in.Conf.Value
		f.rules[ru.ID] = ru
		f.mode[ru.ID] = in.Mode
		reply(w, 200, ru, 0)
	case r.Method == http.MethodDelete && hasID:
		if _, ok := f.rules[id]; !ok {
			reply(w, 404, nil, 0, "not found")
			return
		}
		delete(f.rules, id)
		reply(w, 200, map[string]string{"id": id}, 0)
	}
}

func listEnforcer(t *testing.T, f *fakeCF, mut func(*Config)) *Enforcer {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	cfg := Config{APIBase: srv.URL, Token: pluginsdk.NewToken(secret), Mode: ModeList, AccountID: acct, ListName: "wayline", BlockMode: "block"}
	if mut != nil {
		mut(&cfg)
	}
	e, err := NewEnforcer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.Now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	return e
}

func ruleEnforcer(t *testing.T, f *fakeCF, mut func(*Config)) *Enforcer {
	return listEnforcer(t, f, func(c *Config) {
		c.Mode, c.ListName, c.ZoneID = ModeAccessRule, "", zone
		if mut != nil {
			mut(c)
		}
	})
}

func enfReq(target, action string) plugin.EnforceRequest {
	_, scope, _ := plugin.ParseTarget(target)
	return plugin.EnforceRequest{DecisionID: "dec-1", Target: target, Scope: scope, Action: action, TTLSec: 3600, Reason: "scanner"}
}

func TestListModeEnforceRevokeStatus(t *testing.T) {
	f := newFake()
	e := listEnforcer(t, f, nil)
	ctx := context.Background()

	resp, err := e.Enforce(ctx, enfReq("203.0.113.9", plugin.ActionBlock))
	if err != nil || !resp.Applied || resp.DryRun || resp.ExternalID == "" || resp.ExpiresAt == nil {
		t.Fatalf("enforce = %+v, %v", resp, err)
	}
	if !hexID.MatchString(resp.ExternalID) {
		t.Errorf("external id %q is not an item id", resp.ExternalID)
	}
	var post *call
	for _, c := range f.writes() {
		if c.Method == http.MethodPost {
			c := c
			post = &c
		}
		if c.Auth != "Bearer "+secret {
			t.Errorf("missing bearer on %s", c.Path)
		}
	}
	if post == nil || post.Path != "/accounts/"+acct+"/rules/lists/"+listID+"/items" {
		t.Fatalf("post = %+v", post)
	}
	if !strings.Contains(post.Body, `"ip":"203.0.113.9"`) || !strings.Contains(post.Body, "wayline:dec-1 scanner") {
		t.Errorf("body = %s", post.Body)
	}

	// Enforcing again does not add a duplicate item.
	if r2, err := e.Enforce(ctx, enfReq("203.0.113.9", plugin.ActionBlock)); err != nil || r2.ExternalID != resp.ExternalID || len(f.items) != 1 {
		t.Errorf("second enforce = %+v, %v, items=%d", r2, err, len(f.items))
	}

	st, err := e.Status(ctx)
	if err != nil || !st.Healthy || st.ActiveCount != 1 || len(st.Actions) != 1 || st.Actions[0] != "block" || len(st.Scopes) != 2 {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if !strings.HasPrefix(st.Description, "Cloudflare custom IP list") {
		t.Errorf("description = %q", st.Description)
	}

	rv, err := e.Revoke(ctx, plugin.RevokeRequest{DecisionID: "dec-1", Target: "203.0.113.9", ExternalID: resp.ExternalID})
	if err != nil || !rv.Revoked || len(f.items) != 0 {
		t.Fatalf("revoke = %+v, %v, items=%d", rv, err, len(f.items))
	}
}

func TestListModeCIDRAndFixedListID(t *testing.T) {
	f := newFake()
	e := listEnforcer(t, f, func(c *Config) { c.ListID, c.ListName = listID, "" })
	if _, err := e.Enforce(context.Background(), enfReq("198.51.100.0/24", plugin.ActionBlock)); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if c.Path == "/accounts/"+acct+"/rules/lists" {
			t.Error("listed lists although CLOUDFLARE_LIST_ID is set")
		}
	}
	if len(f.items) != 1 {
		t.Errorf("items = %v", f.items)
	}
}

func TestListModeAsyncItemFallsBackToTarget(t *testing.T) {
	f := newFake()
	f.asyncItems = true
	e := listEnforcer(t, f, nil)
	resp, err := e.Enforce(context.Background(), enfReq("203.0.113.9", plugin.ActionBlock))
	if err != nil || resp.ExternalID != "203.0.113.9" {
		t.Fatalf("enforce = %+v, %v", resp, err)
	}
	// Revoking by the target handle finds and deletes the item once it exists.
	f.items[itemOne] = "203.0.113.9"
	rv, err := e.Revoke(context.Background(), plugin.RevokeRequest{DecisionID: "dec-1", Target: "203.0.113.9", ExternalID: resp.ExternalID})
	if err != nil || !rv.Revoked || len(f.items) != 0 {
		t.Fatalf("revoke = %+v, %v", rv, err)
	}
}

func TestListModeRevokeUnknownIsNotAnError(t *testing.T) {
	f := newFake()
	e := listEnforcer(t, f, nil)
	rv, err := e.Revoke(context.Background(), plugin.RevokeRequest{DecisionID: "dec-9", Target: "203.0.113.77"})
	if err != nil || !rv.Revoked {
		t.Fatalf("revoke = %+v, %v", rv, err)
	}
	if len(f.writes()) != 0 {
		t.Errorf("unexpected writes %+v", f.writes())
	}
}

func TestListModeRefusesChallengeAndWrongKind(t *testing.T) {
	f := newFake()
	e := listEnforcer(t, f, nil)
	if _, err := e.Enforce(context.Background(), enfReq("203.0.113.9", plugin.ActionChallenge)); err == nil {
		t.Error("list mode accepted a challenge")
	}
	f.listKind = "asn"
	if st, err := e.Status(context.Background()); err == nil || st.Healthy {
		t.Errorf("status on a non-IP list = %+v, %v", st, err)
	}
}

func TestListNameNotFound(t *testing.T) {
	f := newFake()
	e := listEnforcer(t, f, func(c *Config) { c.ListName = "missing" })
	if _, err := e.Status(context.Background()); err == nil {
		t.Error("expected an error for an unknown list name")
	}
}

func TestAccessRuleModeLifecycle(t *testing.T) {
	f := newFake()
	e := ruleEnforcer(t, f, nil)
	ctx := context.Background()

	resp, err := e.Enforce(ctx, enfReq("203.0.113.9", plugin.ActionBlock))
	if err != nil || !resp.Applied || !hexID.MatchString(resp.ExternalID) {
		t.Fatalf("enforce = %+v, %v", resp, err)
	}
	if f.mode[resp.ExternalID] != "block" {
		t.Errorf("mode = %q", f.mode[resp.ExternalID])
	}
	ch, err := e.Enforce(ctx, enfReq("2001:db8:1::/48", plugin.ActionChallenge))
	if err != nil || f.mode[ch.ExternalID] != "managed_challenge" {
		t.Fatalf("challenge = %+v, %v, mode %q", ch, err, f.mode[ch.ExternalID])
	}
	body := f.writes()[0].Body
	if !strings.Contains(body, `"target":"ip"`) || !strings.Contains(body, "wayline:dec-1 scanner") {
		t.Errorf("body = %s", body)
	}
	if f.writes()[1].Path != "/zones/"+zone+"/firewall/access_rules/rules" || !strings.Contains(f.writes()[1].Body, `"target":"ip_range"`) {
		t.Errorf("second write = %+v", f.writes()[1])
	}

	st, err := e.Status(ctx)
	if err != nil || !st.Healthy || st.ActiveCount != 2 || len(st.Actions) != 2 {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if st.Description != "Cloudflare zone IP access rules (block)" {
		t.Errorf("description = %q", st.Description)
	}
	last := f.calls[len(f.calls)-1]
	if last.Method != http.MethodGet || !strings.Contains(last.Query, "per_page=1") || !strings.Contains(last.Query, "notes=wayline") {
		t.Errorf("status call = %+v", last)
	}

	rv, err := e.Revoke(ctx, plugin.RevokeRequest{DecisionID: "dec-1", Target: "203.0.113.9", ExternalID: resp.ExternalID})
	if err != nil || !rv.Revoked || len(f.rules) != 1 {
		t.Fatalf("revoke = %+v, %v", rv, err)
	}
	// 404 means already revoked.
	rv, err = e.Revoke(ctx, plugin.RevokeRequest{DecisionID: "dec-1", Target: "203.0.113.9", ExternalID: resp.ExternalID})
	if err != nil || !rv.Revoked {
		t.Fatalf("second revoke = %+v, %v", rv, err)
	}
}

func TestAccessRuleBlockModeAndAccountScope(t *testing.T) {
	f := newFake()
	e := ruleEnforcer(t, f, func(c *Config) { c.ZoneID, c.BlockMode = "", "managed_challenge" })
	resp, err := e.Enforce(context.Background(), enfReq("203.0.113.9", plugin.ActionBlock))
	if err != nil || f.mode[resp.ExternalID] != "managed_challenge" {
		t.Fatalf("enforce = %+v, %v", resp, err)
	}
	if got := f.writes()[0].Path; got != "/accounts/"+acct+"/firewall/access_rules/rules" {
		t.Errorf("path = %s", got)
	}
}

func TestAccessRuleDuplicateReturnsExisting(t *testing.T) {
	f := newFake()
	e := ruleEnforcer(t, f, nil)
	first, err := e.Enforce(context.Background(), enfReq("203.0.113.9", plugin.ActionBlock))
	if err != nil {
		t.Fatal(err)
	}
	again, err := e.Enforce(context.Background(), enfReq("203.0.113.9", plugin.ActionBlock))
	if err != nil || again.ExternalID != first.ExternalID {
		t.Fatalf("duplicate = %+v, %v", again, err)
	}
}

func TestAccessRuleRevokeByTargetOnlyTouchesWaylineRules(t *testing.T) {
	f := newFake()
	e := ruleEnforcer(t, f, nil)
	mine := accessRule{ID: itemOne, Notes: "wayline:dec-1 scanner"}
	mine.Conf.Value = "203.0.113.9"
	foreign := accessRule{ID: strings.Repeat("9", 32), Notes: "operator rule"}
	foreign.Conf.Value = "203.0.113.9"
	f.rules[mine.ID], f.rules[foreign.ID] = mine, foreign
	rv, err := e.Revoke(context.Background(), plugin.RevokeRequest{DecisionID: "dec-1", Target: "203.0.113.9"})
	if err != nil || !rv.Revoked {
		t.Fatalf("revoke = %+v, %v", rv, err)
	}
	if _, ok := f.rules[foreign.ID]; !ok || len(f.rules) != 1 {
		t.Errorf("rules after revoke = %v", f.rules)
	}
}

func TestAccessRuleUnsupportedRange(t *testing.T) {
	f := newFake()
	e := ruleEnforcer(t, f, nil)
	if _, err := e.Enforce(context.Background(), enfReq("203.0.113.0/28", plugin.ActionBlock)); err == nil {
		t.Error("a /28 should be refused by access rule mode")
	}
	if len(f.calls) != 0 {
		t.Errorf("unexpected upstream calls: %v", f.calls)
	}
}

func TestDryRunMakesNoUpstreamCall(t *testing.T) {
	for name, mk := range map[string]func(*testing.T, *fakeCF, func(*Config)) *Enforcer{"list": listEnforcer, "rule": ruleEnforcer} {
		for _, global := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/global=%v", name, global), func(t *testing.T) {
				f := newFake()
				e := mk(t, f, func(c *Config) { c.DryRun = global })
				req := enfReq("203.0.113.9", plugin.ActionBlock)
				req.DryRun = !global
				resp, err := e.Enforce(context.Background(), req)
				if err != nil || resp.Applied || !resp.DryRun {
					t.Fatalf("resp = %+v, %v", resp, err)
				}
				if len(f.calls) != 0 {
					t.Errorf("dry run called Cloudflare: %v", f.calls)
				}
			})
		}
	}
}

func TestGlobalDryRunRevokeWritesNothing(t *testing.T) {
	f := newFake()
	e := listEnforcer(t, f, func(c *Config) { c.DryRun = true })
	if _, err := e.Revoke(context.Background(), plugin.RevokeRequest{DecisionID: "d", Target: "203.0.113.9", ExternalID: itemOne}); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 0 {
		t.Errorf("calls = %v", f.calls)
	}
}

func TestCheckTarget(t *testing.T) {
	bad := []string{
		"10.0.0.1", "172.16.5.5", "192.168.1.1", "127.0.0.1", "100.64.0.1", "100.127.255.254",
		"169.254.1.1", "224.0.0.1", "0.0.0.0", "255.255.255.255", "240.0.0.1", "0.1.2.3",
		"::1", "fc00::1", "fd12:3456::1", "fe80::1", "ff02::1", "::",
		"10.0.0.0/24", "203.0.113.0/23", "203.0.0.0/8", "2001:db8::/32", "2001:db8::/47", "0.0.0.0/0", "::/0",
		"100.64.0.0/24", "not-an-ip", "", "203.0.113.9/24x", "::ffff:10.0.0.1",
	}
	for _, s := range bad {
		if err := CheckTarget(s); err == nil {
			t.Errorf("CheckTarget(%q) accepted", s)
		}
	}
	good := []string{"203.0.113.9", "198.51.100.0/24", "8.8.8.8", "2001:db8::1", "2001:db8:1::/48", "2001:db8:1:2::/64"}
	for _, s := range good {
		if err := CheckTarget(s); err != nil {
			t.Errorf("CheckTarget(%q) = %v", s, err)
		}
	}
}

func TestEnforceRefusesUnsafeBeforeUpstream(t *testing.T) {
	for name, mk := range map[string]func(*testing.T, *fakeCF, func(*Config)) *Enforcer{"list": listEnforcer, "rule": ruleEnforcer} {
		f := newFake()
		e := mk(t, f, nil)
		for _, tgt := range []string{"10.1.2.3", "100.100.1.1", "127.0.0.1", "203.0.0.0/16"} {
			if _, err := e.Enforce(context.Background(), enfReq(tgt, plugin.ActionBlock)); err == nil {
				t.Errorf("%s: %s accepted", name, tgt)
			}
		}
		if len(f.calls) != 0 {
			t.Errorf("%s: upstream called: %v", name, f.calls)
		}
	}
}

func TestUpstreamErrorNeverLeaksSecretOrURL(t *testing.T) {
	f := newFake()
	f.fail = 403
	e := listEnforcer(t, f, nil)
	_, err := e.Enforce(context.Background(), enfReq("203.0.113.9", plugin.ActionBlock))
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("error leaks: %v", err)
	}
	// Transport failure.
	e.Cfg.APIBase = "http://127.0.0.1:1"
	_, err = e.Status(context.Background())
	if err == nil || strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), secret) {
		t.Errorf("transport error = %v", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hits int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("Authorization") != "" {
			t.Error("token forwarded to redirect target")
		}
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer srv.Close()
	e, err := NewEnforcer(Config{APIBase: srv.URL, Token: pluginsdk.NewToken(secret), Mode: ModeList, AccountID: acct, ListID: listID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Status(context.Background()); err == nil {
		t.Error("expected an error on a redirect")
	}
	if hits != 0 {
		t.Errorf("redirect followed %d times", hits)
	}
}

func TestResponseIsBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), maxResponse+1024))
	}))
	defer srv.Close()
	e, _ := NewEnforcer(Config{APIBase: srv.URL, Token: pluginsdk.NewToken(secret), Mode: ModeList, AccountID: acct, ListID: listID})
	if _, err := e.Status(context.Background()); err == nil {
		t.Error("expected an error for an oversized body")
	}
}

func TestLoadConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "tok")
	if err := os.WriteFile(tokFile, []byte(" filetoken \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := map[string]string{"CLOUDFLARE_WAF_TOKEN_FILE": tokFile}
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
	cases := []struct {
		name string
		env  map[string]string
		mode string
		err  bool
	}{
		{"list by id", with("CLOUDFLARE_ACCOUNT_ID", acct, "CLOUDFLARE_LIST_ID", listID), ModeList, false},
		{"list by name", with("CLOUDFLARE_ACCOUNT_ID", acct, "CLOUDFLARE_LIST_NAME", "wayline"), ModeList, false},
		{"zone default", with("CLOUDFLARE_ZONE_ID", zone), ModeAccessRule, false},
		{"zone beats list default", with("CLOUDFLARE_ZONE_ID", zone, "CLOUDFLARE_LIST_ID", listID, "CLOUDFLARE_ACCOUNT_ID", acct), ModeAccessRule, false},
		{"account rules", with("CLOUDFLARE_ACCOUNT_ID", acct), ModeAccessRule, false},
		{"explicit list without list", with("CLOUDFLARE_MODE", "list", "CLOUDFLARE_ACCOUNT_ID", acct), "", true},
		{"list without account", with("CLOUDFLARE_LIST_ID", listID), "", true},
		{"nothing", with(), "", true},
		{"bad id", with("CLOUDFLARE_ZONE_ID", "zzz"), "", true},
		{"bad mode", with("CLOUDFLARE_ZONE_ID", zone, "CLOUDFLARE_MODE", "x"), "", true},
		{"bad block mode", with("CLOUDFLARE_ZONE_ID", zone, "CLOUDFLARE_BLOCK_MODE", "allow"), "", true},
		{"bad base", with("CLOUDFLARE_ZONE_ID", zone, "CLOUDFLARE_API_BASE", "https://u:p@x.test"), "", true},
		{"bad dry run", with("CLOUDFLARE_ZONE_ID", zone, "CLOUDFLARE_DRY_RUN", "maybe"), "", true},
		{"no token", map[string]string{"CLOUDFLARE_ZONE_ID": zone}, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := LoadConfig(env(tc.env))
			if (err != nil) != tc.err {
				t.Fatalf("err = %v", err)
			}
			if err == nil && c.Mode != tc.mode {
				t.Errorf("mode = %q, want %q", c.Mode, tc.mode)
			}
			if err != nil && strings.Contains(err.Error(), "filetoken") {
				t.Errorf("error leaks the token: %v", err)
			}
		})
	}
	c, err := LoadConfig(env(with("CLOUDFLARE_ZONE_ID", zone, "CLOUDFLARE_DRY_RUN", "true", "CLOUDFLARE_BLOCK_MODE", "Managed_Challenge")))
	if err != nil || !c.DryRun || c.BlockMode != "managed_challenge" || c.APIBase != defaultAPIBase || c.Token.Reveal() != "filetoken" {
		t.Errorf("config = %+v, %v", c, err)
	}
	// Token from a named environment variable.
	c, err = LoadConfig(env(map[string]string{"CLOUDFLARE_ZONE_ID": zone, "CLOUDFLARE_WAF_TOKEN_ENV": "MYTOK", "MYTOK": "envtoken"}))
	if err != nil || c.Token.Reveal() != "envtoken" {
		t.Errorf("env token: %v", err)
	}
	if strings.Contains(fmt.Sprintf("%v %+v", c.Token, c), "envtoken") {
		t.Error("token printed")
	}
}

func TestServedThroughEnforcerHandler(t *testing.T) {
	f := newFake()
	e := listEnforcer(t, f, nil)
	h := &pluginsdk.EnforcerHandler{Enforcer: e, Token: pluginsdk.NewToken("hook")}
	do := func(method, path, body, auth string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if code, _ := do("GET", "/status", "", ""); code != http.StatusUnauthorized {
		t.Errorf("unauthenticated = %d", code)
	}
	if code, body := do("GET", "/status", "", "Bearer hook"); code != 200 || !strings.Contains(body, `"healthy":true`) {
		t.Errorf("status = %d %s", code, body)
	}
	body := `{"decision_id":"d1","target":"203.0.113.9","scope":"ip","action":"block","ttl_sec":60}`
	if code, out := do("POST", "/enforce", body, "Bearer hook"); code != 200 || !strings.Contains(out, `"applied":true`) {
		t.Errorf("enforce = %d %s", code, out)
	}
	unsafe := `{"decision_id":"d1","target":"10.0.0.1","scope":"ip","action":"block","ttl_sec":60}`
	if code, _ := do("POST", "/enforce", unsafe, "Bearer hook"); code != http.StatusInternalServerError {
		t.Errorf("unsafe enforce = %d", code)
	}
	if code, out := do("POST", "/revoke", `{"decision_id":"d1","target":"203.0.113.9"}`, "Bearer hook"); code != 200 || !strings.Contains(out, `"revoked":true`) {
		t.Errorf("revoke = %d %s", code, out)
	}
}

func TestNoteSanitised(t *testing.T) {
	n := note("dec", "line1\nline2\x00"+strings.Repeat("x", 2000))
	if strings.ContainsAny(n, "\n\x00") || len(n) > 700 || !strings.HasPrefix(n, "wayline:dec line1 line2") {
		t.Errorf("note = %q (%d)", n[:40], len(n))
	}
}

func TestPermanentRequestReportsNoExpiry(t *testing.T) {
	ctx := context.Background()
	for name, mk := range map[string]func(*testing.T, *fakeCF, func(*Config)) *Enforcer{"list": listEnforcer, "rule": ruleEnforcer} {
		f := newFake()
		e := mk(t, f, nil)
		req := enfReq("203.0.113.9", plugin.ActionBlock)
		req.TTLSec = 0
		resp, err := e.Enforce(ctx, req)
		if err != nil || !resp.Applied || resp.ExternalID == "" || resp.ExpiresAt != nil {
			t.Fatalf("%s: permanent enforce = %+v, %v", name, resp, err)
		}
		// Dry runs report no expiry either, and a timed request still does.
		req.DryRun = true
		if resp, err = e.Enforce(ctx, req); err != nil || resp.ExpiresAt != nil {
			t.Fatalf("%s: permanent dry run = %+v, %v", name, resp, err)
		}
		req.TTLSec, req.DryRun = 3600, false
		if resp, err = e.Enforce(ctx, req); err != nil || resp.ExpiresAt == nil {
			t.Fatalf("%s: timed enforce = %+v, %v", name, resp, err)
		}
	}
}
