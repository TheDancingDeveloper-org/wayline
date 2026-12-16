package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const ignBase = "/api/v1/security/ignores"

func (f *secFixture) addIgnore(t *testing.T, body string) plugin.SecurityIgnoreRule {
	t.Helper()
	r := f.do("POST", ignBase, operatorToken, body)
	if r.Code != 201 {
		t.Fatalf("create %s: %d %s", body, r.Code, r.Body.String())
	}
	var out struct {
		Ignore plugin.SecurityIgnoreRule `json:"ignore"`
	}
	jsonOf(t, r, &out)
	return out.Ignore
}

func TestIgnoreAuth(t *testing.T) {
	f := newSecFixture(t, false)
	for _, c := range []struct{ method, path, body string }{
		{"GET", ignBase, ""},
		{"POST", ignBase, `{"name":"n","rule_id":"x"}`},
		{"GET", ignBase + "/ign_x", ""},
		{"PATCH", ignBase + "/ign_x", `{}`},
		{"DELETE", ignBase + "/ign_x", ""},
		{"POST", ignBase + "/ign_x/apply", ""},
	} {
		if r := f.do(c.method, c.path, "", c.body); r.Code != 401 {
			t.Errorf("%s %s anonymous: %d; want 401", c.method, c.path, r.Code)
		}
		for _, tok := range []string{f.agent, f.plugin} {
			if r := f.do(c.method, c.path, tok, c.body); r.Code != 403 {
				t.Errorf("%s %s scoped token: %d; want 403", c.method, c.path, r.Code)
			}
		}
	}
}

func TestIgnoreCRUD(t *testing.T) {
	f := newSecFixture(t, false)
	var list struct {
		Ignores []plugin.SecurityIgnoreRule `json:"ignores"`
	}
	r := f.do("GET", ignBase, operatorToken, "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"ignores":[]`) {
		t.Fatalf("empty list = %d %s", r.Code, r.Body.String())
	}
	for name, body := range map[string]string{
		"no matcher":  `{"name":"n"}`,
		"no name":     `{"rule_id":"x"}`,
		"bad cidr":    `{"name":"n","target_cidrs":["10.0.0.0/40"]}`,
		"bad dest":    `{"name":"n","dest_cidrs":["x"]}`,
		"bad port":    `{"name":"n","dest_ports":[70000]}`,
		"bad expiry":  `{"name":"n","rule_id":"x","expires_at":"soon"}`,
		"unknown":     `{"name":"n","rule_id":"x","evil":1}`,
		"glob in mid": `{"name":"n","rule_id":"a*b"}`,
	} {
		if r := f.do("POST", ignBase, operatorToken, body); r.Code != 400 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body.String())
		}
	}
	rule := f.addIgnore(t, `{"name":"k3s","reason":"local","rule_id":"falco:*","target_cidrs":["10.42.0.0/16"],"dest_ports":[6443]}`)
	if !strings.HasPrefix(rule.ID, "ign_") || len(rule.ID) != 20 || !rule.Enabled || rule.Source != "operator" {
		t.Fatalf("created = %+v", rule)
	}
	raw := f.do("GET", ignBase+"/"+rule.ID, operatorToken, "").Body.String()
	for _, want := range []string{`"host_prefixes":[]`, `"dest_cidrs":[]`, `"domains":[]`, `"path_prefixes":[]`, `"match_count":0`} {
		if !strings.Contains(raw, want) {
			t.Errorf("rule JSON lacks %s: %s", want, raw)
		}
	}
	if r := f.do("GET", ignBase+"/ign_nope", operatorToken, ""); r.Code != 404 {
		t.Errorf("get missing = %d", r.Code)
	}
	r = f.do("PATCH", ignBase+"/"+rule.ID, operatorToken, `{"enabled":false,"expires_at":"2031-01-02T03:04:05Z"}`)
	var got plugin.SecurityIgnoreRule
	jsonOf(t, r, &got)
	if r.Code != 200 || got.Enabled || got.ExpiresAt == nil || got.Name != "k3s" {
		t.Fatalf("patch = %d %+v", r.Code, got)
	}
	r = f.do("PATCH", ignBase+"/"+rule.ID, operatorToken, `{"clear_expires_at":true}`)
	got = plugin.SecurityIgnoreRule{}
	jsonOf(t, r, &got)
	if r.Code != 200 || got.ExpiresAt != nil {
		t.Fatalf("clear = %d %+v", r.Code, got)
	}
	if r := f.do("PATCH", ignBase+"/"+rule.ID, operatorToken, `{"rule_id":"","target_cidrs":[],"dest_ports":[]}`); r.Code != 400 {
		t.Errorf("patch to no matcher = %d", r.Code)
	}
	if r := f.do("PATCH", ignBase+"/ign_nope", operatorToken, `{"name":"x"}`); r.Code != 404 {
		t.Errorf("patch missing = %d", r.Code)
	}
	jsonOf(t, f.do("GET", "/api/v1/security/overview", operatorToken, ""), &struct {
		N *int `json:"ignore_rules_count"`
	}{})
	if r := f.do("GET", "/api/v1/security/overview", operatorToken, ""); !strings.Contains(r.Body.String(), `"ignore_rules_count":1`) {
		t.Errorf("overview = %s", r.Body.String())
	}
	jsonOf(t, f.do("GET", ignBase, operatorToken, ""), &list)
	if len(list.Ignores) != 1 {
		t.Fatalf("list = %+v", list)
	}
	if r := f.do("DELETE", ignBase+"/"+rule.ID, operatorToken, ""); r.Code != 200 || !strings.Contains(r.Body.String(), `"deleted":true`) {
		t.Errorf("delete = %d %s", r.Code, r.Body.String())
	}
	if r := f.do("DELETE", ignBase+"/"+rule.ID, operatorToken, ""); r.Code != 404 {
		t.Errorf("delete again = %d", r.Code)
	}
	if !strings.Contains(f.logs.String(), `"action":"ignore create"`) {
		t.Error("create was not audited")
	}
}

func TestIgnoreIngestAndApply(t *testing.T) {
	f := newSecFixture(t, false)
	ctx := context.Background()
	rule := f.addIgnore(t, `{"name":"metadata","incident_source":"intel-feed","rule_id":"net:*","target_cidrs":["169.254.0.0/16"]}`)
	body := `{"incidents":[
		{"rule_id":"net:metadata","severity":"high","target":"169.254.169.254","summary":"s"},
		{"rule_id":"net:other","severity":"low","target":"8.8.8.8","summary":"s"}]}`
	r := f.do("POST", "/api/v1/ingest/incidents", f.plugin, body)
	if r.Code != 202 || !strings.Contains(r.Body.String(), `"accepted":2`) || !strings.Contains(r.Body.String(), `"created":1`) ||
		!strings.Contains(r.Body.String(), `"suppressed":1`) {
		t.Fatalf("ingest = %d %s", r.Code, r.Body.String())
	}
	if is, _ := f.store.ListIncidents(ctx, plugin.IncidentQuery{}); len(is) != 1 || is[0].Target != "8.8.8.8" {
		t.Fatalf("incidents = %+v", is)
	}
	// Retro-apply: disable the rule, ingest, then apply to what slipped in.
	f.do("PATCH", ignBase+"/"+rule.ID, operatorToken, `{"enabled":false}`)
	if r := f.do("POST", "/api/v1/ingest/incidents", f.plugin, body); !strings.Contains(r.Body.String(), `"suppressed":0`) {
		t.Fatalf("disabled rule suppressed: %s", r.Body.String())
	}
	f.do("PATCH", ignBase+"/"+rule.ID, operatorToken, `{"enabled":true}`)
	var res plugin.IgnoreApplyResult
	r = f.do("POST", ignBase+"/"+rule.ID+"/apply?dry_run=true", operatorToken, "")
	jsonOf(t, r, &res)
	if r.Code != 200 || res.MatchedCount != 1 || res.DismissedCount != 0 || len(res.IncidentIDs) != 1 {
		t.Fatalf("dry run = %d %+v", r.Code, res)
	}
	r = f.do("POST", ignBase+"/"+rule.ID+"/apply", operatorToken, "")
	jsonOf(t, r, &res)
	if r.Code != 200 || res.MatchedCount != 1 || res.DismissedCount != 1 {
		t.Fatalf("apply = %d %+v", r.Code, res)
	}
	inc, _ := f.store.GetIncident(ctx, res.IncidentIDs[0])
	if inc.Status != plugin.IncidentDismissed || inc.Note != "suppressed by ignore rule "+rule.ID+" (metadata)" {
		t.Errorf("incident = %+v", inc)
	}
	var got plugin.SecurityIgnoreRule
	jsonOf(t, f.do("GET", ignBase+"/"+rule.ID, operatorToken, ""), &got)
	if got.MatchCount != 2 || got.LastMatchedAt == nil || !got.LastMatchedAt.Equal(now) {
		t.Errorf("counters = %+v (want 2 at %v)", got, now.Format(time.RFC3339))
	}
	if r := f.do("POST", ignBase+"/ign_nope/apply", operatorToken, ""); r.Code != 404 {
		t.Errorf("apply missing = %d", r.Code)
	}
	// apply_existing on create.
	r = f.do("POST", ignBase, operatorToken, `{"name":"dns","rule_id":"net:other","apply_existing":true}`)
	if r.Code != 201 || !strings.Contains(r.Body.String(), `"dismissed_count":1`) {
		t.Errorf("apply_existing = %d %s", r.Code, r.Body.String())
	}
}

func TestIgnoreReasonAlwaysSerialized(t *testing.T) {
	f := newSecFixture(t, false)
	rule := f.addIgnore(t, `{"name":"n","rule_id":"x"}`)
	if raw := f.do("GET", ignBase+"/"+rule.ID, operatorToken, "").Body.String(); !strings.Contains(raw, `"reason":""`) {
		t.Errorf("empty reason missing from %s", raw)
	}
}

func TestIgnoreApplyDryRunParsing(t *testing.T) {
	f := newSecFixture(t, false)
	ctx := context.Background()
	rule := f.addIgnore(t, `{"name":"m","rule_id":"net:*"}`)
	f.do("POST", "/api/v1/ingest/incidents", f.plugin, `{"incidents":[]}`)
	if _, _, err := f.store.UpsertIncident(ctx, plugin.SecurityIncident{RuleID: "net:x", Source: "intel-feed", Target: "8.8.8.8",
		Severity: "low", Summary: "s", Status: plugin.IncidentOpen, FirstSeen: now, LastSeen: now}, time.Hour); err != nil {
		t.Fatal(err)
	}
	r := f.do("POST", ignBase+"/"+rule.ID+"/apply?dry_run=1", operatorToken, "")
	var res plugin.IgnoreApplyResult
	jsonOf(t, r, &res)
	if r.Code != 200 || res.MatchedCount != 1 || res.DismissedCount != 0 {
		t.Fatalf("dry_run=1 = %d %+v", r.Code, res)
	}
	if r := f.do("POST", ignBase+"/"+rule.ID+"/apply?dry_run=bogus", operatorToken, ""); r.Code != 400 {
		t.Errorf("dry_run=bogus = %d; want 400", r.Code)
	}
	if open, _ := f.store.ListIncidents(ctx, plugin.IncidentQuery{Status: plugin.IncidentOpen}); len(open) != 1 {
		t.Errorf("incident dismissed by a dry or invalid request: %d open", len(open))
	}
}
