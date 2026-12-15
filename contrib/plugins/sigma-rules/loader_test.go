package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestParseStandardFields(t *testing.T) {
	rules, errs := ParseRules(SourceFile{Collection: "webserver_generic", Name: "a.yml", Data: []byte(ruleWebTraversal)})
	if len(rules) != 1 || len(errs) != 0 {
		t.Fatalf("%d rules, %v", len(rules), errs)
	}
	r := rules[0]
	if r.ID != "0c0a0e0a-0001-4a9d-9a3c-111111111111" || r.Title != "Directory Traversal Attempt in URL" || r.Status != "test" ||
		r.Level != "high" || len(r.Tags) != 2 || r.Tags[1] != "attack.t1190" || r.LogSource.Category != "webserver" ||
		len(r.FalsePositives) != 1 || r.Detection["condition"] == nil || r.Collection != "webserver_generic" {
		t.Fatalf("rule = %+v", r)
	}
}

func TestParseSkipsNonRulesAndBadYAML(t *testing.T) {
	multi := ruleWebShell + "---\naction: global\ntitle: g\n---\n" + ruleProxyAdmin
	rules, errs := ParseRules(SourceFile{Name: "m.yml", Data: []byte(multi)})
	if len(rules) != 2 || len(errs) != 1 {
		t.Fatalf("%d rules, %v", len(rules), errs)
	}
	if r, errs := ParseRules(SourceFile{Name: "bad.yml", Data: []byte("title: [unclosed\n")}); len(r) != 0 || len(errs) != 1 {
		t.Fatalf("bad yaml: %v %v", r, errs)
	}
	if r, errs := ParseRules(SourceFile{Name: "big.yml", Data: make([]byte, maxFileBytes+1)}); len(r) != 0 || len(errs) != 1 {
		t.Fatalf("big: %v %v", r, errs)
	}
	for _, e := range errs {
		if strings.Contains(e.Error(), "unclosed") {
			t.Error("error leaks content")
		}
	}
}

func TestReadLocal(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "rules", "firewall")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(sub, "a.yml"), ruleFirewallCleartext)
	writeFile(t, filepath.Join(sub, "notes.txt"), "ignore")
	writeFile(t, filepath.Join(dir, "top.yaml"), ruleWebShell)
	extra := filepath.Join(t.TempDir(), "x.yml")
	writeFile(t, extra, ruleProxyAdmin)
	if err := os.Symlink(extra, filepath.Join(dir, "link.yml")); err != nil {
		t.Fatal(err)
	}
	files, err := ReadLocal(dir, []string{extra})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range files {
		got[f.Name] = f.Collection
	}
	if len(files) != 3 || got["a.yml"] != "firewall" || got["x.yml"] != "local" || got["top.yaml"] == "" {
		t.Fatalf("files = %v", got)
	}
	if _, err := ReadLocal(filepath.Join(dir, "missing"), nil); err == nil {
		t.Error("missing dir accepted")
	}
	if _, err := ReadLocal("", []string{filepath.Join(dir, "nope.yml")}); err == nil || strings.Contains(err.Error(), dir) {
		t.Errorf("err = %v", err)
	}
}

func TestBuildRuleSetDedupes(t *testing.T) {
	set, _ := BuildRuleSet([]SourceFile{
		{Collection: "local", Name: "a.yml", Data: []byte(ruleWebShell)},
		{Collection: "webserver_generic", Name: "a.yml", Data: []byte(strings.Replace(ruleWebShell, "Webshell Access Pattern", "Upstream copy", 1))},
	})
	if len(set.Rules) != 1 || set.Rules[0].Rule.Title != "Webshell Access Pattern" {
		t.Fatalf("rules = %d", len(set.Rules))
	}
}

func TestExtractArchive(t *testing.T) {
	paths := []string{"rules/web/webserver_generic", "rules/network/firewall"}
	tb := tarball(t, map[string]string{
		"sigma-master/rules/web/webserver_generic/a.yml":        ruleWebShell,
		"sigma-master/rules/network/firewall/b.yaml":            ruleFirewallCleartext,
		"sigma-master/rules/web/proxy_generic/c.yml":            ruleProxyAdmin, // path not wanted
		"sigma-master/rules/web/webserver_generic/readme.md":    "no",
		"sigma-master/rules/web/webserver_genericX/d.yml":       ruleWebShell, // not a segment match
		"sigma-master/rules/windows/process_creation/e.yml":     ruleWindows,
		"sigma-master/rules/web/webserver_generic/../../../x.y": "no",
		"sigma-master/rules/web/../../etc/evil.yml":             ruleWebShell, // climbs out
		"/abs/rules/web/webserver_generic/f.yml":                ruleWebShell, // wrong root
	})
	files, err := ExtractArchive(strings.NewReader(string(tb)), paths)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.Collection+"/"+f.Name)
	}
	if len(names) != 2 || names[0] != "firewall/b.yaml" || names[1] != "webserver_generic/a.yml" {
		t.Fatalf("names = %v", names)
	}
	if _, err := ExtractArchive(strings.NewReader("not gzip"), paths); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := ExtractArchive(strings.NewReader(string(tb[:len(tb)/2])), paths); err == nil {
		t.Error("truncated archive accepted")
	}
}

func TestExtractArchiveSkipsOversizedFiles(t *testing.T) {
	big := "title: t\n" + strings.Repeat("#", maxFileBytes+10)
	tb := tarball(t, map[string]string{
		"r/rules/firewall/big.yml": big,
		"r/rules/firewall/ok.yml":  ruleFirewallCleartext,
	})
	files, err := ExtractArchive(strings.NewReader(string(tb)), []string{"rules/firewall"})
	if err != nil || len(files) != 1 || files[0].Name != "ok.yml" {
		t.Fatalf("files = %v, %v", files, err)
	}
}

func TestFetcherETagAndLastGood(t *testing.T) {
	tb := tarball(t, map[string]string{"s-1/rules/network/firewall/a.yml": ruleFirewallCleartext})
	var mode atomic.Int32 // 0 serve, 1 fail with 500
	var conditional atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode.Load() == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			conditional.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(tb)
	}))
	defer srv.Close()
	f := &Fetcher{URL: srv.URL + "/tar.gz/master?token=SECRET", Paths: []string{"rules/network/firewall"}}
	ctx := context.Background()
	files, err := f.Fetch(ctx)
	if err != nil || len(files) != 1 {
		t.Fatalf("first fetch = %v, %v", files, err)
	}
	files, err = f.Fetch(ctx)
	if err != nil || len(files) != 1 || conditional.Load() != 1 {
		t.Fatalf("second fetch = %v, %v, conditional %d", files, err, conditional.Load())
	}
	mode.Store(1)
	f.mu.Lock()
	f.etag = ""
	f.mu.Unlock()
	files, err = f.Fetch(ctx)
	if err == nil || len(files) != 1 || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("failed fetch = %v, %v", files, err)
	}
	srv.Close()
	files, err = f.Fetch(ctx)
	if err == nil || len(files) != 1 || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("transport failure = %v, %v", files, err)
	}
}

func TestFetcherRejectsOversizedAndCorrupt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>not an archive</html>"))
	}))
	defer srv.Close()
	f := &Fetcher{URL: srv.URL, Paths: []string{"rules"}}
	if files, err := f.Fetch(context.Background()); err == nil || files != nil {
		t.Fatalf("corrupt = %v, %v", files, err)
	}
}

func TestArchiveURLAndValidation(t *testing.T) {
	if u, err := ArchiveURL("SigmaHQ/sigma", "master"); err != nil || u != "https://codeload.github.com/SigmaHQ/sigma/tar.gz/master" {
		t.Fatalf("%q %v", u, err)
	}
	for _, bad := range [][2]string{{"a", "m"}, {"a/b/c", "m"}, {"a/..", "m"}, {"a/b", "../x"}, {"a/b", "m?x"}, {"a b/c", "m"}} {
		if _, err := ArchiveURL(bad[0], bad[1]); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	for u, ok := range map[string]bool{
		"https://example.test/a.tgz": true, "http://127.0.0.1:9/a": true, "http://localhost/a": true,
		"http://example.test/a": false, "ftp://x/a": false, "https://u:p@example.test/a": false, "/relative": false,
	} {
		if (validateArchiveURL(u) == nil) != ok {
			t.Errorf("validateArchiveURL(%q) = %v", u, !ok)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	c, err := LoadConfig(env(nil))
	if err != nil || !c.Upstream || c.ArchiveURL != "https://codeload.github.com/SigmaHQ/sigma/tar.gz/master" ||
		len(c.Paths) != 3 || c.Eval.MinLevel != "low" || c.EvalInterval.String() != "1m0s" || c.EvalWindow.String() != "5m0s" {
		t.Fatalf("defaults = %+v, %v", c, err)
	}
	c, err = LoadConfig(env(map[string]string{"SIGMA_RULES_DIR": "/rules"}))
	if err != nil || c.Upstream {
		t.Fatalf("local only = %+v, %v", c, err)
	}
	c, err = LoadConfig(env(map[string]string{"SIGMA_RULES_DIR": "/rules", "SIGMA_UPSTREAM_ENABLED": "true", "SIGMA_REF": "v1",
		"SIGMA_MIN_LEVEL": "high", "SIGMA_ALLOWLIST_IPS": "10.0.0.1", "SIGMA_ALLOWLIST_CIDRS": "10.9.0.0/16", "SIGMA_DISABLED_IDS": "a, b"}))
	if err != nil || !c.Upstream || !strings.HasSuffix(c.ArchiveURL, "/tar.gz/v1") || c.Eval.MinLevel != "high" ||
		len(c.Eval.AllowIPs) != 1 || len(c.Eval.AllowCIDRs) != 1 || !c.Eval.DisabledIDs["b"] {
		t.Fatalf("explicit = %+v, %v", c, err)
	}
	for name, m := range map[string]map[string]string{
		"bad level":    {"SIGMA_MIN_LEVEL": "severe"},
		"bad ip":       {"SIGMA_ALLOWLIST_IPS": "nope"},
		"bad cidr":     {"SIGMA_ALLOWLIST_CIDRS": "1.2.3.4"},
		"bad interval": {"SIGMA_EVAL_INTERVAL": "0s"},
		"bad refresh":  {"SIGMA_RULES_REFRESH": "5s"},
		"bad upstream": {"SIGMA_UPSTREAM_ENABLED": "maybe"},
		"bad repo":     {"SIGMA_REPO": "x"},
		"http archive": {"SIGMA_ARCHIVE_URL": "http://example.test/a"},
		"bad limit":    {"SIGMA_EVENT_LIMIT": "0"},
	} {
		if _, err := LoadConfig(env(m)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
