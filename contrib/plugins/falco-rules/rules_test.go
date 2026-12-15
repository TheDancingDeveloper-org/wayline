package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const baseRules = `
- required_engine_version: 0.31.0
- list: miner_ports
  items: [ '25', '3333', 4444, "5000-5002" ]
- list: more_ports
  items: [ miner_ports, 9999 ]
- list: cyc_a
  items: [ cyc_b, a ]
- list: cyc_b
  items: [ cyc_a, b ]
- macro: spawned
  condition: evt.type = execve
- rule: Detect outbound connections to common miner pool ports
  desc: Miners talk to pool ports
  condition: evt.type = connect and fd.sport in (miner_ports)
  output: x
  priority: CRITICAL
  tags: [network, mitre_execution]
- rule: Read sensitive file untrusted
  desc: Reads /etc/shadow
  condition: open_read and sensitive_files
  output: y
  priority: WARNING
`

func parse(t *testing.T, docs ...string) *RuleSet {
	t.Helper()
	s := NewRuleSet()
	for i, d := range docs {
		if err := s.ParseFile(fmt.Sprintf("c%d", i), []byte(d)); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestParseListsMacrosRules(t *testing.T) {
	s := parse(t, baseRules)
	if got := strings.Join(s.ResolveList("miner_ports"), ","); got != "25,3333,4444,5000-5002" {
		t.Errorf("miner_ports = %s", got)
	}
	if got := strings.Join(s.ResolveList("more_ports"), ","); got != "25,3333,4444,5000-5002,9999" {
		t.Errorf("nested = %s", got)
	}
	if got := strings.Join(s.ResolveList("cyc_a"), ","); got != "a,b" && got != "b,a" {
		t.Errorf("cycle = %s", got)
	}
	if s.ResolveList("nope") != nil {
		t.Error("missing list should resolve to nil")
	}
	if s.Macros["spawned"].Condition != "evt.type = execve" {
		t.Errorf("macro = %+v", s.Macros["spawned"])
	}
	r := s.Rules["Detect outbound connections to common miner pool ports"]
	if r == nil || !r.Enabled || r.Priority != "CRITICAL" || len(r.Tags) != 2 || r.Source != "syscall" || r.Collection != "c0" {
		t.Fatalf("rule = %+v", r)
	}
	ports := s.ResolvePorts("miner_ports")
	if !portIn(ports, 5001) || !portIn(ports, 25) || portIn(ports, 5003) {
		t.Errorf("ports = %+v", ports)
	}
	if got := s.RuleList(); len(got) != 2 || got[1].Name != "Read sensitive file untrusted" {
		t.Errorf("order = %+v", got)
	}
}

func TestListAppendAndOverride(t *testing.T) {
	s := parse(t, baseRules, `
- list: miner_ports
  append: true
  items: [ '6666' ]
- list: more_ports
  override:
    items: append
  items: [ 1 ]
- macro: spawned
  condition: and proc.name = sh
  append: true
- macro: other
  condition: x
- macro: other
  override:
    condition: append
  condition: and y
`)
	if got := strings.Join(s.ResolveList("miner_ports"), ","); got != "25,3333,4444,5000-5002,6666" {
		t.Errorf("appended list = %s", got)
	}
	if got := s.ResolveList("more_ports"); got[len(got)-1] != "1" {
		t.Errorf("override-appended list = %v", got)
	}
	if got := s.Macros["spawned"].Condition; got != "evt.type = execve and proc.name = sh" {
		t.Errorf("appended macro = %q", got)
	}
	if got := s.Macros["other"].Condition; got != "x and y" {
		t.Errorf("override macro = %q", got)
	}
	// A list defined again without append replaces the old one.
	s = parse(t, baseRules, "- list: miner_ports\n  items: ['1']\n")
	if got := strings.Join(s.ResolveList("miner_ports"), ","); got != "1" {
		t.Errorf("replaced list = %s", got)
	}
}

func TestRuleOverrides(t *testing.T) {
	const name = "Detect outbound connections to common miner pool ports"
	s := parse(t, baseRules, `
- rule: `+name+`
  enabled: false
`)
	if s.Rules[name].Enabled || s.Rules[name].Condition == "" {
		t.Errorf("bare enabled:false = %+v", s.Rules[name])
	}
	s = parse(t, baseRules, `
- rule: `+name+`
  override:
    condition: append
    priority: replace
    enabled: replace
    tags: append
  condition: and not trusted
  priority: NOTICE
  enabled: false
  tags: [extra]
`)
	r := s.Rules[name]
	if r.Enabled || r.Priority != "NOTICE" || !strings.HasSuffix(r.Condition, "and not trusted") || !strings.HasPrefix(r.Condition, "evt.type") || len(r.Tags) != 3 {
		t.Errorf("override = %+v", r)
	}
	s = parse(t, baseRules, `
- rule: `+name+`
  append: true
  condition: and legacy
`)
	if !strings.HasSuffix(s.Rules[name].Condition, "and legacy") || s.Rules[name].Priority != "CRITICAL" {
		t.Errorf("legacy append = %+v", s.Rules[name])
	}
	// A plain redefinition replaces the fields it gives.
	s = parse(t, baseRules, "- rule: "+name+"\n  desc: new\n  condition: c2\n")
	if s.Rules[name].Desc != "new" || s.Rules[name].Condition != "c2" || len(s.RuleList()) != 2 {
		t.Errorf("redefine = %+v", s.Rules[name])
	}
}

func TestParseErrorLeavesSetUntouched(t *testing.T) {
	s := parse(t, baseRules)
	if err := s.ParseFile("bad", []byte("- list: [unclosed")); err == nil {
		t.Fatal("want an error")
	}
	if err := s.ParseFile("bad", []byte("- list: x\n  items: [[1, 2], 3]\n- list: y\n  items: [ {a: b} ]\n")); err == nil {
		t.Fatal("want an error for a mapping item")
	}
	if s.Lists["x"] != nil || len(s.RuleList()) != 2 {
		t.Errorf("set changed after a failed parse: %+v", s.Lists)
	}
	if err := s.ParseFile("ok", []byte("- list: z\n  items: [[1, 2], 3]\n")); err != nil || len(s.ResolveList("z")) != 3 {
		t.Errorf("nested sequence: %v %v", err, s.ResolveList("z"))
	}
}

func TestReadLocalAndBuild(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("falco_rules.yaml", baseRules)
	write("zz_local.yml", "- rule: Read sensitive file untrusted\n  enabled: false\n")
	write("notes.txt", "ignored")
	extra := filepath.Join(t.TempDir(), "extra.yaml")
	if err := os.WriteFile(extra, []byte("- list: miner_ports\n  append: true\n  items: ['7']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	write("falco-sandbox_rules.yaml", "- list: sandbox\n  items: [a]\n")
	files, err := ReadLocal(dir, []string{extra})
	if err != nil || len(files) != 4 || files[0].Collection != "falco_rules" || files[1].Collection != "falco-sandbox_rules" || files[3].Collection != "extra" {
		t.Fatalf("files = %+v, %v", files, err)
	}
	set, errs := BuildRuleSet(files)
	if len(errs) != 0 || set.Rules["Read sensitive file untrusted"].Enabled || len(set.ResolveList("miner_ports")) != 5 {
		t.Fatalf("set = %+v, %v", set, errs)
	}
	if _, err := ReadLocal(filepath.Join(dir, "missing"), nil); err == nil {
		t.Error("missing dir should fail")
	}
	if _, err := ReadLocal("", []string{filepath.Join(dir, "missing.yaml")}); err == nil {
		t.Error("missing file should fail")
	}
	big := write("big.yaml", strings.Repeat("#", maxFileBytes+1))
	if _, err := ReadLocal("", []string{big}); err == nil {
		t.Error("oversize file should fail")
	}
	_, errs = BuildRuleSet([]SourceFile{{Collection: "a", Data: []byte("- list: [")}, {Collection: "b", Data: []byte(baseRules)}})
	if len(errs) != 1 {
		t.Errorf("errs = %v", errs)
	}
}

func TestFetcherConditionalAndLastGood(t *testing.T) {
	var hits, conditional atomic.Int32
	mode := atomic.Value{}
	mode.Store("ok")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch mode.Load() {
		case "fail":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "big":
			_, _ = w.Write([]byte(strings.Repeat("#", maxFileBytes+10)))
		default:
			if r.Header.Get("If-None-Match") == `"v1"` {
				conditional.Add(1)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"v1"`)
			_, _ = w.Write([]byte(baseRules))
		}
	}))
	defer srv.Close()
	f := &Fetcher{URLs: []string{srv.URL + "/rules/falco_rules.yaml"}}
	ctx := context.Background()
	files, errs := f.Fetch(ctx)
	if len(errs) != 0 || len(files) != 1 || files[0].Collection != "falco_rules" {
		t.Fatalf("first fetch = %+v %v", files, errs)
	}
	files, errs = f.Fetch(ctx)
	if len(errs) != 0 || len(files) != 1 || conditional.Load() != 1 {
		t.Fatalf("second fetch = %+v %v (conditional %d)", files, errs, conditional.Load())
	}
	for _, m := range []string{"fail", "big"} {
		mode.Store(m)
		files, errs = f.Fetch(ctx)
		if len(errs) != 1 || len(files) != 1 || !strings.Contains(string(files[0].Data), "miner_ports") {
			t.Errorf("%s: last good not kept: %+v %v", m, files, errs)
		}
		if len(errs) == 1 && strings.Contains(errs[0].Error(), srv.URL) {
			t.Errorf("error leaks the URL: %v", errs[0])
		}
	}
	// With nothing cached a failure yields no file.
	g := &Fetcher{URLs: []string{srv.URL + "/x.yaml"}}
	if files, errs = g.Fetch(ctx); len(files) != 0 || len(errs) != 1 {
		t.Errorf("cold failure = %+v %v", files, errs)
	}
}

func TestValidateURL(t *testing.T) {
	for _, u := range upstreamURLs {
		if err := validateURL(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"http://x.example/a.yaml", "file:///etc/passwd", "https://u:p@x.example/a", "/rules.yaml", ""} {
		if validateURL(u) == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestPluginReloadKeepsLastGood(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "falco_rules.yaml")
	if err := os.WriteFile(path, []byte(baseRules), 0o600); err != nil {
		t.Fatal(err)
	}
	p := NewPlugin(Config{RulesDir: dir}, nil)
	if err := p.Reload(context.Background()); err != nil || p.Rules() == nil || len(p.Rules().Rules) != 2 {
		t.Fatalf("first reload: %v", err)
	}
	if err := os.WriteFile(path, []byte("- list: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Reload(context.Background()); err == nil {
		t.Fatal("want an error")
	}
	if len(p.Rules().Rules) != 2 {
		t.Error("last good rules were dropped")
	}
}
