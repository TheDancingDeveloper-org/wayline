package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func writeFile(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestParseHubYAML(t *testing.T) {
	c := parseHubYAML([]byte(`parsers:
  - crowdsecurity/nginx-logs
scenarios:
  - crowdsecurity/http-crawl-non_statics   # crawl
  - "crowdsecurity/http-probing"
author: crowdsecurity
description: "HTTP: base scenarios"
name: crowdsecurity/base-http-scenarios
`))
	if c.Name != "crowdsecurity/base-http-scenarios" || c.Description != "HTTP: base scenarios" {
		t.Fatalf("item = %+v", c)
	}
	if len(c.Scenarios) != 2 || c.Scenarios[0] != "crowdsecurity/http-crawl-non_statics" || c.Scenarios[1] != "crowdsecurity/http-probing" {
		t.Fatalf("scenarios = %v", c.Scenarios)
	}
	s := parseHubYAML([]byte("type: leaky\nname: crowdsecurity/ssh-bf\ndescription: 'Detect ssh bruteforce'\nfilter: \"evt.Meta.service == 'ssh'\"\n"))
	if s.Name != "crowdsecurity/ssh-bf" || s.Description != "Detect ssh bruteforce" {
		t.Fatalf("scenario = %+v", s)
	}
	if got := parseHubYAML([]byte("scenarios: [a/b, 'c/d']\n")).Scenarios; len(got) != 2 || got[1] != "c/d" {
		t.Fatalf("inline = %v", got)
	}
}

func hubFixture(t *testing.T) HubConfig {
	root := t.TempDir()
	cd, sd := filepath.Join(root, "collections"), filepath.Join(root, "scenarios")
	writeFile(t, cd, "sshd.yaml", "scenarios:\n  - crowdsecurity/ssh-bf\nname: crowdsecurity/sshd\ndescription: ssh\n")
	writeFile(t, cd, "whitelist.yaml", "parsers:\n  - crowdsecurity/whitelists\ndescription: wl\n")
	writeFile(t, cd, "notes.txt", "ignored")
	writeFile(t, sd, "ssh-bf.yaml", "name: crowdsecurity/ssh-bf\ndescription: ssh brute force\n")
	writeFile(t, sd, "lonely.yaml", "name: me/lonely\ndescription: standalone\n")
	return HubConfig{CollectionsDir: cd, ScenariosDir: sd}
}

func TestHubRulesGroupByCollection(t *testing.T) {
	rules, ok, err := hubFixture(t).HubRules()
	if !ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	by := map[string][]plugin.ExternalSecurityRule{}
	for _, r := range rules {
		by[r.Collection] = append(by[r.Collection], r)
	}
	if len(by["crowdsecurity/sshd"]) != 2 || by["crowdsecurity/sshd"][1].Description != "ssh brute force" {
		t.Fatalf("sshd = %+v", by["crowdsecurity/sshd"])
	}
	// A collection with no scenarios still appears, named from its file.
	if len(by["whitelist"]) != 1 || by["whitelist"][0].Category != "collection" {
		t.Fatalf("whitelist = %+v", by["whitelist"])
	}
	if len(by["other"]) != 1 || by["other"][0].Name != "me/lonely" {
		t.Fatalf("other = %+v", by["other"])
	}
}

func TestHubRulesUnavailable(t *testing.T) {
	h := HubConfig{CollectionsDir: filepath.Join(t.TempDir(), "no"), ScenariosDir: filepath.Join(t.TempDir(), "no")}
	if r, ok, err := h.HubRules(); ok || err != nil || r != nil {
		t.Fatalf("missing dirs: %v %v %v", r, ok, err)
	}
	off := false
	h = hubFixture(t)
	h.Enabled = &off
	if _, ok, _ := h.HubRules(); ok {
		t.Fatal("disabled hub was read")
	}
}

type fakeRulePusher struct{ got []plugin.ExternalSecurityRule }

func (f *fakeRulePusher) PushRules(_ context.Context, r []plugin.ExternalSecurityRule) (int, error) {
	f.got = r
	return len(r), nil
}

func TestPushRulesOnce(t *testing.T) {
	f := &fakeRulePusher{}
	n, ok, err := PushRulesOnce(context.Background(), hubFixture(t), f)
	if err != nil || !ok || n != 4 || len(f.got) != 4 {
		t.Fatalf("n=%d ok=%v err=%v got=%d", n, ok, err, len(f.got))
	}
	f = &fakeRulePusher{}
	if _, ok, _ := PushRulesOnce(context.Background(), HubConfig{CollectionsDir: "/nonexistent-a", ScenariosDir: "/nonexistent-b"}, f); ok || f.got != nil {
		t.Fatal("pushed without a hub")
	}
	// RunRulesPush returns on its own when the hub is absent.
	done := make(chan struct{})
	go func() {
		RunRulesPush(context.Background(), HubConfig{CollectionsDir: "/nonexistent-a", ScenariosDir: "/nonexistent-b"}, f, time.Hour, slog.Default())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunRulesPush did not stop")
	}
}

func TestLoadConfigHub(t *testing.T) {
	env := map[string]string{"CROWDSEC_LAPI_URL": "http://x:8080", "CROWDSEC_API_KEY": "k", "CROWDSEC_HUB_ENABLED": "false", "CROWDSEC_SCENARIOS_DIR": "/s"}
	c, err := LoadConfig(func(k string) string { return env[k] })
	if err != nil || c.Hub.Enabled == nil || *c.Hub.Enabled || c.Hub.ScenariosDir != "/s" || c.Hub.CollectionsDir != defaultCollectionsDir {
		t.Fatalf("hub config = %+v err=%v", c.Hub, err)
	}
}
