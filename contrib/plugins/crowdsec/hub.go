package main

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const (
	defaultCollectionsDir = "/etc/crowdsec/collections"
	defaultScenariosDir   = "/etc/crowdsec/scenarios"
	// otherCollection groups enabled scenarios that no collection lists.
	otherCollection = "other"
	maxHubFileBytes = 1 << 20
)

// HubConfig says where the enabled CrowdSec hub items are.
type HubConfig struct {
	// Enabled is nil to auto-detect: the hub is read when either directory
	// exists.
	Enabled        *bool
	CollectionsDir string
	ScenariosDir   string
}

// hubItem is the part of a collection or scenario YAML file the plugin uses.
type hubItem struct {
	Name        string
	Description string
	Scenarios   []string // collections only
}

// parseHubYAML reads the top-level scalar keys name and description and the
// top-level scenarios list of a hub YAML file. It is a small line parser, not
// a YAML implementation: nested keys, anchors and block scalars are ignored.
func parseHubYAML(data []byte) hubItem {
	var it hubItem
	inScenarios := false
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(raw, " \t\r")
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indented := line[0] == ' ' || line[0] == '\t'
		if !indented && !strings.HasPrefix(line, "- ") {
			inScenarios = false
			key, val, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			val = strings.TrimSpace(val)
			switch strings.TrimSpace(key) {
			case "name":
				it.Name = yamlScalar(val)
			case "description":
				it.Description = yamlScalar(val)
			case "scenarios":
				if val == "" {
					inScenarios = true
				} else if strings.HasPrefix(val, "[") {
					it.Scenarios = append(it.Scenarios, yamlInlineList(val)...)
				}
			}
			continue
		}
		if inScenarios && strings.HasPrefix(trim, "- ") {
			if s := yamlScalar(strings.TrimSpace(trim[2:])); s != "" {
				it.Scenarios = append(it.Scenarios, s)
			}
		}
	}
	return it
}

func yamlScalar(v string) string {
	if len(v) > 0 && (v[0] == '"' || v[0] == '\'') {
		q := v[0]
		if end := strings.IndexByte(v[1:], q); end >= 0 {
			return v[1 : 1+end]
		}
		return strings.Trim(v, `"'`)
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

func yamlInlineList(v string) []string {
	v = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(v, "["), "]"))
	var out []string
	for _, p := range strings.Split(v, ",") {
		if s := yamlScalar(strings.TrimSpace(p)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// readHubDir parses every YAML file directly in dir (symlinks followed, as
// enabled hub items are links into the hub). A missing dir returns fs.ErrNotExist.
func readHubDir(dir string) ([]hubItem, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []hubItem
	for _, e := range ents {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		path := filepath.Join(dir, e.Name())
		fi, err := os.Stat(path)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxHubFileBytes {
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		it := parseHubYAML(b)
		if it.Name == "" {
			it.Name = strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
		}
		out = append(out, it)
	}
	return out, nil
}

// buildHubRules turns enabled collections and scenarios into rules grouped by
// collection. A collection adds one header rule (category "collection") so one
// with no scenarios still shows; scenarios no collection lists go under
// "other".
func buildHubRules(collections, scenarios []hubItem) []plugin.ExternalSecurityRule {
	desc := map[string]string{}
	for _, s := range scenarios {
		desc[s.Name] = s.Description
	}
	var out []plugin.ExternalSecurityRule
	listed := map[string]bool{}
	sort.Slice(collections, func(i, j int) bool { return collections[i].Name < collections[j].Name })
	for _, c := range collections {
		out = append(out, plugin.ExternalSecurityRule{
			ID: "collection:" + c.Name, Collection: c.Name, Name: c.Name, Description: c.Description,
			Category: "collection", Enabled: true, ReadOnly: true,
		})
		seen := map[string]bool{}
		for _, s := range c.Scenarios {
			listed[s] = true
			if seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, plugin.ExternalSecurityRule{
				ID: c.Name + "#" + s, Collection: c.Name, Name: s, Description: desc[s],
				Category: "scenario", Enabled: true, ReadOnly: true,
			})
		}
	}
	for _, s := range scenarios {
		if listed[s.Name] {
			continue
		}
		listed[s.Name] = true
		out = append(out, plugin.ExternalSecurityRule{
			ID: otherCollection + "#" + s.Name, Collection: otherCollection, Name: s.Name, Description: s.Description,
			Category: "scenario", Enabled: true, ReadOnly: true,
		})
	}
	if len(out) > plugin.MaxExternalRules {
		out = out[:plugin.MaxExternalRules]
	}
	return out
}

// HubRules reads the enabled hub items. It returns ok=false, with no error,
// when the hub is switched off or its directories are absent.
func (h HubConfig) HubRules() (rules []plugin.ExternalSecurityRule, ok bool, err error) {
	if h.Enabled != nil && !*h.Enabled {
		return nil, false, nil
	}
	cols, cerr := readHubDir(h.CollectionsDir)
	scens, serr := readHubDir(h.ScenariosDir)
	for _, e := range []error{cerr, serr} {
		if e != nil && !errors.Is(e, fs.ErrNotExist) {
			err = e
		}
	}
	if errors.Is(cerr, fs.ErrNotExist) && errors.Is(serr, fs.ErrNotExist) {
		return nil, false, nil
	}
	if cerr != nil && serr != nil {
		return nil, false, err
	}
	return buildHubRules(cols, scens), true, err
}

// RulePusher sends the rules to Wayline; *pluginsdk.Client implements it.
type RulePusher interface {
	PushRules(ctx context.Context, rules []plugin.ExternalSecurityRule) (int, error)
}

// PushRulesOnce reads the hub and replaces Wayline's copy of the rules. When
// the hub is not available it does nothing and returns ok=false.
func PushRulesOnce(ctx context.Context, h HubConfig, c RulePusher) (n int, ok bool, err error) {
	rules, ok, rerr := h.HubRules()
	if !ok {
		return 0, false, rerr
	}
	n, err = c.PushRules(ctx, rules)
	return n, true, err
}

// RunRulesPush pushes the hub rules every interval until ctx is done. A hub
// that is not mounted is noted once and the loop ends: decisions and
// enrichment are unaffected.
func RunRulesPush(ctx context.Context, h HubConfig, c RulePusher, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	warned := false
	for {
		n, ok, err := PushRulesOnce(ctx, h, c)
		switch {
		case !ok && err == nil:
			log.Info("crowdsec hub not available; rules are not reported", "collections_dir", h.CollectionsDir, "scenarios_dir", h.ScenariosDir)
			return
		case err != nil && !warned:
			log.Warn("crowdsec rules push", "err", err)
			warned = true
		case err == nil:
			warned = false
			log.Debug("crowdsec rules pushed", "accepted", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
