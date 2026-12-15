package main

import (
	"fmt"
	"sort"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const maxDescription = 2000

// BuildCatalogue turns a rule set into the rules reported to Wayline,
// grouped by collection. Each collection gets a header entry. A rule the
// evaluator can check from network flows is a network-rule, enabled as the
// YAML says. Every other rule is a host-syscall rule: listed so operators see
// the whole upstream set, disabled, and marked as needing a host runtime, so
// a rule that is not being evaluated never looks like one that is.
func BuildCatalogue(set *RuleSet) []plugin.ExternalSecurityRule {
	if set == nil {
		return nil
	}
	var cols []string
	byCol := map[string][]*Rule{}
	for _, r := range set.RuleList() {
		if _, ok := byCol[r.Collection]; !ok {
			cols = append(cols, r.Collection)
		}
		byCol[r.Collection] = append(byCol[r.Collection], r)
	}
	sort.Strings(cols)

	used := map[string]bool{}
	var headers, network, host []plugin.ExternalSecurityRule
	for _, col := range cols {
		nNet := 0
		for _, r := range byCol[col] {
			out := plugin.ExternalSecurityRule{ID: uniqueID(used, ruleID(r.Name)), Collection: col, Name: r.Name}
			if d, ok := networkRule(r.Name); ok {
				out.Category = categoryNetwork
				out.Enabled = r.Enabled && d.ready(set)
				out.Description = clip(r.Desc, maxDescription)
				network = append(network, out)
				nNet++
				continue
			}
			out.Category = categoryHost
			out.Enabled = false
			out.Description = clip(r.Desc, maxDescription-len(hostSuffix)) + hostSuffix
			host = append(host, out)
		}
		headers = append(headers, plugin.ExternalSecurityRule{
			ID: uniqueID(used, "collection:"+col), Collection: col, Name: col, Category: "collection", Enabled: true,
			Description: fmt.Sprintf("%d rules, %d evaluated from network flows", len(byCol[col]), nNet),
		})
	}
	// Wayline takes at most MaxExternalRules; shed host rules before the rest.
	room := plugin.MaxExternalRules - len(headers) - len(network)
	if room < 0 {
		room = 0
		network = network[:max(0, plugin.MaxExternalRules-len(headers))]
	}
	if len(host) > room {
		host = host[:room]
	}
	out := append(append(headers, network...), host...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Collection < out[j].Collection })
	return out
}

func uniqueID(used map[string]bool, id string) string {
	if len(id) > 190 {
		id = id[:190]
	}
	cand := id
	for n := 2; used[cand]; n++ {
		cand = fmt.Sprintf("%s-%d", id, n)
	}
	used[cand] = true
	return cand
}

func clip(s string, n int) string {
	if n < 0 {
		n = 0
	}
	if len(s) <= n {
		return s
	}
	// Cut on a rune boundary.
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
