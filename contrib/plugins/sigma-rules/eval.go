package main

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const (
	categoryWeb         = "web-rule"
	categoryNetwork     = "network-rule"
	categoryUnsupported = "unsupported"
	unsupportedSuffix   = " [unsupported logsource/condition]"

	maxDescription = 2000
	maxSamples     = 10
	maxSampleLen   = 200
	maxSummary     = 1000
)

// EvalConfig tunes which rules fire and which sources are ignored.
type EvalConfig struct {
	MinLevel    string // minimum Wayline severity: low, medium, high or critical
	AllowIPs    []netip.Addr
	AllowCIDRs  []netip.Prefix
	DisabledIDs map[string]bool
	Cooldown    time.Duration
}

// severity maps a Sigma level to a Wayline severity. Informational folds into
// low; a missing or unknown level is medium.
func severity(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low", "informational":
		return "low"
	}
	return "medium"
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	}
	return 1
}

func normaliseMinLevel(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "":
		return "low", true
	case "informational":
		return "low", true
	case "low", "medium", "high", "critical":
		return s, true
	}
	return "", false
}

func ruleKey(r *SigmaRule) string {
	if r.ID != "" {
		return r.ID
	}
	return slug(r.Title)
}

func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func ruleID(r *SigmaRule) string {
	id := "sigma:" + ruleKey(r)
	if len(id) > 190 {
		id = id[:190]
	}
	return id
}

// Active reports whether the evaluator checks c: it must be evaluatable, not
// disabled and at or above the minimum level.
func (cfg EvalConfig) Active(c *Compiled) bool {
	if !c.Evaluatable || cfg.DisabledIDs[c.Rule.ID] || cfg.DisabledIDs[ruleID(c.Rule)] {
		return false
	}
	return severityRank(severity(c.Rule.Level)) >= severityRank(cfg.MinLevel)
}

func (cfg EvalConfig) allowed(a netip.Addr) bool {
	for _, ip := range cfg.AllowIPs {
		if ip == a {
			return true
		}
	}
	for _, p := range cfg.AllowCIDRs {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Telemetry is one read of Wayline's HTTP and flow events.
type Telemetry struct {
	HTTP  []plugin.HttpEvent
	Flows []plugin.FlowEvent
}

// Evaluator checks events against the active rules and remembers what it
// already reported within the cooldown.
type Evaluator struct {
	Cfg EvalConfig
	Now func() time.Time

	mu       sync.Mutex
	reported map[string]time.Time
}

type aggregate struct {
	c       *Compiled
	target  netip.Addr
	hits    int64
	first   time.Time
	last    time.Time
	paths   []string
	hosts   []string
	detail  string
	isFlows bool
}

// Evaluate returns one incident per (rule, source address) that matched.
func (ev *Evaluator) Evaluate(set *RuleSet, t Telemetry) []plugin.SecurityIncident {
	if set == nil {
		return nil
	}
	aggs := map[string]*aggregate{}
	var order []string
	add := func(c *Compiled, addr netip.Addr, when time.Time, detail, path, host string, flow bool) {
		k := ruleID(c.Rule) + "|" + addr.String()
		g := aggs[k]
		if g == nil {
			g = &aggregate{c: c, target: addr, first: when, last: when, detail: detail, isFlows: flow}
			aggs[k] = g
			order = append(order, k)
		}
		g.hits++
		if when.Before(g.first) {
			g.first = when
		}
		if when.After(g.last) {
			g.last = when
		}
		if path != "" && len(g.paths) < maxSamples && !contains(g.paths, path) {
			g.paths = append(g.paths, path)
		}
		if host != "" && len(g.hosts) < maxSamples && !contains(g.hosts, host) {
			g.hosts = append(g.hosts, host)
		}
	}
	for _, c := range set.Rules {
		if !ev.Cfg.Active(c) {
			continue
		}
		switch c.Kind {
		case KindWeb:
			for _, h := range t.HTTP {
				addr, err := netip.ParseAddr(h.ClientIP)
				if err != nil {
					continue
				}
				addr = addr.Unmap()
				if ev.Cfg.allowed(addr) || !c.Match(WebEvent{h}) {
					continue
				}
				stem, _, _ := strings.Cut(h.Path, "?")
				add(c, addr, h.Time, fmt.Sprintf("%s %s%s", h.Method, h.Host, clip(stem, maxSampleLen)), clip(stem, maxSampleLen), h.Host, false)
			}
		case KindFlow:
			for _, f := range t.Flows {
				src, err1 := netip.ParseAddr(f.SrcIP)
				dst, err2 := netip.ParseAddr(f.DstIP)
				if err1 != nil || err2 != nil {
					continue
				}
				src, dst = src.Unmap(), dst.Unmap()
				if ev.Cfg.allowed(src) || ev.Cfg.allowed(dst) || !c.Match(FlowView{f}) {
					continue
				}
				add(c, src, f.Time, fmt.Sprintf("%s:%d/%s", dst, f.DstPort, f.Protocol), "", "", true)
			}
		}
	}
	out := make([]plugin.SecurityIncident, 0, len(aggs))
	for _, k := range order {
		out = append(out, aggs[k].incident())
	}
	return out
}

func (g *aggregate) incident() plugin.SecurityIncident {
	r := g.c.Rule
	cat := categoryWeb
	if g.isFlows {
		cat = categoryNetwork
	}
	sev := severity(r.Level)
	sum := fmt.Sprintf("Sigma %s: %s (%d hit(s), e.g. %s)", sev, r.Title, g.hits, g.detail)
	inc := plugin.SecurityIncident{
		RuleID: ruleID(r), Category: cat, Severity: sev, Target: g.target.String(),
		Summary: clip(sum, maxSummary), Domains: nonNil(g.hosts), SamplePaths: nonNil(g.paths),
		HitCount: g.hits, FirstSeen: g.first, LastSeen: g.last,
	}
	return inc
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// Fresh drops incidents already reported within the cooldown and remembers
// the rest.
func (ev *Evaluator) Fresh(in []plugin.SecurityIncident) []plugin.SecurityIncident {
	now := time.Now
	if ev.Now != nil {
		now = ev.Now
	}
	ev.mu.Lock()
	defer ev.mu.Unlock()
	if ev.reported == nil {
		ev.reported = map[string]time.Time{}
	}
	t := now()
	for k, at := range ev.reported {
		if t.Sub(at) >= ev.Cfg.Cooldown {
			delete(ev.reported, k)
		}
	}
	var out []plugin.SecurityIncident
	for _, inc := range in {
		k := inc.RuleID + "|" + inc.Target
		if _, dup := ev.reported[k]; dup {
			continue
		}
		ev.reported[k] = t
		out = append(out, inc)
	}
	return out
}

// ---- catalogue ----

// BuildCatalogue turns the rule set into the rules reported to Wayline,
// grouped by collection with one header per group. Evaluatable rules are a
// web-rule or network-rule, enabled unless disabled by configuration or below
// the minimum level. Every other rule is listed as unsupported and disabled,
// so a rule that is not being evaluated never looks like one that is.
func BuildCatalogue(set *RuleSet, cfg EvalConfig) []plugin.ExternalSecurityRule {
	if set == nil {
		return nil
	}
	byCol := map[string][]*Compiled{}
	var cols []string
	for _, c := range set.Rules {
		col := c.Rule.Collection
		if col == "" {
			col = "local"
		}
		if _, ok := byCol[col]; !ok {
			cols = append(cols, col)
		}
		byCol[col] = append(byCol[col], c)
	}
	sort.Strings(cols)

	used := map[string]bool{}
	var headers, live, unsupported []plugin.ExternalSecurityRule
	for _, col := range cols {
		nLive := 0
		for _, c := range byCol[col] {
			r := c.Rule
			out := plugin.ExternalSecurityRule{ID: uniqueID(used, ruleID(r)), Collection: col, Name: clip(r.Title, 200), Version: r.Status}
			desc := describe(r)
			if c.Evaluatable {
				out.Category = categoryWeb
				if c.Kind == KindFlow {
					out.Category = categoryNetwork
				}
				out.Enabled = cfg.Active(c)
				out.Description = clip(desc, maxDescription)
				live = append(live, out)
				nLive++
				continue
			}
			out.Category, out.Enabled = categoryUnsupported, false
			out.Description = clip(desc+" — "+c.Reason, maxDescription-len(unsupportedSuffix)) + unsupportedSuffix
			unsupported = append(unsupported, out)
		}
		headers = append(headers, plugin.ExternalSecurityRule{
			ID: uniqueID(used, "collection:"+col), Collection: col, Name: col, Category: "collection", Enabled: true,
			Description: fmt.Sprintf("%d rules, %d evaluated from Wayline telemetry", len(byCol[col]), nLive),
		})
	}
	// Wayline takes at most MaxExternalRules; shed unsupported rules first.
	room := plugin.MaxExternalRules - len(headers) - len(live)
	if room < 0 {
		room = 0
		live = live[:max(0, plugin.MaxExternalRules-len(headers))]
	}
	if len(unsupported) > room {
		unsupported = unsupported[:room]
	}
	out := append(append(headers, live...), unsupported...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Collection < out[j].Collection })
	return out
}

func describe(r *SigmaRule) string {
	d := r.Description
	if r.Level != "" {
		d += fmt.Sprintf(" Level: %s.", r.Level)
	}
	if len(r.Tags) > 0 {
		d += " Tags: " + strings.Join(r.Tags, ", ") + "."
	}
	return strings.TrimSpace(d)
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
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
