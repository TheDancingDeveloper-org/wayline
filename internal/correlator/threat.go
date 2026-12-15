package correlator

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// MapThreat is a threat verdict on a map node, from an active security
// decision or from generic threat annotations an enrichment plugin attached.
// It names no vendor: Source is whatever the decision or annotation says.
type MapThreat struct {
	Status    string     `json:"status"`
	Category  string     `json:"category,omitempty"`
	Source    string     `json:"source,omitempty"`
	Action    string     `json:"action,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Simulated bool       `json:"simulated,omitempty"`
	URL       string     `json:"url,omitempty"`
}

// ThreatReader is an optional part of the store: the active security
// decisions. BuildMap uses it when the store provides it.
type ThreatReader interface {
	ActiveDecisions(ctx context.Context) ([]plugin.SecurityDecision, error)
}

// decisionStatus names a decision's action as a map status.
func decisionStatus(action string) string {
	switch action {
	case plugin.ActionBlock:
		return "blocked"
	case plugin.ActionChallenge:
		return "challenged"
	}
	return "watching"
}

func actionRank(action string) int {
	switch action {
	case plugin.ActionBlock:
		return 3
	case plugin.ActionChallenge:
		return 2
	}
	return 1
}

// threatLabelPrefix is the annotation prefix for generic threat labels:
// annotation.threat_status, _category, _source, _action, _url, _expires_at.
const threatLabelPrefix = "annotation.threat_"

// threatStatuses are the values a generic annotation.<name>_status label may
// carry to count as a threat verdict. Other *_status labels (tunnel status,
// health) are not threats.
var threatStatuses = []string{"blocked", "banned", "challenged", "flagged", "malicious", "suspicious", "listed", "threat"}

// threatFromLabels reads a threat out of entity labels, or returns nil.
func threatFromLabels(labels map[string]string) *MapThreat {
	if st := strings.TrimSpace(labels[threatLabelPrefix+"status"]); st != "" {
		t := &MapThreat{Status: st, Category: labels[threatLabelPrefix+"category"], Source: labels[threatLabelPrefix+"source"],
			Action: labels[threatLabelPrefix+"action"], URL: safeURL(labels[threatLabelPrefix+"url"]),
			Simulated: strings.EqualFold(labels[threatLabelPrefix+"simulated"], "true")}
		if ts, err := time.Parse(time.RFC3339, labels[threatLabelPrefix+"expires_at"]); err == nil {
			t.ExpiresAt = &ts
		}
		return t
	}
	// annotation.<name>_status with a threat-like value: <name> is the source.
	var keys []string
	for k := range labels {
		if strings.HasPrefix(k, "annotation.") && strings.HasSuffix(k, "_status") {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := strings.ToLower(strings.TrimSpace(labels[k]))
		if !slices.Contains(threatStatuses, v) {
			continue
		}
		name := strings.TrimSuffix(strings.TrimPrefix(k, "annotation."), "_status")
		return &MapThreat{Status: v, Source: name, Category: labels["annotation."+name+"_category"],
			Action: labels["annotation."+name+"_action"], URL: safeURL(labels["annotation."+name+"_url"])}
	}
	return nil
}

// safeURL keeps only absolute http(s) URLs without credentials.
func safeURL(raw string) string {
	if plugin.SafeExternalURL(raw) {
		return raw
	}
	return ""
}

func (n *MapNode) addresses() []netip.Addr {
	out := make([]netip.Addr, 0, len(n.IPs)+1)
	for _, s := range n.IPs {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a.Unmap())
		}
	}
	if ip, ok := strings.CutPrefix(n.ID, "ip:"); ok {
		if a, err := netip.ParseAddr(ip); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// attachThreats sets Threat on every node an active decision covers (by the
// node's addresses or its id) and, failing that, on nodes whose labels carry
// a generic threat annotation. A decision wins over a label, and the
// strongest action wins among decisions.
// outlasts reports whether a stays in force longer than b; a permanent
// decision outlasts any timed one.
func outlasts(a, b plugin.SecurityDecision) bool {
	if a.Permanent() {
		return !b.Permanent()
	}
	return !b.Permanent() && a.ExpiresAt.After(b.ExpiresAt)
}

func attachThreats(nodes map[string]*MapNode, decisions []plugin.SecurityDecision) {
	type parsed struct {
		d  plugin.SecurityDecision
		p  netip.Prefix
		ok bool
	}
	ps := make([]parsed, 0, len(decisions))
	for _, d := range decisions {
		p, err := netip.ParsePrefix(d.Target)
		if err != nil {
			a, aerr := netip.ParseAddr(d.Target)
			if aerr != nil {
				ps = append(ps, parsed{d: d})
				continue
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		ps = append(ps, parsed{d: d, p: p, ok: true})
	}
	for _, n := range nodes {
		var best *plugin.SecurityDecision
		addrs := n.addresses()
		for i := range ps {
			pd := &ps[i]
			hit := n.ID == pd.d.Target || n.ID == "ip:"+pd.d.Target
			if !hit && pd.ok {
				hit = slices.ContainsFunc(addrs, pd.p.Contains)
			}
			if !hit {
				continue
			}
			if best == nil || actionRank(pd.d.Action) > actionRank(best.Action) ||
				(actionRank(pd.d.Action) == actionRank(best.Action) && outlasts(pd.d, *best)) {
				best = &pd.d
			}
		}
		if best != nil {
			var exp *time.Time // nil for a permanent decision
			if !best.Permanent() {
				t := best.ExpiresAt
				exp = &t
			}
			n.Threat = &MapThreat{Status: decisionStatus(best.Action), Category: best.Category, Source: best.Source,
				Action: best.Action, ExpiresAt: exp, Simulated: best.Simulated, URL: safeURL(best.ExternalURL)}
			continue
		}
		if t := threatFromLabels(n.Labels); t != nil {
			n.Threat = t
		}
	}
}
