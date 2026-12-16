package security

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Bounds on an ignore rule's fields.
const (
	maxIgnoreName    = 200
	maxIgnoreReason  = 1024
	maxIgnoreRuleID  = 200
	maxIgnoreSource  = 100
	maxIgnoreEntries = 100
	maxIgnoreEntry   = 253
)

// ValidateIgnoreRule checks r and rewrites its matchers into canonical form
// (masked CIDRs, trimmed and de-duplicated lists, never nil). It does not
// touch identity, source or counters.
func ValidateIgnoreRule(r *plugin.SecurityIgnoreRule) error {
	r.Name = strings.TrimSpace(r.Name)
	r.Reason = strings.TrimSpace(r.Reason)
	r.RuleID = strings.TrimSpace(r.RuleID)
	r.IncidentSource = strings.TrimSpace(r.IncidentSource)
	switch {
	case r.Name == "" || len(r.Name) > maxIgnoreName:
		return invalidf("name is required (at most %d characters)", maxIgnoreName)
	case len(r.Reason) > maxIgnoreReason:
		return invalidf("reason is too long (at most %d characters)", maxIgnoreReason)
	case len(r.RuleID) > maxIgnoreRuleID:
		return invalidf("rule_id is too long (at most %d characters)", maxIgnoreRuleID)
	case len(r.IncidentSource) > maxIgnoreSource:
		return invalidf("incident_source is too long (at most %d characters)", maxIgnoreSource)
	case strings.Contains(strings.TrimSuffix(r.RuleID, "*"), "*"):
		return invalidf("rule_id may only use a trailing * glob")
	}
	var err error
	if r.TargetCIDRs, err = canonCIDRs("target_cidrs", r.TargetCIDRs); err != nil {
		return err
	}
	if r.DestCIDRs, err = canonCIDRs("dest_cidrs", r.DestCIDRs); err != nil {
		return err
	}
	if r.HostPrefixes, err = canonStrings("host_prefixes", r.HostPrefixes); err != nil {
		return err
	}
	if r.PathPrefixes, err = canonStrings("path_prefixes", r.PathPrefixes); err != nil {
		return err
	}
	if r.Domains, err = canonStrings("domains", r.Domains); err != nil {
		return err
	}
	for _, d := range r.Domains {
		if body := strings.TrimPrefix(d, "*."); body == "" || strings.Contains(body, "*") {
			return invalidf("domains: %q must be a name or *.name", d)
		}
	}
	if len(r.DestPorts) > maxIgnoreEntries {
		return invalidf("dest_ports has too many entries")
	}
	ports := make([]int, 0, len(r.DestPorts))
	for _, p := range r.DestPorts {
		if p < 1 || p > 65535 {
			return invalidf("dest_ports: %d is not a port between 1 and 65535", p)
		}
		if !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	r.DestPorts = ports
	if r.RuleID == "" && r.IncidentSource == "" && len(r.TargetCIDRs) == 0 && len(r.HostPrefixes) == 0 &&
		len(r.DestCIDRs) == 0 && len(r.DestPorts) == 0 && len(r.Domains) == 0 && len(r.PathPrefixes) == 0 {
		return invalidf("an ignore rule needs at least one matcher")
	}
	if r.ExpiresAt != nil {
		t := r.ExpiresAt.UTC()
		r.ExpiresAt = &t
	}
	return nil
}

func canonStrings(field string, in []string) ([]string, error) {
	if len(in) > maxIgnoreEntries {
		return nil, invalidf("%s has too many entries (at most %d)", field, maxIgnoreEntries)
	}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || len(v) > maxIgnoreEntry {
			return nil, invalidf("%s: entries must be non-empty and at most %d characters", field, maxIgnoreEntry)
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

func canonCIDRs(field string, in []string) ([]string, error) {
	if len(in) > maxIgnoreEntries {
		return nil, invalidf("%s has too many entries (at most %d)", field, maxIgnoreEntries)
	}
	out := make([]string, 0, len(in))
	for _, v := range in {
		p, err := ignorePrefix(v)
		if err != nil {
			return nil, invalidf("%s: %q is not an IP or CIDR", field, v)
		}
		c := p.String()
		if p.Bits() == p.Addr().BitLen() {
			c = p.Addr().String()
		}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out, nil
}

// ignorePrefix parses an address or CIDR into a masked, unmapped prefix.
func ignorePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	bits := p.Bits()
	if p.Addr().Is4In6() {
		bits -= 96
		if bits < 0 {
			return netip.Prefix{}, fmt.Errorf("invalid prefix")
		}
	}
	return netip.PrefixFrom(p.Addr().Unmap(), bits).Masked(), nil
}

func prefixesContain(list []string, a netip.Addr) bool {
	for _, c := range list {
		if p, err := ignorePrefix(c); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// IgnoreActive reports whether r can match at now.
func IgnoreActive(r plugin.SecurityIgnoreRule, now time.Time) bool {
	return r.Enabled && (r.ExpiresAt == nil || r.ExpiresAt.After(now))
}

// IgnoreOutcome is what one rule does to one incident.
type IgnoreOutcome struct {
	// Matched is true when the rule applies at all.
	Matched bool
	// Suppress is true when nothing of the incident is left to report.
	Suppress bool
	// Paths are the sample paths left after stripping the ones the rule ignores.
	Paths []string
}

// parseDest parses a sample path of the form ip:port[/proto].
func parseDest(p string) (netip.Addr, int, bool) {
	p = strings.TrimSpace(p)
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[:i]
	}
	ap, err := netip.ParseAddrPort(p)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	return ap.Addr().Unmap(), int(ap.Port()), true
}

func matchDomain(patterns []string, d string) bool {
	d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
	for _, p := range patterns {
		p = strings.ToLower(p)
		if rest, ok := strings.CutPrefix(p, "*."); ok {
			if strings.HasSuffix(d, "."+rest) {
				return true
			}
		} else if d == p {
			return true
		}
	}
	return false
}

func hasPrefixFold(s string, prefixes []string) bool {
	s = strings.ToLower(s)
	for _, p := range prefixes {
		if strings.HasPrefix(s, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

// EvaluateIgnore applies r to inc at now. Every populated matcher must hold.
// Matchers over sample_paths (dest_cidrs, dest_ports, path_prefixes) strip the
// entries they cover; the incident is suppressed only when none remain.
func EvaluateIgnore(r plugin.SecurityIgnoreRule, inc plugin.SecurityIncident, now time.Time) IgnoreOutcome {
	var none IgnoreOutcome
	if !IgnoreActive(r, now) {
		return none
	}
	if r.RuleID != "" {
		if prefix, glob := strings.CutSuffix(r.RuleID, "*"); glob {
			if !strings.HasPrefix(inc.RuleID, prefix) {
				return none
			}
		} else if inc.RuleID != r.RuleID {
			return none
		}
	}
	if r.IncidentSource != "" && !strings.EqualFold(inc.Source, r.IncidentSource) {
		return none
	}
	if len(r.TargetCIDRs) > 0 {
		tp, err := ignorePrefix(inc.Target)
		if err != nil {
			return none
		}
		ok := false
		for _, c := range r.TargetCIDRs {
			if p, err := ignorePrefix(c); err == nil && p.Bits() <= tp.Bits() && p.Contains(tp.Addr()) {
				ok = true
				break
			}
		}
		if !ok {
			return none
		}
	}
	if len(r.HostPrefixes) > 0 {
		if len(inc.Hosts) == 0 {
			return none
		}
		for _, h := range inc.Hosts {
			if !hasPrefixFold(h, r.HostPrefixes) {
				return none
			}
		}
	}
	if len(r.Domains) > 0 {
		if len(inc.Domains) == 0 {
			return none
		}
		for _, d := range inc.Domains {
			if !matchDomain(r.Domains, d) {
				return none
			}
		}
	}
	if len(r.DestCIDRs) == 0 && len(r.DestPorts) == 0 && len(r.PathPrefixes) == 0 {
		return IgnoreOutcome{Matched: true, Suppress: true, Paths: inc.SamplePaths}
	}
	remaining := make([]string, 0, len(inc.SamplePaths))
	stripped := 0
	for _, p := range inc.SamplePaths {
		if pathIgnored(r, p) {
			stripped++
		} else {
			remaining = append(remaining, p)
		}
	}
	if stripped == 0 {
		return none
	}
	return IgnoreOutcome{Matched: true, Suppress: len(remaining) == 0, Paths: remaining}
}

// pathIgnored reports whether every sample-path matcher of r covers p.
func pathIgnored(r plugin.SecurityIgnoreRule, p string) bool {
	if len(r.PathPrefixes) > 0 && !hasPrefixFold(p, r.PathPrefixes) {
		return false
	}
	if len(r.DestCIDRs) == 0 && len(r.DestPorts) == 0 {
		return true
	}
	addr, port, ok := parseDest(p)
	if !ok {
		return false
	}
	if len(r.DestCIDRs) > 0 && !prefixesContain(r.DestCIDRs, addr) {
		return false
	}
	return len(r.DestPorts) == 0 || slices.Contains(r.DestPorts, port)
}

// IgnoreNote is the note a dismissed incident carries.
func IgnoreNote(r plugin.SecurityIgnoreRule) string {
	return "suppressed by ignore rule " + r.ID + " (" + r.Name + ")"
}

// ApplyIgnorePatch returns r with patch applied. Nothing is validated here.
func ApplyIgnorePatch(r plugin.SecurityIgnoreRule, p plugin.SecurityIgnorePatch) (plugin.SecurityIgnoreRule, error) {
	if p.Name != nil {
		r.Name = *p.Name
	}
	if p.Reason != nil {
		r.Reason = *p.Reason
	}
	if p.Enabled != nil {
		r.Enabled = *p.Enabled
	}
	if p.RuleID != nil {
		r.RuleID = *p.RuleID
	}
	if p.IncidentSource != nil {
		r.IncidentSource = *p.IncidentSource
	}
	if p.TargetCIDRs != nil {
		r.TargetCIDRs = *p.TargetCIDRs
	}
	if p.HostPrefixes != nil {
		r.HostPrefixes = *p.HostPrefixes
	}
	if p.DestCIDRs != nil {
		r.DestCIDRs = *p.DestCIDRs
	}
	if p.DestPorts != nil {
		r.DestPorts = *p.DestPorts
	}
	if p.Domains != nil {
		r.Domains = *p.Domains
	}
	if p.PathPrefixes != nil {
		r.PathPrefixes = *p.PathPrefixes
	}
	switch {
	case p.ClearExpiresAt || (p.ExpiresAt != nil && strings.TrimSpace(*p.ExpiresAt) == ""):
		r.ExpiresAt = nil
	case p.ExpiresAt != nil:
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(*p.ExpiresAt))
		if err != nil {
			return r, invalidf("expires_at must be an RFC3339 time")
		}
		t = t.UTC()
		r.ExpiresAt = &t
	}
	return r, nil
}
