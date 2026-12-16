package security

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Built-in rule ids.
const (
	RuleMultiDomainScanner = "multi-domain-scanner"
	RuleHTTP4xxSpray       = "http-4xx-spray"
	RuleAuthBruteforce     = "auth-bruteforce"
	RulePortScanBurst      = "port-scan-burst"
)

// probePaths are request paths that only a scanner asks for. A request path
// matches when it equals one of them or starts with it, so "/.env" also
// catches "/.env.local" and "/wp-admin" catches "/wp-admin/setup.php".
var probePaths = []string{
	"/.env", "/.git", "/wp-login.php", "/wp-admin", "/xmlrpc.php", "/actuator", "/phpmyadmin",
	"/cgi-bin", "/boaform", "/hnap1", "/vendor/phpunit", "/.aws/credentials",
}

// authPathHints mark paths where a failed request is a failed login or token
// check rather than an ordinary miss.
var authPathHints = []string{
	"login", "signin", "sign-in", "auth", "token", "session", "oauth", "password", "xmlrpc", "/api/",
}

const sampleLimit = 10

// BuiltinRules returns the built-in rules with cfg's overrides applied. Every
// rule defaults to observe mode: the detector records and never enforces.
func BuiltinRules(cfg config.Security) []plugin.SecurityRule {
	rules := []plugin.SecurityRule{
		{ID: RuleMultiDomainScanner, Name: "Multi-domain scanner", Category: "scanner", Enabled: true, Mode: plugin.ModeObserve,
			Description: "A client probes well-known sensitive paths (.env, .git, wp-login.php, ...) on two or more domains, or ten or more times on one.",
			WindowSec:   300, Threshold: 10, MinDomains: 2, Action: plugin.ActionBlock, TTLSec: 3600},
		{ID: RuleHTTP4xxSpray, Name: "HTTP 403/404 spray", Category: "scanner", Enabled: true, Mode: plugin.ModeObserve,
			Description: "A client collects many 403/404 responses across many distinct paths (content discovery).",
			WindowSec:   300, Threshold: 30, Action: plugin.ActionBlock, TTLSec: 3600},
		{ID: RuleAuthBruteforce, Name: "Authentication brute force", Category: "bruteforce", Enabled: true, Mode: plugin.ModeObserve,
			Description: "A client collects many 401/403/429 responses on login, auth or API paths.",
			WindowSec:   300, Threshold: 20, Action: plugin.ActionBlock, TTLSec: 3600},
		{ID: RulePortScanBurst, Name: "Port scan burst", Category: "portscan", Enabled: true, Mode: plugin.ModeObserve,
			Description: "An external source probes many distinct destination ports in L3/L4 flows.",
			WindowSec:   300, Threshold: 15, Action: plugin.ActionBlock, TTLSec: 3600},
	}
	for i := range rules {
		o, ok := cfg.Rules[rules[i].ID]
		if !ok {
			continue
		}
		if o.Enabled != nil {
			rules[i].Enabled = *o.Enabled
		}
		if o.Mode != "" {
			rules[i].Mode = o.Mode
		}
		if o.Threshold > 0 {
			rules[i].Threshold = o.Threshold
		}
		if o.MinDomains > 0 {
			rules[i].MinDomains = o.MinDomains
		}
		if o.Window > 0 {
			rules[i].WindowSec = int(o.Window.Seconds())
		}
		switch {
		case o.TTLNever:
			rules[i].TTLSec = 0
		case o.TTL > 0:
			rules[i].TTLSec = int(o.TTL.Seconds())
		}
		if o.Action != "" {
			rules[i].Action = o.Action
		}
	}
	return rules
}

// Finding is one client a rule fired on.
type Finding struct {
	Target  string
	Hits    int64
	Domains []string
	Hosts   []string
	Paths   []string
	First   time.Time
	Last    time.Time
	Summary string
}

type tally struct {
	hits    int64
	domains map[string]bool
	hosts   map[string]bool
	paths   map[string]bool
	ports   map[int]bool
	first   time.Time
	last    time.Time
}

func (t *tally) add(at time.Time) {
	t.hits++
	if t.first.IsZero() || at.Before(t.first) {
		t.first = at
	}
	if at.After(t.last) {
		t.last = at
	}
}

type tallies map[string]*tally

func (m tallies) get(ip string) *tally {
	t := m[ip]
	if t == nil {
		t = &tally{domains: map[string]bool{}, hosts: map[string]bool{}, paths: map[string]bool{}, ports: map[int]bool{}}
		m[ip] = t
	}
	return t
}

func (t *tally) finding(ip, summary string) Finding {
	f := Finding{Target: ip, Hits: t.hits, First: t.first, Last: t.last, Summary: summary}
	for d := range t.domains {
		f.Domains = append(f.Domains, d)
	}
	for h := range t.hosts {
		f.Hosts = append(f.Hosts, h)
	}
	for p := range t.paths {
		f.Paths = append(f.Paths, p)
	}
	slices.Sort(f.Hosts)
	slices.Sort(f.Domains)
	slices.Sort(f.Paths)
	if len(f.Paths) > sampleLimit {
		f.Paths = f.Paths[:sampleLimit]
	}
	return f
}

// HostNames resolves an address to the name of the host that holds it. A nil
// HostNames resolves nothing.
type HostNames map[string]string

// Name returns the host name for ip, or "".
func (h HostNames) Name(ip string) string {
	if h == nil || ip == "" {
		return ""
	}
	return h[normIP(ip)]
}

// addHTTP records the hosts an HTTP event touched: the observer that saw it
// and the upstream that served it. A raw upstream address is kept only when
// nothing names the event's host, so it does not add noise.
func (t *tally) addHTTP(e plugin.HttpEvent, names HostNames) {
	t.domains[strings.ToLower(e.Host)] = true
	t.paths[e.Path] = true
	if e.Observer != "" {
		t.hosts[e.Observer] = true
	}
	if n := names.Name(e.UpstreamIP); n != "" {
		t.hosts[n] = true
	} else if e.Observer == "" && e.UpstreamIP != "" {
		t.hosts[e.UpstreamIP] = true
	}
}

func sortFindings(fs []Finding) []Finding {
	slices.SortFunc(fs, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(b.Hits, a.Hits), strings.Compare(a.Target, b.Target))
	})
	return fs
}

// clientIP returns the event's client address when it is an external
// address worth watching, canonicalized, else "". Backend-side events repeat
// what the edge saw and carry the proxy's address, so they are skipped.
func clientIP(e plugin.HttpEvent) string {
	if e.Side == "backend" || !IsExternal(e.ClientIP) {
		return ""
	}
	c, _, err := plugin.ParseTarget(e.ClientIP)
	if err != nil {
		return ""
	}
	return c
}

func inWindow(t, from, to time.Time) bool { return !t.Before(from) && !t.After(to) }

func isProbe(path string) bool {
	p := strings.ToLower(path)
	return slices.ContainsFunc(probePaths, func(s string) bool { return strings.HasPrefix(p, s) })
}

func isAuthPath(path string) bool {
	p := strings.ToLower(path) + "/"
	return slices.ContainsFunc(authPathHints, func(s string) bool { return strings.Contains(p, s) })
}

// DetectScanners applies multi-domain-scanner to events in [from, to].
func DetectScanners(r plugin.SecurityRule, events []plugin.HttpEvent, from, to time.Time, names HostNames) []Finding {
	m := tallies{}
	for _, e := range events {
		if !inWindow(e.Time, from, to) || !isProbe(e.Path) {
			continue
		}
		ip := clientIP(e)
		if ip == "" {
			continue
		}
		t := m.get(ip)
		t.add(e.Time)
		t.addHTTP(e, names)
	}
	var out []Finding
	for ip, t := range m {
		if (r.MinDomains > 0 && len(t.domains) >= r.MinDomains) || t.hits >= int64(r.Threshold) {
			out = append(out, t.finding(ip, fmt.Sprintf("%d probe requests for sensitive paths across %d domain(s)", t.hits, len(t.domains))))
		}
	}
	return sortFindings(out)
}

// DetectSpray applies http-4xx-spray: Threshold 403/404 responses across at
// least half as many distinct paths.
func DetectSpray(r plugin.SecurityRule, events []plugin.HttpEvent, from, to time.Time, names HostNames) []Finding {
	m := tallies{}
	for _, e := range events {
		if !inWindow(e.Time, from, to) || (e.Status != 403 && e.Status != 404) {
			continue
		}
		ip := clientIP(e)
		if ip == "" {
			continue
		}
		t := m.get(ip)
		t.add(e.Time)
		t.addHTTP(e, names)
	}
	minPaths := max(r.Threshold/2, 1)
	var out []Finding
	for ip, t := range m {
		if t.hits >= int64(r.Threshold) && len(t.paths) >= minPaths {
			out = append(out, t.finding(ip, fmt.Sprintf("%d 403/404 responses across %d distinct paths", t.hits, len(t.paths))))
		}
	}
	return sortFindings(out)
}

// DetectBruteforce applies auth-bruteforce: Threshold 401/403/429 responses on
// auth, login or API paths.
func DetectBruteforce(r plugin.SecurityRule, events []plugin.HttpEvent, from, to time.Time, names HostNames) []Finding {
	m := tallies{}
	for _, e := range events {
		if !inWindow(e.Time, from, to) || (e.Status != 401 && e.Status != 403 && e.Status != 429) || !isAuthPath(e.Path) {
			continue
		}
		ip := clientIP(e)
		if ip == "" {
			continue
		}
		t := m.get(ip)
		t.add(e.Time)
		t.addHTTP(e, names)
	}
	var out []Finding
	for ip, t := range m {
		if t.hits >= int64(r.Threshold) {
			out = append(out, t.finding(ip, fmt.Sprintf("%d failed authentication-style responses (401/403/429)", t.hits)))
		}
	}
	return sortFindings(out)
}

// ephemeralPortMin is the start of the range clients draw source ports from
// (the IANA/Linux ephemeral range). Return traffic from a server lands there.
const ephemeralPortMin = 32768

// flowKey identifies one local host and port talking to one remote host.
type flowKey struct {
	remote, local string
	localPort     int
}

func normIP(s string) string {
	ip, _, err := plugin.ParseTarget(s)
	if err != nil {
		return s
	}
	return ip
}

// outboundIndex records, for flows our side started in [from, to], the remote
// ports each (remote, local, local port) reached. A zero remote port means the
// collector did not report one.
func outboundIndex(flows []plugin.FlowEvent, from, to time.Time) map[flowKey]map[int]bool {
	idx := map[flowKey]map[int]bool{}
	for _, f := range flows {
		if !inWindow(f.Time, from, to) || IsExternal(f.SrcIP) || !IsExternal(f.DstIP) {
			continue
		}
		k := flowKey{remote: normIP(f.DstIP), local: normIP(f.SrcIP), localPort: f.SrcPort}
		if idx[k] == nil {
			idx[k] = map[int]bool{}
		}
		idx[k][f.DstPort] = true
	}
	return idx
}

// natPortMin is the lowest port a FreeBSD/Windows/Linux NAT or client picks
// as a source port.
const natPortMin = 1024

// Probe-size limits. A scan probe is a bare SYN/UDP datagram of tens of bytes;
// a flow above either limit is data transfer, not a probe.
const (
	maxProbeFlowBytes   = 8192
	maxProbeBytesPerPkt = 256
)

// servicePorts are remote server ports above 1024 that commonly answer
// outbound connections.
var servicePorts = map[int]bool{1194: true, 3478: true, 8080: true, 8443: true, 51820: true}

// isServicePort reports whether p is a well-known or common server port.
func isServicePort(p int) bool {
	return (p > 0 && p <= natPortMin) || servicePorts[p]
}

// isBulkFlow reports whether f carries too much data to be a scan probe.
func isBulkFlow(f plugin.FlowEvent) bool {
	if f.Bytes > maxProbeFlowBytes {
		return true
	}
	return f.Packets > 0 && f.Bytes/f.Packets > maxProbeBytesPerPkt
}

// isReturnFlow reports whether an inbound flow answers a connection our side
// opened: it reverses an outbound flow of the same window, or it is addressed
// to an ephemeral client port from a non-ephemeral (or unreported) source port.
func isReturnFlow(f plugin.FlowEvent, out map[flowKey]map[int]bool) bool {
	if f.DstPort >= ephemeralPortMin && f.SrcPort < ephemeralPortMin {
		return true
	}
	// FreeBSD pf (OPNsense) draws NAT source ports from 1024..65535, so a
	// server's reply can land below the Linux ephemeral range.
	if f.DstPort >= natPortMin && isServicePort(f.SrcPort) {
		return true
	}
	ports := out[flowKey{remote: normIP(f.SrcIP), local: normIP(f.DstIP), localPort: f.DstPort}]
	return ports != nil && (f.SrcPort == 0 || ports[f.SrcPort] || ports[0])
}

// DetectPortScans applies port-scan-burst: an external source reaching
// Threshold distinct destination ports. Egress flows are skipped: their
// source is ours. So is return traffic of connections we opened, which would
// otherwise look like a source probing many ephemeral ports.
func DetectPortScans(r plugin.SecurityRule, flows []plugin.FlowEvent, from, to time.Time, names HostNames) []Finding {
	m := tallies{}
	out := outboundIndex(flows, from, to)
	for _, f := range flows {
		if !inWindow(f.Time, from, to) || f.DstPort <= 0 || f.Direction == model.DirectionEgress || !IsExternal(f.SrcIP) || IsExternal(f.DstIP) {
			continue
		}
		if isBulkFlow(f) || isReturnFlow(f, out) {
			continue
		}
		ip, _, err := plugin.ParseTarget(f.SrcIP)
		if err != nil {
			continue
		}
		t := m.get(ip)
		t.add(f.Time)
		t.ports[f.DstPort] = true
		if f.Observer != "" {
			t.hosts[f.Observer] = true
		}
		if n := names.Name(f.DstIP); n != "" {
			t.hosts[n] = true
		} else if dst := normIP(f.DstIP); dst != "" {
			t.hosts[dst] = true
		}
	}
	var res []Finding
	for ip, t := range m {
		if len(t.ports) >= r.Threshold {
			f := t.finding(ip, fmt.Sprintf("%d distinct destination ports probed", len(t.ports)))
			ports := make([]int, 0, len(t.ports))
			for p := range t.ports {
				ports = append(ports, p)
			}
			slices.Sort(ports)
			for _, p := range ports[:min(len(ports), sampleLimit)] {
				f.Paths = append(f.Paths, fmt.Sprintf("port %d", p))
			}
			f.Hits = int64(len(t.ports))
			res = append(res, f)
		}
	}
	return sortFindings(res)
}

// severityFor grades an incident. Rules start at medium (auth-bruteforce at
// high); a client that reaches two or more domains moves up one tier, four or
// more is critical, and three or more hosts make it at least high.
func severityFor(rule string, domainCount, hostCount int) string {
	tiers := []string{plugin.SeverityLow, plugin.SeverityMedium, plugin.SeverityHigh, plugin.SeverityCritical}
	level := 1 // medium
	if rule == RuleAuthBruteforce {
		level = 2
	}
	switch {
	case domainCount >= 4:
		level = 3
	case domainCount >= 2:
		level++
	}
	if hostCount >= 3 {
		level = max(level, 2)
	}
	return tiers[min(level, 3)]
}

func severityRank(s string) int {
	return slices.Index([]string{"", plugin.SeverityLow, plugin.SeverityMedium, plugin.SeverityHigh, plugin.SeverityCritical}, s)
}

// hostNames maps each address a binding currently holds to a host name: the
// binding's hostname, else its entity's name, else the entity id.
func (s *Service) hostNames(ctx context.Context) HostNames {
	bs, err := s.store.ListCurrentBindings(ctx)
	if err != nil {
		return nil
	}
	ents := map[string]string{}
	if el, ok := s.store.(interface {
		ListEntities(context.Context) ([]plugin.Entity, error)
	}); ok {
		if es, err := el.ListEntities(ctx); err == nil {
			for _, e := range es {
				ents[e.ID] = e.Name
			}
		}
	}
	out := HostNames{}
	for _, b := range bs {
		name := cmp.Or(b.Hostname, ents[b.EntityID], b.EntityID)
		if name != "" {
			out[normIP(b.IP)] = name
		}
	}
	return out
}

// Detect runs one pass of the enabled built-in rules over recent events and
// applies each rule's mode to what it finds. It returns the number of
// findings.
func (s *Service) Detect(ctx context.Context) (int, error) {
	rules, err := s.store.ListSecurityRules(ctx)
	if err != nil {
		return 0, err
	}
	now := s.now()
	var longest time.Duration
	var needHTTP, needFlows bool
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		longest = max(longest, time.Duration(r.WindowSec)*time.Second)
		if r.ID == RulePortScanBurst {
			needFlows = true
		} else {
			needHTTP = true
		}
	}
	if longest == 0 {
		return 0, nil
	}
	rng := plugin.TimeRange{From: now.Add(-longest), To: now.Add(time.Second)}
	var events []plugin.HttpEvent
	var flows []plugin.FlowEvent
	if needHTTP {
		if events, err = s.store.QueryHTTP(ctx, plugin.HTTPQuery{TimeRange: rng, Limit: 10000}); err != nil {
			return 0, err
		}
	}
	if needFlows {
		if flows, err = s.store.QueryFlows(ctx, plugin.FlowQuery{TimeRange: rng, Limit: 10000}); err != nil {
			return 0, err
		}
	}
	names := s.hostNames(ctx)
	ign, err := s.ignoreFilter(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, r := range rules {
		if !r.Enabled || r.Threshold <= 0 || r.WindowSec <= 0 {
			continue
		}
		from := now.Add(-time.Duration(r.WindowSec) * time.Second)
		var fs []Finding
		switch r.ID {
		case RuleMultiDomainScanner:
			fs = DetectScanners(r, events, from, now, names)
		case RuleHTTP4xxSpray:
			fs = DetectSpray(r, events, from, now, names)
		case RuleAuthBruteforce:
			fs = DetectBruteforce(r, events, from, now, names)
		case RulePortScanBurst:
			fs = DetectPortScans(r, flows, from, now, names)
		default:
			continue
		}
		for _, f := range fs {
			if err := s.handleFinding(ctx, r, f, ign); err != nil {
				return total, err
			}
			total++
		}
	}
	return total, nil
}

// handleFinding records the incident and applies the rule's mode: observe
// and approve stop at the incident; enforce runs the safety gate and the
// circuit breaker before creating a decision.
func (s *Service) handleFinding(ctx context.Context, r plugin.SecurityRule, f Finding, ign *ignoreFilter) error {
	cand := plugin.SecurityIncident{
		RuleID: r.ID, Category: r.Category, Severity: severityFor(r.ID, len(f.Domains), len(f.Hosts)), Source: plugin.SourceDetector,
		Target: f.Target, Status: plugin.IncidentOpen, Summary: f.Summary, Domains: f.Domains, Hosts: f.Hosts, SamplePaths: f.Paths,
		HitCount: f.Hits, FirstSeen: f.First, LastSeen: f.Last,
	}
	cand, skip, err := ign.apply(ctx, cand)
	if err != nil || skip {
		return err
	}
	inc, _, err := s.store.UpsertIncident(ctx, cand, time.Duration(r.WindowSec)*time.Second)
	if err != nil {
		return err
	}
	// Passes see overlapping windows, so the merged incident may span more
	// domains or hosts than this pass did: grade it on the merged lists.
	if sev := severityFor(r.ID, len(inc.Domains), len(inc.Hosts)); severityRank(sev) > severityRank(inc.Severity) {
		if inc, _, err = s.store.UpsertIncident(ctx, plugin.SecurityIncident{RuleID: r.ID, Target: f.Target, Severity: sev,
			LastSeen: f.Last}, time.Duration(r.WindowSec)*time.Second); err != nil {
			return err
		}
	}
	if inc.Status == plugin.IncidentEnforced || inc.Status == plugin.IncidentApproved {
		// Its decision has run out and the client is still at it: reopen.
		d, err := s.store.GetDecision(ctx, inc.DecisionID)
		if err != nil || d.Status != plugin.DecisionExpired {
			return nil
		}
		if err := s.store.UpdateIncidentStatus(ctx, inc.ID, plugin.IncidentOpen, "", "previous decision expired; reopened"); err != nil {
			return err
		}
		inc.Status = plugin.IncidentOpen
	}
	if inc.Status != plugin.IncidentOpen || r.Mode != plugin.ModeEnforce {
		return nil
	}
	return s.autoEnforce(ctx, r, inc)
}

func (s *Service) autoEnforce(ctx context.Context, r plugin.SecurityRule, inc plugin.SecurityIncident) error {
	hold := func(note string) error {
		return s.store.UpdateIncidentStatus(ctx, inc.ID, plugin.IncidentOpen, "", note)
	}
	// The severity gate runs on every pass, so an incident that escalates
	// across the threshold is blocked on the pass that sees it.
	switch floor := s.Policy(ctx).AutoBlockMinSeverity; {
	case floor == plugin.SeverityOff:
		return hold("auto-block disabled by policy")
	case severityRank(inc.Severity) < severityRank(floor):
		return hold(fmt.Sprintf("below auto-block threshold (%s)", floor))
	}
	if err := s.gate.Check(ctx, inc.Target, true); err != nil {
		var ref *Refusal
		if asRefusal(err, &ref) {
			return hold("not enforced: " + ref.Reason)
		}
		return err
	}
	if d, ok, err := s.activeDecision(ctx, inc.Target, r.Action); err != nil {
		return err
	} else if ok {
		if err := s.store.UpdateIncidentStatus(ctx, inc.ID, plugin.IncidentEnforced, d.ID, ""); err != nil {
			return err
		}
		return s.closeSiblingIncidents(ctx, inc, d, plugin.IncidentEnforced)
	}
	now := s.now()
	if !s.breaker.Allow(r.ID, now) {
		r.Mode = plugin.ModeApprove
		if err := s.store.UpdateSecurityRule(ctx, r); err != nil {
			return err
		}
		detail := fmt.Sprintf("rule %s reached %d automatic enforcements in %s; demoted to approve mode",
			r.ID, s.breaker.MaxAutoBlocks, s.breaker.Window)
		s.log.Warn("security circuit breaker tripped", "rule", r.ID)
		if err := s.store.RecordAnomaly(ctx, plugin.Anomaly{Kind: "security_breaker_tripped", Subject: r.ID,
			Detail: detail, Severity: plugin.SeverityHigh, DetectedAt: now}); err != nil {
			s.log.Warn("record breaker anomaly failed", "err", err)
		}
		return hold("not enforced: circuit breaker tripped; the rule now needs approval")
	}
	ttl, perm := ruleSpecTTL(r)
	d, err := s.createDecision(ctx, decisionSpec{
		Target: inc.Target, Action: r.Action, TTL: ttl, Permanent: perm, Source: plugin.SourceDetector,
		RuleID: r.ID, IncidentID: inc.ID, Reason: inc.Summary, Category: inc.Category,
		Domains: inc.Domains, Hosts: inc.Hosts,
	})
	if err != nil {
		return err
	}
	if err := s.store.UpdateIncidentStatus(ctx, inc.ID, plugin.IncidentEnforced, d.ID, ""); err != nil {
		return err
	}
	return s.closeSiblingIncidents(ctx, inc, d, plugin.IncidentEnforced)
}
