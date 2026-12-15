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

// Upstream rule names the evaluator can check from network flows. Anything
// else in the rulesets needs host syscalls and is only catalogued.
const (
	ruleMiner    = "Detect outbound connections to common miner pool ports"
	ruleMetadata = "Contact cloud metadata service from container"
	ruleEC2      = "Contact EC2 Instance Metadata Service From Container"
	ruleK8sAPI   = "Contact K8S API Server From Container"
	ruleNodePort = "Unexpected K8s NodePort Connection"
	ruleSSH      = "Disallowed SSH Connection Non Standard Port"
)

const (
	categoryNetwork = "network-rule"
	categoryHost    = "host-syscall"
	hostSuffix      = " [requires host Falco runtime — syscall rule]"

	maxSamples = 10
)

// metadataAddrs are the cloud instance-metadata endpoints.
var metadataAddrs = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"),
	netip.MustParseAddr("169.254.170.2"),
	netip.MustParseAddr("169.254.169.253"),
	netip.MustParseAddr("fd00:ec2::254"),
}

var nodePortRange = PortRange{30000, 32767}

// EvalConfig tunes the evaluator.
type EvalConfig struct {
	K8sAPIAddrs        []netip.Prefix // API server addresses; empty means port 6443 on known addresses
	DisallowedSSHPorts []PortRange
	AllowIPs           []netip.Addr
	AllowCIDRs         []netip.Prefix
	// AllowEntities are entity-name prefixes (such as "kube-system/") whose
	// flows are never reported, for system workloads that talk to the API.
	AllowEntities []string
	Cooldown      time.Duration
}

// Telemetry is one read of Wayline's flows and topology.
type Telemetry struct {
	Flows    []plugin.FlowEvent
	Entities []plugin.Entity
	Bindings []plugin.AddressBinding
}

// Evaluator checks flows against the network-observable upstream rules.
type Evaluator struct {
	Cfg EvalConfig
	Now func() time.Time

	mu       sync.Mutex
	reported map[string]time.Time
}

type detector struct {
	rule string
	// ready reports whether the rule's data (upstream lists) is loaded.
	ready func(*RuleSet) bool
	match func(c *evalCtx, f flowView) (detail string, ok bool)
}

var detectors = []detector{
	{ruleMiner, func(s *RuleSet) bool { return len(s.ResolvePorts("miner_ports")) > 0 }, matchMiner},
	{ruleMetadata, always, matchMetadata},
	{ruleEC2, always, matchMetadata},
	{ruleK8sAPI, always, matchK8sAPI},
	{ruleNodePort, always, matchNodePort},
	{ruleSSH, func(*RuleSet) bool { return true }, matchSSH},
}

func always(*RuleSet) bool { return true }

// networkRule returns the detector for an upstream rule name.
func networkRule(name string) (detector, bool) {
	for _, d := range detectors {
		if strings.EqualFold(d.rule, strings.TrimSpace(name)) {
			return d, true
		}
	}
	return detector{}, false
}

// flowView is a flow with parsed addresses and resolved endpoints.
type flowView struct {
	plugin.FlowEvent
	src, dst       netip.Addr
	srcEnt, dstEnt *plugin.Entity
	proto          string
}

type evalCtx struct {
	cfg        EvalConfig
	set        *RuleSet
	minerPorts []PortRange
}

func (c *evalCtx) allowed(f flowView) bool {
	for _, a := range []netip.Addr{f.src, f.dst} {
		for _, ip := range c.cfg.AllowIPs {
			if ip == a {
				return true
			}
		}
		for _, p := range c.cfg.AllowCIDRs {
			if p.Contains(a) {
				return true
			}
		}
	}
	if f.srcEnt != nil {
		for _, pre := range c.cfg.AllowEntities {
			if pre != "" && strings.HasPrefix(f.srcEnt.Name, pre) {
				return true
			}
		}
	}
	return false
}

func isWorkload(e *plugin.Entity) bool { return e != nil && (e.Kind == "container" || e.Kind == "pod") }

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func isInternal(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

func notIngress(f flowView) bool { return f.Direction != "ingress" }

func matchMiner(c *evalCtx, f flowView) (string, bool) {
	if f.srcEnt == nil || !notIngress(f) || f.proto != "tcp" || isInternal(f.dst) || !portIn(c.minerPorts, f.DstPort) {
		return "", false
	}
	return fmt.Sprintf("%s:%d/tcp", f.dst, f.DstPort), true
}

func matchMetadata(_ *evalCtx, f flowView) (string, bool) {
	if !isWorkload(f.srcEnt) || !notIngress(f) {
		return "", false
	}
	for _, a := range metadataAddrs {
		if f.dst == a {
			return fmt.Sprintf("%s:%d/%s", f.dst, f.DstPort, f.proto), true
		}
	}
	return "", false
}

func matchK8sAPI(c *evalCtx, f flowView) (string, bool) {
	if !isWorkload(f.srcEnt) || !notIngress(f) || f.proto != "tcp" {
		return "", false
	}
	if len(c.cfg.K8sAPIAddrs) > 0 {
		for _, p := range c.cfg.K8sAPIAddrs {
			if p.Contains(f.dst) && (f.DstPort == 6443 || f.DstPort == 443) {
				return fmt.Sprintf("%s:%d/tcp", f.dst, f.DstPort), true
			}
		}
		return "", false
	}
	if f.DstPort == 6443 && (f.dstEnt != nil || isInternal(f.dst)) {
		return fmt.Sprintf("%s:%d/tcp", f.dst, f.DstPort), true
	}
	return "", false
}

func matchNodePort(_ *evalCtx, f flowView) (string, bool) {
	if (f.proto != "tcp" && f.proto != "udp") || !nodePortRange.Contains(f.DstPort) ||
		f.Direction == "egress" || f.srcEnt != nil || isInternal(f.src) || (f.dstEnt == nil && !isInternal(f.dst)) {
		return "", false
	}
	return fmt.Sprintf("%s:%d/%s", f.dst, f.DstPort, f.proto), true
}

func matchSSH(c *evalCtx, f flowView) (string, bool) {
	if f.srcEnt == nil || !notIngress(f) || f.proto != "tcp" || !portIn(c.cfg.DisallowedSSHPorts, f.DstPort) {
		return "", false
	}
	return fmt.Sprintf("%s:%d/tcp", f.dst, f.DstPort), true
}

// severity maps a Falco priority to a Wayline severity.
func severity(priority string) string {
	switch strings.ToLower(strings.TrimSpace(priority)) {
	case "emergency", "alert", "critical":
		return "critical"
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "notice", "informational", "info", "debug":
		return "low"
	}
	return "medium"
}

func ruleID(name string) string { return "falco:" + slug(name) }

// Evaluate returns one incident per (rule, source address) that matched in
// the telemetry. Only rules loaded and enabled in set are checked.
func (ev *Evaluator) Evaluate(set *RuleSet, t Telemetry) []plugin.SecurityIncident {
	if set == nil {
		return nil
	}
	byName := map[string]*Rule{}
	for _, r := range set.Rules {
		byName[strings.ToLower(r.Name)] = r
	}
	type active struct {
		d detector
		r *Rule
	}
	var act []active
	for _, d := range detectors {
		if r := byName[strings.ToLower(d.rule)]; r != nil && r.Enabled && d.ready(set) {
			act = append(act, active{d, r})
		}
	}
	if len(act) == 0 {
		return nil
	}
	ents := map[string]*plugin.Entity{}
	for i := range t.Entities {
		ents[t.Entities[i].ID] = &t.Entities[i]
	}
	byIP := map[netip.Addr]*plugin.Entity{}
	seen := map[netip.Addr]time.Time{}
	for _, b := range t.Bindings {
		a, err := netip.ParseAddr(b.IP)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if e := ents[b.EntityID]; e != nil && !b.LastSeen.Before(seen[a]) {
			byIP[a], seen[a] = e, b.LastSeen
		}
	}
	c := &evalCtx{cfg: ev.Cfg, set: set, minerPorts: set.ResolvePorts("miner_ports")}

	type key struct {
		rule string
		src  netip.Addr
	}
	agg := map[key]*aggregate{}
	for _, fe := range t.Flows {
		src, err1 := netip.ParseAddr(fe.SrcIP)
		dst, err2 := netip.ParseAddr(fe.DstIP)
		if err1 != nil || err2 != nil {
			continue
		}
		f := flowView{FlowEvent: fe, src: src.Unmap(), dst: dst.Unmap(), proto: strings.ToLower(fe.Protocol)}
		f.srcEnt, f.dstEnt = byIP[f.src], byIP[f.dst]
		if c.allowed(f) {
			continue
		}
		for _, a := range act {
			detail, ok := a.d.match(c, f)
			if !ok {
				continue
			}
			k := key{a.d.rule, f.src}
			g := agg[k]
			if g == nil {
				g = &aggregate{rule: a.r, src: f.src, samples: map[string]bool{}}
				if f.srcEnt != nil {
					g.entity = f.srcEnt.Name
				}
				agg[k] = g
			}
			g.add(detail, max(fe.ConnCount, 1), fe.Time)
		}
	}
	out := make([]plugin.SecurityIncident, 0, len(agg))
	for _, g := range agg {
		out = append(out, g.incident())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		return out[i].Target < out[j].Target
	})
	return out
}

type aggregate struct {
	rule    *Rule
	src     netip.Addr
	entity  string
	samples map[string]bool
	hits    int64
	last    time.Time
}

func (g *aggregate) add(detail string, n int64, at time.Time) {
	g.hits += n
	if at.After(g.last) {
		g.last = at
	}
	if len(g.samples) < maxSamples {
		g.samples[detail] = true
	}
}

func (g *aggregate) incident() plugin.SecurityIncident {
	paths := make([]string, 0, len(g.samples))
	for s := range g.samples {
		paths = append(paths, s)
	}
	sort.Strings(paths)
	who := g.src.String()
	var hosts []string
	if g.entity != "" {
		who = g.entity + " (" + g.src.String() + ")"
		hosts = []string{g.entity}
	}
	return plugin.SecurityIncident{
		RuleID: ruleID(g.rule.Name), Category: categoryNetwork, Severity: severity(g.rule.Priority),
		Target: g.src.String(), Summary: fmt.Sprintf("%s: %s -> %s", g.rule.Name, who, strings.Join(paths, ", ")),
		Hosts: hosts, SamplePaths: paths, HitCount: g.hits, LastSeen: g.last, FirstSeen: g.last,
	}
}

// Fresh drops incidents already reported within the cooldown and remembers
// the rest. Wayline merges repeats too; this keeps the plugin from resending
// the same finding on every poll.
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
