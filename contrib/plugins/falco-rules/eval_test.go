package main

import (
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const netRules = `
- list: miner_ports
  items: ['3333', '14444']
- rule: ` + ruleMiner + `
  desc: miner
  condition: x
  priority: CRITICAL
- rule: ` + ruleMetadata + `
  desc: md
  condition: x
  priority: NOTICE
- rule: ` + ruleEC2 + `
  desc: ec2
  condition: x
  priority: Warning
- rule: ` + ruleK8sAPI + `
  desc: k8s
  condition: x
  priority: Warning
- rule: ` + ruleNodePort + `
  desc: np
  condition: x
  priority: Error
- rule: ` + ruleSSH + `
  desc: ssh
  condition: x
  priority: Warning
`

var t0 = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

func flow(src, dst, proto string, dport int, dir string) plugin.FlowEvent {
	return plugin.FlowEvent{Time: t0, Observer: "o", SrcIP: src, DstIP: dst, DstPort: dport, Protocol: proto, Direction: dir, ConnCount: 1}
}

func telemetry(flows ...plugin.FlowEvent) Telemetry {
	return Telemetry{
		Flows: flows,
		Entities: []plugin.Entity{
			{ID: "pod1", Kind: "pod", Name: "app/web-1"}, {ID: "sys", Kind: "pod", Name: "kube-system/dns"},
			{ID: "h1", Kind: "host", Name: "node-1"}, {ID: "ctr", Kind: "container", Name: "worker"},
		},
		Bindings: []plugin.AddressBinding{
			{EntityID: "pod1", IP: "10.1.0.5", LastSeen: t0}, {EntityID: "sys", IP: "10.1.0.9", LastSeen: t0},
			{EntityID: "h1", IP: "192.168.1.10", LastSeen: t0}, {EntityID: "ctr", IP: "172.17.0.2", LastSeen: t0},
		},
	}
}

func evalDefaults() EvalConfig {
	return EvalConfig{DisallowedSSHPorts: []PortRange{{2222, 2222}}, AllowEntities: []string{"kube-system/"}, Cooldown: time.Minute}
}

func incByRule(incs []plugin.SecurityIncident, name string) []plugin.SecurityIncident {
	var out []plugin.SecurityIncident
	for _, i := range incs {
		if i.RuleID == ruleID(name) {
			out = append(out, i)
		}
	}
	return out
}

func TestEvaluateNetworkRules(t *testing.T) {
	set := parse(t, netRules)
	ev := &Evaluator{Cfg: evalDefaults()}
	cases := []struct {
		name     string
		rule     string
		cfg      func(*EvalConfig)
		flow     plugin.FlowEvent
		want     int
		severity string
		target   string
	}{
		{"miner port from pod", ruleMiner, nil, flow("10.1.0.5", "203.0.113.7", "tcp", 3333, "egress"), 1, "critical", "10.1.0.5"},
		{"miner port from host", ruleMiner, nil, flow("192.168.1.10", "203.0.113.7", "tcp", 14444, ""), 1, "critical", "192.168.1.10"},
		{"non miner port", ruleMiner, nil, flow("10.1.0.5", "203.0.113.7", "tcp", 443, "egress"), 0, "", ""},
		{"miner port to internal address", ruleMiner, nil, flow("10.1.0.5", "10.9.9.9", "tcp", 3333, "egress"), 0, "", ""},
		{"miner port, source unknown", ruleMiner, nil, flow("198.51.100.4", "203.0.113.7", "tcp", 3333, "egress"), 0, "", ""},
		{"miner port ingress", ruleMiner, nil, flow("10.1.0.5", "203.0.113.7", "tcp", 3333, "ingress"), 0, "", ""},
		{"miner port allowlisted dst", ruleMiner, func(c *EvalConfig) { c.AllowIPs = parseIPs("203.0.113.7") }, flow("10.1.0.5", "203.0.113.7", "tcp", 3333, "egress"), 0, "", ""},
		{"miner port allowlisted cidr", ruleMiner, func(c *EvalConfig) { c.AllowCIDRs = parseCIDRs("203.0.113.0/24") }, flow("10.1.0.5", "203.0.113.7", "tcp", 3333, "egress"), 0, "", ""},
		{"metadata from pod", ruleMetadata, nil, flow("10.1.0.5", "169.254.169.254", "tcp", 80, "egress"), 1, "low", "10.1.0.5"},
		{"ecs metadata from container", ruleEC2, nil, flow("172.17.0.2", "169.254.170.2", "tcp", 80, ""), 1, "medium", "172.17.0.2"},
		{"ec2 ipv6 metadata", ruleEC2, nil, flow("10.1.0.5", "fd00:ec2::254", "tcp", 80, ""), 1, "medium", "10.1.0.5"},
		{"metadata .253", ruleMetadata, nil, flow("10.1.0.5", "169.254.169.253", "udp", 53, ""), 1, "low", "10.1.0.5"},
		{"metadata from host", ruleMetadata, nil, flow("192.168.1.10", "169.254.169.254", "tcp", 80, ""), 0, "", ""},
		{"k8s api default port", ruleK8sAPI, nil, flow("10.1.0.5", "192.168.1.10", "tcp", 6443, "east_west"), 1, "medium", "10.1.0.5"},
		{"k8s api from system pod", ruleK8sAPI, nil, flow("10.1.0.9", "192.168.1.10", "tcp", 6443, ""), 0, "", ""},
		{"k8s api from host", ruleK8sAPI, nil, flow("192.168.1.10", "10.1.0.5", "tcp", 6443, ""), 0, "", ""},
		{"k8s api configured addr", ruleK8sAPI, func(c *EvalConfig) { c.K8sAPIAddrs = parseCIDRs("10.96.0.1/32") }, flow("10.1.0.5", "10.96.0.1", "tcp", 443, ""), 1, "medium", "10.1.0.5"},
		{"k8s api configured, other dst", ruleK8sAPI, func(c *EvalConfig) { c.K8sAPIAddrs = parseCIDRs("10.96.0.1/32") }, flow("10.1.0.5", "192.168.1.10", "tcp", 6443, ""), 0, "", ""},
		{"k8s api allowlisted dst", ruleK8sAPI, func(c *EvalConfig) { c.AllowIPs = parseIPs("192.168.1.10") }, flow("10.1.0.5", "192.168.1.10", "tcp", 6443, ""), 0, "", ""},
		{"nodeport from internet", ruleNodePort, nil, flow("198.51.100.4", "192.168.1.10", "tcp", 30080, "ingress"), 1, "high", "198.51.100.4"},
		{"nodeport udp", ruleNodePort, nil, flow("198.51.100.4", "192.168.1.10", "udp", 32767, ""), 1, "high", "198.51.100.4"},
		{"nodeport just outside range", ruleNodePort, nil, flow("198.51.100.4", "192.168.1.10", "tcp", 32768, ""), 0, "", ""},
		{"nodeport from lan", ruleNodePort, nil, flow("192.168.1.77", "192.168.1.10", "tcp", 30080, ""), 0, "", ""},
		{"nodeport from known pod", ruleNodePort, nil, flow("10.1.0.5", "192.168.1.10", "tcp", 30080, ""), 0, "", ""},
		{"nodeport allowlisted source", ruleNodePort, func(c *EvalConfig) { c.AllowCIDRs = parseCIDRs("198.51.100.0/24") }, flow("198.51.100.4", "192.168.1.10", "tcp", 30080, ""), 0, "", ""},
		{"ssh odd port", ruleSSH, nil, flow("10.1.0.5", "203.0.113.7", "tcp", 2222, "egress"), 1, "medium", "10.1.0.5"},
		{"ssh standard port", ruleSSH, nil, flow("10.1.0.5", "203.0.113.7", "tcp", 22, "egress"), 0, "", ""},
		{"ssh custom port list", ruleSSH, func(c *EvalConfig) { c.DisallowedSSHPorts = []PortRange{{2200, 2299}} }, flow("10.1.0.5", "203.0.113.7", "tcp", 2250, ""), 1, "medium", "10.1.0.5"},
		{"bad address", ruleSSH, nil, flow("junk", "203.0.113.7", "tcp", 2222, ""), 0, "", ""},
	}
	for _, c := range cases {
		cfg := evalDefaults()
		if c.cfg != nil {
			c.cfg(&cfg)
		}
		ev.Cfg = cfg
		got := incByRule(ev.Evaluate(set, telemetry(c.flow)), c.rule)
		if len(got) != c.want {
			t.Errorf("%s: %d incidents, want %d: %+v", c.name, len(got), c.want, got)
			continue
		}
		if c.want == 1 {
			i := got[0]
			if i.Severity != c.severity || i.Target != c.target || i.Category != categoryNetwork || i.HitCount != 1 || !strings.Contains(i.Summary, c.rule) {
				t.Errorf("%s: incident = %+v", c.name, i)
			}
			if _, _, err := plugin.ParseTarget(i.Target); err != nil {
				t.Errorf("%s: target: %v", c.name, err)
			}
		}
	}
}

func TestEvaluateAggregatesPerSource(t *testing.T) {
	set := parse(t, netRules)
	ev := &Evaluator{Cfg: evalDefaults()}
	f1 := flow("10.1.0.5", "203.0.113.7", "tcp", 3333, "egress")
	f1.ConnCount = 4
	f2 := flow("10.1.0.5", "203.0.113.8", "tcp", 14444, "egress")
	f3 := flow("192.168.1.10", "203.0.113.7", "tcp", 3333, "egress")
	incs := incByRule(ev.Evaluate(set, telemetry(f1, f2, f3)), ruleMiner)
	if len(incs) != 2 {
		t.Fatalf("incidents = %+v", incs)
	}
	var web plugin.SecurityIncident
	for _, i := range incs {
		if i.Target == "10.1.0.5" {
			web = i
		}
	}
	if web.HitCount != 5 || len(web.SamplePaths) != 2 || len(web.Hosts) != 1 || web.Hosts[0] != "app/web-1" || !strings.Contains(web.Summary, "app/web-1") {
		t.Errorf("aggregate = %+v", web)
	}
	for _, i := range incs {
		if err := validIncidentShape(i); err != "" {
			t.Errorf("incident would be refused: %s: %+v", err, i)
		}
	}
}

func validIncidentShape(i plugin.SecurityIncident) string {
	switch {
	case i.RuleID == "" || len(i.RuleID) > 200:
		return "rule_id"
	case i.Summary == "" || len(i.Summary) > 1000:
		return "summary"
	case len(i.SamplePaths) > 20 || len(i.Hosts) > 20:
		return "lists"
	}
	return ""
}

func TestEvaluateRespectsEnabledAndMissingData(t *testing.T) {
	f := telemetry(flow("10.1.0.5", "169.254.169.254", "tcp", 80, ""), flow("10.1.0.5", "203.0.113.7", "tcp", 3333, ""))
	ev := &Evaluator{Cfg: evalDefaults()}
	if got := ev.Evaluate(parse(t, netRules), f); len(got) != 3 {
		t.Fatalf("baseline = %+v", got)
	}
	// A local override that disables a rule turns its check off.
	off := parse(t, netRules, "- rule: "+ruleMetadata+"\n  enabled: false\n")
	got := ev.Evaluate(off, f)
	if len(incByRule(got, ruleMetadata)) != 0 || len(incByRule(got, ruleEC2)) != 1 {
		t.Errorf("disabled rule still evaluated: %+v", got)
	}
	// Without the upstream miner_ports list the miner rule has nothing to check.
	noList := parse(t, strings.Replace(netRules, "miner_ports", "other_ports", 1))
	if got := incByRule(ev.Evaluate(noList, f), ruleMiner); len(got) != 0 {
		t.Errorf("miner rule ran without its list: %+v", got)
	}
	// Rules that are not loaded are not evaluated, and a nil set is safe.
	if got := ev.Evaluate(parse(t, baseRules), f); len(got) != 1 {
		t.Errorf("only the loaded miner rule should run: %+v", got)
	}
	if ev.Evaluate(nil, f) != nil {
		t.Error("nil set")
	}
	// A list extended by a local file widens the check.
	wide := parse(t, netRules, "- list: miner_ports\n  append: true\n  items: ['9999']\n")
	if got := incByRule(ev.Evaluate(wide, telemetry(flow("10.1.0.5", "203.0.113.7", "tcp", 9999, ""))), ruleMiner); len(got) != 1 {
		t.Errorf("appended port not evaluated: %+v", got)
	}
}

func TestFreshCooldown(t *testing.T) {
	now := t0
	ev := &Evaluator{Cfg: EvalConfig{Cooldown: time.Minute}, Now: func() time.Time { return now }}
	a := plugin.SecurityIncident{RuleID: "falco:a", Target: "10.0.0.1"}
	b := plugin.SecurityIncident{RuleID: "falco:a", Target: "10.0.0.2"}
	if got := ev.Fresh([]plugin.SecurityIncident{a, b, a}); len(got) != 2 {
		t.Fatalf("first = %+v", got)
	}
	now = now.Add(30 * time.Second)
	if got := ev.Fresh([]plugin.SecurityIncident{a}); len(got) != 0 {
		t.Fatalf("within cooldown = %+v", got)
	}
	now = now.Add(31 * time.Second)
	if got := ev.Fresh([]plugin.SecurityIncident{a}); len(got) != 1 {
		t.Fatalf("after cooldown = %+v", got)
	}
}

func TestSeverityMapping(t *testing.T) {
	for in, want := range map[string]string{
		"EMERGENCY": "critical", "Alert": "critical", "critical": "critical", "ERROR": "high", "Warning": "medium",
		"NOTICE": "low", "Informational": "low", "debug": "low", "": "medium", "weird": "medium",
	} {
		if got := severity(in); got != want {
			t.Errorf("severity(%q) = %s; want %s", in, got, want)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	c, err := LoadConfig(env(nil))
	if err != nil || len(c.RulesURLs) != 3 || c.EvalInterval != time.Minute || c.EvalWindow != 5*time.Minute || c.WebhookListen != "" {
		t.Fatalf("defaults = %+v, %v", c, err)
	}
	if c.RulesURLs[0] != "https://raw.githubusercontent.com/falcosecurity/rules/main/rules/falco_rules.yaml" {
		t.Errorf("urls = %v", c.RulesURLs)
	}
	c, err = LoadConfig(env(map[string]string{"FALCO_RULES_DIR": "/rules", "FALCO_K8S_API_ADDRS": "10.0.0.1, 10.1.0.0/16",
		"FALCO_DISALLOWED_SSH_PORTS": "2200-2210,8022", "FALCO_ALLOWLIST_IPS": "192.0.2.1", "FALCO_ALLOWLIST_CIDRS": "198.51.100.9/24",
		"FALCO_EVAL_INTERVAL": "30s", "FALCO_WEBHOOK_LISTEN": "127.0.0.1:2801"}))
	if err != nil || len(c.RulesURLs) != 0 || len(c.Eval.K8sAPIAddrs) != 2 || len(c.Eval.DisallowedSSHPorts) != 2 ||
		c.Eval.AllowCIDRs[0].String() != "198.51.100.0/24" || c.EvalInterval != 30*time.Second || c.WebhookListen == "" {
		t.Fatalf("custom = %+v, %v", c, err)
	}
	for k, v := range map[string]string{"FALCO_RULES_URLS": "http://x.example/a.yaml", "FALCO_EVAL_INTERVAL": "soon", "FALCO_RULES_REFRESH": "5s",
		"FALCO_K8S_API_ADDRS": "nope", "FALCO_DISALLOWED_SSH_PORTS": "99999", "FALCO_ALLOWLIST_IPS": "x", "FALCO_ALLOWLIST_CIDRS": "x",
		"FALCO_WEBHOOK_TARGET": "x", "FALCO_FLOW_LIMIT": "0"} {
		if _, err := LoadConfig(env(map[string]string{k: v})); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
}
