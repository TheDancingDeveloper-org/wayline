package main

import (
	"strings"
	"testing"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func web(method, host, path string, status int, ip string) Event {
	return WebEvent{plugin.HttpEvent{Method: method, Host: host, Path: path, Status: status, ClientIP: ip}}
}

func flow(src, dst, proto string, dport int) Event {
	return FlowView{plugin.FlowEvent{SrcIP: src, DstIP: dst, Protocol: proto, DstPort: dport}}
}

func TestUpstreamStyleRules(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		ev   Event
		want bool
	}{
		{"traversal hit", ruleWebTraversal, web("GET", "a.test", "/files/../../etc/passwd", 200, "203.0.113.1"), true},
		{"traversal case-insensitive", ruleWebTraversal, web("GET", "a.test", "/x/%2E%2E%2Fetc", 200, "203.0.113.1"), true},
		{"traversal filtered by 404", ruleWebTraversal, web("GET", "a.test", "/files/../x", 404, "203.0.113.1"), false},
		{"traversal clean", ruleWebTraversal, web("GET", "a.test", "/index.html", 200, "203.0.113.1"), false},
		{"traversal query ignored for stem", ruleWebTraversal, web("GET", "a.test", "/ok?x=../", 200, "203.0.113.1"), false},
		{"webshell all of selection_*", ruleWebShell, web("POST", "a.test", "/up/C99.php", 200, "203.0.113.1"), true},
		{"webshell wrong method", ruleWebShell, web("GET", "a.test", "/up/c99.php", 200, "203.0.113.1"), false},
		{"proxy re + cidr filter hit", ruleProxyAdmin, web("GET", "a.test", "/wp-admin/x", 200, "203.0.113.1"), true},
		{"proxy filtered internal", ruleProxyAdmin, web("GET", "a.test", "/wp-admin/x", 200, "10.1.2.3"), false},
		{"proxy re is case sensitive", ruleProxyAdmin, web("GET", "a.test", "/WP-ADMIN/x", 200, "203.0.113.1"), false},
		{"firewall telnet", ruleFirewallCleartext, flow("198.51.100.1", "192.0.2.1", "tcp", 23), true},
		{"firewall udp filtered", ruleFirewallCleartext, flow("198.51.100.1", "192.0.2.1", "UDP", 23), false},
		{"firewall other port", ruleFirewallCleartext, flow("198.51.100.1", "192.0.2.1", "tcp", 443), false},
		{"firewall cidr", ruleFirewallRFC1918, flow("203.0.113.5", "192.168.1.9", "tcp", 80), true},
		{"firewall cidr filtered", ruleFirewallRFC1918, flow("10.0.0.5", "192.168.1.9", "tcp", 80), false},
		{"web rule ignores flows", ruleWebShell, flow("1.1.1.1", "2.2.2.2", "tcp", 80), false},
		{"flow rule ignores web", ruleFirewallCleartext, web("GET", "a", "/", 200, "1.1.1.1"), false},
	}
	for _, tc := range cases {
		c := compileYAML(t, tc.yaml)
		if !c.Evaluatable {
			t.Fatalf("%s: not evaluatable: %s", tc.name, c.Reason)
		}
		if got := c.Match(tc.ev); got != tc.want {
			t.Errorf("%s: match = %v; want %v", tc.name, got, tc.want)
		}
	}
}

func TestUnsupportedRules(t *testing.T) {
	for _, tc := range []struct{ name, yaml, reason string }{
		{"windows logsource", ruleWindows, "logsource"},
		{"aggregation", ruleAggregation, "aggregation"},
		{"missing user agent field", ruleProxyUA, "c-useragent"},
	} {
		c := compileYAML(t, tc.yaml)
		if c.Evaluatable || !strings.Contains(c.Reason, tc.reason) {
			t.Errorf("%s: evaluatable=%v reason=%q", tc.name, c.Evaluatable, c.Reason)
		}
		if c.Match(web("GET", "a", "/", 200, "1.1.1.1")) {
			t.Errorf("%s: unsupported rule matched", tc.name)
		}
	}
}

func rule(detection string) string {
	return "title: t\nlogsource:\n    category: webserver\ndetection:\n" + detection
}

func TestModifiersAndConditions(t *testing.T) {
	e := web("GET", "Example.TEST", "/Admin/login.php?x=1", 403, "198.51.100.7")
	for _, tc := range []struct {
		name, det string
		want      bool
	}{
		{"exact is case-insensitive", "    s:\n        cs-method: get\n    condition: s", true},
		{"exact wildcard", "    s:\n        cs-uri-stem: '/admin/*.php'\n    condition: s", true},
		{"question wildcard", "    s:\n        cs-method: 'G?T'\n    condition: s", true},
		{"escaped wildcard is literal", "    s:\n        cs-method: 'G\\?T'\n    condition: s", false},
		{"contains", "    s:\n        cs-uri-query|contains: x=\n    condition: s", true},
		{"startswith", "    s:\n        cs-uri|startswith: /admin\n    condition: s", true},
		{"endswith", "    s:\n        cs-uri-stem|endswith: .PHP\n    condition: s", true},
		{"cased miss", "    s:\n        cs-uri-stem|contains|cased: admin\n    condition: s", false},
		{"cased hit", "    s:\n        cs-uri-stem|contains|cased: Admin\n    condition: s", true},
		{"all needs every value", "    s:\n        cs-uri-stem|contains|all:\n            - admin\n            - login\n    condition: s", true},
		{"all fails on one missing", "    s:\n        cs-uri-stem|contains|all:\n            - admin\n            - nothere\n    condition: s", false},
		{"list is OR", "    s:\n        cs-uri-stem|contains:\n            - nothere\n            - login\n    condition: s", true},
		{"re flag i", "    s:\n        cs-host|re|i: '^example\\.test$'\n    condition: s", true},
		{"re default case-sensitive", "    s:\n        cs-host|re: '^example\\.test$'\n    condition: s", false},
		{"cidr", "    s:\n        c-ip|cidr: 198.51.100.0/24\n    condition: s", true},
		{"cidr miss", "    s:\n        c-ip|cidr: 203.0.113.0/24\n    condition: s", false},
		{"numeric status", "    s:\n        sc-status: 403\n    condition: s", true},
		{"gte", "    s:\n        sc-status|gte: 400\n    condition: s", true},
		{"lt", "    s:\n        sc-status|lt: 400\n    condition: s", false},
		{"exists true", "    s:\n        c-ip|exists: true\n    condition: s", true},
		{"null matches empty", "    s:\n        sc-bytes: null\n    condition: s", false},
		{"list of maps is OR", "    s:\n        - cs-method: POST\n        - cs-uri-stem|endswith: .php\n    condition: s", true},
		{"map is AND", "    s:\n        cs-method: GET\n        sc-status: 200\n    condition: s", false},
		{"not", "    s:\n        cs-method: POST\n    condition: not s", true},
		{"parens and or", "    a:\n        cs-method: POST\n    b:\n        sc-status: 403\n    c:\n        cs-host: nope\n    condition: (a or b) and not c", true},
		{"and binds tighter than or", "    a:\n        cs-method: GET\n    b:\n        cs-host: nope\n    c:\n        cs-host: nope\n    condition: a or b and c", true},
		{"1 of pattern", "    sel_a:\n        cs-method: POST\n    sel_b:\n        sc-status: 403\n    condition: 1 of sel_*", true},
		{"all of pattern", "    sel_a:\n        cs-method: POST\n    sel_b:\n        sc-status: 403\n    condition: all of sel_*", false},
		{"1 of them", "    a:\n        cs-method: POST\n    b:\n        sc-status: 403\n    condition: 1 of them", true},
		{"all of them", "    a:\n        cs-method: GET\n    b:\n        sc-status: 403\n    condition: all of them", true},
		{"all of empty pattern is false", "    a:\n        cs-method: GET\n    condition: all of zzz*", false},
		{"condition list is OR", "    a:\n        cs-method: POST\n    b:\n        sc-status: 403\n    condition:\n        - a\n        - b", true},
	} {
		c := compileYAML(t, rule(tc.det))
		if !c.Evaluatable {
			t.Errorf("%s: %s", tc.name, c.Reason)
			continue
		}
		if got := c.Match(e); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestWindash(t *testing.T) {
	y := "title: t\nlogsource:\n    category: webserver\ndetection:\n    s:\n        cs-uri|contains|windash: ' -enc '\n    condition: s\n"
	c := compileYAML(t, y)
	for _, p := range []string{"/x -enc y", "/x /enc y", "/x \u2013enc y"} {
		if !c.Match(web("GET", "a", p, 200, "1.1.1.1")) {
			t.Errorf("windash missed %q", p)
		}
	}
	if c.Match(web("GET", "a", "/x enc y", 200, "1.1.1.1")) {
		t.Error("windash matched without a dash")
	}
}

func TestBadConditionsAreUnsupportedNotPanics(t *testing.T) {
	for _, cond := range []string{
		"", "s and", "(s", "s)", "not", "1 of", "s or or s", "nosuch", "s | count() > 3", "s near t",
		"1 of (s)", strings.Repeat("(", 100) + "s" + strings.Repeat(")", 100),
	} {
		c := compileYAML(t, rule("    s:\n        cs-method: GET\n    condition: '"+cond+"'\n"))
		if c.Evaluatable {
			t.Errorf("condition %q compiled", cond)
		}
	}
	for _, mod := range []string{"base64", "utf16le", "expand", "fieldref", "re|contains", "cidr|re"} {
		c := compileYAML(t, rule("    s:\n        cs-method|"+mod+": GET\n    condition: s\n"))
		if c.Evaluatable {
			t.Errorf("modifier %s compiled", mod)
		}
	}
	for _, det := range []string{
		"    s:\n        - GET\n    condition: s", // keyword search
		"    s:\n        cs-method: GET\n    timeframe: 5m\n    condition: s",
		"    s:\n        cs-host|re: '(unclosed'\n    condition: s",
		"    s:\n        cs-host|re: '" + strings.Repeat("a", 2000) + "'\n    condition: s",
		"    s:\n        cs-method:\n            - [nested]\n    condition: s",
	} {
		if compileYAML(t, rule(det)).Evaluatable {
			t.Errorf("compiled: %q", det)
		}
	}
}

func TestRegexIsLinearTime(t *testing.T) {
	// A classic catastrophic pattern for backtracking engines.
	c := compileYAML(t, rule("    s:\n        cs-uri|re: '^(a+)+$'\n    condition: s\n"))
	if !c.Evaluatable {
		t.Fatal(c.Reason)
	}
	if c.Match(web("GET", "a", strings.Repeat("a", 5000)+"!", 200, "1.1.1.1")) {
		t.Error("matched")
	}
}

func TestLogSourceMapping(t *testing.T) {
	for _, tc := range []struct {
		ls   string
		want Kind
	}{
		{"category: webserver", KindWeb},
		{"category: proxy", KindWeb},
		{"product: nginx\n    service: access", KindWeb},
		{"product: apache", KindWeb},
		{"category: firewall", KindFlow},
		{"category: network_connection", KindFlow},
		{"category: network_connection\n    product: windows", KindNone},
		{"category: process_creation\n    product: windows", KindNone},
		{"product: linux\n    service: auth", KindNone},
	} {
		y := "title: t\nlogsource:\n    " + tc.ls + "\ndetection:\n    s:\n        src_ip: 1.1.1.1\n    condition: s\n"
		c := compileYAML(t, y)
		if c.Kind != tc.want || c.Evaluatable != (tc.want != KindNone) {
			t.Errorf("%q: kind %v evaluatable %v", tc.ls, c.Kind, c.Evaluatable)
		}
	}
}

func TestFieldMappings(t *testing.T) {
	w := WebEvent{plugin.HttpEvent{Method: "PUT", Host: "h.test", Path: "/a/b?q=1", Status: 500, ClientIP: "1.2.3.4"}}
	for f, want := range map[string]string{
		"cs-method": "PUT", "cs-uri": "/a/b?q=1", "c-uri": "/a/b?q=1", "cs-uri-stem": "/a/b", "c-uri-stem": "/a/b",
		"cs-uri-query": "q=1", "c-uri-query": "q=1", "cs-host": "h.test", "r-dns": "h.test", "cs-hostname": "h.test",
		"sc-status": "500", "c-ip": "1.2.3.4", "src_ip": "1.2.3.4", "unknown": "",
	} {
		if got := w.Get(f); got != want {
			t.Errorf("web %s = %q; want %q", f, got, want)
		}
	}
	fl := FlowView{plugin.FlowEvent{SrcIP: "1.1.1.1", DstIP: "2.2.2.2", SrcPort: 1000, DstPort: 53, Protocol: "udp"}}
	for f, want := range map[string]string{
		"src_ip": "1.1.1.1", "source.ip": "1.1.1.1", "dst_ip": "2.2.2.2", "destination.ip": "2.2.2.2",
		"src_port": "1000", "source.port": "1000", "dst_port": "53", "destination.port": "53", "proto": "udp", "protocol": "udp",
	} {
		if got := fl.Get(f); got != want {
			t.Errorf("flow %s = %q; want %q", f, got, want)
		}
	}
}
