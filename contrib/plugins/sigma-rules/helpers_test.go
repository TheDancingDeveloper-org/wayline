package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"testing"
	"time"
)

var t0 = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

// Rule snippets in the shape of the SigmaHQ/sigma repository (the same
// logsource, detection and condition forms as rules/web/webserver_generic,
// rules/web/proxy_generic and rules/network/firewall).
const (
	ruleWebTraversal = `title: Directory Traversal Attempt in URL
id: 0c0a0e0a-0001-4a9d-9a3c-111111111111
status: test
description: Detects path traversal sequences in web server request URIs
references:
    - https://example.invalid/ref
author: test
date: 2026-01-01
tags:
    - attack.initial-access
    - attack.t1190
logsource:
    category: webserver
detection:
    selection:
        cs-uri-stem|contains:
            - '../'
            - '..\'
            - '%2e%2e%2f'
    filter_main_status:
        sc-status: 404
    condition: selection and not filter_main_status
falsepositives:
    - Unknown
level: high
`
	ruleWebShell = `title: Webshell Access Pattern
id: 0c0a0e0a-0002-4a9d-9a3c-222222222222
status: stable
description: Known webshell file names requested over HTTP
logsource:
    category: webserver
detection:
    selection_name:
        cs-uri-stem|endswith:
            - '/c99.php'
            - '/r57.php'
    selection_method:
        cs-method: POST
    condition: all of selection_*
falsepositives:
    - Unknown
level: critical
`
	ruleProxyAdmin = `title: Suspicious Admin Panel Access
id: 0c0a0e0a-0003-4a9d-9a3c-333333333333
status: experimental
description: Requests for admin panels from the outside
logsource:
    category: proxy
detection:
    selection:
        c-uri|re: '^/(wp-admin|phpmyadmin)/.*'
        cs-method:
            - GET
            - POST
    filter_internal:
        c-ip|cidr:
            - '10.0.0.0/8'
            - '192.168.0.0/16'
    condition: selection and not filter_internal
level: medium
`
	ruleProxyUA = `title: Suspicious User Agent
id: 0c0a0e0a-0004-4a9d-9a3c-444444444444
status: test
description: Needs a user agent field Wayline does not carry
logsource:
    category: proxy
detection:
    selection:
        c-useragent|contains: 'sqlmap'
    condition: selection
level: high
`
	ruleFirewallCleartext = `title: Cleartext Protocol Allowed Through Firewall
id: 0c0a0e0a-0005-4a9d-9a3c-555555555555
status: test
description: Telnet or FTP connections seen at the firewall
tags:
    - attack.t1021
logsource:
    category: firewall
detection:
    selection:
        dst_port:
            - 21
            - 23
    filter_proto:
        proto: udp
    condition: selection and not filter_proto
level: low
`
	ruleFirewallRFC1918 = `title: Outbound Connection To Private Space From Public
id: 0c0a0e0a-0006-4a9d-9a3c-666666666666
status: test
description: A public address reaching an internal address
logsource:
    category: firewall
detection:
    selection:
        dst_ip|cidr: '192.168.0.0/16'
    filter_src:
        src_ip|cidr:
            - '10.0.0.0/8'
            - '192.168.0.0/16'
    condition: selection and not filter_src
level: informational
`
	ruleWindows = `title: Suspicious PowerShell Download
id: 0c0a0e0a-0007-4a9d-9a3c-777777777777
status: test
description: Process creation rule, not network telemetry
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\powershell.exe'
        CommandLine|contains: 'DownloadString'
    condition: selection
level: high
`
	ruleAggregation = `title: Many Failed Logins
id: 0c0a0e0a-0008-4a9d-9a3c-888888888888
status: test
description: Aggregation over a window
logsource:
    category: webserver
detection:
    selection:
        sc-status: 401
    condition: selection | count() by c-ip > 10
level: medium
`
)

func jsonDecode(r io.Reader, v any) error { return json.NewDecoder(r).Decode(v) }

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// tarball builds a gzip tarball with the given name -> body entries.
func tarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func compileYAML(t *testing.T, y string) *Compiled {
	t.Helper()
	rules, errs := ParseRules(SourceFile{Collection: "c", Name: "r.yml", Data: []byte(y)})
	if len(rules) != 1 {
		t.Fatalf("parsed %d rules, %v", len(rules), errs)
	}
	return Compile(rules[0])
}
