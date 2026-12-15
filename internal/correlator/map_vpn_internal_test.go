package correlator

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVPNReasonSources(t *testing.T) {
	if v := vpnFrom(map[string]string{"vpn_compliance": "compliant"}); v == nil || v.Reason != "" {
		t.Fatalf("empty reason: %+v", v)
	}
	if b, _ := json.Marshal(vpnFrom(map[string]string{"vpn_compliance": "compliant"})); strings.Contains(string(b), "reason") {
		t.Fatalf("reason not omitted: %s", b)
	}
	for _, k := range []string{"vpn_compliance_reason", "annotation.vpn_compliance_reason", "plugin.egressy.compliance_reason"} {
		v := vpnFrom(map[string]string{"vpn_compliance": "non_compliant", k: "why"})
		if v == nil || v.Reason != "why" {
			t.Fatalf("%s: %+v", k, v)
		}
	}
}
