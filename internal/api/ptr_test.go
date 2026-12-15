package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/correlator"
	"github.com/TheDancingDeveloper-org/wayline/internal/enrich"
	"github.com/TheDancingDeveloper-org/wayline/internal/store/sqlite"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const (
	extIP   = "198.51.100.108"
	boundIP = "192.0.2.10"
)

func ptrServer(t *testing.T) (http.Handler, *sqlite.Store) {
	t.Helper()
	cfg, err := config.Loader{}.Parse([]byte("auth:\n  operator_token: " + operatorToken + "\nsecurity:\n  enabled: true\nnetwork:\n  estate_cidrs: [192.0.2.0/24]\n"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "w.db"), sqlite.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ptr := enrich.NewPTR(enrich.PTROptions{LookupAddr: func(_ context.Context, ip string) ([]string, error) {
		return []string{"host-" + strings.ReplaceAll(ip, ".", "-") + ".example."}, nil
	}})
	t.Cleanup(ptr.Close)
	return New(Options{Config: cfg, Store: st, Now: func() time.Time { return now }, PTR: ptr}).Handler(), st
}

func get(t *testing.T, h http.Handler, path string, v any) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("Authorization", "Bearer "+operatorToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("%s: %d %s", path, w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
		t.Fatal(err)
	}
}

// poll fetches path until check passes: the first poll warms the cache.
func poll(t *testing.T, h http.Handler, path string, v any, check func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		get(t, h, path, v)
		if check() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s never showed a PTR name", path)
}

func TestFlowsCarryPTRButNotOverDiscoveredNames(t *testing.T) {
	h, st := ptrServer(t)
	ctx := context.Background()
	if err := st.UpsertEntities(ctx, []plugin.Entity{{ID: "dev:a", Kind: "device", Name: "nas"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertBindings(ctx, []plugin.AddressBinding{{EntityID: "dev:a", IP: boundIP, Source: "dhcp",
		FirstSeen: now.Add(-time.Hour), LastSeen: now}}); err != nil {
		t.Fatal(err)
	}
	if err := st.WriteFlows(ctx, []plugin.FlowEvent{{Time: now.Add(-30 * time.Minute), Observer: "o", SrcIP: extIP, DstIP: boundIP,
		Protocol: "tcp", Bytes: 10, Packets: 1}}); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Flows []plugin.FlowEvent `json:"flows"`
	}
	poll(t, h, "/api/v1/flows?since=2h", &out, func() bool { return len(out.Flows) == 1 && out.Flows[0].SrcHost != "" })
	f := out.Flows[0]
	if f.SrcHost != "host-198-51-100-108.example" || f.SrcIP != extIP {
		t.Fatalf("flow = %+v", f)
	}
	if f.DstHost != "" {
		t.Fatalf("discovered address got a PTR name: %q", f.DstHost)
	}
	var dd struct {
		Flows []struct {
			SrcHost string `json:"src_host"`
			DstHost string `json:"dst_host"`
		} `json:"flows"`
	}
	get(t, h, "/api/v1/flows?since=2h&dedup=true", &dd)
	if len(dd.Flows) != 1 || dd.Flows[0].SrcHost == "" || dd.Flows[0].DstHost != "" {
		t.Fatalf("dedup = %+v", dd)
	}
}

func TestSecurityPTRTargets(t *testing.T) {
	h, st := ptrServer(t)
	ctx := context.Background()
	if _, _, err := st.UpsertIncident(ctx, plugin.SecurityIncident{RuleID: "r", Category: "scanner", Severity: "medium",
		Source: "wayline-detector", Target: extIP, Summary: "probing", LastSeen: now}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.UpsertIncident(ctx, plugin.SecurityIncident{RuleID: "r", Category: "scanner", Severity: "medium",
		Source: "wayline-detector", Target: "198.51.100.0/24", Summary: "probing", LastSeen: now}, time.Minute); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Incidents []plugin.SecurityIncident `json:"incidents"`
	}
	poll(t, h, "/api/v1/security/incidents", &out, func() bool {
		for _, i := range out.Incidents {
			if i.TargetHost != "" {
				return true
			}
		}
		return false
	})
	for _, i := range out.Incidents {
		switch i.Target {
		case extIP:
			if i.TargetHost != "host-198-51-100-108.example" {
				t.Fatalf("incident %+v", i)
			}
		default:
			if i.TargetHost != "" {
				t.Fatalf("CIDR target got a host name: %+v", i)
			}
		}
	}
}

func TestOverviewAndMapPTR(t *testing.T) {
	h, st := ptrServer(t)
	ctx := context.Background()
	if err := st.UpsertEntities(ctx, []plugin.Entity{{ID: "dev:a", Kind: "device", Name: "nas"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertBindings(ctx, []plugin.AddressBinding{{EntityID: "dev:a", IP: boundIP, Source: "dhcp",
		FirstSeen: now.Add(-time.Hour), LastSeen: now}}); err != nil {
		t.Fatal(err)
	}
	if err := st.WriteFlows(ctx, []plugin.FlowEvent{{Time: now.Add(-30 * time.Minute), Observer: "o", SrcIP: extIP, DstIP: boundIP,
		Protocol: "tcp", SrcPort: 40000, DstPort: 563, Bytes: 1000, Packets: 3, Direction: "ingress"}}); err != nil {
		t.Fatal(err)
	}
	var ov plugin.OverviewSummary
	poll(t, h, "/api/v1/overview?since=2h", &ov, func() bool {
		for _, tk := range ov.TopTalkers {
			if tk.IP == extIP && tk.Hostname != "" {
				return true
			}
		}
		return false
	})
	for _, tk := range ov.TopTalkers {
		if tk.IP == extIP && (tk.Hostname != "host-198-51-100-108.example" || tk.Name != "") {
			t.Fatalf("talker %+v", tk)
		}
	}
	for _, tk := range ov.TopTalkers {
		if tk.IP == boundIP && (tk.Name != "nas" || tk.Hostname != "") {
			t.Fatalf("discovered talker %+v", tk)
		}
		for _, tg := range tk.Targets {
			if tg.IP == boundIP && (tg.Name != "nas" || tg.Hostname != "") {
				t.Fatalf("discovered target %+v", tg)
			}
		}
	}
	if err := st.UpsertEntities(ctx, []plugin.Entity{{ID: "ip:" + extIP, Kind: "address", Name: extIP}}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertBindings(ctx, []plugin.AddressBinding{{EntityID: "ip:" + extIP, IP: extIP, Source: "wayline",
		FirstSeen: now.Add(-time.Hour), LastSeen: now}}); err != nil {
		t.Fatal(err)
	}
	var m correlator.MapResponse
	poll(t, h, "/api/v1/map?since=2h", &m, func() bool {
		for _, n := range m.Nodes {
			if n.Hostname != "" {
				return true
			}
		}
		return false
	})
	var named bool
	for _, n := range m.Nodes {
		named = named || n.Hostname == "host-198-51-100-108.example"
		if n.Hostname != "" && (n.Kind != "address" || len(n.IPs) != 1) {
			t.Fatalf("hostname on a non-address node: %+v", n)
		}
	}
	if !named {
		t.Fatalf("address node has no PTR name: %+v", m.Nodes)
	}
}

func TestDisabledPTRAddsNothing(t *testing.T) {
	f := newFixture(t, "")
	var out map[string]any
	get(t, f.h, "/api/v1/flows?since=2h", &out)
	if p := (&Server{}).ptr(); p != nil {
		t.Fatal("no cache should give no namer")
	}
	if got := (*ptrNamer)(nil).host(context.Background(), extIP); got != "" {
		t.Fatalf("nil namer returned %q", got)
	}
}
