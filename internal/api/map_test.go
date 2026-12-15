package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/correlator"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func TestEntitiesIncludesBindings(t *testing.T) {
	f := newFixture(t, "")
	r := f.do("GET", "/api/v1/entities", operatorToken, "")
	var empty struct {
		Bindings []plugin.AddressBinding `json:"bindings"`
	}
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &empty) != nil || empty.Bindings == nil {
		t.Fatalf("empty entities: %d %s", r.Code, r.Body)
	}
	ctx := context.Background()
	if err := f.store.UpsertEntities(ctx, []plugin.Entity{{ID: "dev:a", Kind: "device", Name: "a"}}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.UpsertBindings(ctx, []plugin.AddressBinding{{EntityID: "dev:a", IP: "192.168.1.2", Source: "dhcp",
		FirstSeen: now.Add(-time.Hour), LastSeen: now}}); err != nil {
		t.Fatal(err)
	}
	r = f.do("GET", "/api/v1/entities", operatorToken, "")
	var body struct {
		Bindings []plugin.AddressBinding `json:"bindings"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &body); err != nil || len(body.Bindings) != 1 || body.Bindings[0].IP != "192.168.1.2" {
		t.Fatalf("bindings %s", r.Body)
	}
}

func TestMapEndpoint(t *testing.T) {
	f := newFixture(t, "")
	r := f.do("GET", "/api/v1/map?since=1h", operatorToken, "")
	var empty correlator.MapResponse
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &empty) != nil || empty.Nodes == nil || empty.Edges == nil || len(empty.Nodes) != 0 {
		t.Fatalf("empty map: %d %s", r.Code, r.Body)
	}
	if !empty.Until.Equal(now) || !empty.Since.Equal(now.Add(-time.Hour)) {
		t.Fatalf("range %v %v", empty.Since, empty.Until)
	}
	if r := f.do("GET", "/api/v1/map?since=bogus", operatorToken, ""); r.Code != 400 {
		t.Fatalf("bad since: %d", r.Code)
	}

	ctx := context.Background()
	if err := f.store.UpsertEntities(ctx, []plugin.Entity{
		{ID: "host:gw", Kind: "host", Name: "gw"},
		{ID: "container:c1", Kind: "container", Name: "c1", Labels: map[string]string{"vpn_gateway": "egressy", "vpn_compliance": "compliant"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.UpsertBindings(ctx, []plugin.AddressBinding{{EntityID: "host:gw", IP: "192.168.1.1", Source: "static",
		Priority: 5, FirstSeen: now.Add(-time.Hour), LastSeen: now}}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.WriteFlows(ctx, []plugin.FlowEvent{{Time: now.Add(-time.Minute), Observer: "fw", SrcIP: "203.0.113.9",
		DstIP: "192.168.1.1", DstPort: 443, Protocol: "tcp", Bytes: 900, Packets: 3}}); err != nil {
		t.Fatal(err)
	}
	r = f.do("GET", "/api/v1/map?since=1h", operatorToken, "")
	var m correlator.MapResponse
	if err := json.Unmarshal(r.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.Summary.ExternalBytes != 900 || m.Summary.TotalNodes != 3 {
		t.Fatalf("summary %+v", m.Summary)
	}
	var found bool
	for _, e := range m.Edges {
		if e.Kind == correlator.EdgeFlow && e.From == correlator.InternetNodeID && e.To == "host:gw" && e.Bytes == 900 {
			found = true
		}
	}
	if !found {
		t.Fatalf("WAN edge missing: %s", r.Body)
	}
	for _, n := range m.Nodes {
		if n.ID == "container:c1" && (n.VPN == nil || n.VPN.Compliance != "compliant") {
			t.Fatalf("vpn %+v", n)
		}
	}
}
