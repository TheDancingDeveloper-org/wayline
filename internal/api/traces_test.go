package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/correlator"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func TestTracesEndpoint(t *testing.T) {
	f := newFixture(t, "")
	ctx := context.Background()
	t0 := now.Add(-time.Hour)
	if err := f.store.UpsertEntities(ctx, []plugin.Entity{{ID: "domain:www.example.test", Kind: "domain", Name: "www.example.test"}}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.WriteHTTP(ctx, []plugin.HttpEvent{
		{Time: t0, Observer: "edge", Side: "edge", Host: "www.example.test", Method: "GET", Path: "/", Status: 200, DurationMS: 20, CFRay: "r1"},
		{Time: t0.Add(5 * time.Millisecond), Observer: "internal", Host: "www.example.test", Method: "GET", Path: "/", Status: 200, DurationMS: 10, CFRay: "r1"},
		{Time: t0, Observer: "edge", Side: "edge", Host: "other.example.test", Method: "GET", Path: "/", Status: 200},
	}); err != nil {
		t.Fatal(err)
	}
	r := f.do("GET", "/api/v1/traces?since=2h&host=www.example.test", operatorToken, "")
	if r.Code != 200 {
		t.Fatalf("status %d: %s", r.Code, r.Body)
	}
	var body struct {
		Traces []plugin.RequestTrace `json:"traces"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Traces) != 1 || body.Traces[0].ID != "cf_ray:r1" || len(body.Traces[0].Hops) != 3 {
		t.Fatalf("traces %+v", body.Traces)
	}
	if r := f.do("GET", "/api/v1/traces?since=2h&limit=1", operatorToken, ""); r.Code != 200 {
		t.Fatalf("limit status %d", r.Code)
	} else if err := json.Unmarshal(r.Body.Bytes(), &body); err != nil || len(body.Traces) != 1 {
		t.Fatalf("limit: %v %d", err, len(body.Traces))
	}
	if r := f.do("GET", "/api/v1/traces?since=bogus", operatorToken, ""); r.Code != 400 {
		t.Fatalf("bad since: %d", r.Code)
	}
}

func TestFlowsDedup(t *testing.T) {
	f := newFixture(t, "")
	ctx := context.Background()
	t0 := now.Add(-time.Hour).Truncate(time.Minute)
	if err := f.store.WriteFlows(ctx, []plugin.FlowEvent{
		{Time: t0, Observer: "router", SrcIP: "192.0.2.1", DstIP: "198.51.100.1", SrcPort: 1000, DstPort: 443, Protocol: "tcp", Bytes: 100, Packets: 2},
		{Time: t0.Add(time.Second), Observer: "agent", SrcIP: "192.0.2.1", DstIP: "198.51.100.1", SrcPort: 1000, DstPort: 443, Protocol: "tcp", Bytes: 120, Packets: 2},
	}); err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Flows []json.RawMessage `json:"flows"`
	}
	r := f.do("GET", "/api/v1/flows", operatorToken, "")
	if err := json.Unmarshal(r.Body.Bytes(), &raw); err != nil || len(raw.Flows) != 2 {
		t.Fatalf("raw flows: %v %d", err, len(raw.Flows))
	}
	var dd struct {
		Flows  []correlator.DedupFlow             `json:"flows"`
		Totals map[string]correlator.ObserverView `json:"observer_totals"`
	}
	r = f.do("GET", "/api/v1/flows?dedup=true", operatorToken, "")
	if err := json.Unmarshal(r.Body.Bytes(), &dd); err != nil {
		t.Fatal(err)
	}
	if len(dd.Flows) != 1 || dd.Flows[0].Bytes != 120 || len(dd.Flows[0].Observers) != 2 {
		t.Fatalf("dedup flows %+v", dd.Flows)
	}
	if dd.Totals["router"].Bytes != 100 || dd.Totals["agent"].Bytes != 120 {
		t.Fatalf("totals %+v", dd.Totals)
	}
	if r := f.do("GET", "/api/v1/flows?dedup=maybe", operatorToken, ""); r.Code != 400 {
		t.Fatalf("bad dedup: %d", r.Code)
	}
}
