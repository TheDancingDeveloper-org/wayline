package security

import (
	"context"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func openSibling(t *testing.T, r *rig, rule, target string) plugin.SecurityIncident {
	t.Helper()
	i, _, err := r.st.UpsertIncident(context.Background(), plugin.SecurityIncident{RuleID: rule, Category: "scanner",
		Target: target, Summary: "probing", LastSeen: t0}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func TestApproveClosesSiblingOpenIncidents(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	a := openSibling(t, r, RuleMultiDomainScanner, "203.0.113.1")
	sib := openSibling(t, r, "sibling-rule", "203.0.113.1")
	other := openSibling(t, r, "sibling-rule", "203.0.113.2")
	_, dec, err := r.svc.IncidentAction(ctx, a.ID, ActionApprove)
	if err != nil || dec == nil {
		t.Fatalf("approve = %+v %v", dec, err)
	}
	got, _ := r.st.GetIncident(ctx, sib.ID)
	if got.Status != plugin.IncidentApproved || got.DecisionID != dec.ID {
		t.Fatalf("sibling = %+v", got)
	}
	if got, _ = r.st.GetIncident(ctx, other.ID); got.Status != plugin.IncidentOpen {
		t.Fatalf("other target's incident = %+v", got)
	}
}

func TestAutoEnforceClosesSiblingOpenIncidents(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	r.setMode(t, RuleMultiDomainScanner, plugin.ModeEnforce)
	sib := openSibling(t, r, "sibling-rule", "203.0.113.9")
	other := openSibling(t, r, "sibling-rule", "203.0.113.8")
	r.scan(t, "203.0.113.9", []string{"a.example", "b.example"}, 4)
	if _, err := r.svc.Detect(ctx); err != nil {
		t.Fatal(err)
	}
	ds, _ := r.st.ListDecisions(ctx, plugin.DecisionQuery{})
	if len(ds) != 1 {
		t.Fatalf("decisions = %+v", ds)
	}
	got, _ := r.st.GetIncident(ctx, sib.ID)
	if got.Status != plugin.IncidentEnforced || got.DecisionID != ds[0].ID {
		t.Fatalf("sibling = %+v", got)
	}
	if got, _ = r.st.GetIncident(ctx, other.ID); got.Status != plugin.IncidentOpen {
		t.Fatalf("other target's incident = %+v", got)
	}
}
