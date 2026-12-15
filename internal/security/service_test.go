package security

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func TestNewEnforcerValidation(t *testing.T) {
	secret := map[string]config.Secret{"bearer_token": config.NewSecret("t")}
	bad := map[string]config.Connector{
		"no url":        {Settings: map[string]string{}, Secrets: secret},
		"plain http":    {Settings: map[string]string{"url": "http://fw.example"}, Secrets: secret},
		"credentials":   {Settings: map[string]string{"url": "https://u:p@fw.example"}, Secrets: secret},
		"query":         {Settings: map[string]string{"url": "https://fw.example?x=1"}, Secrets: secret},
		"ftp":           {Settings: map[string]string{"url": "ftp://fw.example"}, Secrets: secret},
		"no token":      {Settings: map[string]string{"url": "https://fw.example"}},
		"bad mode":      {Settings: map[string]string{"url": "https://fw.example", "mode": "yolo"}, Secrets: secret},
		"bad timeout":   {Settings: map[string]string{"url": "https://fw.example", "timeout": "-1s"}, Secrets: secret},
		"bad scope":     {Settings: map[string]string{"url": "https://fw.example", "scopes": "asn"}, Secrets: secret},
		"bad action":    {Settings: map[string]string{"url": "https://fw.example", "actions": "watch"}, Secrets: secret},
		"bad insecure":  {Settings: map[string]string{"url": "https://fw.example", "allow_insecure_http": "maybe"}, Secrets: secret},
		"bad threshold": {Settings: map[string]string{"url": "https://fw.example", "failure_threshold": "0"}, Secrets: secret},
		"bad cooldown":  {Settings: map[string]string{"url": "https://fw.example", "cooldown": "x"}, Secrets: secret},
	}
	for name, c := range bad {
		if _, err := NewEnforcer("e", c, EnforcerOptions{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, c := range []config.Connector{
		{Settings: map[string]string{"url": "https://fw.example/"}, Secrets: secret},
		{Settings: map[string]string{"url": "http://127.0.0.1:9"}, Secrets: secret},
		{Settings: map[string]string{"url": "http://fw.internal", "allow_insecure_http": "true", "mode": "enforce", "scopes": "ip, cidr", "actions": "block"}, Secrets: secret},
	} {
		if _, err := NewEnforcer("e", c, EnforcerOptions{}); err != nil {
			t.Errorf("%v: %v", c.Settings, err)
		}
	}
	// New enforcers default to dry_run, so registering one changes nothing.
	e, _ := NewEnforcer("e", config.Connector{Settings: map[string]string{"url": "https://fw.example"}, Secrets: secret}, EnforcerOptions{})
	if e.Mode() != plugin.EnforcerModeDryRun {
		t.Fatalf("default mode = %s", e.Mode())
	}
}

func TestDispatcherDryRunChangesNothing(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), plugin.EnforcerModeDryRun)
	d, err := r.svc.Block(ctx, BlockRequest{Target: "203.0.113.9", Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if !d.Simulated || len(d.Receipts) != 1 || d.Receipts[0].Status != plugin.ReceiptDryRun {
		t.Fatalf("decision = %+v", d)
	}
	if len(r.enf.enforced) != 1 || !r.enf.enforced[0].DryRun {
		t.Fatalf("enforcer saw %+v", r.enf.enforced)
	}
	// Revoking a dry-run decision never calls /revoke.
	if _, err := r.svc.Revoke(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	if _, rv := r.enf.counts(); rv != 0 {
		t.Fatal("dry-run revoke reached the enforcer")
	}
	got, _ := r.st.GetDecision(ctx, d.ID)
	if got.Receipts[0].Status != plugin.ReceiptRevoked {
		t.Fatalf("receipt = %+v", got.Receipts)
	}
}

func TestBlockAndRevokePropagate(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	d, err := r.svc.Block(ctx, BlockRequest{Target: "203.0.113.9", TTL: 10 * time.Minute, Reason: "manual", Category: "abuse"})
	if err != nil {
		t.Fatal(err)
	}
	if d.Simulated || d.Source != plugin.SourceOperator || d.ExpiresAt.Sub(d.CreatedAt) != 10*time.Minute || d.Receipts[0].ExternalID == "" {
		t.Fatalf("decision = %+v", d)
	}
	// Asking again returns the same decision and does not call the enforcer.
	again, err := r.svc.Block(ctx, BlockRequest{Target: "203.0.113.9"})
	if err != nil || again.ID != d.ID {
		t.Fatalf("second block = %+v, %v", again, err)
	}
	if e, _ := r.enf.counts(); e != 1 {
		t.Fatalf("enforcer called %d times", e)
	}
	got, err := r.svc.Revoke(ctx, d.ID)
	if err != nil || got.Status != plugin.DecisionRevoked || got.RevokedAt == nil || got.Receipts[0].Status != plugin.ReceiptRevoked {
		t.Fatalf("revoke = %+v, %v", got, err)
	}
	if r.enf.revoked[0].ExternalID != d.Receipts[0].ExternalID || r.enf.revoked[0].Target != "203.0.113.9" {
		t.Fatalf("revoke request = %+v", r.enf.revoked)
	}
	if _, err := r.svc.Revoke(ctx, d.ID); !errors.Is(err, plugin.ErrConflict) {
		t.Fatalf("double revoke = %v", err)
	}
	if _, err := r.svc.Revoke(ctx, "nope"); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("revoke unknown = %v", err)
	}
}

func TestBlockRefusals(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	for _, target := range []string{"10.0.0.1", "192.168.1.5", "100.64.1.1", "127.0.0.1", "fd00::1", "0.0.0.0/0", "104.16.0.1"} {
		_, err := r.svc.Block(ctx, BlockRequest{Target: target})
		var ref *Refusal
		if !errors.As(err, &ref) {
			t.Errorf("Block(%q) = %v; want a refusal", target, err)
		}
	}
	if _, err := r.svc.Block(ctx, BlockRequest{Target: "junk"}); !errors.Is(err, model.ErrInvalid) {
		t.Errorf("junk target = %v; want ErrInvalid", err)
	}
	if _, err := r.svc.Block(ctx, BlockRequest{Target: "8.8.8.8", Action: "watch"}); err == nil {
		t.Error("watch accepted as a manual action")
	}
	if e, _ := r.enf.counts(); e != 0 {
		t.Fatal("a refused block reached the enforcer")
	}
}

func TestEnforcerFailureIsRecordedAndOthersContinue(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	good := &fakeEnforcer{}
	gsrv := startEnforcer(t, good)
	r.disp.Enforcers = append(r.disp.Enforcers, newEnforcer(t, "aa-second", connector(gsrv.URL, "enforce", nil)))
	r.enf.fail(true)
	d, err := r.svc.Block(ctx, BlockRequest{Target: "203.0.113.9"})
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, rc := range d.Receipts {
		status[rc.Enforcer] = rc.Status
	}
	if status["fw"] != plugin.ReceiptFailed || status["aa-second"] != plugin.ReceiptApplied {
		t.Fatalf("receipts = %+v", d.Receipts)
	}
}

func TestEnforcerCircuitBreakerOpensAndRecovers(t *testing.T) {
	ctx := context.Background()
	clk := &clock{t: t0}
	st := openStore(t, clk)
	f := &fakeEnforcer{}
	srv := startEnforcer(t, f)
	e := newEnforcer(t, "fw", connector(srv.URL, "enforce", map[string]string{"failure_threshold": "2", "cooldown": "1m"}))
	disp := &Dispatcher{Enforcers: []*Enforcer{e}}
	svc, err := New(Options{Store: st, Config: enabledCfg(), Dispatcher: disp, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	f.fail(true)
	for i, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		d, err := svc.Block(ctx, BlockRequest{Target: ip})
		if err != nil {
			t.Fatal(err)
		}
		wantErr := "HTTP 500"
		if i == 2 {
			wantErr = "circuit open"
		}
		if d.Receipts[0].Status != plugin.ReceiptFailed || !strings.Contains(d.Receipts[0].Error, wantErr) {
			t.Fatalf("call %d receipt = %+v", i, d.Receipts[0])
		}
	}
	f.fail(false)
	clk.Advance(2 * time.Minute)
	d, _ := svc.Block(ctx, BlockRequest{Target: "203.0.113.4"})
	if d.Receipts[0].Status != plugin.ReceiptApplied {
		t.Fatalf("after cooldown = %+v", d.Receipts[0])
	}
}

func TestEnforcerNeverFollowsRedirectsOrLeaksToken(t *testing.T) {
	ctx := context.Background()
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/enforce", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	clk := &clock{t: t0}
	st := openStore(t, clk)
	disp := &Dispatcher{Enforcers: []*Enforcer{newEnforcer(t, "fw", connector(redir.URL, "enforce", nil))}}
	svc, _ := New(Options{Store: st, Config: enabledCfg(), Dispatcher: disp, Now: clk.Now})
	d, err := svc.Block(ctx, BlockRequest{Target: "203.0.113.9"})
	if err != nil {
		t.Fatal(err)
	}
	if leaked.Load() {
		t.Fatal("the bearer token followed a redirect")
	}
	if d.Receipts[0].Status != plugin.ReceiptFailed || strings.Contains(d.Receipts[0].Error, testToken) || strings.Contains(d.Receipts[0].Error, redir.URL) {
		t.Fatalf("receipt = %+v", d.Receipts[0])
	}
}

func TestEnforcerWrongTokenFailsWithoutLeak(t *testing.T) {
	ctx := context.Background()
	clk := &clock{t: t0}
	st := openStore(t, clk)
	f := &fakeEnforcer{}
	srv := startEnforcer(t, f)
	c := connector(srv.URL, "enforce", nil)
	c.Secrets["bearer_token"] = config.NewSecret("wrong-SECRET")
	disp := &Dispatcher{Enforcers: []*Enforcer{newEnforcer(t, "fw", c)}}
	svc, _ := New(Options{Store: st, Config: enabledCfg(), Dispatcher: disp, Now: clk.Now})
	d, _ := svc.Block(ctx, BlockRequest{Target: "203.0.113.9"})
	rc := d.Receipts[0]
	if rc.Status != plugin.ReceiptFailed || !strings.Contains(rc.Error, "HTTP 401") || strings.Contains(rc.Error, "wrong-SECRET") {
		t.Fatalf("receipt = %+v", rc)
	}
	st2 := disp.PollStatus(ctx)
	if len(st2) != 1 || st2[0].Healthy || strings.Contains(st2[0].LastError, "wrong-SECRET") || st2[0].LastError == "" {
		t.Fatalf("status = %+v", st2)
	}
}

func TestEnforcerScopesAndActionsFilter(t *testing.T) {
	ctx := context.Background()
	clk := &clock{t: t0}
	st := openStore(t, clk)
	f := &fakeEnforcer{}
	srv := startEnforcer(t, f)
	e := newEnforcer(t, "fw", connector(srv.URL, "enforce", map[string]string{"scopes": "ip", "actions": "block"}))
	svc, _ := New(Options{Store: st, Config: enabledCfg(), Dispatcher: &Dispatcher{Enforcers: []*Enforcer{e}}, Now: clk.Now})
	d, _ := svc.Block(ctx, BlockRequest{Target: "8.8.8.0/24"})
	if len(d.Receipts) != 0 {
		t.Fatalf("cidr sent to an ip-only enforcer: %+v", d.Receipts)
	}
	d, _ = svc.Block(ctx, BlockRequest{Target: "8.8.4.4", Action: plugin.ActionChallenge})
	if len(d.Receipts) != 0 {
		t.Fatalf("challenge sent to a block-only enforcer: %+v", d.Receipts)
	}
	d, _ = svc.Block(ctx, BlockRequest{Target: "8.8.4.4"})
	if len(d.Receipts) != 1 {
		t.Fatalf("block not sent: %+v", d.Receipts)
	}
}

func TestPollStatusAndOverview(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	if ov, _ := r.svc.Overview(ctx); ov.EnforcersTotal != 1 || ov.EnforcersHealthy != 0 {
		t.Fatalf("before poll = %+v", ov)
	}
	sts := r.disp.PollStatus(ctx)
	if len(sts) != 1 || !sts[0].Healthy || sts[0].Name != "fw" || sts[0].Mode != "enforce" || len(sts[0].Scopes) != 2 || sts[0].LastChecked == nil {
		t.Fatalf("status = %+v", sts)
	}
	if sts[0].Description != "fake firewall (block)" {
		t.Fatalf("description = %q", sts[0].Description)
	}
	ov, _ := r.svc.Overview(ctx)
	if ov.EnforcersHealthy != 1 || ov.BreakerTripped == nil {
		t.Fatalf("overview = %+v", ov)
	}
	want := plugin.EnforcerSummary{Name: "fw", Mode: "enforce", Healthy: true, Description: "fake firewall (block)", ActiveCount: sts[0].ActiveCount}
	if len(ov.Enforcers) != 1 || ov.Enforcers[0] != want {
		t.Fatalf("overview enforcers = %+v, want %+v", ov.Enforcers, want)
	}
	if got := r.svc.Enforcers(); len(got) != 1 || got[0].Description != "fake firewall (block)" {
		t.Fatalf("enforcers = %+v", got)
	}
}

func TestExpirySweepRevokesAndRetries(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	d, _ := r.svc.Block(ctx, BlockRequest{Target: "203.0.113.9", TTL: time.Minute})
	r.clk.Advance(2 * time.Minute)
	// The enforcer is down when the decision expires.
	r.enf.fail(true)
	exp, err := r.disp.ExpireDecisions(ctx)
	if err != nil || len(exp) != 1 || exp[0].ID != d.ID {
		t.Fatalf("expire = %+v, %v", exp, err)
	}
	got, _ := r.st.GetDecision(ctx, d.ID)
	if got.Status != plugin.DecisionExpired || got.Receipts[0].Status != plugin.ReceiptApplied || got.Receipts[0].Error == "" {
		t.Fatalf("after failed revoke = %+v", got)
	}
	// It comes back, and the next sweep lifts the decision.
	r.enf.fail(false)
	r.clk.Advance(2 * time.Minute) // past the enforcer's breaker cooldown
	if _, err := r.disp.ExpireDecisions(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ = r.st.GetDecision(ctx, d.ID)
	if got.Receipts[0].Status != plugin.ReceiptRevoked || got.Receipts[0].Error != "" {
		t.Fatalf("after retry = %+v", got.Receipts)
	}
	if _, rv := r.enf.counts(); rv != 1 {
		t.Fatalf("revoked %d times", rv)
	}
}

func TestIncidentActions(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	mk := func(ip string) plugin.SecurityIncident {
		i, _, err := r.st.UpsertIncident(ctx, plugin.SecurityIncident{RuleID: RuleMultiDomainScanner, Category: "scanner", Target: ip,
			Summary: "probing", LastSeen: t0}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	// Approve.
	a := mk("203.0.113.1")
	inc, dec, err := r.svc.IncidentAction(ctx, a.ID, ActionApprove)
	if err != nil || dec == nil || inc.Status != plugin.IncidentApproved || inc.DecisionID != dec.ID || dec.Source != plugin.SourceOperator || dec.IncidentID != a.ID {
		t.Fatalf("approve = %+v %+v %v", inc, dec, err)
	}
	if _, _, err := r.svc.IncidentAction(ctx, a.ID, ActionApprove); !errors.Is(err, plugin.ErrConflict) {
		t.Fatalf("second approve = %v", err)
	}
	if _, _, err := r.svc.IncidentAction(ctx, a.ID, ActionDismiss); !errors.Is(err, plugin.ErrConflict) {
		t.Fatalf("dismiss approved = %v", err)
	}
	// Dismiss.
	b := mk("203.0.113.2")
	if inc, dec, err = r.svc.IncidentAction(ctx, b.ID, ActionDismiss); err != nil || dec != nil || inc.Status != plugin.IncidentDismissed {
		t.Fatalf("dismiss = %+v %+v %v", inc, dec, err)
	}
	// Approve of a protected target is refused, with the incident left open.
	c := mk("10.1.1.1")
	_, _, err = r.svc.IncidentAction(ctx, c.ID, ActionApprove)
	var ref *Refusal
	if !errors.As(err, &ref) {
		t.Fatalf("approve private = %v", err)
	}
	if got, _ := r.st.GetIncident(ctx, c.ID); got.Status != plugin.IncidentOpen {
		t.Fatalf("incident = %+v", got)
	}
	// Allowlist revokes the active decision on every enforcer and refuses a re-block.
	d := mk("203.0.113.3")
	if _, dec, err = r.svc.IncidentAction(ctx, d.ID, ActionApprove); err != nil || dec == nil {
		t.Fatal(err)
	}
	before, _ := r.enf.counts()
	if inc, _, err = r.svc.IncidentAction(ctx, d.ID, ActionAllowlist); err != nil || inc.Status != plugin.IncidentAllowlisted {
		t.Fatalf("allowlist = %+v %v", inc, err)
	}
	got, _ := r.st.GetDecision(ctx, dec.ID)
	if got.Status != plugin.DecisionRevoked || got.Receipts[0].Status != plugin.ReceiptRevoked {
		t.Fatalf("decision after allowlist = %+v", got)
	}
	if _, rv := r.enf.counts(); rv != 1 || before != 2 {
		t.Fatalf("enforcer revokes = %d (enforces before %d)", rv, before)
	}
	if _, err := r.svc.Block(ctx, BlockRequest{Target: "203.0.113.3"}); err == nil {
		t.Fatal("allowlisted target could be blocked")
	}
	if _, _, err := r.svc.IncidentAction(ctx, a.ID, "explode"); err == nil {
		t.Fatal("unknown action accepted")
	}
	if _, _, err := r.svc.IncidentAction(ctx, "nope", ActionDismiss); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("unknown incident = %v", err)
	}
}

func TestAllowlistConfigEntriesAreProtected(t *testing.T) {
	ctx := context.Background()
	cfg := enabledCfg()
	cfg.Allowlist = nil
	r := newRig(t, cfg, "")
	e, err := r.svc.AddAllowlist(ctx, "203.0.113.77/24", "ops")
	if err != nil || e.CIDR != "203.0.113.0/24" {
		t.Fatalf("add = %+v, %v", e, err)
	}
	if err := r.svc.DeleteAllowlist(ctx, e.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.AddAllowlist(ctx, "bogus", ""); err == nil {
		t.Fatal("bogus allowlist accepted")
	}
	ce, _ := r.st.AddAllowlist(ctx, plugin.AllowlistEntry{CIDR: "198.51.100.1", Source: plugin.SourceConfig})
	if err := r.svc.DeleteAllowlist(ctx, ce.ID); !errors.Is(err, plugin.ErrConflict) {
		t.Fatalf("delete config entry = %v", err)
	}
}

func TestSeedAppliesConfigAllowlistAndRuleOverrides(t *testing.T) {
	ctx := context.Background()
	cfg := enabledCfg()
	cfg.Allowlist = []netipPrefix{mustPrefix("198.51.100.0/24")}
	cfg.Rules = map[string]config.SecurityRule{RuleAuthBruteforce: {Mode: "approve", Threshold: 7}}
	r := newRig(t, cfg, "")
	al, _ := r.st.ListAllowlist(ctx)
	if len(al) != 1 || al[0].Source != plugin.SourceConfig || al[0].CIDR != "198.51.100.0/24" {
		t.Fatalf("allowlist = %+v", al)
	}
	rule, _ := r.st.GetSecurityRule(ctx, RuleAuthBruteforce)
	if rule.Mode != plugin.ModeApprove || rule.Threshold != 7 {
		t.Fatalf("rule = %+v", rule)
	}
	// With the detector off, rules are not seeded.
	off := newRig(t, config.Security{}, "")
	if rs, _ := off.st.ListSecurityRules(ctx); len(rs) != 0 {
		t.Fatalf("rules seeded while disabled: %+v", rs)
	}
	if _, err := New(Options{Store: off.st, Config: config.Security{Rules: map[string]config.SecurityRule{"nope": {}}}}); err == nil {
		t.Fatal("unknown rule id accepted")
	}
}

func TestUpdateRuleValidation(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "")
	base, _ := r.st.GetSecurityRule(ctx, RuleHTTP4xxSpray)
	mut := map[string]func(*plugin.SecurityRule){
		"mode":      func(x *plugin.SecurityRule) { x.Mode = "yolo" },
		"action":    func(x *plugin.SecurityRule) { x.Action = "watch" },
		"window":    func(x *plugin.SecurityRule) { x.WindowSec = 1 },
		"window hi": func(x *plugin.SecurityRule) { x.WindowSec = 99999 },
		"threshold": func(x *plugin.SecurityRule) { x.Threshold = 0 },
		"ttl":       func(x *plugin.SecurityRule) { x.TTLSec = -1 },
		"ttl hi":    func(x *plugin.SecurityRule) { x.TTLSec = 99999999 },
	}
	for name, f := range mut {
		x := base
		f(&x)
		if _, err := r.svc.UpdateRule(ctx, x); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	x := base
	x.Mode, x.Threshold = plugin.ModeApprove, 40
	got, err := r.svc.UpdateRule(ctx, x)
	if err != nil || got.Mode != plugin.ModeApprove || got.Threshold != 40 {
		t.Fatalf("update = %+v, %v", got, err)
	}
	x.ID = "nope"
	if _, err := r.svc.UpdateRule(ctx, x); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("unknown rule = %v", err)
	}
}

func TestIngestDecisions(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, enabledCfg(), "enforce")
	in := []plugin.SecurityDecision{
		{Target: "203.0.113.9/32", Action: plugin.ActionBlock, Reason: "intel", Category: "bot", ExpiresAt: t0.Add(time.Hour), ExternalURL: "https://intel.example/x",
			Source: "ignored", Status: "revoked", Simulated: true},
		{Target: "198.51.100.0/24", Action: plugin.ActionWatch},                              // default expiry
		{Target: "198.51.100.77", Action: plugin.ActionBlock, ExpiresAt: t0.Add(-time.Hour)}, // already expired: skipped
		{Target: "203.0.113.80", Action: plugin.ActionBlock, ExpiresAt: t0.Add(1000 * 24 * time.Hour)},
	}
	n, err := r.svc.Ingest(ctx, "intel-feed", in)
	if err != nil || n != 3 {
		t.Fatalf("ingest = %d, %v", n, err)
	}
	if e, _ := r.enf.counts(); e != 0 {
		t.Fatal("ingested decisions were enforced")
	}
	ds, _ := r.st.ActiveDecisions(ctx)
	if len(ds) != 3 {
		t.Fatalf("active = %+v", ds)
	}
	by := map[string]plugin.SecurityDecision{}
	for _, d := range ds {
		by[d.Target] = d
	}
	a := by["203.0.113.9"]
	if a.Source != "intel-feed" || a.Status != plugin.DecisionActive || a.Simulated || a.Scope != plugin.ScopeIP || a.ExternalURL == "" || !strings.HasPrefix(a.ID, "ext_") {
		t.Fatalf("a = %+v", a)
	}
	if w := by["198.51.100.0/24"]; w.Scope != plugin.ScopeCIDR || w.ExpiresAt.Sub(t0) != time.Hour {
		t.Fatalf("watch = %+v", w)
	}
	if l := by["203.0.113.80"]; l.ExpiresAt.Sub(t0) != plugin.MaxDecisionTTL {
		t.Fatalf("expiry not capped: %+v", l)
	}
	// Pushing again refreshes rather than duplicates.
	if n, err = r.svc.Ingest(ctx, "intel-feed", in[:1]); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if all, _ := r.st.ListDecisions(ctx, plugin.DecisionQuery{}); len(all) != 3 {
		t.Fatalf("duplicated: %d", len(all))
	}
	// Another source gets its own decision for the same target.
	_, _ = r.svc.Ingest(ctx, "other", in[:1])
	if all, _ := r.st.ListDecisions(ctx, plugin.DecisionQuery{}); len(all) != 4 {
		t.Fatalf("sources merged: %d", len(all))
	}
	for name, bad := range map[string]plugin.SecurityDecision{
		"target": {Target: "x", Action: "block"}, "action": {Target: "8.8.8.8", Action: "nuke"},
		"url":    {Target: "8.8.8.8", Action: "block", ExternalURL: "javascript:alert(1)"},
		"creds":  {Target: "8.8.8.8", Action: "block", ExternalURL: "https://u:p@x.example"},
		"reason": {Target: "8.8.8.8", Action: "block", Reason: strings.Repeat("x", 2000)},
	} {
		if _, err := r.svc.Ingest(ctx, "intel-feed", []plugin.SecurityDecision{bad}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// An ingested decision can be revoked locally.
	if _, err := r.svc.Revoke(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	r := newRig(t, enabledCfg(), "enforce")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.svc.Run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}
