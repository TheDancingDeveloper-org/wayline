package security

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Store is what the Security service needs from the store.
type Store interface {
	plugin.SecurityStore
	QueryHTTP(ctx context.Context, q plugin.HTTPQuery) ([]plugin.HttpEvent, error)
	QueryFlows(ctx context.Context, q plugin.FlowQuery) ([]plugin.FlowEvent, error)
	ListCurrentBindings(ctx context.Context) ([]plugin.AddressBinding, error)
	RecordAnomaly(ctx context.Context, a plugin.Anomaly) error
}

// Options configures a Service.
type Options struct {
	Store      Store
	Config     config.Security
	Dispatcher *Dispatcher // nil means no enforcer is registered
	Logger     *slog.Logger
	Now        func() time.Time
}

// Service ties the safety gate, circuit breaker, detector and dispatcher to
// the store. All of it is optional at run time: with the detector off and no
// enforcer registered it only serves and edits records.
type Service struct {
	store   Store
	cfg     config.Security
	disp    *Dispatcher
	gate    *SafetyGate
	breaker *Breaker
	log     *slog.Logger
	clock   func() time.Time
}

// New builds a Service. It rejects configuration for rules that do not exist.
func New(o Options) (*Service, error) {
	builtin := map[string]bool{}
	for _, r := range BuiltinRules(config.Security{}) {
		builtin[r.ID] = true
	}
	for id := range o.Config.Rules {
		if !builtin[id] {
			return nil, fmt.Errorf("security.rules: unknown rule %q", id)
		}
	}
	cfg := o.Config
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = config.DefaultSecurityTTL
	}
	s := &Service{store: o.Store, cfg: cfg, disp: o.Dispatcher, log: o.Logger, clock: o.Now,
		breaker: NewBreaker(cfg.MaxAutoBlocks, cfg.BreakerWindow)}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.disp != nil {
		s.disp.Store = o.Store
		if s.disp.Log == nil {
			s.disp.Log = s.log
		}
		if s.disp.Now == nil {
			s.disp.Now = o.Now
		}
	}
	for _, ig := range cfg.Ignores {
		if _, err := configIgnore(ig); err != nil {
			return nil, fmt.Errorf("security.ignores %q: %w", ig.Slug, err)
		}
	}
	s.gate = &SafetyGate{Bindings: o.Store, Allowlist: o.Store, Protected: cfg.ProtectedCIDRs}
	return s, nil
}

func (s *Service) now() time.Time {
	if s.clock != nil {
		return s.clock().UTC()
	}
	return time.Now().UTC()
}

// Enabled reports whether the detector is switched on.
func (s *Service) Enabled() bool { return s.cfg.Enabled }

// Gate returns the safety gate.
func (s *Service) Gate() *SafetyGate { return s.gate }

// Breaker returns the circuit breaker.
func (s *Service) Breaker() *Breaker { return s.breaker }

// invalidf returns an error the API reports as 400.
func invalidf(format string, a ...any) error {
	return fmt.Errorf("%w: %s", model.ErrInvalid, fmt.Sprintf(format, a...))
}

func asRefusal(err error, target **Refusal) bool { return errors.As(err, target) }

func newID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// Settings keys of the persisted policy.
const (
	settingAutoBlockMin = "auto_block_min_severity"
	settingAutoUnblock  = "auto_unblock"
)

// Policy returns the live auto-block policy. A value saved through the API
// wins; otherwise the configuration (or its default) applies. It is read on
// every use, so a change takes effect on the next detection tick.
func (s *Service) Policy(ctx context.Context) plugin.SecurityPolicy {
	p := plugin.SecurityPolicy{AutoBlockMinSeverity: s.cfg.AutoBlockSeverity(), AutoUnblock: s.cfg.AutoUnblockEnabled()}
	if v, ok, err := s.store.GetSecuritySetting(ctx, settingAutoBlockMin); err == nil && ok && config.ValidAutoBlockSeverity(v) {
		p.AutoBlockMinSeverity = v
	}
	if v, ok, err := s.store.GetSecuritySetting(ctx, settingAutoUnblock); err == nil && ok {
		p.AutoUnblock = v == "true"
	}
	return p
}

// UpdatePolicy validates and persists a policy change and returns the result.
func (s *Service) UpdatePolicy(ctx context.Context, patch plugin.SecurityPolicyPatch) (plugin.SecurityPolicy, error) {
	if patch.AutoBlockMinSeverity != nil && !config.ValidAutoBlockSeverity(*patch.AutoBlockMinSeverity) {
		return plugin.SecurityPolicy{}, invalidf("auto_block_min_severity must be off, low, medium, high or critical")
	}
	if patch.AutoBlockMinSeverity == nil && patch.AutoUnblock == nil {
		return plugin.SecurityPolicy{}, invalidf("nothing to change")
	}
	if patch.AutoBlockMinSeverity != nil {
		if err := s.store.SetSecuritySetting(ctx, settingAutoBlockMin, *patch.AutoBlockMinSeverity); err != nil {
			return plugin.SecurityPolicy{}, err
		}
	}
	if patch.AutoUnblock != nil {
		if err := s.store.SetSecuritySetting(ctx, settingAutoUnblock, strconv.FormatBool(*patch.AutoUnblock)); err != nil {
			return plugin.SecurityPolicy{}, err
		}
	}
	return s.Policy(ctx), nil
}

// Seed stores the configured allowlist and, when the detector is enabled, the
// built-in rules. Existing rules keep what the operator changed.
func (s *Service) Seed(ctx context.Context) error {
	if err := s.seedIgnores(ctx); err != nil {
		return err
	}
	for _, p := range s.cfg.Allowlist {
		if _, err := s.store.AddAllowlist(ctx, plugin.AllowlistEntry{CIDR: p.String(), Source: plugin.SourceConfig,
			Comment: "from the security.allowlist setting"}); err != nil {
			return err
		}
	}
	if !s.cfg.Enabled {
		return nil
	}
	if err := s.store.SeedSecurityRules(ctx, BuiltinRules(s.cfg)); err != nil {
		return err
	}
	return s.applyRuleOverrides(ctx)
}

// applyRuleOverrides applies the settings security.rules names explicitly to
// rules already stored, so a change in the configuration file takes effect on
// restart. SeedSecurityRules only inserts missing rules; without this a rule
// first seeded in observe mode would ignore a later "mode: enforce". Fields
// the file does not name keep what the operator set through the API.
func (s *Service) applyRuleOverrides(ctx context.Context) error {
	for id, o := range s.cfg.Rules {
		r, err := s.store.GetSecurityRule(ctx, id)
		if err != nil {
			return err
		}
		cur := r
		if o.Enabled != nil {
			r.Enabled = *o.Enabled
		}
		if o.Mode != "" {
			r.Mode = o.Mode
		}
		if o.Threshold > 0 {
			r.Threshold = o.Threshold
		}
		if o.MinDomains > 0 {
			r.MinDomains = o.MinDomains
		}
		if o.Window > 0 {
			r.WindowSec = int(o.Window.Seconds())
		}
		switch {
		case o.TTLNever:
			r.TTLSec = 0
		case o.TTL > 0:
			r.TTLSec = int(o.TTL.Seconds())
		}
		if o.Action != "" {
			r.Action = o.Action
		}
		if r == cur {
			continue
		}
		if err := s.store.UpdateSecurityRule(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

// Run seeds, then every interval runs the detector (when enabled), sweeps
// expired decisions and polls the enforcers, until ctx is done.
func (s *Service) Run(ctx context.Context) {
	if err := s.Seed(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("security seed failed", "err", err)
	}
	every := s.cfg.Interval
	if every <= 0 {
		every = config.DefaultSecurityInterval
	}
	s.log.Info("security started", "detector", s.cfg.Enabled, "enforcers", s.disp.Len(), "interval", every.String())
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		s.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Tick runs one round of the loop.
func (s *Service) Tick(ctx context.Context) {
	if s.cfg.Enabled {
		if _, err := s.Detect(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("security detection failed", "err", err)
		}
	}
	if s.disp != nil {
		if _, err := s.disp.ExpireDecisions(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("security expiry sweep failed", "err", err)
		}
		s.disp.PollStatus(ctx)
	} else if _, err := s.store.ExpireDecisions(ctx); err != nil && ctx.Err() == nil {
		s.log.Warn("security expiry sweep failed", "err", err)
	}
}

type decisionSpec struct {
	Target, Action, Source, RuleID, IncidentID, Reason, Category string
	// TTL is the lifetime; zero uses the default. Permanent asks for a
	// decision that never lapses and wins over TTL.
	TTL       time.Duration
	Permanent bool
	Domains   []string
	Hosts     []string
}

// expiryFor returns when a decision created now lapses, or the zero time for a
// permanent one. With auto_unblock off every decision is permanent.
func (s *Service) expiryFor(now time.Time, sp decisionSpec) time.Time {
	if !s.Policy(context.Background()).AutoUnblock || sp.Permanent {
		return time.Time{}
	}
	d := sp.TTL
	if d <= 0 {
		d = s.cfg.DefaultTTL
	}
	return now.Add(min(d, plugin.MaxDecisionTTL))
}

// ruleSpecTTL maps a rule's ttl_sec to the spec fields: zero is permanent.
func ruleSpecTTL(r plugin.SecurityRule) (time.Duration, bool) {
	return time.Duration(r.TTLSec) * time.Second, r.TTLSec <= 0
}

func (s *Service) activeDecision(ctx context.Context, target, action string) (plugin.SecurityDecision, bool, error) {
	ds, err := s.store.ListDecisions(ctx, plugin.DecisionQuery{Status: plugin.DecisionActive, Target: target})
	if err != nil {
		return plugin.SecurityDecision{}, false, err
	}
	now := s.now()
	for _, d := range ds {
		if d.Action == action && (d.Permanent() || d.ExpiresAt.After(now)) {
			return d, true, nil
		}
	}
	return plugin.SecurityDecision{}, false, nil
}

// closeSiblingIncidents moves every other open incident on inc's target to
// status, linked to decision d, so duplicates raised before the decision, or by
// sibling rules, do not linger once the target is blocked.
func (s *Service) closeSiblingIncidents(ctx context.Context, inc plugin.SecurityIncident, d plugin.SecurityDecision, status string) error {
	canon, _, err := plugin.ParseTarget(inc.Target)
	if err != nil {
		return nil
	}
	open, err := s.store.ListIncidents(ctx, plugin.IncidentQuery{Status: plugin.IncidentOpen, Limit: 10000})
	if err != nil {
		return err
	}
	for _, o := range open {
		if o.ID == inc.ID {
			continue
		}
		if c, _, err := plugin.ParseTarget(o.Target); err != nil || c != canon {
			continue
		}
		if err := s.store.UpdateIncidentStatus(ctx, o.ID, status, d.ID, "closed by active decision on target"); err != nil {
			return err
		}
	}
	return nil
}

// createDecision stores a decision and hands it to the enforcers. The caller
// has already run the safety gate. A decision no enforcer really enforces is
// marked Simulated: it is a record, not a block.
func (s *Service) createDecision(ctx context.Context, sp decisionSpec) (plugin.SecurityDecision, error) {
	canon, scope, err := plugin.ParseTarget(sp.Target)
	if err != nil {
		return plugin.SecurityDecision{}, err
	}
	now := s.now()
	d := plugin.SecurityDecision{
		ID: newID("dec_"), Target: canon, Scope: scope, Action: sp.Action, Source: sp.Source, RuleID: sp.RuleID,
		IncidentID: sp.IncidentID, Reason: sp.Reason, Category: sp.Category, Simulated: !s.disp.Enforcing(),
		Status: plugin.DecisionActive, CreatedAt: now, ExpiresAt: s.expiryFor(now, sp), Receipts: []plugin.EnforcementReceipt{},
		Domains: sp.Domains, Hosts: sp.Hosts,
	}
	if err := s.store.PutDecision(ctx, d); err != nil {
		return d, err
	}
	d.Receipts = append(d.Receipts, s.disp.EnforceAll(ctx, d)...)
	return d, nil
}

// BlockRequest is an operator's manual decision.
type BlockRequest struct {
	Target   string
	Action   string // block or challenge; default block
	TTL      time.Duration
	Reason   string
	Category string
	Source   string // default operator
}

// Block creates a manual decision after the safety gate. A second request for
// a target that already has an active decision of the same action returns
// that decision.
func (s *Service) Block(ctx context.Context, req BlockRequest) (plugin.SecurityDecision, error) {
	canon, _, err := plugin.ParseTarget(req.Target)
	if err != nil {
		return plugin.SecurityDecision{}, invalidf("%s", err)
	}
	if req.Action == "" {
		req.Action = plugin.ActionBlock
	}
	if req.Action != plugin.ActionBlock && req.Action != plugin.ActionChallenge {
		return plugin.SecurityDecision{}, invalidf("action must be block or challenge")
	}
	if req.Source == "" {
		req.Source = plugin.SourceOperator
	}
	if err := s.gate.Check(ctx, canon, false); err != nil {
		return plugin.SecurityDecision{}, err
	}
	if d, ok, err := s.activeDecision(ctx, canon, req.Action); err != nil || ok {
		return d, err
	}
	return s.createDecision(ctx, decisionSpec{Target: canon, Action: req.Action, TTL: req.TTL, Source: req.Source,
		Reason: req.Reason, Category: req.Category})
}

// Revoke lifts an active decision everywhere it was applied. The decision is
// revoked locally even when an enforcer cannot be reached; the sweep keeps
// retrying that enforcer.
func (s *Service) Revoke(ctx context.Context, id string) (plugin.SecurityDecision, error) {
	d, err := s.store.GetDecision(ctx, id)
	if err != nil {
		return d, err
	}
	if d.Status != plugin.DecisionActive {
		return d, fmt.Errorf("decision is already %s: %w", d.Status, plugin.ErrConflict)
	}
	if err := s.store.RevokeDecision(ctx, id, s.now()); err != nil {
		return d, err
	}
	d, err = s.store.GetDecision(ctx, id)
	if err != nil {
		return d, err
	}
	s.disp.RevokeAll(ctx, d)
	return s.store.GetDecision(ctx, id)
}

// revokeOverlapping revokes every active decision whose target overlaps p.
func (s *Service) revokeOverlapping(ctx context.Context, p string) error {
	ap, err := ParsePrefix(p)
	if err != nil {
		return err
	}
	ds, err := s.store.ListDecisions(ctx, plugin.DecisionQuery{Status: plugin.DecisionActive, Limit: 10000})
	if err != nil {
		return err
	}
	for _, d := range ds {
		if dp, err := ParsePrefix(d.Target); err == nil && dp.Overlaps(ap) {
			if _, err := s.Revoke(ctx, d.ID); err != nil && !errors.Is(err, plugin.ErrConflict) {
				return err
			}
		}
	}
	return nil
}

// AddAllowlist allowlists a target and lifts every active decision that
// overlaps it, on every enforcer.
func (s *Service) AddAllowlist(ctx context.Context, cidr, comment string) (plugin.AllowlistEntry, error) {
	canon, _, err := plugin.ParseTarget(cidr)
	if err != nil {
		return plugin.AllowlistEntry{}, invalidf("%s", err)
	}
	e, err := s.store.AddAllowlist(ctx, plugin.AllowlistEntry{CIDR: canon, Comment: comment, Source: plugin.SourceOperator})
	if err != nil {
		return e, err
	}
	return e, s.revokeOverlapping(ctx, canon)
}

// DeleteAllowlist removes an operator allowlist entry. Entries that come from
// the configuration file are managed there.
func (s *Service) DeleteAllowlist(ctx context.Context, id string) error {
	es, err := s.store.ListAllowlist(ctx)
	if err != nil {
		return err
	}
	for _, e := range es {
		if e.ID == id && e.Source == plugin.SourceConfig {
			return fmt.Errorf("entry comes from the configuration file; remove it there: %w", plugin.ErrConflict)
		}
	}
	return s.store.DeleteAllowlist(ctx, id)
}

// Incident actions.
const (
	ActionApprove   = "approve"
	ActionDismiss   = "dismiss"
	ActionAllowlist = "allowlist"
)

// IncidentAction applies an operator's action to an incident. It returns the
// updated incident and, for approve, the decision created.
func (s *Service) IncidentAction(ctx context.Context, id, action string) (plugin.SecurityIncident, *plugin.SecurityDecision, error) {
	inc, err := s.store.GetIncident(ctx, id)
	if err != nil {
		return inc, nil, err
	}
	var dec *plugin.SecurityDecision
	switch action {
	case ActionApprove:
		if inc.Status != plugin.IncidentOpen {
			return inc, nil, fmt.Errorf("incident is %s, not open: %w", inc.Status, plugin.ErrConflict)
		}
		rule, err := s.store.GetSecurityRule(ctx, inc.RuleID)
		if errors.Is(err, plugin.ErrNotFound) {
			rule = plugin.SecurityRule{Action: plugin.ActionBlock, TTLSec: int(s.cfg.DefaultTTL.Seconds())}
			if !s.Policy(ctx).AutoUnblock {
				rule.TTLSec = 0
			}
		} else if err != nil {
			return inc, nil, err
		}
		if err := s.gate.Check(ctx, inc.Target, false); err != nil {
			return inc, nil, err
		}
		d, ok, err := s.activeDecision(ctx, inc.Target, rule.Action)
		if err != nil {
			return inc, nil, err
		}
		if !ok {
			ttl, perm := ruleSpecTTL(rule)
			if d, err = s.createDecision(ctx, decisionSpec{Target: inc.Target, Action: rule.Action,
				TTL: ttl, Permanent: perm, Source: plugin.SourceOperator, RuleID: inc.RuleID,
				IncidentID: inc.ID, Reason: inc.Summary, Category: inc.Category,
				Domains: inc.Domains, Hosts: inc.Hosts}); err != nil {
				return inc, nil, err
			}
		}
		dec = &d
		err = s.store.UpdateIncidentStatus(ctx, id, plugin.IncidentApproved, d.ID, "")
		if err != nil {
			return inc, nil, err
		}
		if err := s.closeSiblingIncidents(ctx, inc, d, plugin.IncidentApproved); err != nil {
			return inc, nil, err
		}
	case ActionDismiss:
		if inc.Status != plugin.IncidentOpen {
			return inc, nil, fmt.Errorf("incident is %s, not open: %w", inc.Status, plugin.ErrConflict)
		}
		if err := s.store.UpdateIncidentStatus(ctx, id, plugin.IncidentDismissed, "", ""); err != nil {
			return inc, nil, err
		}
	case ActionAllowlist:
		if _, err := s.AddAllowlist(ctx, inc.Target, "allowlisted from incident "+inc.ID); err != nil {
			return inc, nil, err
		}
		if err := s.store.UpdateIncidentStatus(ctx, id, plugin.IncidentAllowlisted, "", ""); err != nil {
			return inc, nil, err
		}
	default:
		return inc, nil, invalidf("action must be approve, dismiss or allowlist")
	}
	inc, err = s.store.GetIncident(ctx, id)
	return inc, dec, err
}

// UpdateRule validates and applies a rule change.
func (s *Service) UpdateRule(ctx context.Context, r plugin.SecurityRule) (plugin.SecurityRule, error) {
	switch r.Mode {
	case plugin.ModeObserve, plugin.ModeApprove, plugin.ModeEnforce:
	default:
		return r, invalidf("mode must be observe, approve or enforce")
	}
	if r.Action != plugin.ActionBlock && r.Action != plugin.ActionChallenge {
		return r, invalidf("action must be block or challenge")
	}
	if r.WindowSec < 10 || r.WindowSec > 3600 {
		return r, invalidf("window_sec must be between 10 and 3600")
	}
	if r.Threshold < 1 || r.Threshold > 100000 || r.MinDomains < 0 || r.MinDomains > 1000 {
		return r, invalidf("threshold and min_domains are out of range")
	}
	if r.TTLSec < 0 || time.Duration(r.TTLSec)*time.Second > plugin.MaxDecisionTTL {
		return r, invalidf("ttl_sec must be between 0 (permanent) and 30 days")
	}
	if err := s.store.UpdateSecurityRule(ctx, r); err != nil {
		return r, err
	}
	// Moving a rule back to enforce is the operator's reset of its breaker.
	if r.Mode == plugin.ModeEnforce {
		s.breaker.Reset(r.ID)
	}
	return s.store.GetSecurityRule(ctx, r.ID)
}

// Ingest records decisions pushed by a plugin, for display and correlation.
// Wayline does not enforce them. A decision's identity is derived from its
// source, target and action, so a plugin that pushes again refreshes the
// decision instead of duplicating it. Decisions that have already expired are
// skipped.
func (s *Service) Ingest(ctx context.Context, source string, in []plugin.SecurityDecision) (int, error) {
	now := s.now()
	accepted := 0
	for i, d := range in {
		canon, scope, err := plugin.ParseTarget(d.Target)
		if err != nil {
			return accepted, invalidf("decisions[%d]: %s", i, err)
		}
		if !plugin.ValidAction(d.Action) {
			return accepted, invalidf("decisions[%d]: action must be block, challenge or watch", i)
		}
		if d.ExternalURL != "" && !plugin.SafeExternalURL(d.ExternalURL) {
			return accepted, invalidf("decisions[%d]: external_url must be an http(s) URL without credentials", i)
		}
		if len(d.Reason) > 1024 || len(d.Category) > 128 {
			return accepted, invalidf("decisions[%d]: reason or category too long", i)
		}
		exp := d.ExpiresAt
		if exp.IsZero() {
			exp = now.Add(s.cfg.DefaultTTL)
		}
		exp = exp.UTC()
		if !exp.After(now) {
			continue
		}
		if limit := now.Add(plugin.MaxDecisionTTL); exp.After(limit) {
			exp = limit
		}
		sum := sha256.Sum256([]byte(source + "|" + canon + "|" + d.Action))
		rec := plugin.SecurityDecision{
			ID: "ext_" + hex.EncodeToString(sum[:8]), Target: canon, Scope: scope, Action: d.Action, Source: source,
			Reason: d.Reason, Category: d.Category, Status: plugin.DecisionActive, CreatedAt: now, ExpiresAt: exp,
			ExternalURL: d.ExternalURL,
		}
		if err := s.store.PutDecision(ctx, rec); err != nil {
			return accepted, err
		}
		accepted++
	}
	return accepted, nil
}

// Overview totals the security state.
func (s *Service) Overview(ctx context.Context) (plugin.SecurityOverview, error) {
	c, err := s.store.SecurityCounts(ctx)
	if err != nil {
		return plugin.SecurityOverview{}, err
	}
	pol := s.Policy(ctx)
	o := plugin.SecurityOverview{IgnoreRulesCount: c.IgnoreRules, ActiveDecisions: c.ActiveDecisions, OpenIncidents: c.OpenIncidents,
		PendingApprovals: c.PendingApprovals, AllowlistCount: c.Allowlist, BreakerTripped: s.breaker.TrippedRules(s.now()),
		AutoUnblock: pol.AutoUnblock, AutoBlockMinSeverity: pol.AutoBlockMinSeverity}
	for _, e := range s.disp.Statuses() {
		o.EnforcersTotal++
		o.Enforcers = append(o.Enforcers, plugin.EnforcerSummary{Name: e.Name, Mode: e.Mode,
			Healthy: e.Healthy, Description: e.Description, ActiveCount: e.ActiveCount})
		if e.Healthy {
			o.EnforcersHealthy++
		}
	}
	return o, nil
}

// Enforcers returns the registered enforcers and their last known status.
func (s *Service) Enforcers() []plugin.EnforcerStatus { return s.disp.Statuses() }
