package security

import (
	"context"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// configIgnore converts a configured ignore rule into a validated stored rule.
func configIgnore(c config.SecurityIgnore) (plugin.SecurityIgnoreRule, error) {
	r := plugin.SecurityIgnoreRule{ID: "cfg_" + c.Slug, Name: c.Name, Reason: c.Reason, Enabled: c.Enabled,
		Source: plugin.IgnoreSourceConfig, RuleID: c.RuleID, IncidentSource: c.IncidentSource, TargetCIDRs: c.TargetCIDRs,
		HostPrefixes: c.HostPrefixes, DestCIDRs: c.DestCIDRs, DestPorts: c.DestPorts, Domains: c.Domains,
		PathPrefixes: c.PathPrefixes, ExpiresAt: c.ExpiresAt}
	return r, ValidateIgnoreRule(&r)
}

// seedIgnores stores the configured ignore rules that are not stored yet, so
// an edit made through the API survives a restart.
func (s *Service) seedIgnores(ctx context.Context) error {
	if len(s.cfg.Ignores) == 0 {
		return nil
	}
	rules := make([]plugin.SecurityIgnoreRule, 0, len(s.cfg.Ignores))
	for _, c := range s.cfg.Ignores {
		r, err := configIgnore(c)
		if err != nil {
			return err
		}
		rules = append(rules, r)
	}
	return s.store.SeedIgnoreRules(ctx, rules)
}

// ListIgnores returns every ignore rule.
func (s *Service) ListIgnores(ctx context.Context) ([]plugin.SecurityIgnoreRule, error) {
	return s.store.ListIgnoreRules(ctx)
}

// GetIgnore returns one ignore rule.
func (s *Service) GetIgnore(ctx context.Context, id string) (plugin.SecurityIgnoreRule, error) {
	return s.store.GetIgnoreRule(ctx, id)
}

// CreateIgnore validates and stores an operator ignore rule. With applyExisting
// it then dismisses the open incidents the rule matches and returns how many.
func (s *Service) CreateIgnore(ctx context.Context, r plugin.SecurityIgnoreRule, applyExisting bool) (plugin.SecurityIgnoreRule, int, error) {
	if err := ValidateIgnoreRule(&r); err != nil {
		return r, 0, err
	}
	r.ID, r.Source = newID("ign_"), plugin.IgnoreSourceOperator
	r.MatchCount, r.LastMatchedAt = 0, nil
	r, err := s.store.CreateIgnoreRule(ctx, r)
	if err != nil || !applyExisting {
		return r, 0, err
	}
	res, err := s.ApplyIgnoreRule(ctx, r.ID, false)
	if err != nil {
		return r, 0, err
	}
	r, err = s.store.GetIgnoreRule(ctx, r.ID)
	return r, res.DismissedCount, err
}

// PatchIgnore applies a partial change to an ignore rule.
func (s *Service) PatchIgnore(ctx context.Context, id string, p plugin.SecurityIgnorePatch) (plugin.SecurityIgnoreRule, error) {
	cur, err := s.store.GetIgnoreRule(ctx, id)
	if err != nil {
		return cur, err
	}
	next, err := ApplyIgnorePatch(cur, p)
	if err != nil {
		return cur, err
	}
	if err := ValidateIgnoreRule(&next); err != nil {
		return cur, err
	}
	return s.store.UpdateIgnoreRule(ctx, next)
}

// DeleteIgnore removes an ignore rule.
func (s *Service) DeleteIgnore(ctx context.Context, id string) error {
	return s.store.DeleteIgnoreRule(ctx, id)
}

// ApplyIgnoreRule finds the open incidents rule id suppresses and, unless
// dryRun, dismisses them with a note and counts them against the rule. An
// incident the rule only partly covers is left alone.
func (s *Service) ApplyIgnoreRule(ctx context.Context, id string, dryRun bool) (plugin.IgnoreApplyResult, error) {
	res := plugin.IgnoreApplyResult{IncidentIDs: []string{}}
	r, err := s.store.GetIgnoreRule(ctx, id)
	if err != nil {
		return res, err
	}
	open, err := s.store.ListIncidents(ctx, plugin.IncidentQuery{Status: plugin.IncidentOpen, Limit: 10000})
	if err != nil {
		return res, err
	}
	now := s.now()
	note := IgnoreNote(r)
	for _, inc := range open {
		if inc.Status != plugin.IncidentOpen || !EvaluateIgnore(r, inc, now).Suppress {
			continue
		}
		res.MatchedCount++
		res.IncidentIDs = append(res.IncidentIDs, inc.ID)
		if dryRun {
			continue
		}
		if err := s.store.UpdateIncidentStatus(ctx, inc.ID, plugin.IncidentDismissed, "", note); err != nil {
			return res, err
		}
		res.DismissedCount++
	}
	if res.DismissedCount > 0 {
		if err := s.store.RecordIgnoreMatch(ctx, r.ID, int64(res.DismissedCount), now); err != nil {
			return res, err
		}
	}
	return res, nil
}

// ignoreFilter applies the active ignore rules, loaded once, to incidents.
type ignoreFilter struct {
	s     *Service
	rules []plugin.SecurityIgnoreRule
	now   time.Time
}

func (s *Service) ignoreFilter(ctx context.Context) (*ignoreFilter, error) {
	all, err := s.store.ListIgnoreRules(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	f := &ignoreFilter{s: s, now: now}
	for _, r := range all {
		if IgnoreActive(r, now) {
			f.rules = append(f.rules, r)
		}
	}
	return f, nil
}

// apply returns inc with ignored sample paths stripped, and whether an ignore
// rule suppresses it altogether (in which case the match is recorded).
func (f *ignoreFilter) apply(ctx context.Context, inc plugin.SecurityIncident) (plugin.SecurityIncident, bool, error) {
	for _, r := range f.rules {
		out := EvaluateIgnore(r, inc, f.now)
		switch {
		case out.Suppress:
			return inc, true, f.s.store.RecordIgnoreMatch(ctx, r.ID, 1, f.now)
		case out.Matched:
			inc.SamplePaths = out.Paths
		}
	}
	return inc, false, nil
}

// IngestIncidents stores incidents a plugin reported, dropping the ones an
// active ignore rule suppresses. It returns how many were accepted, newly
// created and suppressed. Accepted counts every reported incident.
func (s *Service) IngestIncidents(ctx context.Context, in []plugin.SecurityIncident, cooldown time.Duration) (accepted, created, suppressed int, err error) {
	f, err := s.ignoreFilter(ctx)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, inc := range in {
		accepted++
		inc, skip, err := f.apply(ctx, inc)
		if err != nil {
			return accepted, created, suppressed, err
		}
		if skip {
			suppressed++
			continue
		}
		_, isNew, err := s.store.UpsertIncident(ctx, inc, cooldown)
		if err != nil {
			return accepted, created, suppressed, err
		}
		if isNew {
			created++
		}
	}
	return accepted, created, suppressed, nil
}
