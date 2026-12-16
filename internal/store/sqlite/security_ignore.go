package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const ignoreCols = `id, name, reason, enabled, source, rule_id, incident_source, target_cidrs_json, host_prefixes_json,
	dest_cidrs_json, dest_ports_json, domains_json, path_prefixes_json, expires_at, match_count, last_matched_at,
	created_at, updated_at`

func marshalList[T any](v []T) string {
	if v == nil {
		v = []T{}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func unmarshalList[T any](s string) []T {
	out := []T{}
	if s != "" {
		_ = json.Unmarshal([]byte(s), &out)
	}
	if out == nil {
		out = []T{}
	}
	return out
}

func scanIgnore(sc interface{ Scan(...any) error }) (plugin.SecurityIgnoreRule, error) {
	var r plugin.SecurityIgnoreRule
	var en int
	var tc, hp, dc, dp, dm, pp string
	var exp, last, created, updated int64
	if err := sc.Scan(&r.ID, &r.Name, &r.Reason, &en, &r.Source, &r.RuleID, &r.IncidentSource, &tc, &hp, &dc, &dp, &dm, &pp,
		&exp, &r.MatchCount, &last, &created, &updated); err != nil {
		return r, err
	}
	r.Enabled = en != 0
	r.TargetCIDRs = unmarshalList[string](tc)
	r.HostPrefixes = unmarshalList[string](hp)
	r.DestCIDRs = unmarshalList[string](dc)
	r.DestPorts = unmarshalList[int](dp)
	r.Domains = unmarshalList[string](dm)
	r.PathPrefixes = unmarshalList[string](pp)
	if exp != 0 {
		t := fromNS(exp)
		r.ExpiresAt = &t
	}
	if last != 0 {
		t := fromNS(last)
		r.LastMatchedAt = &t
	}
	r.CreatedAt, r.UpdatedAt = fromNS(created), fromNS(updated)
	return r, nil
}

func nsOrZero(t *time.Time) int64 {
	if t == nil || t.IsZero() {
		return 0
	}
	return ns(*t)
}

func insertIgnore(ctx context.Context, tx *sql.Tx, r plugin.SecurityIgnoreRule, onConflict string) (int64, error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO security_ignore_rules (`+ignoreCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) `+onConflict,
		r.ID, r.Name, r.Reason, boolInt(r.Enabled), r.Source, r.RuleID, r.IncidentSource, marshalList(r.TargetCIDRs),
		marshalList(r.HostPrefixes), marshalList(r.DestCIDRs), marshalList(r.DestPorts), marshalList(r.Domains),
		marshalList(r.PathPrefixes), nsOrZero(r.ExpiresAt), r.MatchCount, nsOrZero(r.LastMatchedAt),
		ns(r.CreatedAt), ns(r.UpdatedAt))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// SeedIgnoreRules inserts the ignore rules that do not exist yet.
func (s *Store) SeedIgnoreRules(ctx context.Context, rules []plugin.SecurityIgnoreRule) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		for _, r := range rules {
			if r.ID == "" {
				return errors.New("sqlite: ignore rule id is required")
			}
			now := s.now()
			if r.CreatedAt.IsZero() {
				r.CreatedAt = now
			}
			if r.UpdatedAt.IsZero() {
				r.UpdatedAt = now
			}
			if r.Source == "" {
				r.Source = plugin.IgnoreSourceConfig
			}
			if _, err := insertIgnore(ctx, tx, r, `ON CONFLICT (id) DO NOTHING`); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListIgnoreRules returns every ignore rule, oldest first.
func (s *Store) ListIgnoreRules(ctx context.Context) ([]plugin.SecurityIgnoreRule, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+ignoreCols+` FROM security_ignore_rules ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.SecurityIgnoreRule{}
	for rows.Next() {
		r, err := scanIgnore(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetIgnoreRule returns one rule or plugin.ErrNotFound.
func (s *Store) GetIgnoreRule(ctx context.Context, id string) (plugin.SecurityIgnoreRule, error) {
	r, err := scanIgnore(s.r.QueryRowContext(ctx, `SELECT `+ignoreCols+` FROM security_ignore_rules WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, plugin.ErrNotFound
	}
	return r, err
}

// CreateIgnoreRule stores a new rule.
func (s *Store) CreateIgnoreRule(ctx context.Context, r plugin.SecurityIgnoreRule) (plugin.SecurityIgnoreRule, error) {
	if r.ID == "" {
		r.ID = newSecurityID("ign_")
	}
	if r.Source == "" {
		r.Source = plugin.IgnoreSourceOperator
	}
	now := s.now()
	r.CreatedAt, r.UpdatedAt = now, now
	err := s.write(ctx, func(tx *sql.Tx) error {
		n, err := insertIgnore(ctx, tx, r, `ON CONFLICT (id) DO NOTHING`)
		if err == nil && n == 0 {
			return plugin.ErrConflict
		}
		return err
	})
	if err != nil {
		return plugin.SecurityIgnoreRule{}, err
	}
	return s.GetIgnoreRule(ctx, r.ID)
}

// UpdateIgnoreRule replaces a rule's mutable fields. Counters, source and
// creation time are kept.
func (s *Store) UpdateIgnoreRule(ctx context.Context, r plugin.SecurityIgnoreRule) (plugin.SecurityIgnoreRule, error) {
	err := s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE security_ignore_rules SET name = ?, reason = ?, enabled = ?, rule_id = ?,
			incident_source = ?, target_cidrs_json = ?, host_prefixes_json = ?, dest_cidrs_json = ?, dest_ports_json = ?,
			domains_json = ?, path_prefixes_json = ?, expires_at = ?, updated_at = ? WHERE id = ?`,
			r.Name, r.Reason, boolInt(r.Enabled), r.RuleID, r.IncidentSource, marshalList(r.TargetCIDRs),
			marshalList(r.HostPrefixes), marshalList(r.DestCIDRs), marshalList(r.DestPorts), marshalList(r.Domains),
			marshalList(r.PathPrefixes), nsOrZero(r.ExpiresAt), ns(s.now()), r.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return plugin.ErrNotFound
		}
		return nil
	})
	if err != nil {
		return plugin.SecurityIgnoreRule{}, err
	}
	return s.GetIgnoreRule(ctx, r.ID)
}

// DeleteIgnoreRule removes a rule or returns plugin.ErrNotFound.
func (s *Store) DeleteIgnoreRule(ctx context.Context, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM security_ignore_rules WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return plugin.ErrNotFound
		}
		return nil
	})
}

// RecordIgnoreMatch adds n suppressions to a rule's counter.
func (s *Store) RecordIgnoreMatch(ctx context.Context, id string, n int64, at time.Time) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE security_ignore_rules SET match_count = match_count + ?, last_matched_at = ? WHERE id = ?`,
			n, ns(at), id)
		if err != nil {
			return err
		}
		if c, _ := res.RowsAffected(); c == 0 {
			return plugin.ErrNotFound
		}
		return nil
	})
}
