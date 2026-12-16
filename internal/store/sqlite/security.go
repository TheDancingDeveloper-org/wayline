package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

func newSecurityID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// maxListed bounds the number of items kept in an incident's domain and
// sample path lists.
const (
	maxIncidentDomains = 50
	maxIncidentHosts   = 50
	maxIncidentPaths   = 20
)

// --- rules ---

const ruleCols = `id, name, description, category, enabled, mode, window_sec, threshold, min_domains, action, ttl_sec, updated_at`

func scanRule(sc interface{ Scan(...any) error }) (plugin.SecurityRule, error) {
	var r plugin.SecurityRule
	var en int
	var at int64
	err := sc.Scan(&r.ID, &r.Name, &r.Description, &r.Category, &en, &r.Mode, &r.WindowSec, &r.Threshold,
		&r.MinDomains, &r.Action, &r.TTLSec, &at)
	r.Enabled = en != 0
	r.UpdatedAt = fromNS(at)
	return r, err
}

// SeedSecurityRules inserts the rules that do not exist yet.
func (s *Store) SeedSecurityRules(ctx context.Context, rules []plugin.SecurityRule) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		for _, r := range rules {
			if r.ID == "" {
				return errors.New("sqlite: security rule id is required")
			}
			at := r.UpdatedAt
			if at.IsZero() {
				at = s.now()
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO security_rules (`+ruleCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
				ON CONFLICT (id) DO NOTHING`,
				r.ID, r.Name, r.Description, r.Category, boolInt(r.Enabled), r.Mode, r.WindowSec, r.Threshold,
				r.MinDomains, r.Action, r.TTLSec, ns(at)); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListSecurityRules returns every rule ordered by id.
func (s *Store) ListSecurityRules(ctx context.Context) ([]plugin.SecurityRule, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+ruleCols+` FROM security_rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.SecurityRule{}
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReplaceExternalRules swaps one source's reported rules in one transaction.
func (s *Store) ReplaceExternalRules(ctx context.Context, source string, rules []plugin.ExternalSecurityRule) error {
	if source == "" {
		return errors.New("sqlite: external rule source is required")
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM external_security_rules WHERE source = ?`, source); err != nil {
			return err
		}
		at := ns(s.now())
		for _, r := range rules {
			if _, err := tx.ExecContext(ctx, `INSERT INTO external_security_rules
				(source, id, collection, name, description, category, version, enabled, updated_at)
				VALUES (?,?,?,?,?,?,?,?,?)
				ON CONFLICT (source, id) DO UPDATE SET collection=excluded.collection, name=excluded.name,
				description=excluded.description, category=excluded.category, version=excluded.version,
				enabled=excluded.enabled, updated_at=excluded.updated_at`,
				source, r.ID, r.Collection, r.Name, r.Description, r.Category, r.Version, boolInt(r.Enabled), at); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListExternalRules returns every plugin-reported rule.
func (s *Store) ListExternalRules(ctx context.Context) ([]plugin.ExternalSecurityRule, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT source, id, collection, name, description, category, version, enabled, updated_at
		FROM external_security_rules ORDER BY source, collection, name, id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.ExternalSecurityRule{}
	for rows.Next() {
		var r plugin.ExternalSecurityRule
		var en int
		var at int64
		if err := rows.Scan(&r.Source, &r.ID, &r.Collection, &r.Name, &r.Description, &r.Category, &r.Version, &en, &at); err != nil {
			return nil, err
		}
		r.Enabled = en != 0
		r.ReadOnly = true
		r.UpdatedAt = fromNS(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetSecurityRule returns one rule or plugin.ErrNotFound.
func (s *Store) GetSecurityRule(ctx context.Context, id string) (plugin.SecurityRule, error) {
	r, err := scanRule(s.r.QueryRowContext(ctx, `SELECT `+ruleCols+` FROM security_rules WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, plugin.ErrNotFound
	}
	return r, err
}

// UpdateSecurityRule replaces the mutable fields of an existing rule.
func (s *Store) UpdateSecurityRule(ctx context.Context, r plugin.SecurityRule) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE security_rules SET name=?, description=?, category=?, enabled=?, mode=?,
			window_sec=?, threshold=?, min_domains=?, action=?, ttl_sec=?, updated_at=? WHERE id=?`,
			r.Name, r.Description, r.Category, boolInt(r.Enabled), r.Mode, r.WindowSec, r.Threshold, r.MinDomains,
			r.Action, r.TTLSec, ns(s.now()), r.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return plugin.ErrNotFound
		}
		return nil
	})
}

// GetSecuritySetting reads a persisted policy setting.
func (s *Store) GetSecuritySetting(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.r.QueryRowContext(ctx, `SELECT value FROM security_settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

// SetSecuritySetting persists a policy setting, replacing any earlier value.
func (s *Store) SetSecuritySetting(ctx context.Context, key, value string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO security_settings (key, value, updated_at) VALUES (?,?,?)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			key, value, ns(s.now()))
		return err
	})
}

// --- incidents ---

const incidentCols = `id, rule_id, category, severity, source, target, status, summary, note, domains, sample_paths,
	hit_count, first_seen, last_seen, decision_id, external_url, hosts_json`

func scanIncident(sc interface{ Scan(...any) error }) (plugin.SecurityIncident, error) {
	var i plugin.SecurityIncident
	var doms, paths, hosts string
	var first, last int64
	err := sc.Scan(&i.ID, &i.RuleID, &i.Category, &i.Severity, &i.Source, &i.Target, &i.Status, &i.Summary, &i.Note,
		&doms, &paths, &i.HitCount, &first, &last, &i.DecisionID, &i.ExternalURL, &hosts)
	if err != nil {
		return i, err
	}
	i.FirstSeen, i.LastSeen = fromNS(first), fromNS(last)
	if json.Unmarshal([]byte(doms), &i.Domains) != nil || i.Domains == nil {
		i.Domains = []string{}
	}
	if json.Unmarshal([]byte(paths), &i.SamplePaths) != nil || i.SamplePaths == nil {
		i.SamplePaths = []string{}
	}
	if json.Unmarshal([]byte(hosts), &i.Hosts) != nil || i.Hosts == nil {
		i.Hosts = []string{}
	}
	return i, nil
}

func mergeCapped(a, b []string, limit int) []string {
	out := slices.Clone(a)
	for _, v := range b {
		if len(out) >= limit {
			break
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// severityRank orders severities; an unknown or empty one ranks lowest.
func severityRank(s string) int {
	switch s {
	case plugin.SeverityLow:
		return 1
	case plugin.SeverityMedium:
		return 2
	case plugin.SeverityHigh:
		return 3
	case plugin.SeverityCritical:
		return 4
	}
	return 0
}

func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// UpsertIncident merges inc into the latest incident for (rule_id, target)
// last seen within cooldown, else inserts it. Merging keeps the existing
// status, so a dismissed incident stays quiet for the cooldown window.
func (s *Store) UpsertIncident(ctx context.Context, inc plugin.SecurityIncident, cooldown time.Duration) (plugin.SecurityIncident, bool, error) {
	if inc.RuleID == "" || inc.Target == "" {
		return inc, false, errors.New("sqlite: incident rule_id and target are required")
	}
	if inc.LastSeen.IsZero() {
		inc.LastSeen = s.now()
	}
	if inc.FirstSeen.IsZero() {
		inc.FirstSeen = inc.LastSeen
	}
	if inc.Status == "" {
		inc.Status = plugin.IncidentOpen
	}
	var out plugin.SecurityIncident
	created := false
	err := s.write(ctx, func(tx *sql.Tx) error {
		cur, err := scanIncident(tx.QueryRowContext(ctx, `SELECT `+incidentCols+` FROM security_incidents
			WHERE rule_id = ? AND target = ? AND last_seen >= ? ORDER BY last_seen DESC LIMIT 1`,
			inc.RuleID, inc.Target, ns(inc.LastSeen.Add(-cooldown))))
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if inc.ID == "" {
				inc.ID = newSecurityID("inc_")
			}
			inc.Domains = mergeCapped(nil, inc.Domains, maxIncidentDomains)
			inc.Hosts = mergeCapped(nil, inc.Hosts, maxIncidentHosts)
			inc.SamplePaths = mergeCapped(nil, inc.SamplePaths, maxIncidentPaths)
			_, err := tx.ExecContext(ctx, `INSERT INTO security_incidents (`+incidentCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				inc.ID, inc.RuleID, inc.Category, inc.Severity, inc.Source, inc.Target, inc.Status, inc.Summary, inc.Note,
				mustJSON(inc.Domains), mustJSON(inc.SamplePaths), inc.HitCount, ns(inc.FirstSeen), ns(inc.LastSeen),
				inc.DecisionID, inc.ExternalURL, mustJSON(inc.Hosts))
			out, created = inc, true
			return err
		case err != nil:
			return err
		}
		// Windows overlap between passes, so the larger count wins instead
		// of the counts adding up.
		cur.HitCount = max(cur.HitCount, inc.HitCount)
		if inc.LastSeen.After(cur.LastSeen) {
			cur.LastSeen = inc.LastSeen
		}
		cur.Domains = mergeCapped(cur.Domains, inc.Domains, maxIncidentDomains)
		cur.Hosts = mergeCapped(cur.Hosts, inc.Hosts, maxIncidentHosts)
		cur.SamplePaths = mergeCapped(cur.SamplePaths, inc.SamplePaths, maxIncidentPaths)
		if inc.Summary != "" {
			cur.Summary = inc.Summary
		}
		// An incident only escalates: a client that reaches more domains moves
		// up a tier at once, and a quieter later pass never moves it back down.
		if severityRank(inc.Severity) > severityRank(cur.Severity) {
			cur.Severity = inc.Severity
		}
		if inc.Note != "" {
			cur.Note = inc.Note
		}
		if inc.ExternalURL != "" {
			cur.ExternalURL = inc.ExternalURL
		}
		out = cur
		_, err = tx.ExecContext(ctx, `UPDATE security_incidents SET severity=?, summary=?, note=?, domains=?, hosts_json=?, sample_paths=?,
			hit_count=?, last_seen=?, external_url=? WHERE id=?`,
			cur.Severity, cur.Summary, cur.Note, mustJSON(cur.Domains), mustJSON(cur.Hosts), mustJSON(cur.SamplePaths), cur.HitCount,
			ns(cur.LastSeen), cur.ExternalURL, cur.ID)
		return err
	})
	return out, created, err
}

// GetIncident returns one incident or plugin.ErrNotFound.
func (s *Store) GetIncident(ctx context.Context, id string) (plugin.SecurityIncident, error) {
	i, err := scanIncident(s.r.QueryRowContext(ctx, `SELECT `+incidentCols+` FROM security_incidents WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return i, plugin.ErrNotFound
	}
	return i, err
}

// ListIncidents returns incidents, most recently seen first.
func (s *Store) ListIncidents(ctx context.Context, q plugin.IncidentQuery) ([]plugin.SecurityIncident, error) {
	query := `SELECT ` + incidentCols + ` FROM security_incidents`
	var args []any
	if q.Status != "" {
		query += ` WHERE status = ?`
		args = append(args, q.Status)
	}
	query += ` ORDER BY last_seen DESC, id LIMIT ?`
	args = append(args, clampLimit(q.Limit))
	rows, err := s.r.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.SecurityIncident{}
	for rows.Next() {
		i, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// UpdateIncidentStatus sets an incident's status, and its decision and note
// when they are non-empty.
func (s *Store) UpdateIncidentStatus(ctx context.Context, id, status, decisionID, note string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE security_incidents SET status = ?,
			decision_id = CASE WHEN ? = '' THEN decision_id ELSE ? END,
			note = CASE WHEN ? = '' THEN note ELSE ? END WHERE id = ?`,
			status, decisionID, decisionID, note, note, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return plugin.ErrNotFound
		}
		return nil
	})
}

// --- decisions ---

const decisionCols = `id, target, scope, action, source, rule_id, incident_id, reason, category, simulated, status,
	created_at, expires_at, revoked_at, external_url, domains_json, hosts_json`

func scanDecision(sc interface{ Scan(...any) error }) (plugin.SecurityDecision, error) {
	var d plugin.SecurityDecision
	var sim int
	var created, expires int64
	var revoked sql.NullInt64
	var doms, hosts string
	err := sc.Scan(&d.ID, &d.Target, &d.Scope, &d.Action, &d.Source, &d.RuleID, &d.IncidentID, &d.Reason, &d.Category,
		&sim, &d.Status, &created, &expires, &revoked, &d.ExternalURL, &doms, &hosts)
	if err != nil {
		return d, err
	}
	d.Simulated = sim != 0
	d.CreatedAt = fromNS(created)
	// A stored expiry of 0 marks a permanent decision (the zero time).
	if expires != 0 {
		d.ExpiresAt = fromNS(expires)
	}
	if json.Unmarshal([]byte(doms), &d.Domains) != nil || d.Domains == nil {
		d.Domains = []string{}
	}
	if json.Unmarshal([]byte(hosts), &d.Hosts) != nil || d.Hosts == nil {
		d.Hosts = []string{}
	}
	if revoked.Valid {
		t := fromNS(revoked.Int64)
		d.RevokedAt = &t
	}
	d.Receipts = []plugin.EnforcementReceipt{}
	return d, nil
}

// PutDecision inserts or replaces a decision. Receipts are stored apart.
func (s *Store) PutDecision(ctx context.Context, d plugin.SecurityDecision) error {
	if d.Target == "" || !plugin.ValidScope(d.Scope) || !plugin.ValidAction(d.Action) {
		return errors.New("sqlite: decision target, scope and action are required")
	}
	if d.ID == "" {
		d.ID = newSecurityID("dec_")
	}
	if d.Status == "" {
		d.Status = plugin.DecisionActive
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = s.now()
	}
	var expires int64 // 0 stores a permanent decision
	if !d.ExpiresAt.IsZero() {
		expires = ns(d.ExpiresAt)
	}
	var revoked any
	if d.RevokedAt != nil {
		revoked = ns(*d.RevokedAt)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO security_decisions (`+decisionCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT (id) DO UPDATE SET target=excluded.target, scope=excluded.scope, action=excluded.action,
				source=excluded.source, rule_id=excluded.rule_id, incident_id=excluded.incident_id, reason=excluded.reason,
				category=excluded.category, simulated=excluded.simulated, status=excluded.status,
				expires_at=excluded.expires_at, revoked_at=excluded.revoked_at, external_url=excluded.external_url,
					domains_json=excluded.domains_json, hosts_json=excluded.hosts_json`,
			d.ID, d.Target, d.Scope, d.Action, d.Source, d.RuleID, d.IncidentID, d.Reason, d.Category, boolInt(d.Simulated),
			d.Status, ns(d.CreatedAt), expires, revoked, d.ExternalURL, mustJSON(nonNilStrings(d.Domains)), mustJSON(nonNilStrings(d.Hosts)))
		return err
	})
}

func (s *Store) withReceipts(ctx context.Context, ds []plugin.SecurityDecision) ([]plugin.SecurityDecision, error) {
	idx := make(map[string]int, len(ds))
	ids := make([]any, 0, len(ds))
	for i, d := range ds {
		idx[d.ID] = i
		ids = append(ids, d.ID)
	}
	const chunk = 400
	for start := 0; start < len(ids); start += chunk {
		part := ids[start:min(start+chunk, len(ids))]
		marks := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		rows, err := s.r.QueryContext(ctx, `SELECT `+receiptCols+` FROM security_receipts WHERE decision_id IN (`+marks+`) ORDER BY updated_at, id`, part...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			r, err := scanReceipt(rows)
			if err != nil {
				_ = rows.Close()
				return nil, err
			}
			if i, ok := idx[r.DecisionID]; ok {
				ds[i].Receipts = append(ds[i].Receipts, r)
			}
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return ds, nil
}

func (s *Store) queryDecisions(ctx context.Context, where string, args ...any) ([]plugin.SecurityDecision, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+decisionCols+` FROM security_decisions `+where, args...)
	if err != nil {
		return nil, err
	}
	out := []plugin.SecurityDecision{}
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, d)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return nil, err
	}
	return s.withReceipts(ctx, out)
}

// GetDecision returns one decision with its receipts, or plugin.ErrNotFound.
func (s *Store) GetDecision(ctx context.Context, id string) (plugin.SecurityDecision, error) {
	ds, err := s.queryDecisions(ctx, `WHERE id = ?`, id)
	if err != nil {
		return plugin.SecurityDecision{}, err
	}
	if len(ds) == 0 {
		return plugin.SecurityDecision{}, plugin.ErrNotFound
	}
	return ds[0], nil
}

// ListDecisions returns decisions, newest first. A decision past its expiry
// but not yet swept still reads as active until ExpireDecisions runs.
func (s *Store) ListDecisions(ctx context.Context, q plugin.DecisionQuery) ([]plugin.SecurityDecision, error) {
	where, args := `WHERE 1=1`, []any{}
	if q.Status != "" {
		where += ` AND status = ?`
		args = append(args, q.Status)
	}
	if q.Target != "" {
		where += ` AND target = ?`
		args = append(args, q.Target)
	}
	where += ` ORDER BY created_at DESC, id LIMIT ?`
	args = append(args, clampLimit(q.Limit))
	return s.queryDecisions(ctx, where, args...)
}

// ActiveDecisions lists active, unexpired decisions.
func (s *Store) ActiveDecisions(ctx context.Context) ([]plugin.SecurityDecision, error) {
	return s.queryDecisions(ctx, `WHERE status = 'active' AND (expires_at = 0 OR expires_at > ?) ORDER BY created_at DESC, id`, ns(s.now()))
}

// RevokeDecision marks an active decision revoked. It returns
// plugin.ErrNotFound for an unknown id and plugin.ErrConflict when the
// decision is no longer active.
func (s *Store) RevokeDecision(ctx context.Context, id string, at time.Time) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE security_decisions SET status = 'revoked', revoked_at = ?
			WHERE id = ? AND status = 'active'`, ns(at), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			return nil
		}
		var one int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM security_decisions WHERE id = ?`, id).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return plugin.ErrNotFound
		}
		if err != nil {
			return err
		}
		return plugin.ErrConflict
	})
}

// ExpireDecisions marks active decisions past their expiry as expired.
// Permanent decisions (expires_at 0) are never touched: only an explicit
// revoke or an allowlist entry lifts them.
func (s *Store) ExpireDecisions(ctx context.Context) ([]plugin.SecurityDecision, error) {
	now := ns(s.now())
	var ids []string
	err := s.write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM security_decisions WHERE status = 'active' AND expires_at > 0 AND expires_at <= ?`, now)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE security_decisions SET status = 'expired' WHERE status = 'active' AND expires_at > 0 AND expires_at <= ?`, now)
		return err
	})
	if err != nil || len(ids) == 0 {
		return []plugin.SecurityDecision{}, err
	}
	out := make([]plugin.SecurityDecision, 0, len(ids))
	for _, id := range ids {
		d, err := s.GetDecision(ctx, id)
		if err != nil {
			return out, err
		}
		out = append(out, d)
	}
	return out, nil
}

// PendingRevokes lists non-active decisions that still have an applied receipt.
func (s *Store) PendingRevokes(ctx context.Context, limit int) ([]plugin.SecurityDecision, error) {
	return s.queryDecisions(ctx, `WHERE status != 'active' AND id IN
		(SELECT decision_id FROM security_receipts WHERE status = 'applied') ORDER BY created_at DESC LIMIT ?`, clampLimit(limit))
}

// --- receipts ---

const receiptCols = `id, decision_id, enforcer, status, external_id, error, updated_at`

func scanReceipt(sc interface{ Scan(...any) error }) (plugin.EnforcementReceipt, error) {
	var r plugin.EnforcementReceipt
	var at int64
	err := sc.Scan(&r.ID, &r.DecisionID, &r.Enforcer, &r.Status, &r.ExternalID, &r.Error, &at)
	r.UpdatedAt = fromNS(at)
	return r, err
}

// PutReceipt records what an enforcer did, one receipt per (decision, enforcer).
func (s *Store) PutReceipt(ctx context.Context, r plugin.EnforcementReceipt) error {
	if r.DecisionID == "" || r.Enforcer == "" || r.Status == "" {
		return errors.New("sqlite: receipt decision_id, enforcer and status are required")
	}
	if r.ID == "" {
		r.ID = newSecurityID("rcp_")
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = s.now()
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO security_receipts (`+receiptCols+`) VALUES (?,?,?,?,?,?,?)
			ON CONFLICT (decision_id, enforcer) DO UPDATE SET status=excluded.status,
				external_id = CASE WHEN excluded.external_id = '' THEN security_receipts.external_id ELSE excluded.external_id END,
				error=excluded.error, updated_at=excluded.updated_at`,
			r.ID, r.DecisionID, r.Enforcer, r.Status, r.ExternalID, r.Error, ns(r.UpdatedAt))
		return err
	})
}

// ListReceipts returns a decision's receipts, oldest first.
func (s *Store) ListReceipts(ctx context.Context, decisionID string) ([]plugin.EnforcementReceipt, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+receiptCols+` FROM security_receipts WHERE decision_id = ? ORDER BY updated_at, id`, decisionID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.EnforcementReceipt{}
	for rows.Next() {
		r, err := scanReceipt(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- allowlist ---

// AddAllowlist adds an entry. It is idempotent on the CIDR: an existing entry
// is returned unchanged.
func (s *Store) AddAllowlist(ctx context.Context, e plugin.AllowlistEntry) (plugin.AllowlistEntry, error) {
	canon, _, err := plugin.ParseTarget(e.CIDR)
	if err != nil {
		return e, fmt.Errorf("sqlite: allowlist: %w", err)
	}
	e.CIDR = canon
	if e.ID == "" {
		e.ID = newSecurityID("alw_")
	}
	if e.Source == "" {
		e.Source = plugin.SourceOperator
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = s.now()
	}
	out := e
	err = s.write(ctx, func(tx *sql.Tx) error {
		cur, err := scanAllow(tx.QueryRowContext(ctx, `SELECT id, cidr, comment, source, created_at FROM security_allowlist WHERE cidr = ?`, e.CIDR))
		if err == nil {
			out = cur
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO security_allowlist (id, cidr, comment, source, created_at) VALUES (?,?,?,?,?)`,
			e.ID, e.CIDR, e.Comment, e.Source, ns(e.CreatedAt))
		return err
	})
	return out, err
}

func scanAllow(sc interface{ Scan(...any) error }) (plugin.AllowlistEntry, error) {
	var e plugin.AllowlistEntry
	var at int64
	err := sc.Scan(&e.ID, &e.CIDR, &e.Comment, &e.Source, &at)
	e.CreatedAt = fromNS(at)
	return e, err
}

// ListAllowlist returns every entry, oldest first.
func (s *Store) ListAllowlist(ctx context.Context) ([]plugin.AllowlistEntry, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, cidr, comment, source, created_at FROM security_allowlist ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.AllowlistEntry{}
	for rows.Next() {
		e, err := scanAllow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteAllowlist removes an entry or returns plugin.ErrNotFound.
func (s *Store) DeleteAllowlist(ctx context.Context, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM security_allowlist WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return plugin.ErrNotFound
		}
		return nil
	})
}

// SecurityCounts returns the totals behind the overview.
func (s *Store) SecurityCounts(ctx context.Context) (plugin.SecurityCounts, error) {
	var c plugin.SecurityCounts
	err := s.r.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM security_decisions WHERE status = 'active' AND (expires_at = 0 OR expires_at > ?)),
		(SELECT COUNT(*) FROM security_incidents WHERE status = 'open'),
		(SELECT COUNT(*) FROM security_incidents i JOIN security_rules r ON r.id = i.rule_id
			WHERE i.status = 'open' AND r.mode = 'approve'),
		(SELECT COUNT(*) FROM security_allowlist),
		(SELECT COUNT(*) FROM security_ignore_rules)`, ns(s.now())).
		Scan(&c.ActiveDecisions, &c.OpenIncidents, &c.PendingApprovals, &c.Allowlist, &c.IgnoreRules)
	return c, err
}
