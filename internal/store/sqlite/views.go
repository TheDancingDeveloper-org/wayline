package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// RecordAgentHeartbeat upserts an agent and its last_seen time.
func (s *Store) RecordAgentHeartbeat(ctx context.Context, a plugin.AgentRecord) error {
	if a.ID == "" {
		return errors.New("sqlite: agent id is required")
	}
	if a.LastSeen.IsZero() {
		a.LastSeen = s.now()
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO agents (id, name, hostname, version, netdata_detected, netdata_url, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET name = excluded.name, hostname = excluded.hostname,
				version = excluded.version, netdata_detected = excluded.netdata_detected,
				netdata_url = excluded.netdata_url, last_seen = MAX(last_seen, excluded.last_seen)`,
			a.ID, a.Name, a.Hostname, a.Version, a.NetdataDetected, a.NetdataURL, ns(a.LastSeen))
		return err
	})
}

// TouchPlugin upserts a plugin and its last_seen time.
func (s *Store) TouchPlugin(ctx context.Context, p plugin.PluginRecord) error {
	if p.ID == "" {
		return errors.New("sqlite: plugin id is required")
	}
	if p.LastSeen.IsZero() {
		p.LastSeen = s.now()
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO plugins (id, kind, name, last_seen) VALUES (?, ?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET kind = excluded.kind, name = excluded.name,
				last_seen = MAX(last_seen, excluded.last_seen)`,
			p.ID, p.Kind, p.Name, ns(p.LastSeen))
		return err
	})
}

// ListAgents returns every agent ordered by id.
func (s *Store) ListAgents(ctx context.Context) ([]plugin.AgentRecord, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, name, hostname, version, netdata_detected, netdata_url, last_seen FROM agents ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.AgentRecord{}
	for rows.Next() {
		var a plugin.AgentRecord
		var t int64
		if err := rows.Scan(&a.ID, &a.Name, &a.Hostname, &a.Version, &a.NetdataDetected, &a.NetdataURL, &t); err != nil {
			return nil, err
		}
		a.LastSeen = fromNS(t)
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListPlugins returns every plugin ordered by id.
func (s *Store) ListPlugins(ctx context.Context) ([]plugin.PluginRecord, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, kind, name, last_seen FROM plugins ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.PluginRecord{}
	for rows.Next() {
		var p plugin.PluginRecord
		var t int64
		if err := rows.Scan(&p.ID, &p.Kind, &p.Name, &t); err != nil {
			return nil, err
		}
		p.LastSeen = fromNS(t)
		out = append(out, p)
	}
	return out, rows.Err()
}

// Overview summarises r from the 1h rollups and the topology tables.
func (s *Store) Overview(ctx context.Context, r plugin.TimeRange) (plugin.OverviewSummary, error) {
	o := plugin.OverviewSummary{Since: r.From.UTC(), Until: r.To.UTC()}
	res, from, to := viewBuckets(r)
	queries := []struct {
		q    string
		args []any
		dst  []any
	}{
		{`SELECT COUNT(*) FROM entities`, nil, []any{&o.Entities}},
		{`SELECT COUNT(*) FROM agents`, nil, []any{&o.Agents}},
		{`SELECT COUNT(*) FROM plugins`, nil, []any{&o.Plugins}},
		{`SELECT COUNT(*) FROM anomalies`, nil, []any{&o.Anomalies}},
		{`SELECT COUNT(DISTINCT host), COALESCE(SUM(requests), 0), COALESCE(SUM(status_5xx), 0)
			FROM http_rollup_` + res + ` WHERE bucket >= ? AND bucket < ?`, []any{from, to},
			[]any{&o.Domains, &o.HTTPRequests, &o.HTTPErrors}},
		{`SELECT COALESCE(SUM(flows), 0), COALESCE(SUM(bytes), 0) FROM flows_rollup_` + res + ` WHERE bucket >= ? AND bucket < ?`,
			[]any{from, to}, []any{&o.FlowCount, &o.FlowBytes}},
	}
	for _, q := range queries {
		if err := s.r.QueryRowContext(ctx, q.q, q.args...).Scan(q.dst...); err != nil {
			return o, err
		}
	}
	return o, nil
}

// viewBuckets picks the rollup for a view over r: 1m buckets for ranges up
// to a day, 1h beyond. The start is truncated to the bucket size so the
// bucket holding r.From is included rather than dropped.
func viewBuckets(r plugin.TimeRange) (res string, from, to int64) {
	if r.To.Sub(r.From) <= 24*time.Hour {
		return "1m", r.From.UTC().Truncate(time.Minute).Unix(), r.To.Unix()
	}
	return "1h", r.From.UTC().Truncate(time.Hour).Unix(), r.To.Unix()
}

// Domains aggregates HTTP rollups in r per host, busiest first.
func (s *Store) Domains(ctx context.Context, r plugin.TimeRange) ([]plugin.DomainSummary, error) {
	res, from, to := viewBuckets(r)
	rows, err := s.r.QueryContext(ctx, `SELECT host, SUM(requests), SUM(bytes), SUM(status_2xx), SUM(status_3xx),
			SUM(status_4xx), SUM(status_5xx), MAX(last_seen)
		FROM http_rollup_`+res+` WHERE bucket >= ? AND bucket < ? GROUP BY host ORDER BY SUM(requests) DESC, host`,
		from, to)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.DomainSummary{}
	for rows.Next() {
		var d plugin.DomainSummary
		var last int64
		if err := rows.Scan(&d.Host, &d.Requests, &d.Bytes, &d.Status2xx, &d.Status3xx, &d.Status4xx, &d.Status5xx, &last); err != nil {
			return nil, err
		}
		d.LastSeen = fromNS(last)
		out = append(out, d)
	}
	return out, rows.Err()
}

// Hosts returns the latest snapshot of every host.
func (s *Store) Hosts(ctx context.Context) ([]plugin.HostSummary, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT snapshot FROM host_metrics_latest ORDER BY host`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.HostSummary{}
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var h plugin.HostSummary
		if err := json.Unmarshal([]byte(body), &h.Latest); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// RecordAnomaly upserts an anomaly by kind and subject.
func (s *Store) RecordAnomaly(ctx context.Context, a plugin.Anomaly) error {
	if err := a.Validate(); err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO anomalies (kind, subject, detail, severity, detected_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (kind, subject) DO UPDATE SET detail = excluded.detail, severity = excluded.severity,
				detected_at = excluded.detected_at`,
			a.Kind, a.Subject, a.Detail, a.Severity, ns(a.DetectedAt))
		return err
	})
}

// ListAnomalies returns the most recent anomalies first.
func (s *Store) ListAnomalies(ctx context.Context, limit int) ([]plugin.Anomaly, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, kind, subject, detail, severity, detected_at FROM anomalies
		ORDER BY detected_at DESC, id DESC LIMIT ?`, clampLimit(limit))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.Anomaly{}
	for rows.Next() {
		var a plugin.Anomaly
		var t int64
		if err := rows.Scan(&a.ID, &a.Kind, &a.Subject, &a.Detail, &a.Severity, &t); err != nil {
			return nil, err
		}
		a.DetectedAt = fromNS(t)
		out = append(out, a)
	}
	return out, rows.Err()
}
