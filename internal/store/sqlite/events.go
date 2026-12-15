package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const (
	flowsPrefix = "flows_raw_"
	httpPrefix  = "http_events_raw_"
	dayLayout   = "20060102"
	// maxQueryDays bounds how many daily partitions one raw query visits.
	maxQueryDays = 400
)

// partitionName matches every name this package may run DDL against.
var partitionName = regexp.MustCompile(`^(flows|http_events)_raw_[0-9]{8}$`)

func partitionFor(prefix string, t time.Time) string {
	return prefix + t.UTC().Format(dayLayout)
}

func checkPartition(name string) error {
	if !partitionName.MatchString(name) {
		return fmt.Errorf("sqlite: refusing DDL on table %q", name)
	}
	return nil
}

func partitionDDL(name string) (string, error) {
	if err := checkPartition(name); err != nil {
		return "", err
	}
	if strings.HasPrefix(name, flowsPrefix) {
		return `CREATE TABLE IF NOT EXISTS ` + name + ` (
			time INTEGER NOT NULL, observer TEXT NOT NULL, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL,
			src_port INTEGER NOT NULL, dst_port INTEGER NOT NULL, protocol TEXT NOT NULL,
			bytes INTEGER NOT NULL, packets INTEGER NOT NULL, duration_ms INTEGER NOT NULL,
			direction TEXT NOT NULL DEFAULT '', conn_count INTEGER NOT NULL DEFAULT 0);
			CREATE INDEX IF NOT EXISTS ` + name + `_time ON ` + name + ` (time)`, nil
	}
	return `CREATE TABLE IF NOT EXISTS ` + name + ` (
		time INTEGER NOT NULL, observer TEXT NOT NULL, side TEXT NOT NULL, host TEXT NOT NULL,
		method TEXT NOT NULL, path TEXT NOT NULL, status INTEGER NOT NULL, bytes INTEGER NOT NULL,
		duration_ms INTEGER NOT NULL, client_ip TEXT NOT NULL, upstream_ip TEXT NOT NULL,
		request_id TEXT NOT NULL, cf_ray TEXT NOT NULL);
		CREATE INDEX IF NOT EXISTS ` + name + `_time ON ` + name + ` (time)`, nil
}

func (s *Store) loadPartitions(ctx context.Context) error {
	names, err := s.listPartitions(ctx, s.w)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range names {
		s.partitions[n] = true
	}
	return nil
}

func (s *Store) listPartitions(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'
		AND (name LIKE 'flows\_raw\_%' ESCAPE '\' OR name LIKE 'http\_events\_raw\_%' ESCAPE '\') ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		if partitionName.MatchString(n) {
			out = append(out, n)
		}
	}
	return out, rows.Err()
}

// Partitions returns the raw partition tables that exist now.
func (s *Store) Partitions(ctx context.Context) ([]string, error) {
	return s.listPartitions(ctx, s.r)
}

// ensurePartition creates the table inside tx. The caller holds s.mu and must
// call commitPartitions only once tx has committed.
func ensurePartition(ctx context.Context, tx *sql.Tx, known map[string]bool, created map[string]bool, name string) error {
	if known[name] || created[name] {
		return nil
	}
	ddl, err := partitionDDL(name)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("sqlite: create partition %s: %w", name, err)
	}
	created[name] = true
	return nil
}

// writeEvents runs fn in a write transaction that may create partitions, and
// records the new partitions only after a successful commit.
func (s *Store) writeEvents(ctx context.Context, fn func(tx *sql.Tx, created map[string]bool) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	created := map[string]bool{}
	if err := s.writeLocked(ctx, func(tx *sql.Tx) error { return fn(tx, created) }); err != nil {
		return err
	}
	for n := range created {
		s.partitions[n] = true
	}
	return nil
}

func bucket(t time.Time, res time.Duration) int64 { return t.UTC().Truncate(res).Unix() }

// WriteFlows stores a batch of flows in their daily partitions and updates
// the 1m and 1h rollups in the same transaction.
func (s *Store) WriteFlows(ctx context.Context, flows []plugin.FlowEvent) error {
	for _, f := range flows {
		if err := f.Validate(); err != nil {
			return err
		}
	}
	if len(flows) == 0 {
		return nil
	}
	return s.writeEvents(ctx, func(tx *sql.Tx, created map[string]bool) error {
		for _, f := range flows {
			table := partitionFor(flowsPrefix, f.Time)
			if err := ensurePartition(ctx, tx, s.partitions, created, table); err != nil {
				return err
			}
			src, dst := model.NormalizeIP(f.SrcIP), model.NormalizeIP(f.DstIP)
			proto := strings.ToLower(f.Protocol)
			if _, err := tx.ExecContext(ctx, `INSERT INTO `+table+`
				(time, observer, src_ip, dst_ip, src_port, dst_port, protocol, bytes, packets, duration_ms, direction, conn_count)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				ns(f.Time), f.Observer, src, dst, f.SrcPort, f.DstPort, proto, f.Bytes, f.Packets, f.DurationMS,
				f.Direction, f.ConnCount); err != nil {
				return err
			}
			for _, r := range []struct {
				table string
				res   time.Duration
			}{{"flows_rollup_1m", time.Minute}, {"flows_rollup_1h", time.Hour}} {
				if _, err := tx.ExecContext(ctx, `INSERT INTO `+r.table+`
					(bucket, observer, src_ip, dst_ip, dst_port, protocol, flows, bytes, packets)
					VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
					ON CONFLICT (bucket, observer, src_ip, dst_ip, dst_port, protocol) DO UPDATE SET
						flows = flows + 1, bytes = bytes + excluded.bytes, packets = packets + excluded.packets`,
					bucket(f.Time, r.res), f.Observer, src, dst, f.DstPort, proto, f.Bytes, f.Packets); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func statusClass(status int) (s2, s3, s4, s5 int) {
	switch status / 100 {
	case 2:
		s2 = 1
	case 3:
		s3 = 1
	case 4:
		s4 = 1
	case 5:
		s5 = 1
	}
	return
}

// WriteHTTP stores a batch of HTTP events in their daily partitions and
// updates the 1m and 1h rollups in the same transaction.
func (s *Store) WriteHTTP(ctx context.Context, events []plugin.HttpEvent) error {
	for _, e := range events {
		if err := e.Validate(); err != nil {
			return err
		}
	}
	if len(events) == 0 {
		return nil
	}
	return s.writeEvents(ctx, func(tx *sql.Tx, created map[string]bool) error {
		for _, e := range events {
			table := partitionFor(httpPrefix, e.Time)
			if err := ensurePartition(ctx, tx, s.partitions, created, table); err != nil {
				return err
			}
			host := strings.ToLower(e.Host)
			if _, err := tx.ExecContext(ctx, `INSERT INTO `+table+`
				(time, observer, side, host, method, path, status, bytes, duration_ms, client_ip, upstream_ip, request_id, cf_ray)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				ns(e.Time), e.Observer, e.Side, host, e.Method, e.Path, e.Status, e.Bytes, e.DurationMS,
				model.NormalizeIP(e.ClientIP), model.NormalizeIP(e.UpstreamIP), e.RequestID, e.CFRay); err != nil {
				return err
			}
			s2, s3, s4, s5 := statusClass(e.Status)
			for _, r := range []struct {
				table string
				res   time.Duration
			}{{"http_rollup_1m", time.Minute}, {"http_rollup_1h", time.Hour}} {
				if _, err := tx.ExecContext(ctx, `INSERT INTO `+r.table+`
					(bucket, host, requests, bytes, status_2xx, status_3xx, status_4xx, status_5xx, duration_ms_sum, last_seen)
					VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
					ON CONFLICT (bucket, host) DO UPDATE SET
						requests = requests + 1, bytes = bytes + excluded.bytes,
						status_2xx = status_2xx + excluded.status_2xx, status_3xx = status_3xx + excluded.status_3xx,
						status_4xx = status_4xx + excluded.status_4xx, status_5xx = status_5xx + excluded.status_5xx,
						duration_ms_sum = duration_ms_sum + excluded.duration_ms_sum,
						last_seen = MAX(last_seen, excluded.last_seen)`,
					bucket(e.Time, r.res), host, e.Bytes, s2, s3, s4, s5, e.DurationMS, ns(e.Time)); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// WriteMetrics stores host snapshots: the latest per host and a 1m rollup.
func (s *Store) WriteMetrics(ctx context.Context, snaps []plugin.HostMetricSnapshot) error {
	for _, m := range snaps {
		if err := m.Validate(); err != nil {
			return err
		}
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		for _, m := range snaps {
			m.Time = m.Time.UTC()
			body, err := json.Marshal(m)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO host_metrics_latest (host, time, snapshot) VALUES (?, ?, ?)
				ON CONFLICT (host) DO UPDATE SET time = excluded.time, snapshot = excluded.snapshot
				WHERE excluded.time >= host_metrics_latest.time`, m.Host, ns(m.Time), string(body)); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO host_metrics_1m (bucket, host, samples, cpu_sum, mem_used_max, load1_sum)
				VALUES (?, ?, 1, ?, ?, ?)
				ON CONFLICT (bucket, host) DO UPDATE SET samples = samples + 1, cpu_sum = cpu_sum + excluded.cpu_sum,
					mem_used_max = MAX(mem_used_max, excluded.mem_used_max), load1_sum = load1_sum + excluded.load1_sum`,
				bucket(m.Time, time.Minute), m.Host, m.CPUPercent, m.MemUsedBytes, m.Load1); err != nil {
				return err
			}
		}
		return nil
	})
}

// daysDesc lists the partitions of prefix covering r, newest first.
func daysDesc(prefix string, r plugin.TimeRange) []string {
	if !r.To.After(r.From) {
		return nil
	}
	first := r.From.UTC().Truncate(24 * time.Hour)
	var out []string
	for d := r.To.Add(-time.Nanosecond).UTC().Truncate(24 * time.Hour); !d.Before(first) && len(out) < maxQueryDays; d = d.Add(-24 * time.Hour) {
		out = append(out, partitionFor(prefix, d))
	}
	return out
}

func clampLimit(n int) int {
	if n <= 0 || n > 10000 {
		return 1000
	}
	return n
}

func (s *Store) existing(ctx context.Context) (map[string]bool, error) {
	names, err := s.listPartitions(ctx, s.r)
	if err != nil {
		return nil, err
	}
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m, nil
}

// QueryFlows returns raw flows in q's range, newest first, across partitions.
// A partition dropped mid-query reads as empty.
func (s *Store) QueryFlows(ctx context.Context, q plugin.FlowQuery) ([]plugin.FlowEvent, error) {
	limit := clampLimit(q.Limit)
	have, err := s.existing(ctx)
	if err != nil {
		return nil, err
	}
	var est *estate
	if q.Direction != "" {
		if est, err = s.loadEstate(ctx); err != nil {
			return nil, err
		}
	}
	out := []plugin.FlowEvent{}
	for _, table := range daysDesc(flowsPrefix, q.TimeRange) {
		if !have[table] || len(out) >= limit {
			continue
		}
		// With a direction filter some rows are dropped after the read, so
		// page through the partition until the limit is met.
		for off := 0; len(out) < limit; {
			n, done, err := s.queryFlowPage(ctx, table, q, est, limit-len(out), off, &out)
			if err != nil {
				return nil, err
			}
			if done || q.Direction == "" {
				break
			}
			off += n
		}
	}
	return out, nil
}

// queryFlowPage appends up to want matching flows from table, reading rows
// from off. It returns the rows read and whether the partition is exhausted.
func (s *Store) queryFlowPage(ctx context.Context, table string, q plugin.FlowQuery, est *estate, want, off int, out *[]plugin.FlowEvent) (int, bool, error) {
	{
		query := `SELECT time, observer, src_ip, dst_ip, src_port, dst_port, protocol, bytes, packets, duration_ms,
			direction, conn_count FROM ` + table + ` WHERE time >= ? AND time < ?`
		args := []any{ns(q.From), ns(q.To)}
		if q.IP != "" {
			ip := model.NormalizeIP(q.IP)
			query += ` AND (src_ip = ? OR dst_ip = ?)`
			args = append(args, ip, ip)
		}
		if q.Observer != "" {
			query += ` AND observer = ?`
			args = append(args, q.Observer)
		}
		pageSize := want
		if q.Direction != "" {
			pageSize = max(want*4, 500)
			// A stored direction is kept; only unclassified rows are inferred.
			query += ` AND (direction = ? OR direction = '')`
			args = append(args, q.Direction)
		}
		query += ` ORDER BY time DESC, rowid DESC LIMIT ? OFFSET ?`
		args = append(args, pageSize, off)
		rows, err := s.r.QueryContext(ctx, query, args...)
		if isNoSuchTable(err) {
			return 0, true, nil
		}
		if err != nil {
			return 0, false, err
		}
		read := 0
		for rows.Next() {
			read++
			var f plugin.FlowEvent
			var t int64
			if err := rows.Scan(&t, &f.Observer, &f.SrcIP, &f.DstIP, &f.SrcPort, &f.DstPort, &f.Protocol, &f.Bytes, &f.Packets, &f.DurationMS,
				&f.Direction, &f.ConnCount); err != nil {
				_ = rows.Close()
				return 0, false, err
			}
			f.Time = fromNS(t)
			if q.Direction != "" {
				d := f.Direction
				if d == "" {
					d = est.direction(f.SrcIP, f.DstIP)
				}
				if d != q.Direction {
					continue
				}
			}
			*out = append(*out, f)
			if len(*out) >= limitOf(q) {
				return read, true, rows.Close()
			}
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil && !isNoSuchTable(err) {
			return 0, false, err
		}
		return read, read < pageSize, nil
	}
}

func limitOf(q plugin.FlowQuery) int { return clampLimit(q.Limit) }

// QueryHTTP returns raw HTTP events in q's range, newest first.
func (s *Store) QueryHTTP(ctx context.Context, q plugin.HTTPQuery) ([]plugin.HttpEvent, error) {
	limit := clampLimit(q.Limit)
	have, err := s.existing(ctx)
	if err != nil {
		return nil, err
	}
	out := []plugin.HttpEvent{}
	for _, table := range daysDesc(httpPrefix, q.TimeRange) {
		if !have[table] || len(out) >= limit {
			continue
		}
		query := `SELECT time, observer, side, host, method, path, status, bytes, duration_ms, client_ip, upstream_ip, request_id, cf_ray
			FROM ` + table + ` WHERE time >= ? AND time < ?`
		args := []any{ns(q.From), ns(q.To)}
		if q.Host != "" {
			query += ` AND host = ?`
			args = append(args, strings.ToLower(q.Host))
		}
		query += ` ORDER BY time DESC LIMIT ?`
		args = append(args, limit-len(out))
		rows, err := s.r.QueryContext(ctx, query, args...)
		if isNoSuchTable(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var e plugin.HttpEvent
			var t int64
			if err := rows.Scan(&t, &e.Observer, &e.Side, &e.Host, &e.Method, &e.Path, &e.Status, &e.Bytes, &e.DurationMS,
				&e.ClientIP, &e.UpstreamIP, &e.RequestID, &e.CFRay); err != nil {
				_ = rows.Close()
				return nil, err
			}
			e.Time = fromNS(t)
			out = append(out, e)
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil && !isNoSuchTable(err) {
			return nil, err
		}
	}
	return out, nil
}

func rollupTable(kind string, res time.Duration) (string, error) {
	switch res {
	case plugin.Resolution1m:
		return kind + "_rollup_1m", nil
	case plugin.Resolution1h:
		return kind + "_rollup_1h", nil
	}
	return "", fmt.Errorf("sqlite: unsupported rollup resolution %s", res)
}

// FlowRollups returns flow buckets whose start lies in r.
func (s *Store) FlowRollups(ctx context.Context, res time.Duration, r plugin.TimeRange) ([]plugin.FlowRollup, error) {
	table, err := rollupTable("flows", res)
	if err != nil {
		return nil, err
	}
	rows, err := s.r.QueryContext(ctx, `SELECT bucket, observer, src_ip, dst_ip, dst_port, protocol, flows, bytes, packets
		FROM `+table+` WHERE bucket >= ? AND bucket < ?
		ORDER BY bucket, observer, src_ip, dst_ip, dst_port, protocol`, r.From.Unix(), r.To.Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.FlowRollup{}
	for rows.Next() {
		var f plugin.FlowRollup
		var b int64
		if err := rows.Scan(&b, &f.Observer, &f.SrcIP, &f.DstIP, &f.DstPort, &f.Protocol, &f.Flows, &f.Bytes, &f.Packets); err != nil {
			return nil, err
		}
		f.Bucket = time.Unix(b, 0).UTC()
		out = append(out, f)
	}
	return out, rows.Err()
}

// HTTPRollups returns HTTP buckets whose start lies in r.
func (s *Store) HTTPRollups(ctx context.Context, res time.Duration, r plugin.TimeRange) ([]plugin.HTTPRollup, error) {
	table, err := rollupTable("http", res)
	if err != nil {
		return nil, err
	}
	rows, err := s.r.QueryContext(ctx, `SELECT bucket, host, requests, bytes, status_2xx, status_3xx, status_4xx, status_5xx, duration_ms_sum
		FROM `+table+` WHERE bucket >= ? AND bucket < ? ORDER BY bucket, host`, r.From.Unix(), r.To.Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.HTTPRollup{}
	for rows.Next() {
		var h plugin.HTTPRollup
		var b int64
		if err := rows.Scan(&b, &h.Host, &h.Requests, &h.Bytes, &h.Status2xx, &h.Status3xx, &h.Status4xx, &h.Status5xx, &h.DurationMSSum); err != nil {
			return nil, err
		}
		h.Bucket = time.Unix(b, 0).UTC()
		out = append(out, h)
	}
	return out, rows.Err()
}

// HostMetricRollups returns 1m host metric buckets for host in r.
func (s *Store) HostMetricRollups(ctx context.Context, host string, r plugin.TimeRange) ([]plugin.HostMetricRollup, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT bucket, host, samples, cpu_sum, mem_used_max, load1_sum
		FROM host_metrics_1m WHERE host = ? AND bucket >= ? AND bucket < ? ORDER BY bucket`, host, r.From.Unix(), r.To.Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.HostMetricRollup{}
	for rows.Next() {
		var m plugin.HostMetricRollup
		var b int64
		var cpu, load float64
		if err := rows.Scan(&b, &m.Host, &m.Samples, &cpu, &m.MemUsedMax, &load); err != nil {
			return nil, err
		}
		m.Bucket = time.Unix(b, 0).UTC()
		if m.Samples > 0 {
			m.CPUPercentAvg = cpu / float64(m.Samples)
			m.Load1Avg = load / float64(m.Samples)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// PrunePartitions drops each raw partition whose whole UTC day ends at or
// before olderThan. Names are validated before any DDL.
func (s *Store) PrunePartitions(ctx context.Context, olderThan time.Time) ([]string, error) {
	cutoff := olderThan.UTC().Truncate(24 * time.Hour).Format(dayLayout)
	s.mu.Lock()
	defer s.mu.Unlock()
	names, err := s.listPartitions(ctx, s.w)
	if err != nil {
		return nil, err
	}
	var drop []string
	for _, n := range names {
		day := n[strings.LastIndexByte(n, '_')+1:]
		if day < cutoff {
			drop = append(drop, n)
		}
	}
	sort.Strings(drop)
	if len(drop) == 0 {
		return nil, nil
	}
	err = s.writeLocked(ctx, func(tx *sql.Tx) error {
		for _, n := range drop {
			if err := checkPartition(n); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS `+n); err != nil {
				return fmt.Errorf("sqlite: drop %s: %w", n, err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, n := range drop {
		delete(s.partitions, n)
	}
	return drop, nil
}
