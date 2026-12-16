// Package sqlite is Wayline's default Store: pure-Go SQLite in WAL mode.
//
// Writes go through one connection behind a mutex, so concurrent ingest never
// races for the write lock; reads use a separate read-only pool.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Store is a plugin.Store backed by SQLite.
type Store struct {
	w  *sql.DB // single write connection
	r  *sql.DB // read-only pool
	mu sync.Mutex

	// partitions caches the raw partition tables known to exist. Guarded by mu.
	partitions map[string]bool
	now        func() time.Time
	estateNets []netip.Prefix

	// cacheMu guards the read caches over the current bindings and estate
	// addresses. cacheGen is bumped on every invalidation so a read that raced
	// a write never stores stale data.
	cacheMu       sync.RWMutex
	cacheGen      uint64
	bindingsCache []plugin.AddressBinding
	bindingsValid bool
	estateCache   map[string]bool
	estateValid   bool
}

var (
	_ plugin.Store         = (*Store)(nil)
	_ plugin.SecurityStore = (*Store)(nil)
)

// Option configures a Store.
type Option func(*Store)

// WithClock sets the clock used for server-side timestamps.
func WithClock(now func() time.Time) Option { return func(s *Store) { s.now = now } }

// WithEstateNets declares extra addresses and networks that are on our side
// of the edge, such as public WAN or VPS addresses.
func WithEstateNets(nets []netip.Prefix) Option { return func(s *Store) { s.estateNets = nets } }

func dsn(path string, readOnly bool) string {
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(ON)")
	q.Add("_pragma", "synchronous(NORMAL)")
	if readOnly {
		q.Add("_pragma", "cache_size(-64000)")
		q.Add("_pragma", "temp_store(MEMORY)")
		q.Add("_pragma", "query_only(1)")
	} else {
		q.Add("_txlock", "immediate")
	}
	return "file:" + path + "?" + q.Encode()
}

// Open opens (creating if needed) the database at path and migrates it.
func Open(ctx context.Context, path string, opts ...Option) (*Store, error) {
	if path == "" || strings.Contains(path, "?") || path == ":memory:" {
		return nil, errors.New("sqlite: a plain file path is required")
	}
	w, err := sql.Open("sqlite", dsn(path, false))
	if err != nil {
		return nil, fmt.Errorf("sqlite: open: %w", err)
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxLifetime(0)
	s := &Store{w: w, partitions: map[string]bool{}, now: time.Now}
	for _, o := range opts {
		o(s)
	}
	if err := s.migrate(ctx); err != nil {
		_ = w.Close()
		return nil, err
	}
	r, err := sql.Open("sqlite", dsn(path, true))
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("sqlite: open reader: %w", err)
	}
	r.SetMaxOpenConns(8)
	s.r = r
	if err := s.loadPartitions(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// Ping reports whether both pools answer.
func (s *Store) Ping(ctx context.Context) error {
	if err := s.w.PingContext(ctx); err != nil {
		return err
	}
	var one int
	return s.r.QueryRowContext(ctx, "SELECT 1").Scan(&one)
}

// Close closes both pools.
func (s *Store) Close() error {
	var errs []error
	if s.r != nil {
		errs = append(errs, s.r.Close())
	}
	errs = append(errs, s.w.Close())
	return errors.Join(errs...)
}

// write runs fn in one immediate transaction on the write connection.
func (s *Store) write(ctx context.Context, fn func(tx *sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeLocked(ctx, fn)
}

func (s *Store) writeLocked(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

var migrations = []string{
	// 1: base schema.
	`
CREATE TABLE zones (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL DEFAULT '',
	kind TEXT NOT NULL DEFAULT '',
	description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE entities (
	id TEXT PRIMARY KEY,
	kind TEXT NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	zone_id TEXT NOT NULL DEFAULT '',
	labels TEXT NOT NULL DEFAULT '{}',
	source TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL
);
CREATE TABLE address_bindings (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	entity_id TEXT NOT NULL,
	ip TEXT NOT NULL,
	mac TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	iface TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL,
	priority INTEGER NOT NULL DEFAULT 0,
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL
);
CREATE INDEX address_bindings_ip ON address_bindings (ip, first_seen, last_seen);
CREATE TABLE route_edges (
	id TEXT PRIMARY KEY,
	from_entity_id TEXT NOT NULL,
	to_entity_id TEXT NOT NULL,
	kind TEXT NOT NULL DEFAULT '',
	protocol TEXT NOT NULL DEFAULT '',
	port INTEGER NOT NULL DEFAULT 0,
	source TEXT NOT NULL DEFAULT '',
	observed INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL
);
CREATE TABLE flows_rollup_1m (
	bucket INTEGER NOT NULL, observer TEXT NOT NULL, src_ip TEXT NOT NULL,
	dst_ip TEXT NOT NULL, dst_port INTEGER NOT NULL, protocol TEXT NOT NULL,
	flows INTEGER NOT NULL, bytes INTEGER NOT NULL, packets INTEGER NOT NULL,
	PRIMARY KEY (bucket, observer, src_ip, dst_ip, dst_port, protocol)
) WITHOUT ROWID;
CREATE TABLE flows_rollup_1h (
	bucket INTEGER NOT NULL, observer TEXT NOT NULL, src_ip TEXT NOT NULL,
	dst_ip TEXT NOT NULL, dst_port INTEGER NOT NULL, protocol TEXT NOT NULL,
	flows INTEGER NOT NULL, bytes INTEGER NOT NULL, packets INTEGER NOT NULL,
	PRIMARY KEY (bucket, observer, src_ip, dst_ip, dst_port, protocol)
) WITHOUT ROWID;
CREATE TABLE http_rollup_1m (
	bucket INTEGER NOT NULL, host TEXT NOT NULL,
	requests INTEGER NOT NULL, bytes INTEGER NOT NULL,
	status_2xx INTEGER NOT NULL, status_3xx INTEGER NOT NULL,
	status_4xx INTEGER NOT NULL, status_5xx INTEGER NOT NULL,
	duration_ms_sum INTEGER NOT NULL, last_seen INTEGER NOT NULL,
	PRIMARY KEY (bucket, host)
) WITHOUT ROWID;
CREATE TABLE http_rollup_1h (
	bucket INTEGER NOT NULL, host TEXT NOT NULL,
	requests INTEGER NOT NULL, bytes INTEGER NOT NULL,
	status_2xx INTEGER NOT NULL, status_3xx INTEGER NOT NULL,
	status_4xx INTEGER NOT NULL, status_5xx INTEGER NOT NULL,
	duration_ms_sum INTEGER NOT NULL, last_seen INTEGER NOT NULL,
	PRIMARY KEY (bucket, host)
) WITHOUT ROWID;
CREATE TABLE host_metrics_1m (
	bucket INTEGER NOT NULL, host TEXT NOT NULL,
	samples INTEGER NOT NULL, cpu_sum REAL NOT NULL,
	mem_used_max INTEGER NOT NULL, load1_sum REAL NOT NULL,
	PRIMARY KEY (bucket, host)
) WITHOUT ROWID;
CREATE TABLE host_metrics_latest (
	host TEXT PRIMARY KEY,
	time INTEGER NOT NULL,
	snapshot TEXT NOT NULL
);
CREATE TABLE tokens (
	id TEXT PRIMARY KEY,
	kind TEXT NOT NULL,
	name TEXT NOT NULL,
	hash TEXT NOT NULL UNIQUE,
	created_at INTEGER NOT NULL,
	revoked_at INTEGER
);
CREATE TABLE agents (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	version TEXT NOT NULL DEFAULT '',
	netdata_detected INTEGER NOT NULL DEFAULT 0,
	netdata_url TEXT NOT NULL DEFAULT '',
	last_seen INTEGER NOT NULL
);
CREATE TABLE plugins (
	id TEXT PRIMARY KEY,
	kind TEXT NOT NULL DEFAULT '',
	name TEXT NOT NULL DEFAULT '',
	last_seen INTEGER NOT NULL
);
CREATE TABLE anomalies (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL,
	subject TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT '',
	detected_at INTEGER NOT NULL,
	UNIQUE (kind, subject)
);
`,
	// 2: Security domain.
	`
CREATE TABLE security_rules (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL DEFAULT '',
	description TEXT NOT NULL DEFAULT '',
	category TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	mode TEXT NOT NULL DEFAULT 'observe',
	window_sec INTEGER NOT NULL DEFAULT 300,
	threshold INTEGER NOT NULL DEFAULT 0,
	min_domains INTEGER NOT NULL DEFAULT 0,
	action TEXT NOT NULL DEFAULT 'block',
	ttl_sec INTEGER NOT NULL DEFAULT 3600,
	updated_at INTEGER NOT NULL
);
CREATE TABLE security_incidents (
	id TEXT PRIMARY KEY,
	rule_id TEXT NOT NULL,
	category TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT 'low',
	source TEXT NOT NULL DEFAULT '',
	target TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'open',
	summary TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	domains TEXT NOT NULL DEFAULT '[]',
	sample_paths TEXT NOT NULL DEFAULT '[]',
	hit_count INTEGER NOT NULL DEFAULT 0,
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	decision_id TEXT NOT NULL DEFAULT '',
	external_url TEXT NOT NULL DEFAULT ''
);
CREATE INDEX security_incidents_dedup ON security_incidents (rule_id, target, last_seen);
CREATE INDEX security_incidents_status ON security_incidents (status, last_seen);
CREATE INDEX security_incidents_target ON security_incidents (target);
CREATE TABLE security_decisions (
	id TEXT PRIMARY KEY,
	target TEXT NOT NULL,
	scope TEXT NOT NULL,
	action TEXT NOT NULL,
	source TEXT NOT NULL DEFAULT '',
	rule_id TEXT NOT NULL DEFAULT '',
	incident_id TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	category TEXT NOT NULL DEFAULT '',
	simulated INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'active',
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	revoked_at INTEGER,
	external_url TEXT NOT NULL DEFAULT ''
);
CREATE INDEX security_decisions_status_expiry ON security_decisions (status, expires_at);
CREATE INDEX security_decisions_target ON security_decisions (target);
CREATE TABLE security_receipts (
	id TEXT PRIMARY KEY,
	decision_id TEXT NOT NULL,
	enforcer TEXT NOT NULL,
	status TEXT NOT NULL,
	external_id TEXT NOT NULL DEFAULT '',
	error TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL,
	UNIQUE (decision_id, enforcer)
);
CREATE INDEX security_receipts_decision ON security_receipts (decision_id);
CREATE TABLE security_allowlist (
	id TEXT PRIMARY KEY,
	cidr TEXT NOT NULL UNIQUE,
	comment TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT 'operator',
	created_at INTEGER NOT NULL
);
`,
	// 3: impacted hosts on incidents; impacted domains and hosts on decisions.
	`
ALTER TABLE security_incidents ADD COLUMN hosts_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE security_decisions ADD COLUMN domains_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE security_decisions ADD COLUMN hosts_json TEXT NOT NULL DEFAULT '[]';
`,
	// 4: operator-editable security policy settings.
	`
CREATE TABLE IF NOT EXISTS security_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);
`,
	// 5: rules reported by plugins, keyed by (source, id).
	`
CREATE TABLE IF NOT EXISTS external_security_rules (
	source TEXT NOT NULL,
	id TEXT NOT NULL,
	collection TEXT NOT NULL DEFAULT '',
	name TEXT NOT NULL DEFAULT '',
	description TEXT NOT NULL DEFAULT '',
	category TEXT NOT NULL DEFAULT '',
	version TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (source, id)
);
`,
	// 6: lets the current-binding window reads walk one (entity, ip) at a time.
	`
CREATE INDEX IF NOT EXISTS address_bindings_entity_ip ON address_bindings (entity_id, ip, last_seen DESC);
`,
	// 7: the latest binding per (entity, ip), so current-binding reads skip the history.
	`
CREATE TABLE current_address_bindings (
	entity_id TEXT NOT NULL,
	ip TEXT NOT NULL,
	mac TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	iface TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL,
	priority INTEGER NOT NULL DEFAULT 0,
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	PRIMARY KEY (entity_id, ip)
);
INSERT INTO current_address_bindings (entity_id, ip, mac, hostname, iface, source, priority, first_seen, last_seen)
SELECT entity_id, ip, mac, hostname, iface, source, priority, first_seen, last_seen
FROM (SELECT *, ROW_NUMBER() OVER (PARTITION BY entity_id, ip ORDER BY last_seen DESC, priority DESC, id DESC) AS rn
	FROM address_bindings)
WHERE rn = 1;
`,
	// 8: operator- and config-managed ignore (suppression) rules for incidents.
	`
CREATE TABLE IF NOT EXISTS security_ignore_rules (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	source TEXT NOT NULL DEFAULT 'operator',
	rule_id TEXT NOT NULL DEFAULT '',
	incident_source TEXT NOT NULL DEFAULT '',
	target_cidrs_json TEXT NOT NULL DEFAULT '[]',
	host_prefixes_json TEXT NOT NULL DEFAULT '[]',
	dest_cidrs_json TEXT NOT NULL DEFAULT '[]',
	dest_ports_json TEXT NOT NULL DEFAULT '[]',
	domains_json TEXT NOT NULL DEFAULT '[]',
	path_prefixes_json TEXT NOT NULL DEFAULT '[]',
	expires_at INTEGER NOT NULL DEFAULT 0,
	match_count INTEGER NOT NULL DEFAULT 0,
	last_matched_at INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
`,
}

func (s *Store) migrate(ctx context.Context) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
			return fmt.Errorf("sqlite: migrations table: %w", err)
		}
		var current int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
			return fmt.Errorf("sqlite: read schema version: %w", err)
		}
		for i := current; i < len(migrations); i++ {
			if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
				return fmt.Errorf("sqlite: migration %d: %w", i+1, err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
				i+1, s.now().UnixNano()); err != nil {
				return fmt.Errorf("sqlite: record migration %d: %w", i+1, err)
			}
		}
		return nil
	})
}

// SchemaVersion returns the applied schema version.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	err := s.r.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&v)
	return v, err
}

func ns(t time.Time) int64 { return t.UnixNano() }

func fromNS(v int64) time.Time { return time.Unix(0, v).UTC() }

func isNoSuchTable(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no such table")
}
