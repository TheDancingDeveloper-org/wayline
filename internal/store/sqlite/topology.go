package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// UpsertZones inserts or replaces zones.
func (s *Store) UpsertZones(ctx context.Context, zones []plugin.Zone) error {
	for _, z := range zones {
		if err := z.Validate(); err != nil {
			return err
		}
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		for _, z := range zones {
			if _, err := tx.ExecContext(ctx, `INSERT INTO zones (id, name, kind, description) VALUES (?, ?, ?, ?)
				ON CONFLICT (id) DO UPDATE SET name = excluded.name, kind = excluded.kind, description = excluded.description`,
				z.ID, z.Name, z.Kind, z.Description); err != nil {
				return err
			}
		}
		return nil
	})
}

// UpsertEntities inserts or replaces entities.
func (s *Store) UpsertEntities(ctx context.Context, entities []plugin.Entity) error {
	for _, e := range entities {
		if err := e.Validate(); err != nil {
			return err
		}
	}
	now := s.now()
	defer s.invalidateCaches()
	return s.write(ctx, func(tx *sql.Tx) error {
		for _, e := range entities {
			labels, err := json.Marshal(e.Labels)
			if err != nil {
				return err
			}
			if e.Labels == nil {
				labels = []byte("{}")
			}
			updated := e.UpdatedAt
			if updated.IsZero() {
				updated = now
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO entities (id, kind, name, zone_id, labels, source, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (id) DO UPDATE SET kind = excluded.kind, name = excluded.name, zone_id = excluded.zone_id,
					labels = excluded.labels, source = excluded.source, updated_at = excluded.updated_at`,
				e.ID, e.Kind, e.Name, e.ZoneID, string(labels), e.Source, ns(updated)); err != nil {
				return err
			}
		}
		return nil
	})
}

// UpsertBindings records address bindings. A binding that overlaps an
// existing binding of the same entity, address and source extends it. So does
// a re-observation of the latest such binding while no other entity has
// claimed the address since, which keeps a connector's periodic polls to one
// row. Anything else is a new period, so a reassigned address keeps its
// history. The current_address_bindings row of each touched (entity, ip) is
// refreshed in the same transaction.
func (s *Store) UpsertBindings(ctx context.Context, bindings []plugin.AddressBinding) error {
	for _, b := range bindings {
		if err := b.Validate(); err != nil {
			return err
		}
	}
	defer s.invalidateCaches()
	return s.write(ctx, func(tx *sql.Tx) error {
		for _, b := range bindings {
			ip := model.NormalizeIP(b.IP)
			id, err := bindingToExtend(ctx, tx, b, ip)
			if err != nil {
				return fmt.Errorf("sqlite: upsert binding: %w", err)
			}
			if id == 0 {
				_, err = tx.ExecContext(ctx, `INSERT INTO address_bindings
					(entity_id, ip, mac, hostname, iface, source, priority, first_seen, last_seen)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
					b.EntityID, ip, b.MAC, b.Hostname, b.Iface, b.Source, b.Priority, ns(b.FirstSeen), ns(b.LastSeen))
			} else {
				_, err = tx.ExecContext(ctx, `UPDATE address_bindings SET
					first_seen = MIN(first_seen, ?), last_seen = MAX(last_seen, ?),
					mac = COALESCE(NULLIF(?, ''), mac), hostname = COALESCE(NULLIF(?, ''), hostname),
					iface = COALESCE(NULLIF(?, ''), iface), priority = ?
					WHERE id = ?`,
					ns(b.FirstSeen), ns(b.LastSeen), b.MAC, b.Hostname, b.Iface, b.Priority, id)
			}
			if err == nil {
				_, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO current_address_bindings
					(entity_id, ip, mac, hostname, iface, source, priority, first_seen, last_seen)
					SELECT entity_id, ip, mac, hostname, iface, source, priority, first_seen, last_seen
					FROM address_bindings WHERE entity_id = ? AND ip = ?
					ORDER BY last_seen DESC, priority DESC, id DESC LIMIT 1`, b.EntityID, ip)
			}
			if err != nil {
				return fmt.Errorf("sqlite: upsert binding: %w", err)
			}
		}
		return nil
	})
}

// bindingToExtend returns the id of the existing binding b should extend, or
// 0 when b starts a new period.
func bindingToExtend(ctx context.Context, tx *sql.Tx, b plugin.AddressBinding, ip string) (int64, error) {
	var id int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM address_bindings
		WHERE entity_id = ? AND ip = ? AND source = ? AND first_seen <= ? AND last_seen >= ?
		ORDER BY last_seen DESC LIMIT 1`,
		b.EntityID, ip, b.Source, ns(b.LastSeen), ns(b.FirstSeen)).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	var last int64
	err = tx.QueryRowContext(ctx, `SELECT id, last_seen FROM address_bindings
		WHERE entity_id = ? AND ip = ? AND source = ?
		ORDER BY last_seen DESC, id DESC LIMIT 1`, b.EntityID, ip, b.Source).Scan(&id, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var other int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM address_bindings
		WHERE ip = ? AND entity_id <> ? AND last_seen > ? LIMIT 1`, ip, b.EntityID, last).Scan(&other)
	if errors.Is(err, sql.ErrNoRows) {
		return id, nil
	}
	return 0, err
}

// invalidateCaches drops the cached current bindings and estate addresses.
func (s *Store) invalidateCaches() {
	s.cacheMu.Lock()
	s.cacheGen++
	s.bindingsCache, s.bindingsValid = nil, false
	s.estateCache, s.estateValid = nil, false
	s.cacheMu.Unlock()
}

// ResolveAddress returns the binding of ip active at at. Ties break by higher
// priority, then the most recent first_seen, then source and entity id.
func (s *Store) ResolveAddress(ctx context.Context, ip string, at time.Time) (plugin.AddressBinding, error) {
	var b plugin.AddressBinding
	var first, last int64
	err := s.r.QueryRowContext(ctx, `SELECT entity_id, ip, mac, hostname, iface, source, priority, first_seen, last_seen
		FROM address_bindings WHERE ip = ? AND first_seen <= ? AND last_seen >= ?
		ORDER BY priority DESC, first_seen DESC, source ASC, entity_id ASC LIMIT 1`,
		model.NormalizeIP(ip), ns(at), ns(at)).
		Scan(&b.EntityID, &b.IP, &b.MAC, &b.Hostname, &b.Iface, &b.Source, &b.Priority, &first, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return b, plugin.ErrNotFound
	}
	if err != nil {
		return b, err
	}
	b.FirstSeen, b.LastSeen = fromNS(first), fromNS(last)
	return b, nil
}

// UpsertRouteEdges inserts or replaces route edges.
func (s *Store) UpsertRouteEdges(ctx context.Context, edges []plugin.RouteEdge) error {
	for _, e := range edges {
		if err := e.Validate(); err != nil {
			return err
		}
	}
	now := s.now()
	return s.write(ctx, func(tx *sql.Tx) error {
		for _, e := range edges {
			updated := e.UpdatedAt
			if updated.IsZero() {
				updated = now
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO route_edges
				(id, from_entity_id, to_entity_id, kind, protocol, port, source, observed, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (id) DO UPDATE SET from_entity_id = excluded.from_entity_id, to_entity_id = excluded.to_entity_id,
					kind = excluded.kind, protocol = excluded.protocol, port = excluded.port, source = excluded.source,
					observed = excluded.observed, updated_at = excluded.updated_at`,
				e.ID, e.FromEntityID, e.ToEntityID, e.Kind, e.Protocol, e.Port, e.Source, e.Observed, ns(updated)); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListEntities returns every entity ordered by id.
func (s *Store) ListEntities(ctx context.Context) ([]plugin.Entity, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, kind, name, zone_id, labels, source, updated_at FROM entities ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.Entity{}
	for rows.Next() {
		var e plugin.Entity
		var labels string
		var updated int64
		if err := rows.Scan(&e.ID, &e.Kind, &e.Name, &e.ZoneID, &labels, &e.Source, &updated); err != nil {
			return nil, err
		}
		if labels != "" && labels != "{}" && labels != "null" {
			if err := json.Unmarshal([]byte(labels), &e.Labels); err != nil {
				return nil, err
			}
		}
		e.UpdatedAt = fromNS(updated)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListRouteEdges returns every route edge ordered by id.
func (s *Store) ListRouteEdges(ctx context.Context) ([]plugin.RouteEdge, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, from_entity_id, to_entity_id, kind, protocol, port, source, observed, updated_at
		FROM route_edges ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.RouteEdge{}
	for rows.Next() {
		var e plugin.RouteEdge
		var updated int64
		if err := rows.Scan(&e.ID, &e.FromEntityID, &e.ToEntityID, &e.Kind, &e.Protocol, &e.Port, &e.Source, &e.Observed, &updated); err != nil {
			return nil, err
		}
		e.UpdatedAt = fromNS(updated)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListCurrentBindings returns the most recent binding period of each
// (entity_id, ip) pair, ordered by priority DESC, last_seen DESC, then ip and
// entity id so the order is deterministic. The result is cached until the next
// UpsertBindings or UpsertEntities; callers get their own copy.
func (s *Store) ListCurrentBindings(ctx context.Context) ([]plugin.AddressBinding, error) {
	s.cacheMu.RLock()
	if s.bindingsValid {
		out := slices.Clone(s.bindingsCache)
		s.cacheMu.RUnlock()
		return out, nil
	}
	gen := s.cacheGen
	s.cacheMu.RUnlock()

	rows, err := s.r.QueryContext(ctx, `SELECT entity_id, ip, mac, hostname, iface, source, priority, first_seen, last_seen
		FROM current_address_bindings
		ORDER BY priority DESC, last_seen DESC, ip ASC, entity_id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []plugin.AddressBinding{}
	for rows.Next() {
		var b plugin.AddressBinding
		var first, last int64
		if err := rows.Scan(&b.EntityID, &b.IP, &b.MAC, &b.Hostname, &b.Iface, &b.Source, &b.Priority, &first, &last); err != nil {
			return nil, err
		}
		b.FirstSeen, b.LastSeen = fromNS(first), fromNS(last)
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.cacheMu.Lock()
	if s.cacheGen == gen {
		s.bindingsCache, s.bindingsValid = slices.Clone(out), true
	}
	s.cacheMu.Unlock()
	return out, nil
}
