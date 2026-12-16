package sqlite

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/model"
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
	dres, dfrom, dto := viewBuckets(r)
	res, from, to := overviewBuckets(r)
	queries := []struct {
		q    string
		args []any
		dst  []any
	}{
		{`SELECT COUNT(*) FROM entities`, nil, []any{&o.Entities}},
		{`SELECT COUNT(*) FROM agents`, nil, []any{&o.Agents}},
		{`SELECT COUNT(*) FROM plugins`, nil, []any{&o.Plugins}},
		{`SELECT COUNT(*) FROM anomalies`, nil, []any{&o.Anomalies}},
		// Domains uses the same rollup as the Domains view so the two agree.
		{`SELECT COUNT(DISTINCT host) FROM http_rollup_` + dres + ` WHERE bucket >= ? AND bucket < ?`,
			[]any{dfrom, dto}, []any{&o.Domains}},
	}
	for _, q := range queries {
		if err := s.r.QueryRowContext(ctx, q.q, q.args...).Scan(q.dst...); err != nil {
			return o, err
		}
	}
	if err := s.overviewDetail(ctx, &o, r, res, from, to); err != nil {
		return o, err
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

// overviewBuckets is viewBuckets for the overview, which reads the 1h rollups
// whenever its series step is an hour or more, so a 24h view scans 60x fewer
// rows.
func overviewBuckets(r plugin.TimeRange) (res string, from, to int64) {
	if seriesStep(r.To.Sub(r.From)) >= time.Hour {
		return "1h", r.From.UTC().Truncate(time.Hour).Unix(), r.To.Unix()
	}
	return viewBuckets(r)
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

// maxSeriesPoints bounds the overview series so a long range stays light.
const maxSeriesPoints = 60

// seriesStep picks the series bucket for a range: 1m up to 30m, 5m up to 2h,
// 15m up to 12h, 1h up to 48h and 6h beyond, widened (in whole hours) when
// that would still give more than maxSeriesPoints.
func seriesStep(span time.Duration) time.Duration {
	var step time.Duration
	switch {
	case span <= 30*time.Minute:
		step = time.Minute
	case span <= 2*time.Hour:
		step = 5 * time.Minute
	case span <= 12*time.Hour:
		step = 15 * time.Minute
	case span <= 48*time.Hour:
		step = time.Hour
	default:
		step = 6 * time.Hour
	}
	if span/step > maxSeriesPoints {
		step = ((span/maxSeriesPoints + time.Hour - 1) / time.Hour) * time.Hour
	}
	return step
}

// internalAddr reports whether ip is on our side of the edge: private,
// loopback, link-local, unique-local or CGNAT (tailnet) space.
func internalAddr(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsUnspecified() ||
		cgnat.Contains(a)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// estateKinds are the entity kinds whose bound addresses are ours. Threat
// intel and external-address entities are deliberately absent.
var estateKinds = map[string]bool{"host": true, "gateway": true, "router": true, "device": true, "container": true,
	"pod": true, "service": true, "proxy": true, "tunnel": true, "load_balancer": true}

// externalSources report addresses that are not ours.
var externalSources = map[string]bool{"threat": true, "intel": true}

// estate is the set of public addresses on our side of the edge, such as a
// router's NATed WAN address or a VPS's public address.
type estate struct {
	addrs map[string]bool
	nets  []netip.Prefix
}

// loadEstate reads the estate-owned addresses from the current bindings and
// the configured networks. The address set is cached until the next
// UpsertBindings or UpsertEntities; each caller gets its own copy.
func (s *Store) loadEstate(ctx context.Context) (*estate, error) {
	s.cacheMu.RLock()
	if s.estateValid {
		e := &estate{addrs: maps.Clone(s.estateCache), nets: s.estateNets}
		s.cacheMu.RUnlock()
		return e, nil
	}
	gen := s.cacheGen
	s.cacheMu.RUnlock()

	addrs := map[string]bool{}
	rows, err := s.r.QueryContext(ctx, `SELECT b.ip, b.source, en.kind, en.source
		FROM current_address_bindings b
		JOIN entities en ON en.id = b.entity_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var ip, bsrc, kind, esrc string
		if err := rows.Scan(&ip, &bsrc, &kind, &esrc); err != nil {
			return nil, err
		}
		if !estateKinds[kind] || externalSources[bsrc] || externalSources[esrc] {
			continue
		}
		if a, err := netip.ParseAddr(ip); err == nil {
			addrs[a.Unmap().String()] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.cacheMu.Lock()
	if s.cacheGen == gen {
		s.estateCache, s.estateValid = maps.Clone(addrs), true
	}
	s.cacheMu.Unlock()
	return &estate{addrs: addrs, nets: s.estateNets}, nil
}

// ours reports whether ip is on our side of the edge.
func (e *estate) ours(ip string) bool {
	if internalAddr(ip) {
		return true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if e == nil {
		return false
	}
	if e.addrs[a.String()] {
		return true
	}
	for _, p := range e.nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// direction classifies a flow by its endpoints, or "" when neither is ours
// (transit traffic that is neither in nor out).
func (e *estate) direction(src, dst string) string {
	si, di := e.ours(src), e.ours(dst)
	switch {
	case si && di:
		return model.DirectionEastWest
	case di:
		return model.DirectionIngress
	case si:
		return model.DirectionEgress
	}
	return ""
}

// flowKey is one rolled-up flow shape: who talked to whom on which service.
type flowKey struct {
	src, dst, proto string
	port            int
}

type flowAcc struct{ bytes, flows int64 }

type talkerAcc struct {
	bytes, flows int64
	byDir        map[string]int64
}

// overviewDetail fills the direction totals, HTTP status classes, series, top
// talkers and entity counts of o from the rollups.
func (s *Store) overviewDetail(ctx context.Context, o *plugin.OverviewSummary, r plugin.TimeRange, res string, from, to int64) error {
	step := seriesStep(r.To.Sub(r.From))
	stepSec := int64(step / time.Second)
	first := from / stepSec * stepSec
	n := int((to-first)/stepSec) + 1
	if n < 1 {
		n = 1
	}
	points := make([]plugin.OverviewPoint, n)
	for i := range points {
		points[i].Time = time.Unix(first+int64(i)*stepSec, 0).UTC()
	}
	at := func(bucket int64) *plugin.OverviewPoint {
		i := int((bucket - first) / stepSec)
		if i < 0 || i >= len(points) {
			return nil
		}
		return &points[i]
	}

	est, err := s.loadEstate(ctx)
	if err != nil {
		return err
	}
	rows, err := s.r.QueryContext(ctx, `SELECT bucket / ? * ?, src_ip, dst_ip, SUM(flows), SUM(bytes)
		FROM flows_rollup_`+res+` WHERE bucket >= ? AND bucket < ? GROUP BY 1, src_ip, dst_ip`, stepSec, stepSec, from, to)
	if err != nil {
		return err
	}
	talkers := map[string]*talkerAcc{}
	bump := func(ip, dir string, flows, bytes int64) {
		t := talkers[ip]
		if t == nil {
			t = &talkerAcc{byDir: map[string]int64{}}
			talkers[ip] = t
		}
		t.bytes += bytes
		t.flows += flows
		t.byDir[dir] += bytes
	}
	d := &o.DirectionTotals
	for rows.Next() {
		var bucket, flows, bytes int64
		var src, dst string
		if err := rows.Scan(&bucket, &src, &dst, &flows, &bytes); err != nil {
			_ = rows.Close()
			return err
		}
		o.FlowCount += flows
		o.FlowBytes += bytes
		dir := est.direction(src, dst)
		p := at(bucket)
		if p != nil {
			p.FlowBytes += bytes
		}
		switch dir {
		case model.DirectionIngress:
			d.IngressBytes, d.IngressFlows = d.IngressBytes+bytes, d.IngressFlows+flows
			if p != nil {
				p.IngressBytes += bytes
			}
		case model.DirectionEgress:
			d.EgressBytes, d.EgressFlows = d.EgressBytes+bytes, d.EgressFlows+flows
			if p != nil {
				p.EgressBytes += bytes
			}
		case model.DirectionEastWest:
			d.EastWestBytes, d.EastWestFlows = d.EastWestBytes+bytes, d.EastWestFlows+flows
		}
		if dir != "" {
			bump(src, dir, flows, bytes)
			bump(dst, dir, flows, bytes)
		}
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return err
	}

	var dur int64
	st := &o.HTTPStatus
	rows, err = s.r.QueryContext(ctx, `SELECT bucket / ? * ?, SUM(requests), SUM(status_2xx), SUM(status_3xx), SUM(status_4xx),
		SUM(status_5xx), SUM(duration_ms_sum) FROM http_rollup_`+res+` WHERE bucket >= ? AND bucket < ? GROUP BY 1`,
		stepSec, stepSec, from, to)
	if err != nil {
		return err
	}
	var requests int64
	for rows.Next() {
		var bucket, req, s2, s3, s4, s5, sum int64
		if err := rows.Scan(&bucket, &req, &s2, &s3, &s4, &s5, &sum); err != nil {
			_ = rows.Close()
			return err
		}
		st.S2xx, st.S3xx, st.S4xx, st.S5xx = st.S2xx+s2, st.S3xx+s3, st.S4xx+s4, st.S5xx+s5
		requests, dur = requests+req, dur+sum
		if p := at(bucket); p != nil {
			p.HTTPRequests += req
			p.HTTPErrors += s5
		}
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return err
	}
	o.HTTPRequests, o.HTTPErrors = requests, st.S5xx
	if requests > 0 {
		st.AvgDurationMS = float64(dur) / float64(requests)
	}
	o.Series = points

	o.EntityCounts = plugin.EntityCounts{BySource: map[string]int{}, ByKind: map[string]int{}}
	names := map[string]plugin.Entity{}
	erows, err := s.r.QueryContext(ctx, `SELECT id, kind, name, source FROM entities`)
	if err != nil {
		return err
	}
	for erows.Next() {
		var e plugin.Entity
		if err := erows.Scan(&e.ID, &e.Kind, &e.Name, &e.Source); err != nil {
			_ = erows.Close()
			return err
		}
		names[e.ID] = e
		o.EntityCounts.BySource[e.Source]++
		o.EntityCounts.ByKind[e.Kind]++
	}
	err = erows.Err()
	_ = erows.Close()
	if err != nil {
		return err
	}
	o.TopTalkers, err = s.topTalkers(ctx, talkers, res, from, to, names, est)
	return err
}

// topTalkers ranks addresses by bytes and names each through the current
// address bindings. Only the addresses that make the cut are resolved.
func (s *Store) topTalkers(ctx context.Context, acc map[string]*talkerAcc, res string, from, to int64, ents map[string]plugin.Entity, est *estate) ([]plugin.TopTalker, error) {
	const limit = 8
	ips := make([]string, 0, len(acc))
	for ip := range acc {
		ips = append(ips, ip)
	}
	slices.SortFunc(ips, func(a, b string) int {
		return cmp.Or(cmp.Compare(acc[b].bytes, acc[a].bytes), strings.Compare(a, b))
	})
	ips = ips[:min(len(ips), limit)]
	out := make([]plugin.TopTalker, 0, len(ips))
	if len(ips) == 0 {
		return out, nil
	}
	shapes, err := s.talkerShapes(ctx, ips, res, from, to)
	if err != nil {
		return nil, err
	}
	bound := map[string]plugin.AddressBinding{}
	bs, err := s.ListCurrentBindings(ctx)
	if err != nil {
		return nil, err
	}
	for _, b := range bs {
		if cur, ok := bound[b.IP]; !ok || b.Priority > cur.Priority {
			bound[b.IP] = b
		}
	}
	for _, ip := range ips {
		a := acc[ip]
		t := plugin.TopTalker{IP: ip, Bytes: a.bytes, Flows: a.flows}
		for _, dir := range []string{model.DirectionIngress, model.DirectionEgress, model.DirectionEastWest} {
			if a.byDir[dir] > a.byDir[t.Direction] || t.Direction == "" {
				t.Direction = dir
			}
		}
		if b, ok := bound[ip]; ok {
			t.EntityID = b.EntityID
			t.Name = cmp.Or(ents[b.EntityID].Name, b.Hostname)
			t.Kind = ents[b.EntityID].Kind
		}
		t.Targets, t.TopPorts = talkerDetail(ip, shapes, bound, ents, est)
		if t.Targets == nil {
			t.Targets = []plugin.TalkerTarget{}
		}
		if t.TopPorts == nil {
			t.TopPorts = []plugin.TalkerPort{}
		}
		out = append(out, t)
	}
	return out, nil
}

// talkerShapes reads the flow shapes (peer pair, protocol, port) that involve
// ips, which are only the few top talkers, so the read stays small however
// many addresses the rollup holds.
func (s *Store) talkerShapes(ctx context.Context, ips []string, res string, from, to int64) (map[flowKey]*flowAcc, error) {
	marks := strings.TrimSuffix(strings.Repeat("?,", len(ips)), ",")
	args := make([]any, 0, 2+2*len(ips))
	args = append(args, from, to)
	for range 2 {
		for _, ip := range ips {
			args = append(args, ip)
		}
	}
	rows, err := s.r.QueryContext(ctx, `SELECT src_ip, dst_ip, dst_port, protocol, SUM(flows), SUM(bytes)
		FROM flows_rollup_`+res+` WHERE bucket >= ? AND bucket < ? AND (src_ip IN (`+marks+`) OR dst_ip IN (`+marks+`))
		GROUP BY src_ip, dst_ip, dst_port, protocol`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	shapes := map[flowKey]*flowAcc{}
	for rows.Next() {
		var k flowKey
		var flows, bytes int64
		if err := rows.Scan(&k.src, &k.dst, &k.port, &k.proto, &flows, &bytes); err != nil {
			return nil, err
		}
		shapes[k] = &flowAcc{bytes: bytes, flows: flows}
	}
	return shapes, rows.Err()
}

// talkerDetail finds the estate addresses ip talked to and the services it
// used. A return leg carries the client's ephemeral port as its destination,
// so the flows between one pair of addresses are grouped and credited to the
// lowest port seen for that pair and protocol, the service side.
func talkerDetail(ip string, shapes map[flowKey]*flowAcc, bound map[string]plugin.AddressBinding, ents map[string]plugin.Entity, est *estate) ([]model.TalkerTarget, []model.TalkerPort) {
	type pairKey struct{ peer, proto string }
	type pairAcc struct {
		minPort int
		bytes   int64
		flows   int64
	}
	pairs := map[pairKey]*pairAcc{}
	peers := map[string]*flowAcc{}
	for k, v := range shapes {
		peer := k.dst
		switch {
		case k.src == ip && k.dst != ip:
		case k.dst == ip && k.src != ip:
			peer = k.src
		default:
			continue
		}
		pk := pairKey{peer, k.proto}
		pa := pairs[pk]
		if pa == nil {
			pa = &pairAcc{minPort: k.port}
			pairs[pk] = pa
		}
		if k.port > 0 && (pa.minPort == 0 || k.port < pa.minPort) {
			pa.minPort = k.port
		}
		pa.bytes += v.bytes
		pa.flows += v.flows
		pe := peers[peer]
		if pe == nil {
			pe = &flowAcc{}
			peers[peer] = pe
		}
		pe.bytes += v.bytes
		pe.flows += v.flows
	}
	var targets []model.TalkerTarget
	for peer, v := range peers {
		if !est.ours(peer) {
			continue
		}
		t := model.TalkerTarget{IP: peer, Bytes: v.bytes, Flows: v.flows}
		if b, ok := bound[peer]; ok {
			t.EntityID = b.EntityID
			t.Name = cmp.Or(ents[b.EntityID].Name, b.Hostname)
			t.Kind = ents[b.EntityID].Kind
		}
		targets = append(targets, t)
	}
	slices.SortFunc(targets, func(a, b model.TalkerTarget) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), strings.Compare(a.IP, b.IP))
	})
	targets = targets[:min(len(targets), 3)]
	ports := map[string]*model.TalkerPort{}
	for pk, pa := range pairs {
		if pa.minPort == 0 {
			continue
		}
		label := pk.proto + "/" + strconv.Itoa(pa.minPort)
		p := ports[label]
		if p == nil {
			p = &model.TalkerPort{Port: label}
			ports[label] = p
		}
		p.Bytes += pa.bytes
		p.Flows += pa.flows
	}
	var tp []model.TalkerPort
	for _, p := range ports {
		tp = append(tp, *p)
	}
	slices.SortFunc(tp, func(a, b model.TalkerPort) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), strings.Compare(a.Port, b.Port))
	})
	return targets, tp[:min(len(tp), 3)]
}
