package sqlite

// Sustained-load benchmarks and a footprint check for the SQLite store.
//
// Run the benchmarks with:
//
//	GOMAXPROCS=2 go test -run '^$' -bench . -benchtime=500ms ./internal/store/sqlite
//
// Each benchmark reports ev/s (events committed per second); the target is a
// sustained 5,000 events/s ingest. TestSustainedBatchFootprint measures bytes
// per event on disk and logs the 7 day raw + 90 day rollup sizing that follows
// from it (run with -v to read it).
//
// Reference results (12th Gen i7-1260P, GOMAXPROCS=2, 500-event batches, WAL,
// synchronous=NORMAL, 3 benchmark runs of 500ms):
//
//	BenchmarkWriteFlowsBatch             ~34,600 ev/s  (flows + 1m/1h rollup upserts)
//	BenchmarkWriteHTTPBatch              ~28,300 ev/s  (http events + 1m/1h rollup upserts)
//	BenchmarkConcurrentIngestAndQuery    ~15,000 ev/s  with 3 readers at ~1,900 queries/s
//
// That is 3x or more headroom over the 5,000 events/s target while queries run.
//
// Disk (synthetic estate of 256 clients, 32 servers, 24 hosts):
//
//	raw flow ~91 B, raw http event ~146 B (table plus indexes)
//	5,000 ev/s (half flows, half http) is ~48 GiB/day raw, so ~335 GiB for 7 days
//	90 days of 1h rollups ~0.4 GiB; 7 days of 1m rollups ~1.7 GiB
//
// Raw retention sets the disk budget. Rollups follow distinct (src, dst, port)
// and host cardinality, not event rate, so 90 days of them stay small. At a
// rate this high, shorten raw retention or sample flows; the figures scale
// linearly with the rate. Nothing here sleeps or depends on wall
// clock time: timestamps are synthetic and the store clock is fixed.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const (
	benchBatch = 500 // events per transaction, matching the agent's push size
	targetRate = 5000
)

// Cardinalities of the synthetic estate. Rollup size scales with these, not
// with the event rate, so they are the knobs to change when sizing a real one.
const (
	nClients  = 256
	nServers  = 32
	nHosts    = 24
	nPaths    = 64
	nObserver = 3
)

var benchBase = time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)

// at spreads event i across the day at rate events/s, so batches land in
// realistic minute and hour buckets.
func at(i int) time.Time {
	return benchBase.Add(time.Duration(i) * time.Second / targetRate)
}

func genFlows(from, n int) []plugin.FlowEvent {
	out := make([]plugin.FlowEvent, n)
	for k := range out {
		i := from + k
		out[k] = plugin.FlowEvent{
			Time:      at(i),
			Observer:  fmt.Sprintf("obs-%d", i%nObserver),
			SrcIP:     fmt.Sprintf("198.51.%d.%d", (i/nClients)%4, i%nClients),
			DstIP:     fmt.Sprintf("192.0.2.%d", 1+i%nServers),
			SrcPort:   30000 + i%20000,
			DstPort:   []int{443, 80, 22, 2049}[i%4],
			Protocol:  "tcp",
			Bytes:     int64(1000 + i%90000),
			Packets:   int64(2 + i%60),
			Direction: []string{"ingress", "egress", "east_west"}[i%3],
		}
	}
	return out
}

func genHTTP(from, n int) []plugin.HttpEvent {
	out := make([]plugin.HttpEvent, n)
	for k := range out {
		i := from + k
		status := 200
		switch {
		case i%97 == 0:
			status = 502
		case i%31 == 0:
			status = 404
		case i%13 == 0:
			status = 304
		}
		out[k] = plugin.HttpEvent{
			Time:       at(i),
			Observer:   "edge-1",
			Side:       "edge",
			Host:       fmt.Sprintf("app%d.example.test", i%nHosts),
			Method:     "GET",
			Path:       fmt.Sprintf("/api/items/%d", i%nPaths),
			Status:     status,
			Bytes:      int64(200 + i%50000),
			DurationMS: int64(1 + i%900),
			ClientIP:   fmt.Sprintf("198.51.%d.%d", (i/nClients)%4, i%nClients),
			UpstreamIP: fmt.Sprintf("192.0.2.%d", 1+i%nServers),
			RequestID:  fmt.Sprintf("req-%d", i),
			CFRay:      fmt.Sprintf("8a%012x-AMS", i),
		}
	}
	return out
}

func benchStore(tb testing.TB) *Store {
	tb.Helper()
	s, err := Open(context.Background(), filepath.Join(tb.TempDir(), "wayline.db"),
		WithClock(func() time.Time { return benchBase }))
	if err != nil {
		tb.Fatalf("open: %v", err)
	}
	tb.Cleanup(func() { _ = s.Close() })
	return s
}

func reportRate(b *testing.B, events int) {
	b.ReportMetric(float64(events)/b.Elapsed().Seconds(), "ev/s")
}

// BenchmarkWriteFlowsBatch measures flow ingest, including the 1m and 1h
// rollup upserts done in the same transaction.
func BenchmarkWriteFlowsBatch(b *testing.B) {
	s, ctx := benchStore(b), context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := s.WriteFlows(ctx, genFlows(i*benchBatch, benchBatch)); err != nil {
			b.Fatal(err)
		}
	}
	reportRate(b, b.N*benchBatch)
}

// BenchmarkWriteHTTPBatch measures HTTP event ingest with rollups.
func BenchmarkWriteHTTPBatch(b *testing.B) {
	s, ctx := benchStore(b), context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := s.WriteHTTP(ctx, genHTTP(i*benchBatch, benchBatch)); err != nil {
			b.Fatal(err)
		}
	}
	reportRate(b, b.N*benchBatch)
}

// BenchmarkConcurrentIngestAndQuery runs one batch writer, as the server has,
// against parallel readers hitting raw queries and rollups. It reports the
// ingest rate achieved while the readers run, and fails if a query errors.
func BenchmarkConcurrentIngestAndQuery(b *testing.B) {
	s, ctx := benchStore(b), context.Background()
	// Seed an hour so queries have something to scan from the first iteration.
	for i := 0; i < 10; i++ {
		if err := s.WriteFlows(ctx, genFlows(i*benchBatch, benchBatch)); err != nil {
			b.Fatal(err)
		}
		if err := s.WriteHTTP(ctx, genHTTP(i*benchBatch, benchBatch)); err != nil {
			b.Fatal(err)
		}
	}
	rng := plugin.TimeRange{From: benchBase, To: benchBase.Add(24 * time.Hour)}

	var (
		stop    atomic.Bool
		queries atomic.Int64
		qerr    atomic.Value
		wg      sync.WaitGroup
	)
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			for !stop.Load() {
				var err error
				switch r {
				case 0:
					_, err = s.QueryFlows(ctx, plugin.FlowQuery{TimeRange: rng, Limit: 200})
				case 1:
					_, err = s.QueryHTTP(ctx, plugin.HTTPQuery{TimeRange: rng, Host: "app3.example.test", Limit: 200})
				default:
					if _, err = s.HTTPRollups(ctx, plugin.Resolution1m, rng); err == nil {
						_, err = s.FlowRollups(ctx, plugin.Resolution1h, rng)
					}
				}
				if err != nil {
					qerr.Store(err)
					return
				}
				queries.Add(1)
			}
		}(r)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		from := (10 + i) * benchBatch
		if err := s.WriteFlows(ctx, genFlows(from, benchBatch)); err != nil {
			b.Fatal(err)
		}
		if err := s.WriteHTTP(ctx, genHTTP(from, benchBatch)); err != nil {
			b.Fatal(err)
		}
	}
	elapsed := b.Elapsed()
	stop.Store(true)
	wg.Wait()
	if err, _ := qerr.Load().(error); err != nil {
		b.Fatalf("concurrent query: %v", err)
	}
	b.ReportMetric(float64(b.N*benchBatch*2)/elapsed.Seconds(), "ev/s")
	b.ReportMetric(float64(queries.Load())/elapsed.Seconds(), "queries/s")
}

// diskBytes is the database plus its WAL and shared-memory files.
func diskBytes(tb testing.TB, path string) int64 {
	tb.Helper()
	var n int64
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if fi, err := os.Stat(path + suffix); err == nil {
			n += fi.Size()
		}
	}
	return n
}

func checkpoint(tb testing.TB, s *Store) {
	tb.Helper()
	if _, err := s.w.ExecContext(context.Background(), "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		tb.Fatalf("checkpoint: %v", err)
	}
}

func tableBytes(tb testing.TB, s *Store, prefix string) (bytes, rows int64) {
	tb.Helper()
	ctx := context.Background()
	names, err := s.r.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name LIKE ?`, prefix+"%")
	if err != nil {
		tb.Fatal(err)
	}
	var tables []string
	for names.Next() {
		var n string
		if err := names.Scan(&n); err != nil {
			tb.Fatal(err)
		}
		tables = append(tables, n)
	}
	_ = names.Close()
	for _, n := range tables {
		var sz, cnt int64
		// dbstat sums pages of the table and its indexes by object name; the
		// table and each index are separate objects, so match both.
		if err := s.r.QueryRowContext(ctx,
			`SELECT COALESCE(SUM(pgsize),0) FROM dbstat WHERE name = ? OR name IN (SELECT name FROM sqlite_master WHERE tbl_name = ? AND type='index')`,
			n, n).Scan(&sz); err != nil {
			tb.Skipf("dbstat unavailable: %v", err)
		}
		if err := s.r.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+n).Scan(&cnt); err != nil {
			tb.Fatal(err)
		}
		bytes += sz
		rows += cnt
	}
	return bytes, rows
}

// TestSustainedBatchFootprint writes a few thousand events in 500-event
// batches and checks that (1) every event is stored and rolled up exactly
// once, (2) disk use per event is small and flat as the file grows, and
// (3) the 7 day raw + 90 day rollup projection at the target rate is logged.
func TestSustainedBatchFootprint(t *testing.T) {
	const batches = 8
	s, ctx := benchStore(t), context.Background()
	path := filepath.Join(filepath.Dir(mustPath(t, s)), "wayline.db")

	var sizes []int64
	for i := 0; i < batches; i++ {
		if err := s.WriteFlows(ctx, genFlows(i*benchBatch, benchBatch)); err != nil {
			t.Fatal(err)
		}
		if err := s.WriteHTTP(ctx, genHTTP(i*benchBatch, benchBatch)); err != nil {
			t.Fatal(err)
		}
		if i == batches/2-1 || i == batches-1 {
			checkpoint(t, s)
			sizes = append(sizes, diskBytes(t, path))
		}
	}
	total := batches * benchBatch

	// Completeness: raw rows, and rollup counts that add back up.
	rng := plugin.TimeRange{From: benchBase, To: benchBase.Add(24 * time.Hour)}
	if _, n := tableBytes(t, s, "flows_raw_"); n != int64(total) {
		t.Fatalf("raw flows = %d; want %d", n, total)
	}
	if _, n := tableBytes(t, s, "http_events_raw_"); n != int64(total) {
		t.Fatalf("raw http = %d; want %d", n, total)
	}
	if got, err := s.QueryFlows(ctx, plugin.FlowQuery{TimeRange: rng, Limit: 50}); err != nil || len(got) != 50 {
		t.Fatalf("query flows = %d, %v", len(got), err)
	}
	for _, res := range []time.Duration{plugin.Resolution1m, plugin.Resolution1h} {
		fr, err := s.FlowRollups(ctx, res, rng)
		if err != nil {
			t.Fatal(err)
		}
		var n int64
		for _, r := range fr {
			n += r.Flows
		}
		if n != int64(total) {
			t.Errorf("flow rollup %s counts %d flows; want %d", res, n, total)
		}
		hr, err := s.HTTPRollups(ctx, res, rng)
		if err != nil {
			t.Fatal(err)
		}
		n = 0
		for _, r := range hr {
			n += r.Requests
		}
		if n != int64(total) {
			t.Errorf("http rollup %s counts %d requests; want %d", res, n, total)
		}
	}

	// Footprint is bounded: a generous per-event ceiling, and the second half
	// of the load costs no more per event than the first (no runaway growth).
	perEvent := float64(sizes[1]) / float64(2*total) // flows + http events
	if perEvent > 1024 {
		t.Errorf("%.0f bytes per event on disk; want <= 1024", perEvent)
	}
	firstHalf, secondHalf := float64(sizes[0]), float64(sizes[1]-sizes[0])
	if secondHalf > 1.5*firstHalf {
		t.Errorf("second half grew %.0f bytes vs %.0f for the first: growth is not linear", secondHalf, firstHalf)
	}

	logSizing(t, s, sizes[1], total)
}

func mustPath(t testing.TB, s *Store) string {
	t.Helper()
	var seq int
	var name, file string
	rows, err := s.r.Query("PRAGMA database_list")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := rows.Scan(&seq, &name, &file); err != nil {
			t.Fatal(err)
		}
		if name == "main" {
			return file
		}
	}
	t.Fatal("no main database")
	return ""
}

// logSizing projects disk use at the target rate. Raw tables grow with the
// event rate; rollups grow with distinct keys per bucket, not with the rate.
func logSizing(t *testing.T, s *Store, diskTotal int64, perKind int) {
	rawFlowB, rawFlowRows := tableBytes(t, s, "flows_raw_")
	rawHTTPB, rawHTTPRows := tableBytes(t, s, "http_events_raw_")
	if rawFlowRows == 0 || rawHTTPRows == 0 {
		t.Fatal("no raw rows to size")
	}
	flowEv := float64(rawFlowB) / float64(rawFlowRows)
	httpEv := float64(rawHTTPB) / float64(rawHTTPRows)

	const day = 86400
	perKindRate := float64(targetRate) / 2 // half the budget each, as generated
	rawDay := perKindRate*day*flowEv + perKindRate*day*httpEv
	raw7 := 7 * rawDay

	r1mB, r1mRows := tableBytes(t, s, "flows_rollup_1m")
	h1mB, h1mRows := tableBytes(t, s, "http_rollup_1m")
	r1hB, r1hRows := tableBytes(t, s, "flows_rollup_1h")
	h1hB, h1hRows := tableBytes(t, s, "http_rollup_1h")
	rowB := func(b, r int64) float64 {
		if r == 0 {
			return 0
		}
		return float64(b) / float64(r)
	}
	// Distinct keys per bucket. The synthetic load fits inside one minute and
	// one hour, so each rollup table's row count is the key cardinality; a
	// busy bucket holds every key, so this is also the steady-state size.
	flowKeys, httpKeys := float64(r1hRows), float64(h1hRows)
	rollup90 := 90 * 24 * (flowKeys*rowB(r1hB, r1hRows) + httpKeys*rowB(h1hB, h1hRows))
	rollup1m7 := 7 * 24 * 60 * (flowKeys*rowB(r1mB, r1mRows) + httpKeys*rowB(h1mB, h1mRows))

	gib := func(b float64) string { return fmt.Sprintf("%.1f GiB", b/(1<<30)) }
	t.Logf("measured: %.0f B/flow, %.0f B/http event (table+indexes); %.0f B/event incl. rollups on disk after %d events",
		flowEv, httpEv, float64(diskTotal)/float64(2*perKind), 2*perKind)
	t.Logf("rollup rows: flows 1m=%d 1h=%d, http 1m=%d 1h=%d; %.0f B/row (flows 1h), %.0f B/row (http 1h)",
		r1mRows, r1hRows, h1mRows, h1hRows, rowB(r1hB, r1hRows), rowB(h1hB, h1hRows))
	t.Logf("sizing at %d events/s (%d flows + %d http): raw %s/day, 7d raw %s", targetRate, targetRate/2, targetRate/2, gib(rawDay), gib(raw7))
	t.Logf("sizing 90d of 1h rollups: %s; 7d of 1m rollups: %s (%.0f flow keys and %.0f hosts per bucket in this synthetic estate)",
		gib(rollup90), gib(rollup1m7), flowKeys, httpKeys)
	t.Logf("note: raw retention dominates: %s for 7d raw vs %s for 90d rollups. Rollup size follows distinct (src,dst,port) and host cardinality, not event rate", gib(raw7), gib(rollup90))
}
