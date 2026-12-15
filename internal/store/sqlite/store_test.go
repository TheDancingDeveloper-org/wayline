package sqlite

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

var base = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "wayline.db"), WithClock(func() time.Time { return base }))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestMigrationsIdempotent(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "wayline.db")
	for i := 0; i < 2; i++ {
		s, err := Open(ctx, path)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		v, err := s.SchemaVersion(ctx)
		if err != nil || v != len(migrations) {
			t.Fatalf("schema version = %d, %v; want %d", v, err, len(migrations))
		}
		var mode string
		if err := s.r.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
			t.Fatalf("journal_mode = %q, %v", mode, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Open(ctx, ":memory:"); err == nil {
		t.Fatal("expected :memory: to be refused")
	}
}

// T1: temporal lease resolution.
func TestT1TemporalLeaseResolution(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	const ip = "10.0.0.50"
	t1 := base.Add(-48 * time.Hour)
	t2 := base.Add(-1 * time.Hour)
	reassign := base.Add(-24 * time.Hour)

	err := s.UpsertBindings(ctx, []plugin.AddressBinding{
		{EntityID: "laptop-a", IP: ip, Source: "dhcp", Priority: 10, FirstSeen: t1.Add(-time.Hour), LastSeen: t1.Add(time.Hour)},
		// A second sighting that touches the first lease extends it.
		{EntityID: "laptop-a", IP: ip, Source: "dhcp", Priority: 10, FirstSeen: t1.Add(time.Hour), LastSeen: reassign.Add(-time.Minute)},
		{EntityID: "phone-b", IP: ip, Source: "dhcp", Priority: 10, FirstSeen: reassign, LastSeen: base},
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := s.ResolveAddress(ctx, ip, t1)
	if err != nil || got.EntityID != "laptop-a" {
		t.Fatalf("at t1: got %q, %v; want laptop-a", got.EntityID, err)
	}
	if !got.LastSeen.Equal(reassign.Add(-time.Minute)) {
		t.Fatalf("lease not extended: last_seen = %s", got.LastSeen)
	}
	got, err = s.ResolveAddress(ctx, ip, t2)
	if err != nil || got.EntityID != "phone-b" {
		t.Fatalf("at t2: got %q, %v; want phone-b", got.EntityID, err)
	}
	if _, err := s.ResolveAddress(ctx, ip, base.Add(time.Hour)); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("after last lease: err = %v; want ErrNotFound", err)
	}
	if _, err := s.ResolveAddress(ctx, "10.0.0.51", t2); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("unknown ip: err = %v", err)
	}

	// Priority tie-breaking: a higher-priority source wins while both are active.
	if err := s.UpsertBindings(ctx, []plugin.AddressBinding{
		{EntityID: "server-c", IP: ip, Source: "static", Priority: 50, FirstSeen: t2.Add(-time.Minute), LastSeen: t2.Add(time.Minute)},
		{EntityID: "zz-equal", IP: ip, Source: "arp", Priority: 10, FirstSeen: reassign, LastSeen: base},
	}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.ResolveAddress(ctx, ip, t2)
	if got.EntityID != "server-c" {
		t.Fatalf("priority: got %q; want server-c", got.EntityID)
	}
	// Equal priority and first_seen: source name breaks the tie (arp < dhcp).
	got, _ = s.ResolveAddress(ctx, ip, t2.Add(time.Hour/2))
	if got.EntityID != "zz-equal" || got.Source != "arp" {
		t.Fatalf("tie-break: got %q/%q; want zz-equal/arp", got.EntityID, got.Source)
	}
	// IPv4-mapped IPv6 normalizes to the same address.
	got, err = s.ResolveAddress(ctx, "::ffff:10.0.0.50", t1)
	if err != nil || got.EntityID != "laptop-a" {
		t.Fatalf("mapped address: got %q, %v", got.EntityID, err)
	}
}

func flow(at time.Time, src string, bytes, packets int64) plugin.FlowEvent {
	return plugin.FlowEvent{Time: at, Observer: "obs-1", SrcIP: src, DstIP: "192.0.2.10", SrcPort: 40000, DstPort: 443,
		Protocol: "TCP", Bytes: bytes, Packets: packets}
}

func httpEvent(at time.Time, host string, status int, bytes, dur int64) plugin.HttpEvent {
	return plugin.HttpEvent{Time: at, Observer: "edge-1", Side: "edge", Host: host, Method: "GET", Path: "/",
		Status: status, Bytes: bytes, DurationMS: dur}
}

// T2: daily partition creation and drop-based retention pruning.
func TestT2PartitionsAndPruning(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	day := func(n int) time.Time { return time.Date(2026, 3, n, 6, 0, 0, 0, time.UTC) }
	for _, d := range []int{1, 2, 3, 4} {
		if err := s.WriteFlows(ctx, []plugin.FlowEvent{flow(day(d), "198.51.100.1", 100, 1)}); err != nil {
			t.Fatal(err)
		}
		if err := s.WriteHTTP(ctx, []plugin.HttpEvent{httpEvent(day(d), "example.test", 200, 10, 1)}); err != nil {
			t.Fatal(err)
		}
	}
	parts, err := s.Partitions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"flows_raw_20260301", "flows_raw_20260302", "flows_raw_20260303", "flows_raw_20260304",
		"http_events_raw_20260301", "http_events_raw_20260302", "http_events_raw_20260303", "http_events_raw_20260304"}
	if fmt.Sprint(parts) != fmt.Sprint(want) {
		t.Fatalf("partitions = %v", parts)
	}
	all := plugin.TimeRange{From: day(1).Add(-time.Hour), To: day(4).Add(time.Hour)}
	flows, err := s.QueryFlows(ctx, plugin.FlowQuery{TimeRange: all})
	if err != nil || len(flows) != 4 || !flows[0].Time.Equal(day(4)) {
		t.Fatalf("cross-day query: %d flows, %v", len(flows), err)
	}

	// Writes and reads continue while pruning runs.
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := s.WriteFlows(ctx, []plugin.FlowEvent{flow(day(4).Add(time.Duration(i)*time.Second), "198.51.100.2", 1, 1)}); err != nil {
				errs <- err
			}
			if _, err := s.QueryFlows(ctx, plugin.FlowQuery{TimeRange: all}); err != nil {
				errs <- err
			}
		}(i)
	}
	dropped, err := s.PrunePartitions(ctx, time.Date(2026, 3, 3, 0, 0, 0, 0, time.UTC))
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Errorf("concurrent op: %v", e)
	}
	if err != nil {
		t.Fatal(err)
	}
	wantDropped := []string{"flows_raw_20260301", "flows_raw_20260302", "http_events_raw_20260301", "http_events_raw_20260302"}
	if fmt.Sprint(dropped) != fmt.Sprint(wantDropped) {
		t.Fatalf("dropped = %v", dropped)
	}
	parts, _ = s.Partitions(ctx)
	if fmt.Sprint(parts) != fmt.Sprint([]string{"flows_raw_20260303", "flows_raw_20260304", "http_events_raw_20260303", "http_events_raw_20260304"}) {
		t.Fatalf("after prune partitions = %v", parts)
	}
	flows, err = s.QueryFlows(ctx, plugin.FlowQuery{TimeRange: all})
	if err != nil || len(flows) != 2+8 {
		t.Fatalf("after prune: %d flows, %v", len(flows), err)
	}
	// A pruned day can be written again; the partition is recreated.
	if err := s.WriteFlows(ctx, []plugin.FlowEvent{flow(day(1), "198.51.100.3", 1, 1)}); err != nil {
		t.Fatalf("rewrite pruned day: %v", err)
	}
	if again, _ := s.PrunePartitions(ctx, time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)); len(again) != 0 {
		t.Fatalf("pruned too much: %v", again)
	}
}

func TestPartitionNameGuard(t *testing.T) {
	for _, bad := range []string{"flows_raw_2026030", "flows_raw_20260301; DROP TABLE tokens", "tokens", "http_events_raw_2026030a"} {
		if err := checkPartition(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
		if _, err := partitionDDL(bad); err == nil {
			t.Errorf("DDL for %q accepted", bad)
		}
	}
}

// T3: 1m and 1h rollups match the summed raw events exactly.
func TestT3RollupAccuracy(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	h := time.Date(2026, 3, 10, 9, 0, 0, 0, time.UTC)
	var flows []plugin.FlowEvent
	var events []plugin.HttpEvent
	wantMinBytes := map[int64]int64{}
	var totalBytes, totalPackets int64
	statuses := []int{200, 204, 301, 404, 500, 503}
	var wantStatus [4]int64
	var httpBytes, httpDur int64
	for i := 0; i < 180; i++ {
		at := h.Add(time.Duration(i) * 30 * time.Second) // spans 90 minutes: two hours
		b, p := int64(100+i), int64(1+i%7)
		flows = append(flows, flow(at, "198.51.100.1", b, p))
		wantMinBytes[at.Truncate(time.Minute).Unix()] += b
		totalBytes += b
		totalPackets += p
		st := statuses[i%len(statuses)]
		events = append(events, httpEvent(at, "Example.TEST", st, int64(10*i), int64(i)))
		wantStatus[st/100-2]++
		httpBytes += int64(10 * i)
		httpDur += int64(i)
	}
	if err := s.WriteFlows(ctx, flows[:90]); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteFlows(ctx, flows[90:]); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteHTTP(ctx, events); err != nil {
		t.Fatal(err)
	}
	r := plugin.TimeRange{From: h, To: h.Add(3 * time.Hour)}

	m, err := s.FlowRollups(ctx, plugin.Resolution1m, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 90 {
		t.Fatalf("1m flow buckets = %d; want 90", len(m))
	}
	var sumB, sumP, sumF int64
	for _, b := range m {
		if b.Bytes != wantMinBytes[b.Bucket.Unix()] || b.Flows != 2 {
			t.Fatalf("bucket %s: bytes %d flows %d", b.Bucket, b.Bytes, b.Flows)
		}
		sumB, sumP, sumF = sumB+b.Bytes, sumP+b.Packets, sumF+b.Flows
	}
	if sumB != totalBytes || sumP != totalPackets || sumF != 180 {
		t.Fatalf("1m totals %d/%d/%d; want %d/%d/180", sumB, sumP, sumF, totalBytes, totalPackets)
	}
	hr, err := s.FlowRollups(ctx, plugin.Resolution1h, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(hr) != 2 || hr[0].Flows != 120 || hr[1].Flows != 60 || hr[0].Bytes+hr[1].Bytes != totalBytes ||
		hr[0].Packets+hr[1].Packets != totalPackets {
		t.Fatalf("1h flow rollups = %+v", hr)
	}

	for _, res := range []time.Duration{plugin.Resolution1m, plugin.Resolution1h} {
		rs, err := s.HTTPRollups(ctx, res, r)
		if err != nil {
			t.Fatal(err)
		}
		var req, by, du int64
		var st [4]int64
		for _, b := range rs {
			if b.Host != "example.test" {
				t.Fatalf("host not normalized: %q", b.Host)
			}
			req, by, du = req+b.Requests, by+b.Bytes, du+b.DurationMSSum
			st[0], st[1], st[2], st[3] = st[0]+b.Status2xx, st[1]+b.Status3xx, st[2]+b.Status4xx, st[3]+b.Status5xx
		}
		if req != 180 || by != httpBytes || du != httpDur || st != wantStatus {
			t.Fatalf("%s http totals req=%d bytes=%d dur=%d status=%v; want 180/%d/%d/%v", res, req, by, du, st, httpBytes, httpDur, wantStatus)
		}
	}
	if _, err := s.FlowRollups(ctx, time.Second, r); err == nil {
		t.Fatal("unsupported resolution accepted")
	}

	doms, err := s.Domains(ctx, r)
	if err != nil || len(doms) != 1 || doms[0].Requests != 180 || doms[0].Status5xx != wantStatus[3] {
		t.Fatalf("domains = %+v, %v", doms, err)
	}
	o, err := s.Overview(ctx, r)
	if err != nil || o.FlowBytes != totalBytes || o.FlowCount != 180 || o.HTTPRequests != 180 || o.Domains != 1 {
		t.Fatalf("overview = %+v, %v", o, err)
	}

	// Host metrics 1m rollup.
	snaps := []plugin.HostMetricSnapshot{
		{Time: h, Host: "h1", CPUPercent: 10, MemUsedBytes: 100, Load1: 1},
		{Time: h.Add(20 * time.Second), Host: "h1", CPUPercent: 30, MemUsedBytes: 300, Load1: 3},
	}
	if err := s.WriteMetrics(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	mr, err := s.HostMetricRollups(ctx, "h1", r)
	if err != nil || len(mr) != 1 || mr[0].Samples != 2 || mr[0].CPUPercentAvg != 20 || mr[0].MemUsedMax != 300 || mr[0].Load1Avg != 2 {
		t.Fatalf("host rollup = %+v, %v", mr, err)
	}
	hosts, err := s.Hosts(ctx)
	if err != nil || len(hosts) != 1 || hosts[0].Latest.CPUPercent != 30 {
		t.Fatalf("hosts = %+v, %v", hosts, err)
	}
}

func TestConcurrentIngest(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	const workers, batches, per = 8, 10, 25
	var wg sync.WaitGroup
	errs := make(chan error, workers*batches)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for b := 0; b < batches; b++ {
				batch := make([]plugin.FlowEvent, per)
				for i := range batch {
					batch[i] = flow(base.Add(time.Duration(w*1000+b*per+i)*time.Millisecond), "198.51.100.9", 1, 1)
				}
				if err := s.WriteFlows(ctx, batch); err != nil {
					errs <- err
				}
				if err := s.WriteHTTP(ctx, []plugin.HttpEvent{httpEvent(base, "c.test", 200, 1, 1)}); err != nil {
					errs <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("ingest: %v", e)
	}
	r := plugin.TimeRange{From: base.Add(-time.Hour), To: base.Add(time.Hour)}
	o, err := s.Overview(ctx, r)
	if err != nil || o.FlowCount != workers*batches*per || o.FlowBytes != workers*batches*per || o.HTTPRequests != workers*batches {
		t.Fatalf("overview after concurrent ingest = %+v, %v", o, err)
	}
	raw, err := s.QueryFlows(ctx, plugin.FlowQuery{TimeRange: r, Limit: 10000})
	if err != nil || len(raw) != workers*batches*per {
		t.Fatalf("raw flows = %d, %v", len(raw), err)
	}
}

func TestBatchIsAtomic(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	bad := flow(base, "not-an-ip", 1, 1)
	if err := s.WriteFlows(ctx, []plugin.FlowEvent{flow(base, "198.51.100.1", 1, 1), bad}); err == nil {
		t.Fatal("invalid batch accepted")
	}
	o, _ := s.Overview(ctx, plugin.TimeRange{From: base.Add(-time.Hour), To: base.Add(time.Hour)})
	if o.FlowCount != 0 {
		t.Fatalf("partial batch written: %d", o.FlowCount)
	}
}

func TestTokens(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	agt, info, err := s.CreateToken(ctx, plugin.TokenAgent, "host-1")
	if err != nil {
		t.Fatal(err)
	}
	if KindOfToken(agt) != plugin.TokenAgent {
		t.Fatalf("prefix: %q", agt[:8])
	}
	var stored int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM tokens WHERE hash = ? OR name = ? AND hash = ?`, agt, "host-1", agt).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("plaintext stored: %d %v", stored, err)
	}
	got, err := s.VerifyToken(ctx, agt)
	if err != nil || got != info {
		t.Fatalf("verify = %+v, %v", got, err)
	}
	// A token whose prefix lies about its kind is refused.
	if _, err := s.VerifyToken(ctx, plugin.PluginTokenPrefix+agt[len(plugin.AgentTokenPrefix):]); !errors.Is(err, plugin.ErrUnauthorized) {
		t.Fatalf("relabelled token: %v", err)
	}
	if err := s.RevokeToken(ctx, info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyToken(ctx, agt); !errors.Is(err, plugin.ErrUnauthorized) {
		t.Fatalf("revoked token: %v", err)
	}
}

func TestEnsureToken(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	const tok = plugin.PluginTokenPrefix + "bootstrap-secret-0123456789"
	info, err := s.EnsureToken(ctx, plugin.TokenPlugin, "gitops", tok)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.EnsureToken(ctx, plugin.TokenPlugin, "gitops", tok)
	if err != nil || again != info {
		t.Fatalf("second ensure = %+v, %v; want %+v", again, err, info)
	}
	if got, err := s.VerifyToken(ctx, tok); err != nil || got != info {
		t.Fatalf("verify = %+v, %v", got, err)
	}
	var n int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM tokens`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("rows = %d, %v", n, err)
	}
	for name, c := range map[string]struct {
		kind plugin.TokenKind
		name string
		tok  string
	}{
		"bad kind":     {"root", "x", tok},
		"empty name":   {plugin.TokenPlugin, "", tok},
		"wrong prefix": {plugin.TokenAgent, "x", tok},
		"too short":    {plugin.TokenAgent, "x", plugin.AgentTokenPrefix + "abc"},
	} {
		if _, err := s.EnsureToken(ctx, c.kind, c.name, c.tok); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if err := s.RevokeToken(ctx, info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureToken(ctx, plugin.TokenPlugin, "gitops", tok); err == nil {
		t.Error("revoked token must not be re-ensured")
	}
	// A hash stored under another kind is refused.
	const odd = plugin.AgentTokenPrefix + "kind-mismatch-0123456789"
	if _, err := s.EnsureToken(ctx, plugin.TokenAgent, "a", odd); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ExecContext(ctx, `UPDATE tokens SET kind = 'plugin' WHERE hash = ?`, hashToken(odd)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureToken(ctx, plugin.TokenAgent, "a", odd); err == nil {
		t.Error("different stored kind must be refused")
	}
}

// Views over windows that do not start on an hour must include the event:
// with 1h buckets and an untruncated start, both came back empty.
func TestViewsNonHourAlignedWindow(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	at := time.Date(2026, 3, 10, 12, 30, 15, 0, time.UTC)
	if err := s.WriteFlows(ctx, []plugin.FlowEvent{flow(at, "198.51.100.1", 700, 7)}); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteHTTP(ctx, []plugin.HttpEvent{httpEvent(at, "example.test", 502, 40, 3)}); err != nil {
		t.Fatal(err)
	}
	for _, r := range []plugin.TimeRange{
		{From: time.Date(2026, 3, 10, 12, 22, 0, 0, time.UTC), To: time.Date(2026, 3, 10, 12, 37, 0, 0, time.UTC)},
		// Starts inside the event's minute.
		{From: time.Date(2026, 3, 10, 12, 30, 10, 0, time.UTC), To: time.Date(2026, 3, 10, 12, 31, 0, 0, time.UTC)},
		// Longer than a day: 1h buckets, start truncated to the hour.
		{From: time.Date(2026, 3, 9, 12, 22, 0, 0, time.UTC), To: time.Date(2026, 3, 10, 12, 37, 0, 0, time.UTC)},
		{From: time.Date(2026, 3, 8, 12, 50, 0, 0, time.UTC), To: time.Date(2026, 3, 10, 12, 31, 0, 0, time.UTC)},
	} {
		o, err := s.Overview(ctx, r)
		if err != nil || o.FlowCount != 1 || o.FlowBytes != 700 || o.HTTPRequests != 1 || o.HTTPErrors != 1 || o.Domains != 1 {
			t.Fatalf("overview %s..%s = %+v, %v", r.From, r.To, o, err)
		}
		d, err := s.Domains(ctx, r)
		if err != nil || len(d) != 1 || d[0].Requests != 1 || d[0].Status5xx != 1 || !d[0].LastSeen.Equal(at) {
			t.Fatalf("domains %s..%s = %+v, %v", r.From, r.To, d, err)
		}
	}
	// A window that ends before the event's minute still excludes it.
	o, _ := s.Overview(ctx, plugin.TimeRange{From: at.Add(-10 * time.Minute), To: at.Truncate(time.Minute)})
	if o.FlowCount != 0 || o.HTTPRequests != 0 {
		t.Fatalf("window before event counted it: %+v", o)
	}
}

func TestContractFieldsRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	f := flow(base, "198.51.100.1", 1, 1)
	f.Direction, f.ConnCount = "egress", 12
	if err := s.WriteFlows(ctx, []plugin.FlowEvent{f}); err != nil {
		t.Fatal(err)
	}
	got, err := s.QueryFlows(ctx, plugin.FlowQuery{TimeRange: plugin.TimeRange{From: base.Add(-time.Minute), To: base.Add(time.Minute)}})
	if err != nil || len(got) != 1 || got[0].Direction != "egress" || got[0].ConnCount != 12 {
		t.Fatalf("flows = %+v, %v", got, err)
	}
	bad := f
	bad.Direction = "sideways"
	if err := s.WriteFlows(ctx, []plugin.FlowEvent{bad}); err == nil {
		t.Fatal("bad direction accepted")
	}
	snap := plugin.HostMetricSnapshot{Time: base, Host: "h1", ConntrackActive: 5, TCPEstablished: 3,
		NetdataDetected: true, NetdataURL: "http://127.0.0.1:19999", Extra: map[string]float64{"x": 1.5}}
	if err := s.WriteMetrics(ctx, []plugin.HostMetricSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	hs, err := s.Hosts(ctx)
	if err != nil || len(hs) != 1 || hs[0].Latest.ConntrackActive != 5 || hs[0].Latest.TCPEstablished != 3 ||
		!hs[0].Latest.NetdataDetected || hs[0].Latest.Extra["x"] != 1.5 {
		t.Fatalf("hosts = %+v, %v", hs, err)
	}
	if err := s.RecordAgentHeartbeat(ctx, plugin.AgentRecord{ID: "a1", NetdataDetected: true, NetdataURL: "http://127.0.0.1:19999"}); err != nil {
		t.Fatal(err)
	}
	as, err := s.ListAgents(ctx)
	if err != nil || len(as) != 1 || !as[0].NetdataDetected || as[0].NetdataURL != "http://127.0.0.1:19999" {
		t.Fatalf("agents = %+v, %v", as, err)
	}
}
