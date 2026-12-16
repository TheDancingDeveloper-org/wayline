// Package api is Wayline's HTTP API.
package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/correlator"
	"github.com/TheDancingDeveloper-org/wayline/internal/enrich"
	"github.com/TheDancingDeveloper-org/wayline/internal/logbuf"
	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/internal/security"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

const (
	maxBody  = 8 << 20
	maxBatch = 10000
)

// Options configures a Server.
type Options struct {
	Config *config.Config
	Store  plugin.Store
	Logger *slog.Logger
	UI     http.Handler     // optional; serves everything outside /api/
	Now    func() time.Time // optional clock
	// Security serves /api/v1/security/*. Nil builds a read-mostly service
	// (no enforcers, detector off) when the store supports security.
	Security *security.Service
	// PTR resolves reverse-DNS names for addresses in responses. Nil serves
	// no PTR names.
	PTR *enrich.PTR
	// Logs backs /api/v1/logs and /api/v1/logs/stream. Nil serves no entries.
	Logs *logbuf.Buffer
}

// Server serves the API.
type Server struct {
	cfg            *config.Config
	store          plugin.Store
	log            *slog.Logger
	ui             http.Handler
	now            func() time.Time
	operatorDigest []byte
	sec            *security.Service
	secStore       plugin.SecurityStore
	ptrCache       *enrich.PTR
	logs           *logbuf.Buffer
	logKeepalive   time.Duration // SSE keepalive interval; zero means 15s
}

// New builds a Server.
func New(o Options) *Server {
	s := &Server{cfg: o.Config, store: o.Store, log: o.Logger, ui: o.UI, now: o.Now, ptrCache: o.PTR, logs: o.Logs}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.sec = o.Security
	if ss, ok := o.Store.(security.Store); ok {
		s.secStore = ss
		if s.sec == nil {
			sec, err := security.New(security.Options{Store: ss, Config: o.Config.Security, Logger: s.log, Now: s.now})
			if err != nil {
				s.log.Error("security unavailable", "err", err)
			} else {
				s.sec = sec
			}
		}
	}
	if s.sec != nil && s.secStore == nil {
		s.sec = nil
	}
	if tok := s.cfg.Auth.OperatorToken; tok.IsSet() {
		sum := sha256.Sum256([]byte(tok.Reveal()))
		s.operatorDigest = sum[:]
	}
	return s
}

// Handler returns the routed handler with request logging.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", s.readyz)

	op := s.requireOperator
	mux.Handle("GET /api/v1/overview", op(http.HandlerFunc(s.overview)))
	opOrPlugin := s.requireOperatorOrPlugin
	mux.Handle("GET /api/v1/entities", opOrPlugin(http.HandlerFunc(s.entities)))
	mux.Handle("GET /api/v1/domains", op(http.HandlerFunc(s.domains)))
	mux.Handle("GET /api/v1/flows", opOrPlugin(http.HandlerFunc(s.flows)))
	mux.Handle("GET /api/v1/http", opOrPlugin(http.HandlerFunc(s.httpEvents)))
	mux.Handle("GET /api/v1/traces", op(http.HandlerFunc(s.traces)))
	mux.Handle("GET /api/v1/map", op(http.HandlerFunc(s.trafficMap)))
	mux.Handle("GET /api/v1/hosts", op(http.HandlerFunc(s.hosts)))
	mux.Handle("GET /api/v1/plugins", op(http.HandlerFunc(s.plugins)))
	mux.Handle("GET /api/v1/anomalies", op(http.HandlerFunc(s.anomalies)))
	mux.Handle("GET /api/v1/config", op(http.HandlerFunc(s.config)))

	ingest := s.requireScoped(plugin.TokenAgent, plugin.TokenPlugin)
	mux.Handle("POST /api/v1/ingest/entities", ingest(http.HandlerFunc(s.ingestEntities)))
	mux.Handle("POST /api/v1/ingest/routes", ingest(http.HandlerFunc(s.ingestRoutes)))
	mux.Handle("POST /api/v1/ingest/flows", ingest(http.HandlerFunc(s.ingestFlows)))
	mux.Handle("POST /api/v1/ingest/http", ingest(http.HandlerFunc(s.ingestHTTP)))
	mux.Handle("POST /api/v1/ingest/metrics", ingest(http.HandlerFunc(s.ingestMetrics)))
	mux.Handle("POST /api/v1/plugins/register", s.requireScoped(plugin.TokenPlugin)(http.HandlerFunc(s.registerPlugin)))
	mux.Handle("POST /api/v1/agents/heartbeat", s.requireScoped(plugin.TokenAgent)(http.HandlerFunc(s.heartbeat)))

	mux.Handle("GET /api/v1/logs", op(http.HandlerFunc(s.logsList)))
	mux.Handle("GET /api/v1/logs/stream", op(http.HandlerFunc(s.logsStream)))

	s.routeSecurity(mux, op)

	// Every other /api/ path is a JSON 404 that still demands auth first,
	// so probing does not reveal which routes exist.
	mux.Handle("/api/", op(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})))
	if s.ui != nil {
		mux.Handle("/", s.ui)
	}
	return s.logRequests(mux)
}

type logInfoKey struct{}

type logInfo struct{ principal string }

type statusRecorder struct {
	http.ResponseWriter
	status int
}

// Unwrap lets http.NewResponseController reach the underlying writer's
// Flush and SetWriteDeadline through the request-logging middleware.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// logRequests logs method, path, status and principal kind. It never logs
// headers or query strings, which may carry credentials.
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.now()
		info := &logInfo{}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), logInfoKey{}, info)))
		s.log.Info("request", "method", r.Method, "path", r.URL.Path, "status", rec.status,
			"principal", info.principal, "duration_ms", s.now().Sub(start).Milliseconds())
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// fail logs err server-side and returns a generic message to the client.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, model.ErrInvalid) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.log.Error("request failed", "path", r.URL.Path, "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		s.log.Warn("readiness check failed", "err", err)
		writeError(w, http.StatusServiceUnavailable, "store unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

// timeRange reads from/to (RFC 3339) or since (a duration); the default is
// the last 24 hours.
func (s *Server) timeRange(r *http.Request) (plugin.TimeRange, error) {
	q := r.URL.Query()
	to := s.now().UTC()
	if v := q.Get("to"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return plugin.TimeRange{}, errors.New("to must be RFC 3339")
		}
		to = t
	}
	from := to.Add(-24 * time.Hour)
	if v := q.Get("since"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return plugin.TimeRange{}, errors.New("since must be a positive duration")
		}
		from = to.Add(-d)
	}
	if v := q.Get("from"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return plugin.TimeRange{}, errors.New("from must be RFC 3339")
		}
		from = t
	}
	if !to.After(from) {
		return plugin.TimeRange{}, errors.New("from must be before to")
	}
	return plugin.TimeRange{From: from, To: to}, nil
}

func limitParam(r *http.Request) int {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	return n
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	tr, err := s.timeRange(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	o, err := s.store.Overview(r.Context(), tr)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.ptr().overview(r.Context(), &o)
	writeJSON(w, http.StatusOK, o)
}

func (s *Server) entities(w http.ResponseWriter, r *http.Request) {
	es, err := s.store.ListEntities(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	edges, err := s.store.ListRouteEdges(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	bindings, err := s.store.ListCurrentBindings(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entities": es, "edges": edges, "bindings": bindings})
}

func (s *Server) domains(w http.ResponseWriter, r *http.Request) {
	tr, err := s.timeRange(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ds, err := s.store.Domains(r.Context(), tr)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": ds})
}

func (s *Server) flows(w http.ResponseWriter, r *http.Request) {
	tr, err := s.timeRange(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	dedup := false
	if v := r.URL.Query().Get("dedup"); v != "" {
		if dedup, err = strconv.ParseBool(v); err != nil {
			writeError(w, http.StatusBadRequest, "dedup must be a boolean")
			return
		}
	}
	dir := r.URL.Query().Get("direction")
	switch dir {
	case "", model.DirectionIngress, model.DirectionEgress, model.DirectionEastWest:
	default:
		writeError(w, http.StatusBadRequest, "direction must be ingress, egress or east_west")
		return
	}
	fs, err := s.store.QueryFlows(r.Context(), plugin.FlowQuery{TimeRange: tr, IP: r.URL.Query().Get("ip"),
		Direction: dir, Observer: r.URL.Query().Get("observer"), Limit: limitParam(r)})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ptr := s.ptr()
	if !dedup {
		ptr.flows(r.Context(), fs)
		writeJSON(w, http.StatusOK, map[string]any{"flows": fs})
		return
	}
	// The estate view merges flows seen by several observers; the
	// per-observer views stay in each flow and in the totals.
	ds := correlator.DeduplicateFlows(fs, correlator.DefaultDedupBucket)
	ptr.dedup(r.Context(), ds)
	writeJSON(w, http.StatusOK, map[string]any{"flows": ds, "observer_totals": correlator.ObserverTotals(ds)})
}

func (s *Server) httpEvents(w http.ResponseWriter, r *http.Request) {
	tr, err := s.timeRange(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	es, err := s.store.QueryHTTP(r.Context(), plugin.HTTPQuery{TimeRange: tr, Host: r.URL.Query().Get("host"), Limit: limitParam(r)})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": es})
}

// traces stitches HTTP events in the time range into end-to-end request
// traces. Filters: host, since/from/to, limit (on traces returned).
func (s *Server) traces(w http.ResponseWriter, r *http.Request) {
	tr, err := s.timeRange(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Read events without a host filter: an internal hop may log a
	// different Host than the public name. Filter whole traces after.
	es, err := s.store.QueryHTTP(r.Context(), plugin.HTTPQuery{TimeRange: tr, Limit: maxBatch})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	topo, err := correlator.LoadTopology(r.Context(), s.store)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ts, err := correlator.StitchTraces(r.Context(), s.store, topo, es, correlator.StitchOptions{})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	host := strings.ToLower(r.URL.Query().Get("host"))
	limit := limitParam(r)
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	out := make([]plugin.RequestTrace, 0, min(len(ts), limit))
	// Newest first.
	for i := len(ts) - 1; i >= 0 && len(out) < limit; i-- {
		if host == "" || strings.EqualFold(ts[i].Host, host) {
			out = append(out, ts[i])
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"traces": out})
}

// trafficMap returns the estate graph for the time range: tiered nodes,
// declared and observed edges, and per-node telemetry.
func (s *Server) trafficMap(w http.ResponseWriter, r *http.Request) {
	tr, err := s.timeRange(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	m, err := correlator.BuildMap(r.Context(), s.store, tr)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.ptr().mapNodes(r.Context(), &m)
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) hosts(w http.ResponseWriter, r *http.Request) {
	hs, err := s.store.Hosts(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": hs})
}

type connectorView struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

func (s *Server) plugins(w http.ResponseWriter, r *http.Request) {
	ps, err := s.store.ListPlugins(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	as, err := s.store.ListAgents(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	conns := []connectorView{}
	for name, c := range s.cfg.Connectors {
		conns = append(conns, connectorView{Name: name, Enabled: c.Enabled})
	}
	slices.SortFunc(conns, func(a, b connectorView) int { return strings.Compare(a.Name, b.Name) })
	writeJSON(w, http.StatusOK, map[string]any{"plugins": ps, "agents": as, "connectors": conns})
}

func (s *Server) anomalies(w http.ResponseWriter, r *http.Request) {
	as, err := s.store.ListAnomalies(r.Context(), limitParam(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"anomalies": as})
}

func (s *Server) config(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.cfg.Redacted())
}

// decode reads a size-limited JSON body, refusing unknown fields.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "body too large")
		} else {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
		}
		return false
	}
	return true
}

func batchOK(w http.ResponseWriter, n int) bool {
	if n > maxBatch {
		writeError(w, http.StatusRequestEntityTooLarge, "batch too large")
		return false
	}
	return true
}

// touch records which plugin delivered data. Agents report by heartbeat.
func (s *Server) touch(r *http.Request) {
	p, ok := PrincipalFrom(r.Context())
	if !ok || p.Kind != string(plugin.TokenPlugin) {
		return
	}
	if err := s.store.TouchPlugin(r.Context(), plugin.PluginRecord{ID: p.Name, Kind: "external", Name: p.Name, LastSeen: s.now()}); err != nil {
		s.log.Warn("record plugin activity failed", "err", err)
	}
}

func accepted(w http.ResponseWriter, n int) {
	writeJSON(w, http.StatusAccepted, map[string]int{"accepted": n})
}

func (s *Server) ingestEntities(w http.ResponseWriter, r *http.Request) {
	var t plugin.Topology
	if !decode(w, r, &t) || !batchOK(w, len(t.Zones)+len(t.Entities)+len(t.Bindings)+len(t.Edges)) {
		return
	}
	ctx := r.Context()
	for _, step := range []func() error{
		func() error { return s.store.UpsertZones(ctx, t.Zones) },
		func() error { return s.store.UpsertEntities(ctx, t.Entities) },
		func() error { return s.store.UpsertBindings(ctx, t.Bindings) },
		func() error { return s.store.UpsertRouteEdges(ctx, t.Edges) },
	} {
		if err := step(); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	s.touch(r)
	accepted(w, len(t.Zones)+len(t.Entities)+len(t.Bindings)+len(t.Edges))
}

func (s *Server) ingestRoutes(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Edges []plugin.RouteEdge `json:"edges"`
	}
	if !decode(w, r, &body) || !batchOK(w, len(body.Edges)) {
		return
	}
	if err := s.store.UpsertRouteEdges(r.Context(), body.Edges); err != nil {
		s.fail(w, r, err)
		return
	}
	s.touch(r)
	accepted(w, len(body.Edges))
}

func (s *Server) ingestFlows(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Flows []plugin.FlowEvent `json:"flows"`
	}
	if !decode(w, r, &body) || !batchOK(w, len(body.Flows)) {
		return
	}
	if err := s.store.WriteFlows(r.Context(), body.Flows); err != nil {
		s.fail(w, r, err)
		return
	}
	s.touch(r)
	accepted(w, len(body.Flows))
}

func (s *Server) ingestHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Events []plugin.HttpEvent `json:"events"`
	}
	if !decode(w, r, &body) || !batchOK(w, len(body.Events)) {
		return
	}
	if err := s.store.WriteHTTP(r.Context(), body.Events); err != nil {
		s.fail(w, r, err)
		return
	}
	s.touch(r)
	accepted(w, len(body.Events))
}

func (s *Server) ingestMetrics(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Snapshots []plugin.HostMetricSnapshot `json:"snapshots"`
	}
	if !decode(w, r, &body) || !batchOK(w, len(body.Snapshots)) {
		return
	}
	if err := s.store.WriteMetrics(r.Context(), body.Snapshots); err != nil {
		s.fail(w, r, err)
		return
	}
	s.touch(r)
	accepted(w, len(body.Snapshots))
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Hostname        string `json:"hostname"`
		Version         string `json:"version"`
		NetdataDetected bool   `json:"netdata_detected"`
		NetdataURL      string `json:"netdata_url"`
	}
	if !decode(w, r, &body) {
		return
	}
	p, _ := PrincipalFrom(r.Context())
	// The agent's identity comes from its token, not from the body.
	rec := plugin.AgentRecord{ID: p.Name, Name: p.Name, Hostname: body.Hostname, Version: body.Version,
		NetdataDetected: body.NetdataDetected, NetdataURL: body.NetdataURL, LastSeen: s.now()}
	if err := s.store.RecordAgentHeartbeat(r.Context(), rec); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent": rec})
}
