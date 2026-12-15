package api

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/internal/model"
	"github.com/TheDancingDeveloper-org/wayline/internal/security"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// maxIngestDecisions bounds one POST /api/v1/ingest/decisions.
const maxIngestDecisions = 1000

// reservedSources are decision sources a plugin may not claim.
var reservedSources = []string{plugin.SourceOperator, plugin.SourceDetector, plugin.SourceConfig}

// routeSecurity registers the Security routes. They are always served: with
// the detector off they simply show what is stored.
func (s *Server) routeSecurity(mux *http.ServeMux, op func(http.Handler) http.Handler) {
	mux.Handle("GET /api/v1/security/overview", op(http.HandlerFunc(s.secOverview)))
	mux.Handle("GET /api/v1/security/incidents", op(http.HandlerFunc(s.secIncidents)))
	mux.Handle("POST /api/v1/security/incidents/{id}/action", op(http.HandlerFunc(s.secIncidentAction)))
	mux.Handle("GET /api/v1/security/decisions", op(http.HandlerFunc(s.secDecisions)))
	mux.Handle("POST /api/v1/security/decisions", op(http.HandlerFunc(s.secBlock)))
	mux.Handle("DELETE /api/v1/security/decisions/{id}", op(http.HandlerFunc(s.secRevoke)))
	mux.Handle("GET /api/v1/security/policy", op(http.HandlerFunc(s.secPolicy)))
	mux.Handle("PATCH /api/v1/security/policy", op(http.HandlerFunc(s.secPatchPolicy)))
	mux.Handle("GET /api/v1/security/rules", op(http.HandlerFunc(s.secRules)))
	mux.Handle("PATCH /api/v1/security/rules/{id}", op(http.HandlerFunc(s.secPatchRule)))
	mux.Handle("GET /api/v1/security/allowlist", op(http.HandlerFunc(s.secAllowlist)))
	mux.Handle("POST /api/v1/security/allowlist", op(http.HandlerFunc(s.secAddAllowlist)))
	mux.Handle("DELETE /api/v1/security/allowlist/{id}", op(http.HandlerFunc(s.secDeleteAllowlist)))
	mux.Handle("GET /api/v1/security/enforcers", op(http.HandlerFunc(s.secEnforcers)))
	mux.Handle("POST /api/v1/plugins/rules", s.requireScoped(plugin.TokenPlugin)(http.HandlerFunc(s.pluginRules)))
	mux.Handle("POST /api/v1/ingest/decisions", s.requireScoped(plugin.TokenPlugin)(http.HandlerFunc(s.ingestDecisions)))
}

// secFail maps a Security error to a status. A safety gate refusal is a 409
// that says why; nothing here echoes a secret.
func (s *Server) secFail(w http.ResponseWriter, r *http.Request, err error) {
	var ref *security.Refusal
	switch {
	case errors.As(err, &ref):
		if ref.Code == security.RefuseInvalid {
			writeError(w, http.StatusBadRequest, ref.Reason)
			return
		}
		writeJSON(w, http.StatusConflict, map[string]any{"error": ref.Reason, "code": ref.Code, "refused": true})
	case errors.Is(err, plugin.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, plugin.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	default:
		s.fail(w, r, err)
	}
}

func (s *Server) secReady(w http.ResponseWriter) bool {
	if s.sec == nil {
		writeError(w, http.StatusServiceUnavailable, "the store does not support security")
		return false
	}
	return true
}

func (s *Server) secOverview(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	o, err := s.sec.Overview(r.Context())
	if err != nil {
		s.secFail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, o)
}

var incidentStatuses = []string{plugin.IncidentOpen, plugin.IncidentApproved, plugin.IncidentEnforced, plugin.IncidentDismissed, plugin.IncidentAllowlisted}

func (s *Server) secIncidents(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	st := r.URL.Query().Get("status")
	if st != "" && !contains(incidentStatuses, st) {
		writeError(w, http.StatusBadRequest, "status must be one of open, approved, enforced, dismissed, allowlisted")
		return
	}
	is, err := s.secStore.ListIncidents(r.Context(), plugin.IncidentQuery{Status: st, Limit: limitParam(r)})
	if err != nil {
		s.secFail(w, r, err)
		return
	}
	s.ptr().incidents(r.Context(), is)
	writeJSON(w, http.StatusOK, map[string]any{"incidents": is})
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Server) secIncidentAction(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	var body struct {
		Action string `json:"action"`
	}
	if !decode(w, r, &body) {
		return
	}
	inc, dec, err := s.sec.IncidentAction(r.Context(), r.PathValue("id"), body.Action)
	if err != nil {
		s.secFail(w, r, err)
		return
	}
	s.audit(r, "incident "+body.Action, inc.ID)
	out := map[string]any{"incident": inc}
	if dec != nil {
		out["decision"] = dec
	}
	writeJSON(w, http.StatusOK, out)
}

var decisionStatuses = []string{plugin.DecisionActive, plugin.DecisionExpired, plugin.DecisionRevoked}

func (s *Server) secDecisions(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	q := plugin.DecisionQuery{Status: r.URL.Query().Get("status"), Limit: limitParam(r)}
	if q.Status != "" && !contains(decisionStatuses, q.Status) {
		writeError(w, http.StatusBadRequest, "status must be one of active, expired, revoked")
		return
	}
	if t := r.URL.Query().Get("target"); t != "" {
		canon, _, err := plugin.ParseTarget(t)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		q.Target = canon
	}
	ds, err := s.secStore.ListDecisions(r.Context(), q)
	if err != nil {
		s.secFail(w, r, err)
		return
	}
	s.ptr().decisions(r.Context(), ds)
	writeJSON(w, http.StatusOK, map[string]any{"decisions": ds})
}

func (s *Server) secBlock(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	var body struct {
		Target   string `json:"target"`
		Action   string `json:"action"`
		TTLSec   int    `json:"ttl_sec"`
		Reason   string `json:"reason"`
		Category string `json:"category"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.TTLSec < 0 || time.Duration(body.TTLSec)*time.Second > plugin.MaxDecisionTTL {
		writeError(w, http.StatusBadRequest, "ttl_sec must be between 0 and 30 days (0 uses the default)")
		return
	}
	if len(body.Reason) > 1024 || len(body.Category) > 128 {
		writeError(w, http.StatusBadRequest, "reason or category too long")
		return
	}
	d, err := s.sec.Block(r.Context(), security.BlockRequest{Target: body.Target, Action: body.Action,
		TTL: time.Duration(body.TTLSec) * time.Second, Reason: body.Reason, Category: body.Category})
	if err != nil {
		s.secFail(w, r, err)
		return
	}
	s.audit(r, "manual "+d.Action, d.Target)
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) secRevoke(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	d, err := s.sec.Revoke(r.Context(), r.PathValue("id"))
	if err != nil {
		s.secFail(w, r, err)
		return
	}
	s.audit(r, "revoke", d.Target)
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) secRules(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	rs, err := s.secStore.ListSecurityRules(r.Context())
	if err != nil {
		s.secFail(w, r, err)
		return
	}
	ext, err := s.secStore.ListExternalRules(r.Context())
	if err != nil {
		s.secFail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rs, "external_rules": ext, "detector_enabled": s.sec.Enabled()})
}

func (s *Server) secPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	writeJSON(w, http.StatusOK, s.sec.Policy(r.Context()))
}

func (s *Server) secPatchPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	var body plugin.SecurityPolicyPatch
	if !decode(w, r, &body) {
		return
	}
	out, err := s.sec.UpdatePolicy(r.Context(), body)
	if err != nil {
		s.secFail(w, r, err)
		return
	}
	s.audit(r, "policy", "security")
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) secPatchRule(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	var body struct {
		Enabled    *bool   `json:"enabled"`
		Mode       *string `json:"mode"`
		WindowSec  *int    `json:"window_sec"`
		Threshold  *int    `json:"threshold"`
		MinDomains *int    `json:"min_domains"`
		Action     *string `json:"action"`
		TTLSec     *int    `json:"ttl_sec"`
	}
	if !decode(w, r, &body) {
		return
	}
	rule, err := s.secStore.GetSecurityRule(r.Context(), r.PathValue("id"))
	if errors.Is(err, plugin.ErrNotFound) {
		if ext, lerr := s.secStore.ListExternalRules(r.Context()); lerr == nil &&
			slices.ContainsFunc(ext, func(e plugin.ExternalSecurityRule) bool { return e.ID == r.PathValue("id") }) {
			writeError(w, http.StatusForbidden, "this rule is managed by an external plugin and is read-only")
			return
		}
	}
	if err != nil {
		s.secFail(w, r, err)
		return
	}
	if body.Enabled != nil {
		rule.Enabled = *body.Enabled
	}
	if body.Mode != nil {
		rule.Mode = *body.Mode
	}
	if body.WindowSec != nil {
		rule.WindowSec = *body.WindowSec
	}
	if body.Threshold != nil {
		rule.Threshold = *body.Threshold
	}
	if body.MinDomains != nil {
		rule.MinDomains = *body.MinDomains
	}
	if body.Action != nil {
		rule.Action = *body.Action
	}
	if body.TTLSec != nil {
		rule.TTLSec = *body.TTLSec
	}
	out, err := s.sec.UpdateRule(r.Context(), rule)
	if err != nil {
		s.secFail(w, r, err)
		return
	}
	s.audit(r, "rule update", out.ID)
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) secAllowlist(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	es, err := s.secStore.ListAllowlist(r.Context())
	if err != nil {
		s.secFail(w, r, err)
		return
	}
	s.ptr().allowlist(r.Context(), es)
	writeJSON(w, http.StatusOK, map[string]any{"allowlist": es})
}

func (s *Server) secAddAllowlist(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	var body struct {
		CIDR    string `json:"cidr"`
		Comment string `json:"comment"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.Comment) > 512 {
		writeError(w, http.StatusBadRequest, "comment too long")
		return
	}
	e, err := s.sec.AddAllowlist(r.Context(), body.CIDR, body.Comment)
	if err != nil {
		s.secFail(w, r, err)
		return
	}
	s.audit(r, "allowlist add", e.CIDR)
	writeJSON(w, http.StatusCreated, e)
}

func (s *Server) secDeleteAllowlist(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	if err := s.sec.DeleteAllowlist(r.Context(), r.PathValue("id")); err != nil {
		s.secFail(w, r, err)
		return
	}
	s.audit(r, "allowlist remove", r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) secEnforcers(w http.ResponseWriter, _ *http.Request) {
	if !s.secReady(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enforcers": s.sec.Enforcers()})
}

// ingestDecisions records decisions a threat-intel plugin pushes. The source
// is the plugin's token identity, never a name a body can pick. Wayline shows
// and correlates these decisions; it does not enforce them.
func (s *Server) ingestDecisions(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	var body struct {
		Decisions []plugin.SecurityDecision `json:"decisions"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.Decisions) > maxIngestDecisions {
		writeError(w, http.StatusRequestEntityTooLarge, "batch too large")
		return
	}
	p, _ := PrincipalFrom(r.Context())
	if slices.ContainsFunc(reservedSources, func(r string) bool { return strings.EqualFold(r, p.Name) }) {
		writeError(w, http.StatusForbidden, "this token's name is reserved")
		return
	}
	for i := range body.Decisions {
		d := &body.Decisions[i]
		if d.Source != "" && !strings.EqualFold(d.Source, p.Name) {
			writeError(w, http.StatusBadRequest, "source must be omitted or match the token's identity")
			return
		}
		d.Source = p.Name
	}
	n, err := s.sec.Ingest(r.Context(), p.Name, body.Decisions)
	if err != nil {
		if errors.Is(err, model.ErrInvalid) {
			// The message names an index and a reason, never a value.
			writeError(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "invalid: "))
			return
		}
		s.secFail(w, r, err)
		return
	}
	s.touch(r)
	accepted(w, n)
}

// audit logs an operator action: who, what and on which target.
func (s *Server) audit(r *http.Request, action, subject string) {
	p, _ := PrincipalFrom(r.Context())
	s.log.Info("security action", "action", action, "subject", subject, "principal", p.Kind, "user", p.Name)
}

// pluginRules atomically replaces the rules a plugin reports. The source is
// the plugin's token identity, never a name a body can pick.
func (s *Server) pluginRules(w http.ResponseWriter, r *http.Request) {
	if !s.secReady(w) {
		return
	}
	var body struct {
		Source string                        `json:"source"`
		Rules  []plugin.ExternalSecurityRule `json:"rules"`
	}
	if !decode(w, r, &body) {
		return
	}
	p, _ := PrincipalFrom(r.Context())
	if slices.ContainsFunc(append([]string{plugin.SourceWayline}, reservedSources...), func(r string) bool { return strings.EqualFold(r, p.Name) }) {
		writeError(w, http.StatusForbidden, "this token's name is reserved")
		return
	}
	if body.Source != "" && !strings.EqualFold(body.Source, p.Name) {
		writeError(w, http.StatusBadRequest, "source must be omitted or match the token's identity")
		return
	}
	if len(body.Rules) > plugin.MaxExternalRules {
		writeError(w, http.StatusRequestEntityTooLarge, "too many rules")
		return
	}
	seen := make(map[string]bool, len(body.Rules))
	for i := range body.Rules {
		e := &body.Rules[i]
		e.Source = p.Name
		e.ReadOnly = true
		e.ID, e.Name = strings.TrimSpace(e.ID), strings.TrimSpace(e.Name)
		if e.Name == "" {
			e.Name = e.ID
		}
		if e.ID == "" || len(e.ID) > 200 || len(e.Name) > 200 || len(e.Collection) > 200 ||
			len(e.Description) > 2000 || len(e.Category) > 100 || len(e.Version) > 100 {
			writeError(w, http.StatusBadRequest, "rule "+strconv.Itoa(i)+" is invalid")
			return
		}
		if seen[e.ID] {
			writeError(w, http.StatusBadRequest, "rule "+strconv.Itoa(i)+" repeats an id")
			return
		}
		seen[e.ID] = true
	}
	if err := s.secStore.ReplaceExternalRules(r.Context(), p.Name, body.Rules); err != nil {
		s.secFail(w, r, err)
		return
	}
	s.audit(r, "plugin rules", p.Name)
	writeJSON(w, http.StatusOK, map[string]any{"accepted": len(body.Rules)})
}
