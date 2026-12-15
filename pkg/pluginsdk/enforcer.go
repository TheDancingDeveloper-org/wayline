package pluginsdk

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Enforcer is what an enforcer plugin implements. Wayline calls it to apply
// and lift block or challenge decisions on a system it does not control
// itself (a firewall, a CDN, an IP-ban daemon). Wayline core never names any
// such system: an enforcer is just a service behind a URL.
type Enforcer interface {
	// Status reports health and what the enforcer supports.
	Status(ctx context.Context) (plugin.EnforcerStatusResponse, error)
	// Enforce applies a decision. With req.DryRun set it must change nothing
	// and report what it would have done.
	Enforce(ctx context.Context, req plugin.EnforceRequest) (plugin.EnforceResponse, error)
	// Revoke lifts a decision. Revoking an unknown decision is not an error.
	Revoke(ctx context.Context, req plugin.RevokeRequest) (plugin.RevokeResponse, error)
}

// maxEnforcerBody bounds one enforce or revoke request.
const maxEnforcerBody = 64 << 10

// EnforcerHandler serves the enforcer protocol: GET /status, POST /enforce
// and POST /revoke. Every request must carry Token as a bearer token. An
// unset Token refuses every request, so an enforcer is never open by
// accident.
type EnforcerHandler struct {
	Enforcer Enforcer
	Token    Token
	Logger   *slog.Logger // nil uses slog.Default
}

func (h *EnforcerHandler) log() *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	return slog.Default()
}

// ServeHTTP implements http.Handler.
func (h *EnforcerHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.Enforcer == nil || !h.Token.IsSet() || !h.Token.MatchesRequest(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="wayline-enforcer"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	switch r.URL.Path {
	case "/status":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		st, err := h.Enforcer.Status(r.Context())
		if err != nil {
			h.log().Error("enforcer status failed", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "status failed"})
			return
		}
		writeJSON(w, http.StatusOK, st)
	case "/enforce":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		var req plugin.EnforceRequest
		if !decodeStrict(w, r, &req) {
			return
		}
		if err := req.Validate(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		resp, err := h.Enforcer.Enforce(r.Context(), req)
		if err != nil {
			h.log().Error("enforce failed", "decision", req.DecisionID, "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "enforce failed"})
			return
		}
		writeJSON(w, http.StatusOK, resp)
	case "/revoke":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		var req plugin.RevokeRequest
		if !decodeStrict(w, r, &req) {
			return
		}
		if err := req.Validate(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		resp, err := h.Enforcer.Revoke(r.Context(), req)
		if err != nil {
			h.log().Error("revoke failed", "decision", req.DecisionID, "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "revoke failed"})
			return
		}
		writeJSON(w, http.StatusOK, resp)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "use " + allow})
}

// decodeStrict reads one size-limited JSON object, refusing unknown fields
// and trailing data.
func decodeStrict(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxEnforcerBody))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		if _, more := dec.Token(); !errors.Is(more, io.EOF) {
			err = errors.New("trailing data")
		}
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "body too large"})
		} else {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		}
		return false
	}
	return true
}

// PushDecisions sends decisions to the server (POST /api/v1/ingest/decisions)
// and returns how many it accepted. The server stamps the plugin's identity
// as the source of any decision that carries none. It records the decisions
// for display and correlation; it does not enforce them.
func (c *Client) PushDecisions(ctx context.Context, decisions []plugin.SecurityDecision) (int, error) {
	return c.ingest(ctx, "decisions", map[string]any{"decisions": decisions})
}

// PushRules replaces the rules this plugin reports on the server
// (POST /api/v1/plugins/rules). The server takes the source from the token;
// a rule left out of rules disappears. It returns how many were accepted.
func (c *Client) PushRules(ctx context.Context, rules []plugin.ExternalSecurityRule) (int, error) {
	var out struct {
		Accepted int `json:"accepted"`
	}
	if rules == nil {
		rules = []plugin.ExternalSecurityRule{}
	}
	err := c.post(ctx, "/api/"+APIVersion+"/plugins/rules", map[string]any{"rules": rules}, http.StatusOK, &out)
	return out.Accepted, err
}

// PushIncidents sends detection incidents (POST /api/v1/ingest/incidents) and
// returns how many the server accepted. The server stamps the plugin's
// identity as the source and merges repeats of one rule and target, so a
// plugin may report the same finding on every poll. Incidents are observed
// only; Wayline never blocks on one by itself. Batches over 500 are split.
func (c *Client) PushIncidents(ctx context.Context, incidents []plugin.SecurityIncident) (int, error) {
	const batch = 500
	total := 0
	for len(incidents) > 0 {
		n := min(batch, len(incidents))
		got, err := c.ingest(ctx, "incidents", map[string]any{"incidents": incidents[:n]})
		total += got
		if err != nil {
			return total, err
		}
		incidents = incidents[n:]
	}
	return total, nil
}

// ListFlows reads flow events (GET /api/v1/flows). since is a Go duration
// such as "5m" (empty keeps the server default) and limit caps the rows
// (0 keeps the server default). The plugin token needs read access, which
// every plugin token has for flows and entities.
func (c *Client) ListFlows(ctx context.Context, since string, limit int) ([]plugin.FlowEvent, error) {
	q := url.Values{}
	if since != "" {
		q.Set("since", since)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	path := "/api/" + APIVersion + "/flows"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var out struct {
		Flows []plugin.FlowEvent `json:"flows"`
	}
	if err := c.get(ctx, path, &out); err != nil {
		return nil, err
	}
	return out.Flows, nil
}

// ListEntities reads the topology (GET /api/v1/entities): entities and the
// current address bindings that map flow addresses to them.
func (c *Client) ListEntities(ctx context.Context) ([]plugin.Entity, []plugin.AddressBinding, error) {
	var out struct {
		Entities []plugin.Entity         `json:"entities"`
		Bindings []plugin.AddressBinding `json:"bindings"`
	}
	if err := c.get(ctx, "/api/"+APIVersion+"/entities", &out); err != nil {
		return nil, nil, err
	}
	return out.Entities, out.Bindings, nil
}

// ListHTTPEvents reads HTTP events (GET /api/v1/http). since is a Go duration
// such as "5m" (empty keeps the server default) and limit caps the rows
// (0 keeps the server default). A plugin token may read HTTP events.
func (c *Client) ListHTTPEvents(ctx context.Context, since string, limit int) ([]plugin.HttpEvent, error) {
	q := url.Values{}
	if since != "" {
		q.Set("since", since)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	path := "/api/" + APIVersion + "/http"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var out struct {
		Events []plugin.HttpEvent `json:"events"`
	}
	if err := c.get(ctx, path, &out); err != nil {
		return nil, err
	}
	return out.Events, nil
}
