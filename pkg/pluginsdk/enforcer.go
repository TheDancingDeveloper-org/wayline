package pluginsdk

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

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
