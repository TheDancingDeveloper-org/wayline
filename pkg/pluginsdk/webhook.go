package pluginsdk

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Link is an external deep link shown as a badge on an entity.
type Link struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// Enrichment is what an enricher adds to one entity: key/value annotations
// and external links. Wayline stores them as annotation.<key> and
// link.<label> entity labels and never lets them overwrite core fields.
type Enrichment struct {
	EntityID    string            `json:"entity_id"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Links       []Link            `json:"links,omitempty"`
}

// EnrichRequest is the body of POST /enrich.
type EnrichRequest struct {
	Entities []plugin.Entity `json:"entities"`
}

// EnrichResponse is the answer to POST /enrich.
type EnrichResponse struct {
	Enrichments []Enrichment `json:"enrichments"`
}

// Syncer answers GET /sync with topology.
type Syncer interface {
	Sync(ctx context.Context) (plugin.Topology, error)
}

// Enricher answers POST /enrich.
type Enricher interface {
	Enrich(ctx context.Context, entities []plugin.Entity) ([]Enrichment, error)
}

// SyncFunc adapts a function to Syncer.
type SyncFunc func(ctx context.Context) (plugin.Topology, error)

// Sync calls f.
func (f SyncFunc) Sync(ctx context.Context) (plugin.Topology, error) { return f(ctx) }

// EnrichFunc adapts a function to Enricher.
type EnrichFunc func(ctx context.Context, entities []plugin.Entity) ([]Enrichment, error)

// Enrich calls f.
func (f EnrichFunc) Enrich(ctx context.Context, es []plugin.Entity) ([]Enrichment, error) {
	return f(ctx, es)
}

// MaxEnrichBatch is the most entities Wayline sends in one POST /enrich.
const MaxEnrichBatch = 500

const maxRequest = 8 << 20

// EnricherHandler serves the pull-webhook protocol: GET /sync when Syncer is
// set and POST /enrich when Enricher is set. When Token is set, every request
// must carry it as a bearer token.
type EnricherHandler struct {
	Syncer   Syncer
	Enricher Enricher
	Token    Token
	Logger   *slog.Logger // nil uses slog.Default
}

func (h *EnricherHandler) log() *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	return slog.Default()
}

// ServeHTTP implements http.Handler.
func (h *EnricherHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.Token.IsSet() && !h.Token.MatchesRequest(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="wayline-plugin"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	switch r.URL.Path {
	case "/sync":
		if h.Syncer == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "sync not supported"})
			return
		}
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "use GET"})
			return
		}
		t, err := h.Syncer.Sync(r.Context())
		if err != nil {
			h.log().Error("sync failed", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "sync failed"})
			return
		}
		writeJSON(w, http.StatusOK, t)
	case "/enrich":
		if h.Enricher == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "enrich not supported"})
			return
		}
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "use POST"})
			return
		}
		var req EnrichRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest)).Decode(&req); err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "body too large"})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if len(req.Entities) > MaxEnrichBatch {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "batch too large"})
			return
		}
		out, err := h.Enricher.Enrich(r.Context(), req.Entities)
		if err != nil {
			h.log().Error("enrich failed", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "enrich failed"})
			return
		}
		if out == nil {
			out = []Enrichment{}
		}
		writeJSON(w, http.StatusOK, EnrichResponse{Enrichments: out})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
