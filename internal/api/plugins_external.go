package api

import (
	"net/http"
	"regexp"
	"slices"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// pluginCapabilities are the capabilities a plugin manifest may declare.
var pluginCapabilities = []string{"entities", "routes", "flows", "http", "metrics", "topology", "enrich"}

var manifestField = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type pluginManifest struct {
	Name         string   `json:"name"`
	Kind         string   `json:"kind,omitempty"`
	Version      string   `json:"version,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

func (m pluginManifest) validate() string {
	if !manifestField.MatchString(m.Name) {
		return "name must be 1-64 characters of letters, digits, '.', '_' or '-'"
	}
	if m.Kind != "" && !manifestField.MatchString(m.Kind) {
		return "kind must be 1-64 characters of letters, digits, '.', '_' or '-'"
	}
	if m.Version != "" && !manifestField.MatchString(m.Version) {
		return "version must be 1-64 characters of letters, digits, '.', '_' or '-'"
	}
	if len(m.Capabilities) > len(pluginCapabilities) {
		return "too many capabilities"
	}
	for _, c := range m.Capabilities {
		if !slices.Contains(pluginCapabilities, c) {
			return "unknown capability; allowed: entities, routes, flows, http, metrics, topology, enrich"
		}
	}
	return ""
}

// registerPlugin records an external plugin's manifest. The plugin's
// identity is its token's name, never a name from the body.
func (s *Server) registerPlugin(w http.ResponseWriter, r *http.Request) {
	var m pluginManifest
	if !decode(w, r, &m) {
		return
	}
	if msg := m.validate(); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	p, _ := PrincipalFrom(r.Context())
	rec := plugin.PluginRecord{ID: p.Name, Kind: "external", Name: p.Name, LastSeen: s.now()}
	if err := s.store.TouchPlugin(r.Context(), rec); err != nil {
		s.fail(w, r, err)
		return
	}
	s.log.Info("plugin registered", "plugin", p.Name, "manifest_name", m.Name, "kind", m.Kind, "version", m.Version)
	writeJSON(w, http.StatusOK, map[string]any{"plugin": rec, "manifest": m})
}
