// Command go-enricher is a minimal Wayline pull-webhook plugin. Wayline calls
// GET /sync for extra topology and POST /enrich with batches of entities;
// this example tags every host with an owner and a runbook link.
//
// Configure it in Wayline as:
//
//	connectors:
//	  example-enricher:
//	    enabled: true
//	    type: webhook
//	    url: http://127.0.0.1:9100
//	    capabilities: topology,enrich
//	    bearer_token_env: EXAMPLE_ENRICHER_TOKEN
//
// and run it with the same token in EXAMPLE_ENRICHER_TOKEN.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

func main() {
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = "127.0.0.1:9100"
	}
	h := &pluginsdk.EnricherHandler{
		Token:    pluginsdk.NewToken(os.Getenv("EXAMPLE_ENRICHER_TOKEN")),
		Syncer:   pluginsdk.SyncFunc(sync),
		Enricher: pluginsdk.EnrichFunc(enrich),
	}
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second}
	slog.Info("example enricher listening", "addr", addr)
	if err := srv.ListenAndServe(); err != nil {
		slog.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

// sync returns topology Wayline cannot discover itself.
func sync(context.Context) (plugin.Topology, error) {
	return plugin.Topology{Entities: []plugin.Entity{
		{ID: "host:example-build-box", Kind: "host", Name: "example-build-box"},
	}}, nil
}

// enrich adds an owner annotation and a runbook link to every host.
func enrich(_ context.Context, es []plugin.Entity) ([]pluginsdk.Enrichment, error) {
	out := make([]pluginsdk.Enrichment, 0, len(es))
	for _, e := range es {
		if e.Kind != "host" {
			continue
		}
		out = append(out, pluginsdk.Enrichment{
			EntityID:    e.ID,
			Annotations: map[string]string{"owner": "platform-team"},
			Links:       []pluginsdk.Link{{Label: "runbook", URL: "https://wiki.example.test/hosts/" + url.PathEscape(e.Name)}},
		})
	}
	return out, nil
}
