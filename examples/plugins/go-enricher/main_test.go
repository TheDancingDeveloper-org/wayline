package main

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/TheDancingDeveloper-org/wayline/internal/config"
	"github.com/TheDancingDeveloper-org/wayline/internal/plugins/external"
	"github.com/TheDancingDeveloper-org/wayline/internal/store/sqlite"
	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

// The example served through the SDK handler, driven by Wayline's runner.
func TestExampleEnricherWithRunner(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(&pluginsdk.EnricherHandler{Token: pluginsdk.NewToken("t"), Syncer: pluginsdk.SyncFunc(sync), Enricher: pluginsdk.EnrichFunc(enrich)})
	defer srv.Close()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.UpsertEntities(ctx, []plugin.Entity{{ID: "domain:a.example.test", Kind: "domain", Name: "a.example.test"}}); err != nil {
		t.Fatal(err)
	}
	r, err := external.New("example", config.Connector{Enabled: true,
		Settings: map[string]string{"url": srv.URL},
		Secrets:  map[string]config.Secret{"bearer_token": config.NewSecret("t")}},
		external.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Tick(ctx, st); err != nil {
		t.Fatal(err)
	}
	es, err := st.ListEntities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]plugin.Entity{}
	for _, e := range es {
		got[e.ID] = e
	}
	box := got["host:example-build-box"]
	if box.Labels["annotation.owner"] != "platform-team" || box.Labels["link.runbook"] != "https://wiki.example.test/hosts/example-build-box" {
		t.Fatalf("host not enriched: %+v", box)
	}
	if len(got["domain:a.example.test"].Labels) != 0 {
		t.Fatalf("domain should not be enriched: %+v", got["domain:a.example.test"])
	}
}
