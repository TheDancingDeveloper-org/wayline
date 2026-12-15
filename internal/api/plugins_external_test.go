package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestRegisterPlugin(t *testing.T) {
	f := newFixture(t, "")
	body := `{"name":"cmdb","kind":"enricher","version":"0.1.0","capabilities":["entities","enrich"]}`

	rec := f.do("POST", "/api/v1/plugins/register", f.plugin, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("register = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Plugin struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		} `json:"plugin"`
		Manifest pluginManifest `json:"manifest"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Plugin.ID != "cf-sync" || out.Plugin.Kind != "external" || out.Manifest.Version != "0.1.0" {
		t.Fatalf("response = %+v", out)
	}
	ps, err := f.store.ListPlugins(context.Background())
	if err != nil || len(ps) != 1 || ps[0].ID != "cf-sync" {
		t.Fatalf("plugins = %+v %v", ps, err)
	}

	for name, c := range map[string]struct {
		token, body string
		want        int
	}{
		"agent token":    {f.agent, body, http.StatusForbidden},
		"operator token": {operatorToken, body, http.StatusForbidden},
		"no token":       {"", body, http.StatusUnauthorized},
		"bad name":       {f.plugin, `{"name":"../x"}`, http.StatusBadRequest},
		"bad capability": {f.plugin, `{"name":"x","capabilities":["nftables"]}`, http.StatusBadRequest},
		"unknown field":  {f.plugin, `{"name":"x","token":"y"}`, http.StatusBadRequest},
	} {
		if rec := f.do("POST", "/api/v1/plugins/register", c.token, c.body); rec.Code != c.want {
			t.Errorf("%s = %d, want %d", name, rec.Code, c.want)
		}
	}
	if strings.Contains(f.logs.String(), f.plugin) {
		t.Fatal("plugin token logged")
	}
}
