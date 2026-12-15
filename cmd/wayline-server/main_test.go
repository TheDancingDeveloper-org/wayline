package main

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTokenCreateAndRevoke(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "wayline.yaml")
	if err := os.WriteFile(cfg, []byte("storage:\n  path: "+filepath.Join(dir, "w.db")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var out bytes.Buffer
	if err := run([]string{"token", "create", "-config", cfg, "-kind", "agent", "-name", "h1"}, &out, log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "token: wl_agt_") {
		t.Fatalf("output %q", out.String())
	}
	var id string
	for _, line := range strings.Split(out.String(), "\n") {
		if v, ok := strings.CutPrefix(line, "id: "); ok {
			id = v
		}
	}
	if err := run([]string{"token", "revoke", "-config", cfg, "-id", id}, &out, log); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"token", "create", "-config", cfg, "-kind", "root", "-name", "x"}, &out, log); err == nil {
		t.Fatal("unknown kind accepted")
	}
}
