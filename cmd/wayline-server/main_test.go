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

func TestTokenEnsure(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "wayline.yaml")
	if err := os.WriteFile(cfg, []byte("storage:\n  path: "+filepath.Join(dir, "w.db")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	path := filepath.Join(dir, "sub", "agent.token")
	args := []string{"token", "ensure", "-config", cfg, "-kind", "agent", "-name", "h1", "-out", path}
	runEnsure := func() string {
		t.Helper()
		var out bytes.Buffer
		if err := run(args, &out, log); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "wl_agt_") || strings.Contains(out.String(), "wl_plug_") {
			t.Fatalf("stdout leaks a token: %q", out.String())
		}
		for _, want := range []string{"id: ", "kind: agent", "name: h1", "path: " + path} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("stdout %q lacks %q", out.String(), want)
			}
		}
		return out.String()
	}
	first := runEnsure()
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("token file: %v %v", st, err)
	}
	if d, _ := os.Stat(filepath.Dir(path)); d.Mode().Perm() != 0o700 {
		t.Errorf("parent mode = %v", d.Mode().Perm())
	}
	tok1, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(tok1), "wl_agt_") {
		t.Fatalf("token file content %q", tok1)
	}
	if second := runEnsure(); second != first {
		t.Errorf("second run changed output: %q vs %q", second, first)
	}
	if tok2, _ := os.ReadFile(path); !bytes.Equal(tok1, tok2) {
		t.Error("idempotent run rewrote the token")
	}

	// A garbage token is replaced.
	if err := os.WriteFile(path, []byte("wl_agt_not-a-real-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runEnsure()
	tok3, _ := os.ReadFile(path)
	if bytes.Equal(tok3, tok1) || strings.Contains(string(tok3), "not-a-real") {
		t.Errorf("invalid token not replaced: %q", tok3)
	}

	// A revoked token is replaced too.
	var out bytes.Buffer
	id := strings.TrimSpace(strings.Split(strings.SplitN(first, "\n", 2)[0], ": ")[1])
	if err := run([]string{"token", "revoke", "-config", cfg, "-id", id}, &out, log); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, tok1, 0o600); err != nil { // the original, now revoked
		t.Fatal(err)
	}
	runEnsure()
	if after, _ := os.ReadFile(path); bytes.Equal(after, tok1) {
		t.Error("revoked token not replaced")
	}

	bad := []string{"token", "ensure", "-config", cfg, "-kind", "root", "-name", "x", "-out", path}
	if err := run(bad, &out, log); err == nil {
		t.Error("unknown kind accepted")
	}
	if err := run([]string{"token", "ensure", "-config", cfg, "-kind", "agent", "-name", "x"}, &out, log); err == nil {
		t.Error("missing -out accepted")
	}
}
