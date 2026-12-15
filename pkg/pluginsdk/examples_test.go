package pluginsdk_test

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestPythonPushExample runs examples/plugins/python-push against a real
// server and checks what it stored.
func TestPythonPushExample(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	e := newEnv(t)
	cmd := exec.Command(py, "-I", "../../examples/plugins/python-push/plugin.py")
	cmd.Env = append(os.Environ(), "WAYLINE_URL="+e.srv.URL, "WAYLINE_PLUGIN_TOKEN="+e.pluginToken, "PYTHONDONTWRITEBYTECODE=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("plugin.py: %v: %s", err, out)
	}
	if strings.Contains(string(out), e.pluginToken) || !strings.Contains(string(out), "accepted 1") {
		t.Fatalf("output = %s", out)
	}
	es, err := e.store.ListEntities(context.Background())
	if err != nil || len(es) != 1 || es[0].Labels["annotation.owner"] != "storage-team" || es[0].Labels["link.dashboard"] == "" {
		t.Fatalf("entities = %+v, %v", es, err)
	}
	ps, err := e.store.ListPlugins(context.Background())
	if err != nil || len(ps) != 1 {
		t.Fatalf("plugins = %+v, %v", ps, err)
	}

	// A wrong-scope token is refused before anything is sent.
	cmd = exec.Command(py, "-I", "../../examples/plugins/python-push/plugin.py")
	cmd.Env = append(os.Environ(), "WAYLINE_URL="+e.srv.URL, "WAYLINE_PLUGIN_TOKEN="+e.agentToken)
	if out, err := cmd.CombinedOutput(); err == nil || strings.Contains(string(out), e.agentToken) {
		t.Fatalf("agent token accepted or printed: %s", out)
	}
}
