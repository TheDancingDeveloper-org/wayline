package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func get(h http.Handler, p string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
	return rec
}

func TestSPAFallback(t *testing.T) {
	h := Handler(fstest.MapFS{
		"index.html":    {Data: []byte("<html>app</html>")},
		"assets/app.js": {Data: []byte("console.log(1)")},
	})
	if r := get(h, "/assets/app.js"); r.Code != 200 || !strings.Contains(r.Body.String(), "console.log") {
		t.Fatalf("asset: %d %q", r.Code, r.Body.String())
	}
	for _, p := range []string{"/", "/domains/example.test", "/flows?x=1"} {
		if r := get(h, p); r.Code != 200 || r.Body.String() != "<html>app</html>" {
			t.Fatalf("%s: %d %q", p, r.Code, r.Body.String())
		}
	}
	if r := get(h, "/api/v1/nope"); r.Code != 404 {
		t.Fatalf("api path: %d", r.Code)
	}
}

func TestPlaceholderWithoutBuild(t *testing.T) {
	r := get(Handler(fstest.MapFS{}), "/")
	if r.Code != 200 || !strings.Contains(r.Body.String(), "Wayline") {
		t.Fatalf("placeholder: %d", r.Code)
	}
	if r := get(Handler(nil), "/anything"); r.Code != 200 {
		t.Fatalf("embedded: %d", r.Code)
	}
}

// spa is a fixture shaped like a Vite build of the UI, including the
// .gitkeep placeholder that is committed in dist/.
func spa() http.Handler {
	return Handler(fstest.MapFS{
		"index.html":          {Data: []byte(`<!doctype html><div id="root"></div><script type="module" src="/assets/app.js"></script>`)},
		"assets/app.js":       {Data: []byte("export const x = 1;")},
		"assets/app.css":      {Data: []byte("body{margin:0}")},
		".gitkeep":            {Data: []byte{}},
		"assets/.hidden":      {Data: []byte("secret")},
		"favicon.svg":         {Data: []byte("<svg/>")},
		"nested/dir/file.txt": {Data: []byte("nested")},
	})
}

func TestEmbeddedAssetServing(t *testing.T) {
	h := spa()
	cases := []struct {
		path, ctype, body string
	}{
		{"/assets/app.js", "javascript", "export const x"},
		{"/assets/app.css", "text/css", "body{margin:0}"},
		{"/favicon.svg", "image/svg+xml", "<svg/>"},
		{"/nested/dir/file.txt", "text/plain", "nested"},
	}
	for _, c := range cases {
		r := get(h, c.path)
		if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), c.body) {
			t.Errorf("%s: %d %q", c.path, r.Code, r.Body.String())
		}
		if ct := r.Header().Get("Content-Type"); !strings.Contains(ct, c.ctype) {
			t.Errorf("%s: content-type %q, want %q", c.path, ct, c.ctype)
		}
	}
	if cc := get(h, "/assets/app.js").Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Errorf("hashed asset cache-control %q", cc)
	}
	if cc := get(h, "/favicon.svg").Header().Get("Cache-Control"); strings.Contains(cc, "immutable") {
		t.Errorf("unhashed file must not be immutable: %q", cc)
	}
}

func TestSPARoutesServeIndexUncached(t *testing.T) {
	h := spa()
	for _, p := range []string{"/", "/index.html", "/domains", "/flows", "/hosts", "/plugins", "/domains/app.example.test", "/assets/missing.js", "/nested/dir"} {
		r := get(h, p)
		if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `id="root"`) {
			t.Errorf("%s: %d %q", p, r.Code, r.Body.String())
		}
		if ct := r.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("%s: content-type %q", p, ct)
		}
		if cc := r.Header().Get("Cache-Control"); cc != "no-cache" {
			t.Errorf("%s: cache-control %q, want no-cache", p, cc)
		}
	}
}

func TestAPIPathsAreNeverSPA(t *testing.T) {
	h := spa()
	for _, p := range []string{"/api", "/api/", "/api/v1/x", "/api/v1/overview", "/api/anything/else"} {
		r := get(h, p)
		if r.Code != http.StatusNotFound || strings.Contains(r.Body.String(), `id="root"`) {
			t.Errorf("%s: %d %q", p, r.Code, r.Body.String())
		}
	}
	// A look-alike prefix is an ordinary SPA route, not the API.
	if r := get(h, "/apiary"); r.Code != http.StatusOK {
		t.Errorf("/apiary: %d", r.Code)
	}
}

func TestDotfilesAndDirsAreNotLeaked(t *testing.T) {
	h := spa()
	for _, p := range []string{"/.gitkeep", "/assets/.hidden", "/assets/../.gitkeep", "/%2egitkeep"} {
		r := get(h, p)
		if strings.Contains(r.Body.String(), "secret") {
			t.Errorf("%s leaked a dotfile: %q", p, r.Body.String())
		}
		if r.Code == http.StatusOK && !strings.Contains(r.Body.String(), `id="root"`) {
			t.Errorf("%s: %d %q (expected the SPA index or an error)", p, r.Code, r.Body.String())
		}
	}
}

func TestMethods(t *testing.T) {
	h := spa()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/domains", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("HEAD: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/domains", nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("POST: %d allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
}
