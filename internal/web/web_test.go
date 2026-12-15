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
