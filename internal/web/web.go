// Package web serves the embedded UI. The React build lands in dist/ and is
// never committed; without it a placeholder page is served.
package web

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var embedded embed.FS

const placeholder = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Wayline</title></head>
<body><main><h1>Wayline</h1><p>The UI has not been built into this binary. The API is at <code>/api/v1/</code>.</p></main></body>
</html>
`

// Handler serves fsys with an SPA fallback: unknown paths outside /api/ get
// index.html. A nil fsys means the embedded dist/ directory.
func Handler(fsys fs.FS) http.Handler {
	if fsys == nil {
		sub, err := fs.Sub(embedded, "dist")
		if err != nil {
			panic(err)
		}
		fsys = sub
	}
	index, err := fs.ReadFile(fsys, "index.html")
	if err != nil {
		index = []byte(placeholder)
	}
	files := http.FileServerFS(fsys)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name != "" && name != "index.html" && !strings.HasPrefix(path.Base(name), ".") {
			if st, err := fs.Stat(fsys, name); err == nil && !st.IsDir() {
				// Vite content-hashes everything under assets/, so it never changes.
				if strings.HasPrefix(name, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				files.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(index)
	})
}
