package server

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// applyWebuiCacheControl sets the cache policy for one embedded frontend file.
//
// Next writes content-hashed bundles under _next/static, so those can be cached
// forever. Everything else is a document (route HTML, icons): it must
// revalidate on every load, because a deploy replaces the hashed bundles and a
// cached document would then point at chunk names that no longer exist, which
// surfaces as a blank "This page couldn't load" instead of a stale page.
func applyWebuiCacheControl(header http.Header, name string) {
	if strings.HasPrefix(name, "_next/static/") {
		header.Set("Cache-Control", "public, max-age=31536000, immutable")
		return
	}
	header.Set("Cache-Control", "no-cache")
}

// applyWebuiSecurityHeaders sets the security headers served with the
// embedded UI on every response, including the SPA fallback.
func applyWebuiSecurityHeaders(header http.Header) {
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "strict-origin-when-cross-origin")
}

// webuiFileHandler serves the exported frontend tree held by root. It serves
// the exact file, then <p>/index.html, then <p>.html, and finally falls back
// to index.html for client-side routing. The cache policy is computed from
// the file actually served — never from the request path — so a missing
// _next/static asset cannot make the fallback HTML immutable.
func webuiFileHandler(root fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applyWebuiSecurityHeaders(w.Header())
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		for _, cand := range []string{p, p + "/index.html", p + ".html"} {
			if serveFileIfExists(w, r, root, cand) {
				return
			}
		}
		applyWebuiCacheControl(w.Header(), "index.html")
		http.ServeFileFS(w, r, root, "index.html")
	})
}

// serveFileIfExists serves name from fsys when it exists as a regular file,
// applying the cache policy for that served file.
func serveFileIfExists(w http.ResponseWriter, r *http.Request, fsys fs.FS, name string) bool {
	f, err := fsys.Open(name)
	if err != nil {
		return false
	}
	st, statErr := f.Stat()
	_ = f.Close()
	if statErr != nil || st.IsDir() {
		return false
	}
	applyWebuiCacheControl(w.Header(), name)
	http.ServeFileFS(w, r, fsys, name)
	return true
}
