//go:build embedui

package server

import (
	"embed"
	"io/fs"
	"log/slog"
	"net/http"
)

// webuiDist holds the statically-exported frontend (built with
// `cd web && npm run build:static`, then copied into server/webui/dist). Compiled
// into the binary only when building with `-tags embedui`. The `all:` prefix is
// required so Next's `_next/` asset dir (leading underscore) is included.
//
//go:embed all:webui/dist
var webuiDist embed.FS

// webuiHandler serves the embedded SPA. Public (no JWT) — auth is enforced
// client-side and on /api. Serves the exported per-route index.html files and
// falls back to index.html so client-side routing still resolves unknown paths.
func (s *Server) webuiHandler() http.Handler {
	root, err := fs.Sub(webuiDist, "webui/dist")
	if err != nil {
		// A failed Sub means the embedded tree is unusable; serve a plain 500
		// instead of panicking at startup so the API stays up and the error is
		// visible in the process log.
		slog.Error("webui: fs.Sub failed, serving fallback error handler", "error", err)
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			applyWebuiSecurityHeaders(w.Header())
			http.Error(w, "web UI unavailable", http.StatusInternalServerError)
		})
	}
	return webuiFileHandler(root)
}
