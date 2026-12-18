package server

import (
	"mime"
	"net/http"
	"net/url"
	"strings"
)

// csrfProtect rejects cross-origin cookie-authenticated state changes and
// requires JSON content types on JSON endpoints. It complements cors():
// CORS controls what a browser may read, while this middleware decides
// whether a cookie-bearing mutation is allowed to run at all.
//
// Bearer-authenticated requests are not a browser-CSRF surface (a cross-origin
// page cannot attach Authorization without a permitted preflight) and are left
// to the endpoint's own validation. Requests without the session cookie are
// likewise not this check's concern.
func csrfProtect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !csrfCookieAuth(r) || !csrfUnsafeMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}
		if !csrfOriginAllowed(r) {
			writeErr(w, http.StatusForbidden, "cross-origin cookie request refused")
			return
		}
		if csrfHasBody(r) && !csrfMultipartPath(r.URL.Path) && !csrfJSONContentType(r.Header.Get("Content-Type")) {
			writeErr(w, http.StatusUnsupportedMediaType, "cookie-authenticated state changes require Content-Type: application/json")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func csrfCookieAuth(r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		return false
	}
	c, err := r.Cookie(sessionCookieName)
	return err == nil && c.Value != ""
}

func csrfUnsafeMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// csrfOriginAllowed accepts a request Origin when it is either the console's
// own origin (same Host:Port as the request) or an explicitly trusted CORS
// console origin. A missing Origin is allowed for non-browser clients, but a
// browser-declared cross-site or same-site fetch is refused even without one.
func csrfOriginAllowed(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false
	}
	origin := ""
	if len(origins) == 1 {
		origin = strings.TrimSpace(origins[0])
	}
	if origin == "" {
		switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))) {
		case "cross-site", "same-site":
			return false
		}
		return true
	}
	if strings.Contains(origin, ",") {
		return false
	}
	normalized := normalizeCORSOrigin(origin)
	if normalized == "" {
		return false
	}
	if _, ok := corsOriginAllowed(normalized); ok {
		return true
	}
	u, err := url.Parse(normalized)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	return normalizeCORSOrigin(u.Scheme+"://"+r.Host) == normalized
}

func csrfHasBody(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0
}

func csrfJSONContentType(raw string) bool {
	mt, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return false
	}
	mt = strings.ToLower(mt)
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

// csrfMultipartPath lists the API endpoints that intentionally parse a
// multipart or archive body rather than JSON. They still pass through the
// Origin check above.
func csrfMultipartPath(path string) bool {
	switch path {
	case "/api/workspace/upload",
		"/api/chat/upload",
		"/api/skills/upload",
		"/api/mobile/device/install-apk":
		return true
	}
	return false
}
