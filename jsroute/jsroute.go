// Package jsroute mines endpoint routes out of JavaScript bundles so the asset graph
// learns surfaces the target's own client code references. A route found in a bundle
// is a lead, not a fact: the planner still has to request it.
package jsroute

import (
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
)

// staticExt lists bundle-referenced asset extensions that are not API/UI routes.
var staticExt = regexp.MustCompile(`(?i)\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|mp4|webm|wasm|pdf|zip|gz)$`)

// dynamicSegments normalizes ids that vary per user/data so routes dedupe.
var (
	segUUID      = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	segHex       = regexp.MustCompile(`(?i)^[0-9a-f]{8,}$`)
	segNum       = regexp.MustCompile(`^\d+$`)
	quoted       = regexp.MustCompile("[\"'`]([^\"'`\\s]{2,300})[\"'`]")
	prefixVerbRE = regexp.MustCompile(`(?i)\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*$`)
	suffixVerbRE = regexp.MustCompile(`(?is)^\s*,\s*\{[^{}]{0,200}?\bmethod\s*:\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']`)
)

// RouteSpec preserves the authority, HTTP verb, normalized path template, and
// query parameter names of a route extracted from a JavaScript bundle.
type RouteSpec struct {
	Host   string           `json:"host"`
	Path   string           `json:"path"`
	Method string           `json:"method"`
	Params []map[string]any `json:"params,omitempty"`
}

// ExtractRouteSpecs extracts routes from a JS bundle while preserving cross-origin
// authorities on absolute URLs, inferring HTTP verbs from call sites (e.g.
// fetch(..., {method:'POST'}) or axios.patch(...)), and recording query parameter names.
func ExtractRouteSpecs(js []byte, defaultHost, bundlePath string) []RouteSpec {
	baseDir := path.Dir(strings.Split(bundlePath, "?")[0])
	defHost := strings.ToLower(strings.TrimSpace(defaultHost))
	byKey := map[string]*RouteSpec{}
	paramSeen := map[string]map[string]bool{}

	for _, idx := range quoted.FindAllSubmatchIndex(js, -1) {
		raw := string(js[idx[2]:idx[3]])
		host, routePath, queryKeys := normalizeRouteWithHostAndQuery(raw, defHost, baseDir)
		if routePath == "" || host == "" {
			continue
		}
		method := inferCallSiteMethod(js, idx[0], idx[1])
		key := method + " " + host + routePath
		spec := byKey[key]
		if spec == nil {
			spec = &RouteSpec{Host: host, Path: routePath, Method: method}
			byKey[key] = spec
			paramSeen[key] = map[string]bool{}
		}
		for _, qk := range queryKeys {
			if !paramSeen[key][qk] {
				paramSeen[key][qk] = true
				spec.Params = append(spec.Params, map[string]any{"name": qk, "location": "query"})
			}
		}
		for _, bk := range inferCallSiteBodyParams(js, idx[1], method) {
			if !paramSeen[key]["json_path|"+bk] {
				paramSeen[key]["json_path|"+bk] = true
				spec.Params = append(spec.Params, map[string]any{"name": bk, "location": "json_path"})
			}
		}
	}

	out := make([]RouteSpec, 0, len(byKey))
	for _, s := range byKey {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}

func inferCallSiteMethod(js []byte, matchStart, matchEnd int) string {
	preStart := matchStart - 40
	if preStart < 0 {
		preStart = 0
	}
	// TR-10: never attribute a verb across a statement boundary. The prefix
	// window starts after the last ';' before the literal, and the suffix
	// window ends at the first ';' after it.
	pre := js[preStart:matchStart]
	if idx := lastIndexByte(pre, ';'); idx >= 0 {
		pre = pre[idx+1:]
	}
	if m := prefixVerbRE.FindSubmatch(pre); len(m) == 2 {
		return strings.ToUpper(string(m[1]))
	}
	sufEnd := matchEnd + 220
	if sufEnd > len(js) {
		sufEnd = len(js)
	}
	suf := js[matchEnd:sufEnd]
	if idx := indexByte(suf, ';'); idx >= 0 {
		suf = suf[:idx]
	}
	if m := suffixVerbRE.FindSubmatch(suf); len(m) == 2 {
		return strings.ToUpper(string(m[1]))
	}
	// TR-10: no evidenced verb -> empty method. Inventing GET promoted
	// every bare route string to a GET endpoint the body never called.
	return ""
}

func lastIndexByte(b []byte, c byte) int {
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] == c {
			return i
		}
	}
	return -1
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

func normalizeRouteWithHostAndQuery(raw, defaultHost, baseDir string) (host, normPath string, queryKeys []string) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\n#${}") {
		return "", "", nil
	}
	host = defaultHost
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" || u.Path == "" {
			return "", "", nil
		}
		host = strings.ToLower(u.Hostname())
		for k := range u.Query() {
			if k = strings.TrimSpace(k); k != "" {
				queryKeys = append(queryKeys, k)
			}
		}
		sort.Strings(queryKeys)
	} else if qIdx := strings.IndexByte(s, '?'); qIdx >= 0 {
		qPart := s[qIdx+1:]
		if fIdx := strings.IndexByte(qPart, '#'); fIdx >= 0 {
			qPart = qPart[:fIdx]
		}
		if vals, err := url.ParseQuery(qPart); err == nil {
			for k := range vals {
				if k = strings.TrimSpace(k); k != "" {
					queryKeys = append(queryKeys, k)
				}
			}
			sort.Strings(queryKeys)
		}
	}
	normPath = normalizeRoute(raw, baseDir)
	return host, normPath, queryKeys
}

// ExtractRoutes returns normalized absolute-path routes referenced by one JS bundle.
// bundlePath is the bundle's request path (e.g. /DCPAdmin/app.js), used to resolve
// dot-relative references.
func ExtractRoutes(js []byte, bundlePath string) []string {
	baseDir := path.Dir(strings.Split(bundlePath, "?")[0])
	seen := map[string]bool{}
	var out []string
	for _, m := range quoted.FindAllSubmatch(js, -1) {
		raw := string(m[1])
		route := normalizeRoute(raw, baseDir)
		if route == "" || seen[route] {
			continue
		}
		seen[route] = true
		out = append(out, route)
	}
	sort.Strings(out)
	return out
}

func normalizeRoute(raw, baseDir string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\n#${}") {
		return ""
	}
	// Absolute URL: keep only the path component (the host is a different surface).
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Path == "" {
			return ""
		}
		s = u.Path
	} else if strings.HasPrefix(s, "//") {
		return ""
	} else if strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || !strings.HasPrefix(s, "/") {
		if !strings.HasPrefix(s, "./") && !strings.HasPrefix(s, "../") {
			// Bare relative references are ambiguous without a document base.
			return ""
		}
		joined := path.Join(baseDir, s)
		if !strings.HasPrefix(joined, "/") {
			joined = "/" + joined
		}
		s = joined
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	// Collapse duplicate slashes and strip a trailing slash except root.
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	if len(s) > 1 {
		s = strings.TrimSuffix(s, "/")
	}
	if s == "/" || staticExt.MatchString(s) || strings.Contains(strings.ToLower(s), "sockjs") {
		return ""
	}
	// Reject expression fragments the minifier leaves quoted (real bundle yielded
	// "/=" and "/>"): a route is a path, not code.
	if strings.ContainsAny(s, "=<>(){}[]\\*") || len(s) < 2 {
		return ""
	}
	parts := strings.Split(s, "/")
	for i, p := range parts {
		switch {
		case segUUID.MatchString(p):
			parts[i] = "{uuid}"
		case segNum.MatchString(p):
			parts[i] = "{id}"
		case segHex.MatchString(p):
			parts[i] = "{hash}"
		}
	}
	return strings.Join(parts, "/")
}

// scriptSrc matches <script src=...> and rel=preload/modulepreload links in HTML.
var (
	scriptSrcBlock = regexp.MustCompile(`(?is)<script[^>]*\ssrc\s*=\s*["']([^"']+)["']`)
	linkHrefBlock  = regexp.MustCompile(`(?is)<link[^>]*\shref\s*=\s*["']([^"']+)["'][^>]*>`)
)

// ExtractScriptURLs returns the JavaScript URLs a page loads, resolved against the
// page URL. This is the fetch step for surface bootstrapping: bundles are fetched and
// mined with ExtractRoutes, including bundles served by a dependency host (CDN/SDK).
func ExtractScriptURLs(html []byte, pageURL string) []string {
	base, err := url.Parse(pageURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "data:") {
			return
		}
		ref, err := url.Parse(raw)
		if err != nil {
			return
		}
		abs := base.ResolveReference(ref)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			return
		}
		u := abs.String()
		if seen[u] {
			return
		}
		seen[u] = true
		out = append(out, u)
	}
	for _, m := range scriptSrcBlock.FindAllSubmatch(html, -1) {
		add(string(m[1]))
	}
	for _, m := range linkHrefBlock.FindAllSubmatch(html, -1) {
		tag := strings.ToLower(string(m[0]))
		if strings.Contains(tag, "modulepreload") || strings.Contains(strings.ToLower(string(m[1])), ".js") {
			add(string(m[1]))
		}
	}
	return out
}
