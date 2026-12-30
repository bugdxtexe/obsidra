package server

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/runctx"
)

const cacheProbeToolName = "cache_probe"

const cacheProbeDescription = "Bounded web-cache deception probe over the task-scoped HTTP workbench. For each static-looking variant of the URL " +
	"(<path>/x.css, /x.js, /x.png, /x.woff2 — or caller suffixes) it sends an authenticated request (session=...) and an anonymous one, then classifies: " +
	"cached_leak (authenticated request got dynamic HTML/JSON for the static-looking URL AND the anonymous request got the same body hash — a shared cache " +
	"served the authenticated page), deception_candidate (dynamic content served for a static-looking URL), no_deception. Cache response headers " +
	"(Age, X-Cache, CF-Cache-Status, Cache-Control, Via...) are reported. Read-only GETs; leads, not findings — confirm with a real cache and bound traffic."

type cacheProbeArgs struct {
	URL      string   `json:"url"`
	Session  string   `json:"session"`
	Suffixes []string `json:"suffixes"`
}

var defaultCacheDeceptionSuffixes = []string{".css", ".js", ".png", ".woff2"}

// cacheDeceptionURLs derives static-looking variants of a page URL:
// <path>/x.css, <path>/x.js ... (path suffix, query dropped). Bounded to 6.
func cacheDeceptionURLs(rawURL string, suffixes []string) []string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return nil
	}
	if len(suffixes) == 0 {
		suffixes = defaultCacheDeceptionSuffixes
	}
	if len(suffixes) > 6 {
		suffixes = suffixes[:6]
	}
	base := strings.TrimRight(u.Path, "/")
	out := make([]string, 0, len(suffixes))
	for _, s := range suffixes {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.HasPrefix(s, ".") {
			s = "." + s
		}
		u2 := *u
		u2.Path = base + "/x" + s
		u2.RawQuery = ""
		out = append(out, u2.String())
	}
	return out
}

// cacheSignalHeaders returns cache-related response headers (lowercased names).
func cacheSignalHeaders(headers map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range headers {
		switch strings.ToLower(k) {
		case "age", "x-cache", "x-cache-hits", "cf-cache-status", "cache-control", "via", "cdn-cache", "x-proxy-cache", "x-served-by":
			out[strings.ToLower(k)] = v
		}
	}
	return out
}

type cacheDeceptionProbe struct {
	URL             string            `json:"url"`
	AuthStatus      int               `json:"auth_status"`
	AuthContentType string            `json:"auth_content_type,omitempty"`
	AuthSHA         string            `json:"auth_sha,omitempty"`
	AnonStatus      int               `json:"anon_status,omitempty"`
	AnonSHA         string            `json:"anon_sha,omitempty"`
	CacheHeaders    map[string]string `json:"cache_headers,omitempty"`
	Verdict         string            `json:"verdict"`
}

// classifyCacheDeception decides one static-looking variant:
//   - cached_leak: authenticated request got dynamic content (HTML/JSON) for the
//     static-looking URL AND the anonymous request got the same body hash
//     (a shared cache served the authenticated page to anon)
//   - deception_candidate: dynamic content served for the static-looking URL
//   - spa_fallback: the same dynamic body is what the server returns for a
//     random unknown static path too (SPA catch-all routing, not deception)
//   - no_deception: static content, error, redirect, or a different anon body
//
// controlSHA is the body hash of an anonymous GET to a guaranteed-nonexistent
// static path on the same host ("" when that control could not be fetched).
func classifyCacheDeception(authStatus int, authCT, authSHA string, anonStatus int, anonSHA string, sessionUsed bool, controlSHA string) string {
	ct := strings.ToLower(authCT)
	dynamic := strings.Contains(ct, "html") || strings.Contains(ct, "json")
	if authStatus != 200 || !dynamic {
		return "no_deception"
	}
	if controlSHA != "" && authSHA != "" && controlSHA == authSHA {
		return "spa_fallback"
	}
	if sessionUsed && anonStatus == 200 && authSHA != "" && authSHA == anonSHA {
		return "cached_leak"
	}
	return "deception_candidate"
}

// cacheProbeControlURL returns a static-looking URL that should not exist on the
// host (an SPA catch-all answers it with the same shell as any unknown path).
func cacheProbeControlURL(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return ""
	}
	u2 := *u
	u2.Path = strings.TrimRight(u.Path, "/") + "/__obsidra_cache_probe_nonexistent__.css"
	u2.RawQuery = ""
	return u2.String()
}

func cacheProbeVerdict(results []cacheDeceptionProbe) string {
	leak, cand := false, false
	for _, r := range results {
		if r.Verdict == "cached_leak" {
			leak = true
		}
		if r.Verdict == "deception_candidate" {
			cand = true
		}
	}
	switch {
	case leak:
		return "cache_deception_leak"
	case cand:
		return "cache_deception_candidate"
	default:
		return "not_detected"
	}
}

func (s *Server) toolCacheProbe() actool.CoreTool {
	return wrTool(cacheProbeToolName, cacheProbeDescription,
		objSchema(map[string]any{
			"url":      strParam("http(s) page URL to probe (usually an authenticated account page)"),
			"session":  strParam("optional named http_session role jar (e.g. account_a) for the authenticated leg"),
			"suffixes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional static suffix list (default .css .js .png .woff2; max 6)"},
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a cacheProbeArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("cache_probe: invalid input"), nil
			}
			taskID := runctx.From(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("cache_probe: requires a task context"), nil
			}
			rawURL := strings.TrimSpace(a.URL)
			u, err := url.Parse(rawURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return actool.Errorf("cache_probe: url must be a valid http(s) URL"), nil
			}
			if s == nil || s.m == nil {
				return actool.Errorf("cache_probe: task storage is unavailable"), nil
			}
			variants := cacheDeceptionURLs(rawURL, a.Suffixes)
			if len(variants) == 0 {
				return actool.Errorf("cache_probe: no static-looking variants could be derived from the URL"), nil
			}
			session := strings.TrimSpace(a.Session)
			type probeReq struct {
				Method          string            `json:"method"`
				URL             string            `json:"url"`
				Headers         map[string]string `json:"headers"`
				Body            string            `json:"body"`
				JSONBody        json.RawMessage   `json:"json_body"`
				Session         string            `json:"session"`
				FollowRedirects bool              `json:"follow_redirects"`
				TimeoutSec      int               `json:"timeout_sec"`
				MaxBodyBytes    int               `json:"max_body_bytes"`
			}
			get := func(target, sess string) (map[string]any, error) {
				return s.executeWorkbenchHTTP(ctx, taskID, probeReq{Method: "GET", URL: target, Session: sess, FollowRedirects: false, TimeoutSec: 20, MaxBodyBytes: 128 << 10})
			}
			// SPA catch-all control: an anonymous GET to a random nonexistent static
			// path. If it returns the same body as a variant, that body is the public
			// shell, not cache deception.
			controlSHA := ""
			if cu := cacheProbeControlURL(rawURL); cu != "" {
				if resp, cerr := get(cu, ""); cerr == nil {
					if st, _ := resp["status"].(int); st == 200 {
						controlSHA, _ = resp["sha256"].(string)
					}
				}
			}
			results := make([]cacheDeceptionProbe, 0, len(variants))
			for _, v := range variants {
				r := cacheDeceptionProbe{URL: v}
				authResp, aerr := get(v, session)
				if aerr != nil {
					r.Verdict = "no_deception"
					results = append(results, r)
					continue
				}
				if st, ok := authResp["status"].(int); ok {
					r.AuthStatus = st
				}
				r.AuthContentType, _ = authResp["content_type"].(string)
				r.AuthSHA, _ = authResp["sha256"].(string)
				if hdrs, ok := authResp["headers"].(map[string]string); ok {
					r.CacheHeaders = cacheSignalHeaders(hdrs)
				}
				anonResp, nerr := get(v, "")
				if nerr == nil {
					if st, ok := anonResp["status"].(int); ok {
						r.AnonStatus = st
					}
					r.AnonSHA, _ = anonResp["sha256"].(string)
				}
				r.Verdict = classifyCacheDeception(r.AuthStatus, r.AuthContentType, r.AuthSHA, r.AnonStatus, r.AnonSHA, session != "", controlSHA)
				results = append(results, r)
			}
			out := map[string]any{
				"action": "probe", "url": rawURL, "session_used": session != "", "spa_control_sha": controlSHA,
				"results": results, "verdict": cacheProbeVerdict(results),
				"note": "Lead, not a finding: cached_leak means an authenticated request got dynamic content for a static-looking URL and the anonymous request got the same body hash — a shared cache served the authenticated page. Confirm the cache (Age/X-Cache/CF-Cache-Status), the victim identity and the data before report_finding.",
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}
