package server

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/runctx"
)

const hostHeaderProbeToolName = "host_header_probe"

const hostHeaderProbeDescription = "Bounded host-header injection probe over the task-scoped HTTP workbench: sends one GET per host-ish header " +
	"(Host, X-Forwarded-Host, X-Forwarded-Server, Forwarded) carrying a canary host and reports whether the canary is reflected in the response body, " +
	"Location/Content-Location/Refresh headers or the redirect target, compared with a clean baseline request. " +
	"Reflection is a lead (host-header injection / password-reset poisoning / cache-poisoning candidate), not a finding: confirm an actual effect " +
	"(poisoned reset link, cache hit, redirect) before report_finding. Read-only GETs; optional http_session name for authenticated pages."

type hostHeaderProbeArgs struct {
	URL     string   `json:"url"`
	Session string   `json:"session"`
	Canary  string   `json:"canary"`
	Headers []string `json:"headers"`
}

// hostHeaderProbeCandidates builds the header list to try: caller extras first,
// then the defaults, bounded to 8.
func hostHeaderProbeCandidates(extra []string) []string {
	out := make([]string, 0, 8)
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" || seen[strings.ToLower(h)] || len(out) >= 8 {
			return
		}
		seen[strings.ToLower(h)] = true
		out = append(out, h)
	}
	for _, h := range extra {
		add(h)
	}
	for _, h := range []string{"Host", "X-Forwarded-Host", "X-Forwarded-Server", "Forwarded"} {
		add(h)
	}
	return out
}

// hostHeaderProbeValue is the value sent for one header.
func hostHeaderProbeValue(header, canary string) string {
	if strings.EqualFold(strings.TrimSpace(header), "Forwarded") {
		return "host=" + canary + ";proto=https"
	}
	return canary
}

// hostHeaderReflection is where the canary showed up in a response.
type hostHeaderReflection struct {
	Body     bool `json:"body"`
	Location bool `json:"location"`
	Header   bool `json:"header"`
}

func (r hostHeaderReflection) any() bool { return r.Body || r.Location || r.Header }

// hostHeaderReflectionFor reports where the canary appears: response body,
// redirect Location / final redirect target, or any other response header
// value (Location, Content-Location, Refresh, Link...). Pure function.
func hostHeaderReflectionFor(canary, body, redirectLocation string, headers map[string]string) hostHeaderReflection {
	c := strings.ToLower(strings.TrimSpace(canary))
	if c == "" {
		return hostHeaderReflection{}
	}
	r := hostHeaderReflection{
		Body:     strings.Contains(strings.ToLower(body), c),
		Location: strings.Contains(strings.ToLower(redirectLocation), c),
	}
	for k, v := range headers {
		lk := strings.ToLower(k)
		if lk == "location" || lk == "content-location" || lk == "refresh" || lk == "link" {
			if strings.Contains(strings.ToLower(v), c) {
				r.Header = true
				break
			}
		}
	}
	return r
}

func (s *Server) toolHostHeaderProbe() actool.CoreTool {
	return wrTool(hostHeaderProbeToolName, hostHeaderProbeDescription,
		objSchema(map[string]any{
			"url":     strParam("http(s) URL to probe"),
			"session": strParam("optional named http_session role jar (e.g. account_a) so the probe runs authenticated"),
			"canary":  strParam("canary host value (default obsidra-canary.example)"),
			"headers": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional extra header names to try before the defaults (Host, X-Forwarded-Host, X-Forwarded-Server, Forwarded)"},
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a hostHeaderProbeArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("host_header_probe: invalid input"), nil
			}
			taskID := runctx.From(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("host_header_probe: requires a task context"), nil
			}
			rawURL := strings.TrimSpace(a.URL)
			u, err := url.Parse(rawURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return actool.Errorf("host_header_probe: url must be a valid http(s) URL"), nil
			}
			if s == nil || s.m == nil {
				return actool.Errorf("host_header_probe: task storage is unavailable"), nil
			}
			canary := strings.TrimSpace(a.Canary)
			if canary == "" {
				canary = "obsidra-canary.example"
			}
			if strings.ContainsAny(canary, " \t\r\n/") {
				return actool.Errorf("host_header_probe: canary must be a bare host name"), nil
			}
			headers := hostHeaderProbeCandidates(a.Headers)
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
			send := func(hdr, val string) (map[string]any, error) {
				hs := map[string]string{}
				if hdr != "" {
					hs[hdr] = val
				}
				return s.executeWorkbenchHTTP(ctx, taskID, probeReq{Method: "GET", URL: rawURL, Headers: hs, Session: strings.TrimSpace(a.Session), FollowRedirects: false, TimeoutSec: 20, MaxBodyBytes: 128 << 10})
			}
			base, berr := send("", "")
			if berr != nil {
				return actool.Errorf("host_header_probe: baseline request failed"), nil
			}
			baseBody := rawWorkbenchBody(base)
			baseLoc, _ := base["redirect_location"].(string)
			baseHdrs, _ := base["headers"].(map[string]string)
			baseRefl := hostHeaderReflectionFor(canary, baseBody, baseLoc, baseHdrs)
			type result struct {
				Header    string               `json:"header"`
				Status    int                  `json:"status"`
				ReqID     string               `json:"req_id,omitempty"`
				Reflected hostHeaderReflection `json:"reflected"`
				Error     string               `json:"error,omitempty"`
			}
			results := make([]result, 0, len(headers))
			reflectedAny := false
			for _, h := range headers {
				resp, rerr := send(h, hostHeaderProbeValue(h, canary))
				if rerr != nil {
					results = append(results, result{Header: h, Error: "request failed"})
					continue
				}
				body := rawWorkbenchBody(resp)
				loc, _ := resp["redirect_location"].(string)
				hdrs, _ := resp["headers"].(map[string]string)
				refl := hostHeaderReflectionFor(canary, body, loc, hdrs)
				// A reflection the clean baseline already has is not caused by the header.
				if baseRefl.any() {
					refl = hostHeaderReflection{Body: refl.Body && !baseRefl.Body, Location: refl.Location && !baseRefl.Location, Header: refl.Header && !baseRefl.Header}
				}
				st, _ := resp["status"].(int)
				rid, _ := resp["req_id"].(string)
				results = append(results, result{Header: h, Status: st, ReqID: rid, Reflected: refl})
				if refl.any() {
					reflectedAny = true
				}
			}
			verdict := "not_reflected"
			if baseRefl.any() {
				verdict = "baseline_reflected"
			} else if reflectedAny {
				verdict = "reflected"
			}
			out := map[string]any{
				"action": "probe", "url": rawURL, "canary": canary, "verdict": verdict,
				"baseline": map[string]any{"status": base["status"], "req_id": base["req_id"], "reflected": baseRefl},
				"results":  results,
				"note":     "Lead, not a finding: verdict=reflected means a host-ish header carrying the canary came back in the body, a Location/Content-Location/Refresh/Link header or the redirect target while the clean baseline did not. Confirm a real effect (poisoned reset link, cache hit, redirect) before report_finding.",
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}
