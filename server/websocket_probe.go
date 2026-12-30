package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	actool "obsidra-sdk/tool"
	"obsidra/browser"
	"obsidra/runctx"
)

const websocketProbeToolName = "websocket_probe"

const websocketProbeDescription = "Bounded WebSocket origin (CSWSH) probe: dials a ws:// or wss:// endpoint once per Origin candidate " +
	"(default: https://evil.example, null, and the endpoint's own origin as the control) and reports which handshakes upgraded. " +
	"Cross-origin acceptance (a foreign Origin gets 101 while the endpoint's own origin also upgrades) is the CSWSH lead — " +
	"not a finding by itself: confirm with a real cross-site page / a bound exchange before report_finding. " +
	"The endpoint must pass the task navigation gate (ws→http, wss→https). Read-only: no message is sent."

type wsOriginResult struct {
	Origin      string `json:"origin"`
	Upgraded    bool   `json:"upgraded"`
	Status      int    `json:"status,omitempty"`
	Subprotocol string `json:"subprotocol,omitempty"`
	Error       string `json:"error,omitempty"`
}

// normalizeWSProbeURL validates a ws:// or wss:// endpoint URL.
func normalizeWSProbeURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("url must be a valid ws:// or wss:// URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "ws", "wss":
		return u.String(), nil
	}
	return "", fmt.Errorf("url must use ws:// or wss://")
}

// wsOwnOrigin returns the http(s) origin equivalent to a ws(s) URL — the
// same-origin control the probe compares against. Derived from the URL itself
// so a caller-supplied origins list can never change which value is the control.
func wsOwnOrigin(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil || u.Host == "" {
		return ""
	}
	scheme := "https"
	if strings.EqualFold(u.Scheme, "ws") {
		scheme = "http"
	}
	return scheme + "://" + u.Host
}

// wsOriginCandidates builds the Origin list: caller-supplied extras first, then
// https://evil.example, null, and the endpoint's own origin last (the control).
// Bounded to 6 entries.
func wsOriginCandidates(rawURL string, extra []string) []string {
	own := wsOwnOrigin(rawURL)
	out := make([]string, 0, 6)
	seen := map[string]bool{}
	add := func(o string) {
		o = strings.TrimSpace(o)
		if o == "" || seen[o] || len(out) >= 6 {
			return
		}
		seen[o] = true
		out = append(out, o)
	}
	for _, e := range extra {
		add(e)
	}
	add("https://evil.example")
	add("null")
	add(own)
	return out
}

// probeWebSocketOrigins dials the endpoint once per Origin candidate; the
// verdict compares the results against wsOwnOrigin(rawURL).
func probeWebSocketOrigins(ctx context.Context, rawURL string, origins []string, timeout time.Duration) []wsOriginResult {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	dialer := *websocket.DefaultDialer
	dialer.HandshakeTimeout = timeout
	out := make([]wsOriginResult, 0, len(origins))
	for _, origin := range origins {
		if ctx.Err() != nil {
			break
		}
		hdr := http.Header{}
		if origin != "" && origin != "-" {
			hdr.Set("Origin", origin)
		}
		conn, resp, err := dialer.DialContext(ctx, rawURL, hdr)
		r := wsOriginResult{Origin: origin}
		if resp != nil {
			r.Status = resp.StatusCode
		}
		if err == nil && conn != nil {
			r.Upgraded = true
			r.Subprotocol = conn.Subprotocol()
			_ = conn.Close()
		} else if err != nil {
			r.Error = err.Error()
		}
		out = append(out, r)
	}
	return out
}

// classifyWSOriginProbe turns the per-origin handshake results into a verdict:
//   - cross_origin_accepted: a foreign Origin upgraded AND the own-origin control upgraded
//   - origin_checked: the own-origin control upgraded and every foreign Origin was refused
//   - control_rejected: the own-origin control did not upgrade (auth/route problem — inconclusive)
//   - inconclusive: anything else (e.g. the endpoint did not answer)
func classifyWSOriginProbe(own string, results []wsOriginResult) string {
	own = strings.TrimSpace(own)
	if own == "" || len(results) == 0 {
		return "inconclusive"
	}
	controlUpgraded := false
	foreignUpgraded := false
	for _, r := range results {
		if strings.EqualFold(strings.TrimSpace(r.Origin), own) {
			controlUpgraded = r.Upgraded
			continue
		}
		if r.Upgraded {
			foreignUpgraded = true
		}
	}
	switch {
	case !controlUpgraded:
		return "control_rejected"
	case foreignUpgraded:
		return "cross_origin_accepted"
	default:
		return "origin_checked"
	}
}

func (s *Server) toolWebSocketProbe() actool.CoreTool {
	return wrTool(websocketProbeToolName, websocketProbeDescription,
		objSchema(map[string]any{
			"url":         strParam("ws:// or wss:// endpoint URL"),
			"origins":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional extra Origin values to try before the defaults (https://evil.example, null, own origin control)"},
			"timeout_sec": map[string]any{"type": "integer", "description": "handshake timeout per Origin in seconds (default 8, max 20)"},
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL        string   `json:"url"`
				Origins    []string `json:"origins"`
				TimeoutSec int      `json:"timeout_sec"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("websocket_probe: invalid input"), nil
			}
			taskID := runctx.From(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("websocket_probe: requires a task context"), nil
			}
			wsURL, err := normalizeWSProbeURL(a.URL)
			if err != nil {
				return actool.Errorf("websocket_probe: " + err.Error()), nil
			}
			gu, _ := url.Parse(wsURL)
			switch strings.ToLower(gu.Scheme) {
			case "ws":
				gu.Scheme = "http"
			case "wss":
				gu.Scheme = "https"
			}
			if s == nil || s.m == nil {
				return actool.Errorf("websocket_probe: task storage is unavailable"), nil
			}
			gate := s.m.BrowserNavigationGate(taskID)
			if decision, gerr := gate.Check(ctx, gu, browser.KindNavigation); gerr != nil || !decision.Allowed {
				return actool.Errorf("websocket_probe: endpoint is outside the task navigation scope"), nil
			}
			timeout := 8 * time.Second
			if a.TimeoutSec > 0 {
				timeout = time.Duration(a.TimeoutSec) * time.Second
			}
			if timeout > 20*time.Second {
				timeout = 20 * time.Second
			}
			origins := wsOriginCandidates(wsURL, a.Origins)
			results := probeWebSocketOrigins(ctx, wsURL, origins, timeout)
			verdict := classifyWSOriginProbe(wsOwnOrigin(wsURL), results)
			out := map[string]any{
				"action": "probe", "url": wsURL, "origins": origins, "results": results, "verdict": verdict,
				"note": "Lead, not a finding: cross_origin_accepted means a foreign Origin got 101 while the endpoint's own origin also upgraded — confirm the socket carries session-authenticated data/actions before report_finding. control_rejected means the endpoint refused its own origin too (auth or route), so the probe is inconclusive.",
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}
