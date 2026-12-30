package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
)

// domXssProbeExpression reads the marker the injected payload sets when it
// executes (window.__obsidraXss=1). Empty string = not executed.
const domXssProbeExpression = `(() => { try { return String(window.__obsidraXss === undefined ? '' : window.__obsidraXss); } catch (_) { return ''; } })()`

// domXssDefaultPayload reflects out of an HTML attribute/text context and sets
// a marker instead of showing a dialog.
const domXssDefaultPayload = `"><img src=x onerror="window.__obsidraXss=1">`

// xssTestURL returns rawURL with the query parameter param set to payload.
// Pure function.
func xssTestURL(rawURL, param, payload string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("url must be a valid http(s) URL")
	}
	if strings.TrimSpace(param) == "" {
		return "", fmt.Errorf("param is required")
	}
	q := u.Query()
	q.Set(param, payload)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// domXssMarkerValueExecuted reports whether a marker string read from the page
// (the Evaluate result already decoded to a Go string) is the execution marker.
// The value is JSON-marshalled before parsing, so a marker that contains a
// quote or backslash is not misread (the old `"` + value + `"` concatenation
// produced invalid JSON and silently reported executed=false).
func domXssMarkerValueExecuted(v string) bool {
	b, err := json.Marshal(v)
	if err != nil {
		return false
	}
	return domXssMarkerExecuted(b)
}

// domXssMarkerExecuted reports whether the probe evaluation returned the
// marker value the payload sets (1 / true / "1"). The evaluate result is JSON.
func domXssMarkerExecuted(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		s = strings.TrimSpace(str)
	}
	switch strings.ToLower(s) {
	case "1", "true":
		return true
	}
	return false
}

// browserSessionDOMXssCheck navigates the leased browser to a clean page, reads
// the execution marker, then navigates to the same URL with the payload
// injected into one query parameter and reads the marker again. executed=true
// (marker absent on the clean page, present after the payload) is a DOM XSS
// lead — confirm with the rendered page/screenshot and bind traffic before
// report_finding.
func (s *Server) browserSessionDOMXssCheck(ctx context.Context, runInfo agent.RunInfo, args browserSessionArgs, stack *browserSessionStack) (actool.Result, error) {
	const action = "dom_xss_check"
	if strings.TrimSpace(args.URL) == "" {
		return browserSessionError(action, "dom_xss_check requires url (the page to test)"), nil
	}
	param := strings.TrimSpace(args.Param)
	if param == "" {
		param = "q"
	}
	payload := strings.TrimSpace(args.Payload)
	if payload == "" {
		payload = domXssDefaultPayload
	}
	testURL, terr := xssTestURL(args.URL, param, payload)
	if terr != nil || testURL == "" {
		return browserSessionError(action, "dom_xss_check requires a valid http(s) url and a non-empty parameter name"), nil
	}
	row, fail, ok := s.browserSessionTaskLease(action, runInfo, args.LeaseID)
	if !ok {
		return fail, nil
	}
	gate := s.m.BrowserNavigationGate(runInfo.TaskID)
	navigate := func(target string) (actool.Result, bool) {
		nav := args
		nav.Action = "navigate"
		nav.URL = target
		res, err := s.browserSessionNavigateChecked(ctx, runInfo, row, nav, stack, gate)
		if err != nil {
			return browserSessionError(action, "the navigation to the test page failed"), false
		}
		if res.IsError {
			return res, false
		}
		return res, true
	}
	evalMarker := func() (string, bool) {
		session, _, opened := s.browserSessionOpenForAction(ctx, action, row, stack)
		if !opened {
			return "", false
		}
		raw, eerr := session.Evaluate(ctx, domXssProbeExpression)
		if eerr != nil {
			return "", false
		}
		var str string
		if json.Unmarshal(raw, &str) == nil {
			return str, true
		}
		return strings.TrimSpace(string(raw)), true
	}
	if res, ok := navigate(strings.TrimSpace(args.URL)); !ok {
		return res, nil
	}
	baseline, bok := evalMarker()
	if !bok {
		return browserSessionError(action, "the execution marker could not be read on the clean page"), nil
	}
	if res, ok := navigate(testURL); !ok {
		return res, nil
	}
	afterRaw, aok := evalMarker()
	if !aok {
		return browserSessionError(action, "the execution marker could not be read after the payload navigation"), nil
	}
	afterMarker := domXssMarkerValueExecuted(afterRaw)
	baselineExecuted := domXssMarkerValueExecuted(baseline)
	executed := afterMarker && !baselineExecuted
	return browserSessionJSON(map[string]any{
		"action": action, "status": "performed", "lease_id": row.id,
		"url": strings.TrimSpace(args.URL), "test_url": testURL, "param": param, "payload": payload,
		"baseline_marker": baseline, "marker_after": afterRaw, "executed": executed,
		"note": "DOM XSS lead: executed=true means the payload's marker (window.__obsidraXss=1) was absent on the clean page and present after navigating with the payload in the query parameter. Take a screenshot / bind the traffic and prove the effect before report_finding; executed=false only covers this parameter and payload context (try other params, fragments, DOM sinks).",
	}, false)
}
