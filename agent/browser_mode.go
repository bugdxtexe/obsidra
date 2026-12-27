package agent

import (
	"context"
	"fmt"
	"strings"
)

// browserModeGuidance is injected when the task's observed surface looks like
// an SPA/JS application. It makes browser/UI/JS analysis a first-class surface
// instead of an optional extra after curl-based probing.
const browserModeGuidance = `

### Browser / JS / UI mode (ACTIVE — SPA-like target detected)
The target's observed surface includes HTML/JS/SPA signals. Do not treat curl-only HTTP probing as complete:
- Use browser_session (open -> navigate -> snapshot -> click/type/key/fill/evaluate -> screenshot/har/audit_identity) to load real pages, follow redirects, and exercise UI-only flows; walk is a bounded read-only same-origin link crawl. Browser-discovered network calls and state are first-class evidence.
- Dispatch a bounded worker intent for JS bundles: js_pipeline (source=traffic or source=run), then js_inventory, js_read, js_search and js_deep_analyze are worker-bound tools. Mine hidden APIs, feature flags, client-side auth guards, redirect allowlists, DOM XSS/DOM sinks, postMessage handlers and OAuth/SSO flows; the planner reads the returned facts/traffic and feeds discovered routes into the canonical surface.
- Add browser/JS-discovered routes, parameters and state transitions to the canonical surface and test them like any other surface; do not let a curl-only habit miss client-side and UI-flow bugs.
- Keep the browser/JS findings in the same evidence discipline: bind captured traffic or record facts with exact file/URL/line references.
`

func browserModeActive(overview map[string]any) bool {
	if overview == nil {
		return false
	}
	bm, ok := overview["browser_mode"].(map[string]any)
	if !ok {
		return false
	}
	active, _ := bm["active"].(bool)
	return active
}

// browserModeData detects SPA-like signals from the task's canonical surface
// and already-ingested JS files. It is read-only and safe to call every round.
func browserModeData(t *ToolSet) map[string]any {
	if t == nil || t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
		return nil
	}
	ctx := context.Background()
	signals := []string{}
	seen := map[string]bool{}
	addSignal := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		signals = append(signals, s)
	}
	if routes, _, _, err := t.ts.DB().ListTaskCanonicalSurface(ctx, t.taskID, 400); err == nil {
		for _, r := range routes {
			ct := strings.ToLower(strings.TrimSpace(r.ContentType))
			path := strings.ToLower(strings.TrimSpace(r.PathTemplate))
			if strings.Contains(ct, "javascript") {
				addSignal("content-type:javascript")
			}
			if strings.Contains(ct, "text/html") {
				addSignal("content-type:text/html")
			}
			if strings.HasSuffix(path, ".js") {
				addSignal("js-bundle-route")
			}
			if len(signals) >= 6 {
				break
			}
		}
	}
	var jsCount int
	if err := t.ts.DB().QueryRow(`SELECT count(*) FROM js_files WHERE task_id=$1`, t.taskID).Scan(&jsCount); err == nil && jsCount > 0 {
		addSignal(fmt.Sprintf("js_files:%d", jsCount))
	}
	active := len(signals) > 0
	return map[string]any{
		"active":          active,
		"signals":         signals,
		"required":        []string{"browser_session", "js_pipeline", "js_inventory", "js_read", "js_search", "js_deep_analyze"},
		"worker_required": []string{"js_pipeline", "js_inventory", "js_read", "js_search", "js_deep_analyze"},
		"note":            "SPA-like target signals detected: browser/network/JS-bundle analysis is first-class; use browser_session and the JS workbench before concluding routes or client-side behavior.",
		"planner_note":    "browser_session is available to the planner; dispatch a bounded worker intent for js_pipeline/js_inventory/js_read/js_search/js_deep_analyze, then inspect returned facts and traffic.",
	}
}
