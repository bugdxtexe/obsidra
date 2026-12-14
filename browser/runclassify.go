package browser

import (
	"encoding/json"
	"strings"
)

// RunCodeReadOnlyShape reports whether a browser_run_code_unsafe payload is
// provably observation-only Playwright code: locator reads (textContent,
// innerText, getAttribute, count, inputValue, isVisible...), page metadata
// reads (title, url, content), and waits. Any navigation, interaction, page
// or context creation, storage/cookie access, nested evaluate, script
// injection, routing, or network call makes it sensitive and keeps the
// human-approval path. Fail-closed on anything unprovable, mirroring
// EvaluateReadOnlyShape: this is a token heuristic, not a proof, bounded by
// exact-request fingerprint binding and auto-approve audit logging.
func RunCodeReadOnlyShape(code string) bool {
	sensitive, _ := ClassifyRunCode(code)
	return !sensitive
}

// ClassifyRunCode reports whether Playwright driver code contains any
// mutating/interacting construct, with up to 3 reasons.
func ClassifyRunCode(code string) (bool, []string) {
	if strings.TrimSpace(code) == "" || len(code) > 64*1024 {
		return true, []string{"empty or oversized run_code payload"}
	}
	if strings.Contains(code, "\\u") {
		return true, []string{"unicode escape in run_code payload (fail-closed)"}
	}
	toks, ok := tokenizeJS(code)
	if !ok {
		return true, []string{"run_code payload could not be tokenized"}
	}
	var reasons []string
	flag := func(r string) {
		if len(reasons) < 3 {
			reasons = append(reasons, r)
		}
	}
	for i, t := range toks {
		if t.kind == "ident" {
			// Driver-process network/codegen idents (page.evaluate nested
			// calls are caught as members below, but a bare evaluate in
			// run_code context is never read-only either).
			switch t.text {
			case "fetch", "XMLHttpRequest", "WebSocket", "EventSource", "eval", "Function", "importScripts":
				flag("blocked identifier " + t.text)
			}
			if t.text == "import" && i+1 < len(toks) && toks[i+1].text == "(" {
				flag("dynamic import()")
			}
			if t.text == "cookie" && i > 0 && (toks[i-1].text == "." || toks[i-1].text == "?.") {
				flag("cookie access (read or write)")
			}
			continue
		}
		if t.kind == "punct" && (t.text == "." || t.text == "?.") && i+1 < len(toks) && toks[i+1].kind == "ident" {
			name := toks[i+1].text
			if runCodeBlockedMembers[name] {
				flag("blocked Playwright member " + name)
			}
			continue
		}
		if t.text == "[" && i+1 < len(toks) && toks[i+1].kind == "string" {
			key := toks[i+1].text
			if runCodeBlockedMembers[key] {
				flag("computed access to blocked member " + key)
			}
		}
	}
	return len(reasons) > 0, reasons
}

// runCodeBlockedMembers are Playwright Page/BrowserContext/Locator/Frame
// methods that navigate, interact, create state, or escape observation.
// Read methods (title, url, content, textContent, innerText, getAttribute,
// count, inputValue, isVisible, isEnabled, allInnerTexts, allTextContents,
// locator/getBy* construction, waitFor*) are deliberately absent.
var runCodeBlockedMembers = map[string]bool{
	// navigation
	"goto": true, "reload": true, "goBack": true, "goForward": true,
	// interaction
	"click": true, "dblclick": true, "fill": true, "type": true, "press": true,
	"check": true, "uncheck": true, "selectOption": true, "setInputFiles": true,
	"tap": true, "hover": true, "dragAndDrop": true, "dispatchEvent": true,
	"focus": true, "blur": true, "clear": true,
	// nested code execution / injection / routing
	"evaluate": true, "evaluateHandle": true, "addInitScript": true,
	"addScriptTag": true, "addStyleTag": true, "exposeFunction": true,
	"exposeBinding": true, "route": true, "routeFromHAR": true,
	"setExtraHTTPHeaders": true, "setViewportSize": true, "emulate": true,
	"authenticate": true, "setGeolocation": true, "setOffline": true,
	// state creation / destruction / storage
	"newPage": true, "newContext": true, "close": true, "bringToFront": true,
	"cookies": true, "addCookies": true, "clearCookies": true,
	"storageState": true, "pdf": true, "tracing": true, "video": true,
	"setContent": true, "waitForEvent": true, "expect": false,
}

// RunCodeArgumentsReadOnly extracts the code source from
// browser_run_code_unsafe tool arguments and classifies it. Fail-closed on
// any shape it cannot read.
func RunCodeArgumentsReadOnly(metadata json.RawMessage) bool {
	var args struct {
		Code string `json:"code"`
	}
	if len(metadata) == 0 || json.Unmarshal(metadata, &args) != nil || strings.TrimSpace(args.Code) == "" {
		return false
	}
	return RunCodeReadOnlyShape(args.Code)
}
