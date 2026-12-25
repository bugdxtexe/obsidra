package browser

import (
	"encoding/json"
	"strings"
)

// RunCodeReadOnlyShape reports whether a browser_run_code_unsafe payload is
// provably observation-only Playwright code: locator reads (textContent,
// innerText, getAttribute, count, inputValue, isVisible...), page metadata
// reads (title, url, content), and waits. Any navigation, interaction, page
// or context creation, storage/cookie access, nested evaluate/evaluateAll,
// waitForFunction, script injection, routing, template interpolation,
// computed member access, or network call makes it sensitive.
//
// This is a defence-in-depth token heuristic, not a proof. Arbitrary
// run_code payloads execute in the Playwright driver process, so
// browser_run_code_unsafe is excluded from browser_auto_approve entirely:
// even a payload this classifier calls read-only still takes the human
// approval path.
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
	if strings.Contains(code, "\\") {
		return true, []string{"escape sequence in run_code payload (fail-closed)"}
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
			if runCodeBlockedIdents[t.text] {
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
		if t.text == "[" && i+1 < len(toks) {
			// Literal string/number keys may be checked; anything computed is
			// unprovable and fail-closed.
			if i+2 < len(toks) && toks[i+2].text == "]" && (toks[i+1].kind == "string" || toks[i+1].kind == "number") {
				if toks[i+1].kind == "string" {
					key := toks[i+1].text
					if runCodeBlockedMembers[key] || runCodeBlockedIdents[key] || key == "cookie" {
						flag("computed access to blocked member " + key)
					}
				}
				continue
			}
			flag("computed access with non-literal key")
		}
	}
	return len(reasons) > 0, reasons
}

// runCodeBlockedIdents are bare names that reach the driver-process runtime,
// dynamic code, scheduling or prototype escape hatches. Locals are not
// exempt: const e = globalThis.eval still reaches the capability.
var runCodeBlockedIdents = map[string]bool{
	"fetch": true, "XMLHttpRequest": true, "WebSocket": true, "EventSource": true,
	"Worker": true, "SharedWorker": true, "sendBeacon": true,
	"eval": true, "Function": true, "importScripts": true,
	"process": true, "require": true, "module": true, "exports": true,
	"Buffer": true, "Deno": true, "Bun": true, "global": true, "globalThis": true,
	"Reflect": true, "Proxy": true, "Atomics": true, "WebAssembly": true,
	"constructor": true, "__proto__": true, "prototype": true,
	"__defineGetter__": true, "__defineSetter__": true,
	"__lookupGetter__": true, "__lookupSetter__": true,
	"$eval": true, "$$eval": true, "evaluateAll": true, "waitForFunction": true,
	"setTimeout": true, "setInterval": true, "setImmediate": true,
	"queueMicrotask": true, "requestAnimationFrame": true,
	"this": true, "arguments": true,
}

// runCodeBlockedMembers are Playwright Page/BrowserContext/Locator/Frame
// methods that navigate, interact, create state, or escape observation.
// Read methods (title, url, content, textContent, innerText, getAttribute,
// count, inputValue, isVisible, isEnabled, allInnerTexts, allTextContents,
// locator/getBy* construction, and pure waits such as waitForTimeout and
// waitForSelector) are deliberately absent. waitForFunction and
// waitForExpression execute page code and are blocked above.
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
	"$eval": true, "$$eval": true, "evaluateAll": true, "evaluateJavascript": true,
	"waitForFunction": true, "waitForExpression": true, "addLocatorHandler": true,
	"addScriptTag": true, "addStyleTag": true, "exposeFunction": true,
	"exposeBinding": true, "route": true, "routeFromHAR": true,
	"routeWebSocket": true, "clock": true, "request": true,
	"setExtraHTTPHeaders": true, "setViewportSize": true, "emulate": true,
	"authenticate": true, "setGeolocation": true, "setOffline": true,
	"grantPermissions": true, "clearPermissions": true, "newCDPSession": true,
	// state creation / destruction / storage
	"newPage": true, "newContext": true, "close": true, "bringToFront": true,
	"cookies": true, "addCookies": true, "clearCookies": true,
	"storageState": true, "pdf": true, "tracing": true, "video": true,
	"setContent": true, "waitForEvent": true, "expect": false,
	"on": true, "once": true, "addListener": true, "removeListener": true,
	"mouse": true, "keyboard": true, "touchscreen": true,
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
