package browser

// Tests for the Phase 3 Task 2 browser backends. The fakes in this file
// speak real wire protocols, not type-level mocks of the transports:
//
//   - fakeCDPServer serves real DevTools-protocol JSON: an HTTP /json/version
//     endpoint with a webSocketDebuggerUrl, and a WebSocket endpoint that
//     answers Target/Runtime/Page/Emulation/Storage/DOMStorage commands and
//     emits real event frames the client must skip.
//   - fakeMCPServer serves real MCP Streamable-HTTP JSON-RPC. Two shapes are
//     exercised: the Obscura shape (serverInfo name "Obscura", rejects
//     notifications/initialized and poisons the session if one ever arrives)
//     and the Playwright shape (serverInfo name "Playwright", accepts the
//     initialized notification) with the tool list captured from a live
//     Dockerfile-pinned @playwright/mcp@0.0.83 server.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"obsidra/db"
	"obsidra/requestpolicy"
)

// ---------------------------------------------------------------------------
// Verified @playwright/mcp@0.0.83 capture
// ---------------------------------------------------------------------------

// playwrightMCP083DefaultTools is the tools/list result of the Dockerfile-pinned
// @playwright/mcp@0.0.83 with default capabilities (no --caps), captured from a
// live server over stdio MCP on 2026-11-19 (initialize + notifications/initialized
// + tools/list against `npx @playwright/mcp@0.0.83`, serverInfo
// "Playwright"/"1.64.0-alpha-1790635538000", protocol 2025-06-18). Property names
// and required fields are verbatim from the real inputSchema values; per-property
// descriptions and non-string property types are omitted for size. Do not edit by
// hand: regenerate from a live run when the pin changes.
var playwrightMCP083DefaultTools = []fakeMCPTool{
	{Name: "browser_close", Description: "Close the page", Props: []string{}, Required: []string{}},
	{Name: "browser_resize", Description: "Resize the browser window", Props: []string{"width", "height"}, Required: []string{"width", "height"}},
	{Name: "browser_console_messages", Description: "Returns all console messages", Props: []string{"level", "all", "filename"}, Required: []string{"level"}},
	{Name: "browser_handle_dialog", Description: "Handle a dialog", Props: []string{"accept", "promptText"}, Required: []string{"accept"}},
	{Name: "browser_emulate_media", Description: "Emulate CSS media features for the page, for example switch between the light and dark color scheme. Omitted parameters are left unchanged; null clears an override.", Props: []string{"colorScheme", "reducedMotion", "forcedColors", "contrast", "media"}, Required: []string{}},
	{Name: "browser_evaluate", Description: "Evaluate JavaScript expression on page or element", Props: []string{"element", "target", "function", "filename"}, Required: []string{"function"}},
	{Name: "browser_file_upload", Description: "Upload one or multiple files", Props: []string{"paths"}, Required: []string{}},
	{Name: "browser_drop", Description: "Drop files or MIME-typed data onto an element, as if dragged from outside the page. At least one of \"paths\" or \"data\" must be provided.", Props: []string{"element", "target", "paths", "data"}, Required: []string{"target"}},
	{Name: "browser_find", Description: "Search the accessibility snapshot of the current page for text or a regular expression. Returns matching snapshot nodes with a few lines of surrounding context (like search snippets), each shown under its path from the root of the accessibility tree, which is cheaper than capturing the whole snapshot when you only need to locate an element and its ref.", Props: []string{"text", "regex", "filename"}, Required: []string{}},
	{Name: "browser_fill_form", Description: "Fill multiple form fields", Props: []string{"fields"}, Required: []string{"fields"}},
	{Name: "browser_press_key", Description: "Press a key on the keyboard", Props: []string{"key"}, Required: []string{"key"}},
	{Name: "browser_type", Description: "Type text into editable element", Props: []string{"element", "target", "text", "submit", "slowly"}, Required: []string{"target", "text"}},
	{Name: "browser_navigate", Description: "Navigate to a URL", Props: []string{"url"}, Required: []string{"url"}},
	{Name: "browser_navigate_back", Description: "Go back to the previous page in the history", Props: []string{}, Required: []string{}},
	{Name: "browser_network_requests", Description: "Returns a numbered list of network requests since loading the page. Use browser_network_request with the number to get full details.", Props: []string{"static", "filter", "filename"}, Required: []string{"static"}},
	{Name: "browser_network_request", Description: "Returns full details (headers and body) of a single network request, or a single part if `part` is set. Use the number from browser_network_requests.", Props: []string{"index", "part", "filename"}, Required: []string{"index"}},
	{Name: "browser_run_code_unsafe", Description: "Run a Playwright code snippet. Unsafe: executes arbitrary JavaScript in the Playwright server process and is RCE-equivalent.", Props: []string{"code", "filename"}, Required: []string{}},
	{Name: "browser_take_screenshot", Description: "Take a screenshot of the current page. You can't perform actions based on the screenshot, use browser_snapshot for actions.", Props: []string{"element", "target", "type", "filename", "fullPage", "scale"}, Required: []string{"scale"}},
	{Name: "browser_snapshot", Description: "Capture accessibility snapshot of the current page, this is better than screenshot", Props: []string{"target", "filename", "depth", "boxes"}, Required: []string{}},
	{Name: "browser_click", Description: "Perform click on a web page", Props: []string{"element", "target", "doubleClick", "button", "modifiers"}, Required: []string{"target"}},
	{Name: "browser_drag", Description: "Perform drag and drop between two elements", Props: []string{"startElement", "startTarget", "endElement", "endTarget"}, Required: []string{"startTarget", "endTarget"}},
	{Name: "browser_hover", Description: "Hover over element on page", Props: []string{"element", "target"}, Required: []string{"target"}},
	{Name: "browser_select_option", Description: "Select an option in a dropdown", Props: []string{"element", "target", "values"}, Required: []string{"target", "values"}},
	{Name: "browser_tabs", Description: "List, create, close, or select a browser tab.", Props: []string{"action", "index", "url"}, Required: []string{"action"}},
	{Name: "browser_wait_for", Description: "Wait for text to appear or disappear or a specified time to pass", Props: []string{"time", "text", "textGone"}, Required: []string{}},
}

// playwrightMCP083StorageTools are the storage-capability tools that the pinned
// server additionally exposes when launched with --caps storage (verified live:
// the default list has 25 tools; --caps storage yields 42, adding 17 storage
// tools). Same capture rules as playwrightMCP083DefaultTools.
var playwrightMCP083StorageTools = []fakeMCPTool{
	{Name: "browser_storage_state", Description: "Save storage state (cookies, local storage) to a file for later reuse", Props: []string{"filename"}, Required: []string{}},
	{Name: "browser_set_storage_state", Description: "Restore storage state (cookies, local storage) from a file. This clears existing cookies and local storage before restoring.", Props: []string{"filename"}, Required: []string{"filename"}},
}

// ---------------------------------------------------------------------------
// Shared fixtures
// ---------------------------------------------------------------------------

func newBrowserTestLease(t *testing.T) db.BrowserLease {
	t.Helper()
	intentID := int64(41)
	return db.BrowserLease{
		ID:           7,
		TaskID:       3,
		IntentID:     &intentID,
		Engine:       "obscura-cdp",
		ProfilePath:  "profiles/task-3/main",
		Owner:        "supervisor-test",
		Status:       db.BrowserLeaseStatusActive,
		ArtifactRoot: t.TempDir(),
		Endpoint:     map[string]any{"cdp": "http://127.0.0.1:9222"},
	}
}

func int64Ptr(v int64) *int64 { return &v }

func boolPtr(v bool) *bool { return &v }

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url %q: %v", raw, err)
	}
	return parsed
}

// testPNGBytes renders a small deterministic PNG so screenshot artifacts have
// real image bytes with known dimensions.
func testPNGBytes(t *testing.T, width, height int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.Set(x, y, color.RGBA{R: 0xB0, G: 0x00, B: 0x1E, A: 0xFF})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode test png: %v", err)
	}
	return buf.Bytes()
}

func testJPEGBytes(t *testing.T, width, height int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.Set(x, y, color.RGBA{R: 0xB0, G: 0x00, B: 0x1E, A: 0xFF})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 80}); err != nil {
		t.Fatalf("encode test jpeg: %v", err)
	}
	return buf.Bytes()
}

// canonJSON re-encodes JSON through a generic value so comparisons ignore
// key order and float formatting.
func canonJSON(t *testing.T, raw []byte) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("canonJSON: decode %q: %v", string(raw), err)
	}
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("canonJSON: encode: %v", err)
	}
	return string(out)
}

// canonStorageState compares storage states independent of the order engines
// report cookies and localStorage entries in.
func canonStorageState(t *testing.T, raw []byte) string {
	t.Helper()
	var state struct {
		Cookies []map[string]any `json:"cookies"`
		Origins []struct {
			Origin       string `json:"origin"`
			LocalStorage []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"localStorage"`
		} `json:"origins"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatalf("canonStorageState: decode %q: %v", string(raw), err)
	}
	sort.Slice(state.Cookies, func(i, j int) bool {
		return fmt.Sprint(state.Cookies[i]["name"]) < fmt.Sprint(state.Cookies[j]["name"])
	})
	sort.Slice(state.Origins, func(i, j int) bool { return state.Origins[i].Origin < state.Origins[j].Origin })
	for _, origin := range state.Origins {
		sort.Slice(origin.LocalStorage, func(i, j int) bool { return origin.LocalStorage[i].Name < origin.LocalStorage[j].Name })
	}
	out, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("canonStorageState: encode: %v", err)
	}
	return canonJSON(t, out)
}

// testStorageState is a Playwright-shaped storage state used for round trips
// through every storage-capable backend. It exercises session cookies
// (expires -1), persistent cookies, HttpOnly/secure/sameSite flags and two
// localStorage entries.
func testStorageState() []byte {
	return []byte(`{
  "cookies": [
    {"name":"session","value":"tok-1","domain":"scope.test","path":"/","expires":-1,"httpOnly":true,"secure":true,"sameSite":"Lax"},
    {"name":"pref","value":"dark","domain":"scope.test","path":"/ui","expires":1893456000,"httpOnly":false,"secure":false,"sameSite":"Strict"}
  ],
  "origins": [
    {"origin":"https://scope.test","localStorage":[{"name":"theme","value":"dark"},{"name":"flag","value":"on"}]}
  ]
}`)
}

// ---------------------------------------------------------------------------
// Fake browser state shared by the CDP and MCP fakes
// ---------------------------------------------------------------------------

// fakeBrowserState models the page state a real browser would hold: the
// effective identity, current URL, cookie jar and DOM storage buckets.
type fakeBrowserState struct {
	mu           sync.Mutex
	currentURL   string
	cookies      []map[string]any
	localStorage map[string]map[string]string
	png          []byte
	jpeg         []byte
	// uaOverride holds the last Emulation.setUserAgentOverride params
	// (userAgent, platform, userAgentMetadata) or nil for the browser
	// default identity, which mirrors requestpolicy's default Chrome UA.
	uaOverride map[string]any
}

func newFakeBrowserState(png []byte) *fakeBrowserState {
	return &fakeBrowserState{
		currentURL:   "about:blank",
		localStorage: map[string]map[string]string{},
		png:          png,
	}
}

// defaultIdentity is the browser's built-in identity: requestpolicy's default
// assessment UA with matching client hints, which is internally consistent.
func (f *fakeBrowserState) defaultIdentity() map[string]any {
	return map[string]any{
		"userAgent":     requestpolicy.DefaultAssessmentUserAgent,
		"webdriver":     false,
		"platform":      "Win32",
		"brands":        []any{map[string]any{"brand": "Chromium", "version": "158"}, map[string]any{"brand": "Google Chrome", "version": "158"}, map[string]any{"brand": "Not-A.Brand", "version": "99"}},
		"hintsPlatform": "Windows",
		"hintsMobile":   false,
	}
}

// identityObject returns what evaluating the fixed identity probe in this page
// would observe: the override applied by the controller, or the default.
func (f *fakeBrowserState) identityObject() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	identity := f.defaultIdentity()
	if f.uaOverride == nil {
		return identity
	}
	if ua, ok := f.uaOverride["userAgent"].(string); ok && ua != "" {
		identity["userAgent"] = ua
	}
	if platform, ok := f.uaOverride["platform"].(string); ok && platform != "" {
		identity["platform"] = platform
	}
	metadata, _ := f.uaOverride["userAgentMetadata"].(map[string]any)
	if metadata == nil {
		// A deliberate override without metadata means the page sees no
		// client hints at all, like a real non-Chromium browser.
		identity["brands"] = nil
		identity["hintsPlatform"] = nil
		identity["hintsMobile"] = nil
		return identity
	}
	identity["brands"] = metadata["brands"]
	identity["hintsPlatform"] = metadata["platform"]
	identity["hintsMobile"] = metadata["mobile"]
	return identity
}

func (f *fakeBrowserState) currentOrigin() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.currentURL == "about:blank" {
		return "null"
	}
	parsed, err := url.Parse(f.currentURL)
	if err != nil {
		return "null"
	}
	return parsed.Scheme + "://" + parsed.Host
}

// evaluateValue answers the handful of expressions the production code
// evaluates: the fixed identity probe and location.origin. Anything else
// evaluates to null.
func (f *fakeBrowserState) evaluateValue(expr string) any {
	if strings.TrimSpace(expr) == identityProbeExpression {
		return f.identityObject()
	}
	if strings.Contains(expr, "location.origin") {
		return f.currentOrigin()
	}
	return nil
}

// playwrightCookie projects a stored cookie (either CDP params or playwright
// JSON) onto the playwright storage-state fields.
func playwrightCookie(raw map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range []string{"name", "value", "domain", "path", "expires", "httpOnly", "secure", "sameSite"} {
		if v, ok := raw[key]; ok {
			out[key] = v
		}
	}
	return out
}

// storageStateJSON renders the state as Playwright storage-state JSON with
// deterministic ordering.
func (f *fakeBrowserState) storageStateJSON() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	cookies := make([]any, 0, len(f.cookies))
	for _, raw := range f.cookies {
		cookies = append(cookies, playwrightCookie(raw))
	}
	origins := make([]string, 0, len(f.localStorage))
	for origin := range f.localStorage {
		origins = append(origins, origin)
	}
	sort.Strings(origins)
	originList := make([]any, 0, len(origins))
	for _, origin := range origins {
		keys := make([]string, 0, len(f.localStorage[origin]))
		for key := range f.localStorage[origin] {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		items := make([]any, 0, len(keys))
		for _, key := range keys {
			items = append(items, map[string]any{"name": key, "value": f.localStorage[origin][key]})
		}
		originList = append(originList, map[string]any{"origin": origin, "localStorage": items})
	}
	raw, _ := json.Marshal(map[string]any{"cookies": cookies, "origins": originList})
	return raw
}

// applyStorageState replaces the cookie jar and DOM storage from
// Playwright storage-state JSON.
func (f *fakeBrowserState) applyStorageState(raw []byte) error {
	var state struct {
		Cookies []map[string]any `json:"cookies"`
		Origins []struct {
			Origin       string `json:"origin"`
			LocalStorage []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"localStorage"`
		} `json:"origins"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cookies = make([]map[string]any, 0, len(state.Cookies))
	for _, cookie := range state.Cookies {
		f.cookies = append(f.cookies, playwrightCookie(cookie))
	}
	f.localStorage = map[string]map[string]string{}
	for _, origin := range state.Origins {
		bucket := map[string]string{}
		for _, item := range origin.LocalStorage {
			bucket[item.Name] = item.Value
		}
		f.localStorage[origin.Origin] = bucket
	}
	return nil
}

func (f *fakeBrowserState) setCookie(cookie map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, existing := range f.cookies {
		if existing["name"] == cookie["name"] && existing["domain"] == cookie["domain"] && existing["path"] == cookie["path"] {
			f.cookies[i] = cookie
			return
		}
	}
	f.cookies = append(f.cookies, cookie)
}

func (f *fakeBrowserState) getCookies() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]map[string]any, 0, len(f.cookies))
	for _, cookie := range f.cookies {
		out = append(out, playwrightCookie(cookie))
	}
	return out
}

func (f *fakeBrowserState) storageItems(origin string) [][2]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	bucket := f.localStorage[origin]
	keys := make([]string, 0, len(bucket))
	for key := range bucket {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	entries := make([][2]string, 0, len(keys))
	for _, key := range keys {
		entries = append(entries, [2]string{key, bucket[key]})
	}
	return entries
}

func (f *fakeBrowserState) setStorageItem(origin, key, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	bucket := f.localStorage[origin]
	if bucket == nil {
		bucket = map[string]string{}
		f.localStorage[origin] = bucket
	}
	bucket[key] = value
}

func (f *fakeBrowserState) navigate(rawURL string) {
	f.mu.Lock()
	f.currentURL = rawURL
	f.mu.Unlock()
}

// ---------------------------------------------------------------------------
// Fake Obscura CDP endpoint (real DevTools-protocol JSON)
// ---------------------------------------------------------------------------

const (
	fakeCDPTargetID  = "target-1"
	fakeCDPSessionID = "session-1"
)

type fakeCDPServer struct {
	bearer string
	// openVersionAuth leaves /json/version unauthenticated so the WebSocket
	// upgrade's bearer check is the only gate; used to prove the client
	// sends the Authorization header on the dial itself.
	openVersionAuth bool

	state *fakeBrowserState

	mu            sync.Mutex
	srv           *httptest.Server
	wsURL         string
	createdTarget bool
	closedTarget  bool
	closedConn    bool
	inputCalls    []map[string]any

	screencastStarted     bool
	screencastStopped     bool
	screencastAcks        []int
	screencastUnsupported bool
}

func newFakeCDPServer(t *testing.T, bearer string, openVersionAuth bool) *fakeCDPServer {
	t.Helper()
	state := newFakeBrowserState(testPNGBytes(t, 8, 6))
	state.jpeg = testJPEGBytes(t, 8, 6)
	f := &fakeCDPServer{
		bearer:          bearer,
		openVersionAuth: openVersionAuth,
		state:           state,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", f.handleVersion)
	mux.HandleFunc("/json/list", f.handleList)
	mux.HandleFunc("/", f.handleWebSocket)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	f.mu.Lock()
	f.wsURL = "ws" + strings.TrimPrefix(f.srv.URL, "http") + "/devtools/browser/fake"
	f.mu.Unlock()
	return f
}

func (f *fakeCDPServer) handleVersion(w http.ResponseWriter, r *http.Request) {
	if !f.openVersionAuth && !f.checkBearer(w, r) {
		return
	}
	f.mu.Lock()
	wsURL := f.wsURL
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"Browser":              "Obscura/1.0.0",
		"Protocol-Version":     "1.3",
		"User-Agent":           requestpolicy.DefaultAssessmentUserAgent,
		"V8-Version":           "14.0.0",
		"WebKit-Version":       "537.36",
		"webSocketDebuggerUrl": wsURL,
	})
}

func (f *fakeCDPServer) handleList(w http.ResponseWriter, r *http.Request) {
	if !f.checkBearer(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode([]any{
		map[string]any{
			"description":          "",
			"id":                   fakeCDPTargetID,
			"title":                "Obscura",
			"type":                 "page",
			"url":                  "about:blank",
			"webSocketDebuggerUrl": f.wsURL + "/page/" + fakeCDPTargetID,
		},
	})
}

func (f *fakeCDPServer) checkBearer(w http.ResponseWriter, r *http.Request) bool {
	if got := r.Header.Get("Authorization"); got != "Bearer "+f.bearer {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func (f *fakeCDPServer) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	if !f.checkBearer(w, r) {
		return
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	f.mu.Lock()
	f.closedConn = false
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.closedConn = true
		f.mu.Unlock()
	}()
	for {
		var req struct {
			ID        int64          `json:"id"`
			SessionID string         `json:"sessionId"`
			Method    string         `json:"method"`
			Params    map[string]any `json:"params"`
		}
		if err := conn.ReadJSON(&req); err != nil {
			return
		}
		switch req.Method {
		case "Target.createTarget":
			f.mu.Lock()
			f.createdTarget = true
			f.mu.Unlock()
			// A real browser announces targets as events; the client must
			// skip frames that carry a method but no id.
			_ = conn.WriteJSON(map[string]any{"method": "Target.targetCreated", "params": map[string]any{"targetInfo": map[string]any{"targetId": fakeCDPTargetID, "type": "page", "url": "about:blank"}}})
			f.respond(conn, req.ID, map[string]any{"targetId": fakeCDPTargetID})
		case "Target.attachToTarget":
			f.respond(conn, req.ID, map[string]any{"sessionId": fakeCDPSessionID})
		case "Target.closeTarget":
			f.mu.Lock()
			f.closedTarget = true
			f.mu.Unlock()
			f.respond(conn, req.ID, map[string]any{"success": true})
		case "Emulation.setUserAgentOverride":
			f.mu.Lock()
			f.state.uaOverride = req.Params
			f.mu.Unlock()
			f.respond(conn, req.ID, map[string]any{})
		case "Page.enable":
			f.respond(conn, req.ID, map[string]any{})
		case "Page.navigate":
			rawURL, _ := req.Params["url"].(string)
			parsed, parseErr := url.Parse(rawURL)
			if parseErr == nil && strings.HasSuffix(parsed.Hostname(), ".invalid") {
				f.respond(conn, req.ID, map[string]any{"frameId": "frame-1", "loaderId": "loader-1", "errorText": "net::ERR_NAME_NOT_RESOLVED"})
				continue
			}
			f.state.navigate(rawURL)
			_ = conn.WriteJSON(map[string]any{"method": "Page.frameNavigated", "params": map[string]any{"frame": map[string]any{"id": "frame-1", "url": rawURL}}})
			f.respond(conn, req.ID, map[string]any{"frameId": "frame-1", "loaderId": "loader-1"})
		case "Page.reload":
			f.respond(conn, req.ID, map[string]any{})
		case "Runtime.evaluate":
			expr, _ := req.Params["expression"].(string)
			f.respond(conn, req.ID, map[string]any{"result": map[string]any{"type": "object", "value": f.state.evaluateValue(expr)}})
		case "Page.captureScreenshot":
			imageBytes := f.state.png
			if format, _ := req.Params["format"].(string); format == "jpeg" {
				imageBytes = f.state.jpeg
			}
			f.respond(conn, req.ID, map[string]any{"data": base64.StdEncoding.EncodeToString(imageBytes)})
		case "Page.startScreencast":
			if f.screencastUnsupported {
				f.respondError(conn, req.ID, -32601, "method not found: Page.startScreencast")
				continue
			}
			f.mu.Lock()
			f.screencastStarted = true
			imageBytes := f.state.jpeg
			f.mu.Unlock()
			f.respond(conn, req.ID, map[string]any{})
			_ = conn.WriteJSON(map[string]any{
				"method": "Page.screencastFrame", "sessionId": fakeCDPSessionID,
				"params": map[string]any{
					"data":      base64.StdEncoding.EncodeToString(imageBytes),
					"sessionId": 1,
					"metadata":  map[string]any{"deviceWidth": 8, "deviceHeight": 6},
				},
			})
		case "Page.screencastFrameAck":
			sessionID, _ := req.Params["sessionId"].(float64)
			f.mu.Lock()
			f.screencastAcks = append(f.screencastAcks, int(sessionID))
			f.mu.Unlock()
			f.respond(conn, req.ID, map[string]any{})
		case "Page.stopScreencast":
			f.mu.Lock()
			f.screencastStopped = true
			f.mu.Unlock()
			f.respond(conn, req.ID, map[string]any{})
		case "Input.dispatchMouseEvent", "Input.insertText", "Input.dispatchKeyEvent":
			f.mu.Lock()
			f.inputCalls = append(f.inputCalls, map[string]any{"method": req.Method, "params": req.Params})
			f.mu.Unlock()
			f.respond(conn, req.ID, map[string]any{})
		case "Storage.getCookies":
			cookies := make([]any, 0)
			for _, cookie := range f.state.getCookies() {
				cookies = append(cookies, cookie)
			}
			f.respond(conn, req.ID, map[string]any{"cookies": cookies})
		case "Storage.setCookies":
			if raw, ok := req.Params["cookies"].([]any); ok {
				for _, entry := range raw {
					if cookie, ok := entry.(map[string]any); ok {
						f.state.setCookie(cookie)
					}
				}
			}
			f.respond(conn, req.ID, map[string]any{})
		case "DOMStorage.getDOMStorageItems":
			storageID, _ := req.Params["storageId"].(map[string]any)
			origin, _ := storageID["securityOrigin"].(string)
			entries := make([]any, 0)
			for _, entry := range f.state.storageItems(origin) {
				entries = append(entries, []any{entry[0], entry[1]})
			}
			f.respond(conn, req.ID, map[string]any{"entries": entries})
		case "DOMStorage.setDOMStorageItem":
			storageID, _ := req.Params["storageId"].(map[string]any)
			origin, _ := storageID["securityOrigin"].(string)
			key, _ := req.Params["key"].(string)
			value, _ := req.Params["value"].(string)
			f.state.setStorageItem(origin, key, value)
			f.respond(conn, req.ID, map[string]any{})
		default:
			f.respondError(conn, req.ID, -32601, "method not found: "+req.Method)
		}
	}
}

func (f *fakeCDPServer) respond(conn *websocket.Conn, id int64, result any) {
	_ = conn.WriteJSON(map[string]any{"id": id, "result": result})
}

func (f *fakeCDPServer) respondError(conn *websocket.Conn, id int64, code int, message string) {
	_ = conn.WriteJSON(map[string]any{"id": id, "error": map[string]any{"code": code, "message": message}})
}

func (f *fakeCDPServer) targetCreated() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.createdTarget
}

func (f *fakeCDPServer) targetClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closedTarget
}

// ---------------------------------------------------------------------------
// Fake MCP servers (real Streamable-HTTP JSON-RPC, two shapes)
// ---------------------------------------------------------------------------

type fakeMCPTool struct {
	Name        string
	Description string
	Props       []string
	Required    []string
}

func (tool fakeMCPTool) listEntry() map[string]any {
	props := map[string]any{}
	for _, name := range tool.Props {
		props[name] = map[string]any{"type": "string"}
	}
	return map[string]any{
		"name":        tool.Name,
		"description": tool.Description,
		"inputSchema": map[string]any{"type": "object", "properties": props, "required": tool.Required, "additionalProperties": false},
	}
}

type fakeMCPServer struct {
	// name is the serverInfo name: "obscura-mcp" (the real server's reported
	// name, probed from obscura 0.2.7) or "Playwright".
	name    string
	version string
	bearer  string
	// rejectsInitialized models the real Obscura server (probed: obscura-mcp
	// 0.2.7): a notifications/initialized frame is answered HTTP 200 with a
	// JSON-RPC -32600 error frame while the session keeps working. The client
	// must tolerate that rejection rather than fail the handshake.
	rejectsInitialized bool

	tools []fakeMCPTool
	// playwrightFiles serves the file-link result convention of the real
	// Playwright server: binary and storage outputs are written under the
	// workspace root and referenced with a markdown link.
	workspace string

	state *fakeBrowserState

	mu         sync.Mutex
	srv        *httptest.Server
	sessions   map[string]bool
	sessionSeq int
	notified   bool
	closed     bool
}

func newFakeMCPServer(t *testing.T, name, version, bearer string, rejectsInitialized bool, tools []fakeMCPTool, workspace string) *fakeMCPServer {
	t.Helper()
	f := &fakeMCPServer{
		name:               name,
		version:            version,
		bearer:             bearer,
		rejectsInitialized: rejectsInitialized,
		tools:              tools,
		workspace:          workspace,
		state:              newFakeBrowserState(testPNGBytes(t, 8, 6)),
		sessions:           map[string]bool{},
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func newFakePlaywrightMCP(t *testing.T, workspace string, storageCaps bool) *fakeMCPServer {
	tools := append([]fakeMCPTool{}, playwrightMCP083DefaultTools...)
	if storageCaps {
		tools = append(tools, playwrightMCP083StorageTools...)
	}
	return newFakeMCPServer(t, "Playwright", "1.64.0-alpha-1790635538000", "", false, tools, workspace)
}

func (f *fakeMCPServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if f.bearer != "" && r.Header.Get("Authorization") != "Bearer "+f.bearer {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req struct {
		ID     int             `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Method != "initialize" && r.Header.Get("Mcp-Session-Id") == "" {
		writeFakeRPCError(w, req.ID, -32600, "missing session id", http.StatusBadRequest)
		return
	}
	switch req.Method {
	case "initialize":
		f.mu.Lock()
		f.sessionSeq++
		sessionID := fmt.Sprintf("s-%d", f.sessionSeq)
		f.sessions[sessionID] = true
		f.mu.Unlock()
		w.Header().Set("Mcp-Session-Id", sessionID)
		writeFakeRPCResult(w, req.ID, map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": f.name, "version": f.version},
		})
	case "notifications/initialized":
		f.mu.Lock()
		f.notified = true
		f.mu.Unlock()
		if f.rejectsInitialized {
			// The real Obscura shape: 200 with an error frame, keep-alive
			// intact, later calls unaffected.
			writeFakeRPCError(w, req.ID, -32600, "Invalid Request", http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		entries := make([]any, 0, len(f.tools))
		for _, tool := range f.tools {
			entries = append(entries, tool.listEntry())
		}
		writeFakeRPCResult(w, req.ID, map[string]any{"tools": entries})
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeFakeRPCError(w, req.ID, -32700, "parse error", http.StatusOK)
			return
		}
		text, isErr := f.dispatch(params.Name, params.Arguments)
		writeFakeRPCResult(w, req.ID, map[string]any{
			"content": []any{map[string]any{"type": "text", "text": text}},
			"isError": isErr,
		})
	default:
		writeFakeRPCError(w, req.ID, -32601, "method not found", http.StatusOK)
	}
}

// dispatch answers one tool call in the shape of the server being faked:
// Obscura answers with JSON text blocks, Playwright with the real file-link
// conventions captured from the pinned 0.0.83 (screenshots and storage state
// are written under the workspace root and referenced with markdown links).
func (f *fakeMCPServer) dispatch(tool string, args map[string]any) (string, bool) {
	switch tool {
	case ToolNavigate:
		rawURL, _ := args["url"].(string)
		f.state.navigate(rawURL)
		return "Navigated to " + rawURL, false
	case ToolEvaluate:
		fn, _ := args["function"].(string)
		value := f.state.evaluateValue(fn)
		if value == nil {
			return "null", false
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return "null", false
		}
		return string(raw), false
	}
	if f.name == "Playwright" {
		return f.dispatchPlaywrightFileTool(tool, args)
	}
	return f.dispatchObscuraTool(tool, args)
}

func (f *fakeMCPServer) dispatchPlaywrightFileTool(tool string, args map[string]any) (string, bool) {
	filename, _ := args["filename"].(string)
	switch tool {
	case ToolScreenshot:
		if filename == "" || f.workspace == "" {
			return "screenshot filename or workspace is missing", true
		}
		path := filepath.Join(f.workspace, filename)
		if err := os.WriteFile(path, f.state.png, 0o600); err != nil {
			return "write screenshot failed", true
		}
		return "- [Screenshot of viewport](./" + filename + ")", false
	case ToolStorageState:
		if filename == "" || f.workspace == "" {
			return "storage state filename or workspace is missing", true
		}
		path := filepath.Join(f.workspace, filename)
		if err := os.WriteFile(path, f.state.storageStateJSON(), 0o600); err != nil {
			return "write storage state failed", true
		}
		return "- [Storage state](" + filename + ")", false
	case ToolSetStorageState:
		if filename == "" || f.workspace == "" {
			return "storage state filename or workspace is missing", true
		}
		path := filepath.Join(f.workspace, filename)
		raw, err := os.ReadFile(path)
		if err != nil {
			return "read storage state failed", true
		}
		if err := f.state.applyStorageState(raw); err != nil {
			return "apply storage state failed", true
		}
		return "Storage state restored from " + filename, false
	}
	return "unknown tool: " + tool, true
}

func (f *fakeMCPServer) dispatchObscuraTool(tool string, args map[string]any) (string, bool) {
	switch tool {
	case ToolScreenshot:
		raw, err := json.Marshal(map[string]any{
			"mime":   "image/png",
			"data":   base64.StdEncoding.EncodeToString(f.state.png),
			"width":  8,
			"height": 6,
		})
		if err != nil {
			return "encode screenshot failed", true
		}
		return string(raw), false
	case ToolStorageState:
		return string(f.state.storageStateJSON()), false
	case ToolSetStorageState:
		raw, err := json.Marshal(args["state"])
		if err != nil {
			return "encode storage state failed", true
		}
		if err := f.state.applyStorageState(raw); err != nil {
			return "apply storage state failed", true
		}
		return "storage state restored", false
	}
	return "unknown tool: " + tool, true
}

func (f *fakeMCPServer) initializedNotified() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.notified
}

func writeFakeRPCResult(w http.ResponseWriter, id int, result any) {
	raw, err := json.Marshal(result)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": json.RawMessage(raw)})
}

func writeFakeRPCError(w http.ResponseWriter, id, code int, message string, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}})
}

// ---------------------------------------------------------------------------
// Identity audit stub session
// ---------------------------------------------------------------------------

// identityStubSession is a Session whose Evaluate answers with a fixed probe
// payload. It stubs the session contract for AuditIdentity's pure logic; the
// transports themselves are never mocked (see the real-protocol fakes above).
type identityStubSession struct {
	probeJSON    string
	configuredUA string
	evalErr      error
}

func (s *identityStubSession) Capabilities() Capabilities             { return Capabilities{} }
func (s *identityStubSession) Navigate(context.Context, string) error { return nil }
func (s *identityStubSession) Screenshot(context.Context, ScreenshotOptions) (Artifact, error) {
	return Artifact{}, nil
}
func (s *identityStubSession) StorageState(context.Context) ([]byte, error)  { return nil, nil }
func (s *identityStubSession) SetStorageState(context.Context, []byte) error { return nil }
func (s *identityStubSession) Close(context.Context) error                   { return nil }
func (s *identityStubSession) ConfiguredUA() string                          { return s.configuredUA }

func (s *identityStubSession) Evaluate(context.Context, string) (json.RawMessage, error) {
	if s.evalErr != nil {
		return nil, s.evalErr
	}
	return json.RawMessage(s.probeJSON), nil
}

// identityForeignSession is a Session that does not expose the configured
// wire user agent, so the audit cannot perform the wire comparison. It is
// deliberately NOT built by embedding the stub, which would promote the
// ConfiguredUA method back onto the type.
type identityForeignSession struct {
	probeJSON string
}

func (s *identityForeignSession) Capabilities() Capabilities { return Capabilities{} }
func (s *identityForeignSession) Navigate(context.Context, string) error {
	return nil
}
func (s *identityForeignSession) Screenshot(context.Context, ScreenshotOptions) (Artifact, error) {
	return Artifact{}, nil
}
func (s *identityForeignSession) StorageState(context.Context) ([]byte, error) { return nil, nil }
func (s *identityForeignSession) SetStorageState(context.Context, []byte) error {
	return nil
}
func (s *identityForeignSession) Close(context.Context) error { return nil }

func (s *identityForeignSession) Evaluate(context.Context, string) (json.RawMessage, error) {
	return json.RawMessage(s.probeJSON), nil
}

func consistentChromeProbeJSON() string {
	return probeJSON(requestpolicy.DefaultAssessmentUserAgent, false, "Win32",
		[]map[string]string{{"brand": "Chromium", "version": "158"}, {"brand": "Google Chrome", "version": "158"}, {"brand": "Not-A.Brand", "version": "99"}},
		"Windows", boolPtr(false))
}

func probeJSON(userAgent string, webdriver bool, platform string, brands []map[string]string, hintsPlatform string, hintsMobile *bool) string {
	var rawBrands any
	if brands != nil {
		rawBrands = brands
	}
	var rawMobile any
	if hintsMobile != nil {
		rawMobile = *hintsMobile
	}
	raw, _ := json.Marshal(map[string]any{
		"userAgent":     userAgent,
		"webdriver":     webdriver,
		"platform":      platform,
		"brands":        rawBrands,
		"hintsPlatform": hintsPlatform,
		"hintsMobile":   rawMobile,
	})
	return string(raw)
}

// ---------------------------------------------------------------------------
// CDP backend tests
// ---------------------------------------------------------------------------

func TestObscuraCDPRejectsInvalidEndpoint(t *testing.T) {
	if _, err := NewObscuraCDP("://not-a-url"); err == nil {
		t.Fatal("NewObscuraCDP accepted an unparseable endpoint")
	}
	if _, err := NewObscuraCDP("ftp://127.0.0.1:9222"); err == nil {
		t.Fatal("NewObscuraCDP accepted a non-http endpoint scheme")
	}
}

func TestObscuraCDPStartRequiresSessionBearer(t *testing.T) {
	fake := newFakeCDPServer(t, "cdp-bearer-value", false)
	backend, err := NewObscuraCDP(fake.srv.URL)
	if err != nil {
		t.Fatalf("NewObscuraCDP: %v", err)
	}
	cfg := SessionConfig{Lease: newBrowserTestLease(t)}
	if _, err := backend.Start(context.Background(), cfg); !errors.Is(err, ErrBackendConfig) {
		t.Fatalf("Start without a CDP bearer = %v, want ErrBackendConfig", err)
	}
}

func TestObscuraCDPConnectRejectedWrongBearer(t *testing.T) {
	fake := newFakeCDPServer(t, "cdp-bearer-value", false)
	backend, err := NewObscuraCDP(fake.srv.URL)
	if err != nil {
		t.Fatalf("NewObscuraCDP: %v", err)
	}
	lease := newBrowserTestLease(t)
	cfg := SessionConfig{Lease: lease, BearerCDP: "not-the-bearer"}
	_, err = backend.Start(context.Background(), cfg)
	if !errors.Is(err, ErrCDPUnauthorized) {
		t.Fatalf("Start with wrong bearer = %v, want ErrCDPUnauthorized", err)
	}
	if strings.Contains(err.Error(), "cdp-bearer-value") || strings.Contains(err.Error(), "not-the-bearer") {
		t.Fatalf("Start error leaked a bearer: %q", err.Error())
	}
}

func TestObscuraCDPConnectRejectedWrongBearerWebSocket(t *testing.T) {
	// /json/version is left open here, so the only bearer gate is the
	// WebSocket upgrade: this proves the client sends the Authorization
	// header on the dial itself, and maps a 401 handshake to the typed
	// unauthorized error.
	fake := newFakeCDPServer(t, "cdp-bearer-value", true)
	backend, err := NewObscuraCDP(fake.srv.URL)
	if err != nil {
		t.Fatalf("NewObscuraCDP: %v", err)
	}
	lease := newBrowserTestLease(t)
	_, err = backend.Start(context.Background(), SessionConfig{Lease: lease, BearerCDP: "not-the-bearer"})
	if !errors.Is(err, ErrCDPUnauthorized) {
		t.Fatalf("Start with wrong bearer on the websocket = %v, want ErrCDPUnauthorized", err)
	}
	if strings.Contains(err.Error(), "cdp-bearer-value") || strings.Contains(err.Error(), "not-the-bearer") {
		t.Fatalf("Start error leaked a bearer: %q", err.Error())
	}
}

func TestObscuraCDPSessionNavigateAndEvaluate(t *testing.T) {
	fake := newFakeCDPServer(t, "cdp-bearer-value", false)
	backend, err := NewObscuraCDP(fake.srv.URL)
	if err != nil {
		t.Fatalf("NewObscuraCDP: %v", err)
	}
	if got, want := backend.Name(), "obscura-cdp"; got != want {
		t.Fatalf("Name() = %q, want %q", got, want)
	}
	lease := newBrowserTestLease(t)
	session, err := backend.Start(context.Background(), SessionConfig{Lease: lease, BearerCDP: "cdp-bearer-value"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer session.Close(context.Background())

	if err := session.Navigate(context.Background(), "https://scope.test/path?q=1"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	raw, err := session.Evaluate(context.Background(), "location.origin")
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	var origin string
	if err := json.Unmarshal(raw, &origin); err != nil {
		t.Fatalf("Evaluate result is not a JSON string: %s", string(raw))
	}
	if origin != "https://scope.test" {
		t.Fatalf("location.origin = %q, want %q", origin, "https://scope.test")
	}
	if !fake.targetCreated() {
		t.Fatal("session never created a CDP target")
	}
	if err := session.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !fake.targetClosed() {
		t.Fatal("Close left the CDP target open")
	}
}

func TestObscuraCDPSessionNavigateFailureTypedError(t *testing.T) {
	fake := newFakeCDPServer(t, "cdp-bearer-value", false)
	backend, err := NewObscuraCDP(fake.srv.URL)
	if err != nil {
		t.Fatalf("NewObscuraCDP: %v", err)
	}
	lease := newBrowserTestLease(t)
	session, err := backend.Start(context.Background(), SessionConfig{Lease: lease, BearerCDP: "cdp-bearer-value"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer session.Close(context.Background())

	err = session.Navigate(context.Background(), "https://target.invalid/")
	if !errors.Is(err, ErrNavigationFailed) {
		t.Fatalf("Navigate to an unresolvable host = %v, want ErrNavigationFailed", err)
	}
	if !strings.Contains(err.Error(), "net::ERR_NAME_NOT_RESOLVED") {
		t.Fatalf("Navigate error lost the CDP errorText: %q", err.Error())
	}
}

func TestObscuraCDPSessionScreenshotArtifact(t *testing.T) {
	fake := newFakeCDPServer(t, "cdp-bearer-value", false)
	backend, err := NewObscuraCDP(fake.srv.URL)
	if err != nil {
		t.Fatalf("NewObscuraCDP: %v", err)
	}
	lease := newBrowserTestLease(t)
	session, err := backend.Start(context.Background(), SessionConfig{Lease: lease, BearerCDP: "cdp-bearer-value"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer session.Close(context.Background())

	artifact, err := session.Screenshot(context.Background(), ScreenshotOptions{})
	if err != nil {
		t.Fatalf("Screenshot: %v", err)
	}
	if artifact.MIME != "image/png" {
		t.Fatalf("artifact MIME = %q, want image/png", artifact.MIME)
	}
	if artifact.Width != 8 || artifact.Height != 6 {
		t.Fatalf("artifact dimensions = %dx%d, want 8x6", artifact.Width, artifact.Height)
	}
	data, err := os.ReadFile(artifact.Path)
	if err != nil {
		t.Fatalf("read artifact %q: %v", artifact.Path, err)
	}
	if artifact.SHA256 != fmt.Sprintf("%x", sha256Sum(data)) {
		t.Fatal("artifact SHA256 does not match the bytes on disk")
	}
	info, err := os.Stat(artifact.Path)
	if err != nil {
		t.Fatalf("stat artifact: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("artifact mode = %v, want 0600", info.Mode().Perm())
	}
	if !strings.HasPrefix(artifact.Path, filepath.Join(lease.ArtifactRoot, "evidence")) {
		t.Fatalf("artifact path %q is not under the lease evidence root", artifact.Path)
	}
	if artifact.LeaseID != lease.ID || artifact.TaskID != lease.TaskID {
		t.Fatalf("artifact provenance = lease %d task %d, want lease %d task %d", artifact.LeaseID, artifact.TaskID, lease.ID, lease.TaskID)
	}
	if artifact.IntentID == nil || *artifact.IntentID != 41 {
		t.Fatalf("artifact IntentID = %v, want 41", artifact.IntentID)
	}
	if artifact.FindingID != nil {
		t.Fatalf("artifact FindingID = %v, want nil", artifact.FindingID)
	}
	if artifact.Source["backend"] != "obscura-cdp" {
		t.Fatalf("artifact source backend = %v, want obscura-cdp", artifact.Source["backend"])
	}
	if artifact.CreatedAt.IsZero() {
		t.Fatal("artifact CreatedAt is zero")
	}
}

func TestObscuraCDPStorageStateRoundTrip(t *testing.T) {
	fake := newFakeCDPServer(t, "cdp-bearer-value", false)
	backend, err := NewObscuraCDP(fake.srv.URL)
	if err != nil {
		t.Fatalf("NewObscuraCDP: %v", err)
	}
	lease := newBrowserTestLease(t)
	session, err := backend.Start(context.Background(), SessionConfig{Lease: lease, BearerCDP: "cdp-bearer-value"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer session.Close(context.Background())

	if got := session.Capabilities(); !got.StorageState {
		t.Fatalf("obscura-cdp Capabilities = %+v, want StorageState true", got)
	}

	// Before a navigation the page is on about:blank, whose origin is null:
	// storage state must fail honestly instead of exporting a bogus bucket.
	if _, err := session.StorageState(context.Background()); !errors.Is(err, ErrStorageStateUnavailable) {
		t.Fatalf("StorageState before navigation = %v, want ErrStorageStateUnavailable", err)
	}

	if err := session.Navigate(context.Background(), "https://scope.test/path"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	if err := session.SetStorageState(context.Background(), testStorageState()); err != nil {
		t.Fatalf("SetStorageState: %v", err)
	}
	got, err := session.StorageState(context.Background())
	if err != nil {
		t.Fatalf("StorageState: %v", err)
	}
	if canonStorageState(t, got) != canonStorageState(t, testStorageState()) {
		t.Fatalf("storage state round trip mismatch:\ngot  %s\nwant %s", canonStorageState(t, got), canonStorageState(t, testStorageState()))
	}
}

func TestObscuraCDPSetStorageStateRejectsInvalidJSON(t *testing.T) {
	fake := newFakeCDPServer(t, "cdp-bearer-value", false)
	backend, err := NewObscuraCDP(fake.srv.URL)
	if err != nil {
		t.Fatalf("NewObscuraCDP: %v", err)
	}
	lease := newBrowserTestLease(t)
	session, err := backend.Start(context.Background(), SessionConfig{Lease: lease, BearerCDP: "cdp-bearer-value"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer session.Close(context.Background())

	if err := session.SetStorageState(context.Background(), []byte("not json")); !errors.Is(err, ErrStorageStateInvalid) {
		t.Fatalf("SetStorageState with garbage = %v, want ErrStorageStateInvalid", err)
	}
}

func TestObscuraCDPLaunchArgsPrivateNetworkDefaultDeny(t *testing.T) {
	// Default deny: no --allow-private-network, no --proxy and no
	// --user-agent unless the session config explicitly provides them.
	cfg := SessionConfig{Lease: newBrowserTestLease(t)}
	args := obscuraCDPLaunchArgs(cfg)
	for _, arg := range args {
		if arg == "--allow-private-network" || arg == "--proxy" || arg == "--user-agent" {
			t.Fatalf("default launch args contain opt-in flag %q: %v", arg, args)
		}
	}

	cfg.AllowPrivateNetwork = true
	cfg.UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	cfg.Proxy = mustParseURL(t, "http://127.0.0.1:8080")
	args = obscuraCDPLaunchArgs(cfg)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--allow-private-network") {
		t.Fatalf("authorized launch args missing --allow-private-network: %v", args)
	}
	if strings.Count(joined, "--allow-private-network") != 1 {
		t.Fatalf("launch args repeat --allow-private-network: %v", args)
	}
	if !strings.Contains(joined, "--user-agent "+cfg.UA) {
		t.Fatalf("launch args missing the explicit user agent: %v", args)
	}
	if !strings.Contains(joined, "--proxy http://127.0.0.1:8080") {
		t.Fatalf("launch args missing the explicit proxy: %v", args)
	}
}

// ---------------------------------------------------------------------------
// Playwright MCP backend tests
// ---------------------------------------------------------------------------

func TestPlaywrightMCPDefaultToolListMatchesVerifiedCapture(t *testing.T) {
	// Guards the recorded capture of the Dockerfile-pinned 0.0.83 default
	// tool list: 25 tools, the navigation/evaluate/screenshot tools present,
	// and no storage-state tools (those need --caps storage).
	if got := len(playwrightMCP083DefaultTools); got != 25 {
		t.Fatalf("verified default tool list has %d tools, want 25", got)
	}
	names := map[string]bool{}
	for _, tool := range playwrightMCP083DefaultTools {
		names[tool.Name] = true
	}
	for _, required := range []string{ToolNavigate, ToolEvaluate, ToolScreenshot} {
		if !names[required] {
			t.Fatalf("verified default tool list is missing %s", required)
		}
	}
	if names[ToolStorageState] || names[ToolSetStorageState] {
		t.Fatal("verified default tool list must not contain storage-state tools; they require --caps storage")
	}
	if got := len(playwrightMCP083StorageTools); got != 2 {
		t.Fatalf("verified storage tool list has %d tools, want 2", got)
	}
}

func TestPlaywrightMCPHonestCapabilitiesFromVerifiedToolList(t *testing.T) {
	// The Dockerfile-pinned @playwright/mcp@0.0.83 serves 25 tools with
	// default capabilities and none of them exports storage state, so the
	// backend must report StorageState false and refuse with a typed error
	// instead of silently pretending to checkpoint.
	workspace := t.TempDir()
	fake := newFakePlaywrightMCP(t, workspace, false)
	backend, err := NewPlaywrightMCP(fake.srv.URL, workspace)
	if err != nil {
		t.Fatalf("NewPlaywrightMCP: %v", err)
	}
	if got, want := backend.Name(), "playwright-mcp"; got != want {
		t.Fatalf("Name() = %q, want %q", got, want)
	}
	lease := newBrowserTestLease(t)
	session, err := backend.Start(context.Background(), SessionConfig{Lease: lease})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer session.Close(context.Background())

	if got := session.Capabilities(); got.StorageState {
		t.Fatalf("playwright-mcp Capabilities = %+v, want StorageState false against the verified 0.0.83 default tool list", got)
	}
	if _, err := session.StorageState(context.Background()); !errors.Is(err, ErrStorageStateUnsupported) {
		t.Fatalf("StorageState without the storage capability = %v, want ErrStorageStateUnsupported", err)
	}
	if err := session.SetStorageState(context.Background(), testStorageState()); !errors.Is(err, ErrStorageStateUnsupported) {
		t.Fatalf("SetStorageState without the storage capability = %v, want ErrStorageStateUnsupported", err)
	}
}

func TestPlaywrightMCPSessionFlowPlaywrightShape(t *testing.T) {
	// The Playwright-shaped fake accepts the initialized notification (the
	// normal MCP handshake), so the flow proves the backend completes the
	// full handshake, sees the verified tool list, and drives the tools.
	workspace := t.TempDir()
	fake := newFakePlaywrightMCP(t, workspace, false)
	backend, err := NewPlaywrightMCP(fake.srv.URL, workspace)
	if err != nil {
		t.Fatalf("NewPlaywrightMCP: %v", err)
	}
	lease := newBrowserTestLease(t)
	cfg := SessionConfig{Lease: lease, UA: requestpolicy.DefaultAssessmentUserAgent}
	session, err := backend.Start(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer session.Close(context.Background())

	if !fake.initializedNotified() {
		t.Fatal("the backend never sent notifications/initialized to the Playwright-shaped server")
	}
	if err := session.Navigate(context.Background(), "https://scope.test/playwright"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	raw, err := session.Evaluate(context.Background(), identityProbeExpression)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatalf("Evaluate did not return JSON: %s", string(raw))
	}
	if probe["userAgent"] != requestpolicy.DefaultAssessmentUserAgent {
		t.Fatalf("probe userAgent = %v", probe["userAgent"])
	}

	artifact, err := session.Screenshot(context.Background(), ScreenshotOptions{FullPage: true})
	if err != nil {
		t.Fatalf("Screenshot: %v", err)
	}
	if artifact.MIME != "image/png" || artifact.Width != 8 || artifact.Height != 6 {
		t.Fatalf("playwright-mcp screenshot artifact = %+v", artifact)
	}
	data, err := os.ReadFile(artifact.Path)
	if err != nil {
		t.Fatalf("read artifact %q: %v", artifact.Path, err)
	}
	if artifact.SHA256 != fmt.Sprintf("%x", sha256Sum(data)) {
		t.Fatal("playwright-mcp artifact SHA256 does not match the bytes on disk")
	}
	if artifact.Source["backend"] != "playwright-mcp" {
		t.Fatalf("artifact source backend = %v, want playwright-mcp", artifact.Source["backend"])
	}
	if err := session.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestPlaywrightMCPStorageStateRoundTripWithStorageCaps(t *testing.T) {
	// Launched with --caps storage the pinned 0.0.83 serves the verified
	// browser_storage_state/browser_set_storage_state tools, so the session
	// reports the capability honestly and round-trips state through the
	// server's file-link convention.
	workspace := t.TempDir()
	fake := newFakePlaywrightMCP(t, workspace, true)
	backend, err := NewPlaywrightMCP(fake.srv.URL, workspace)
	if err != nil {
		t.Fatalf("NewPlaywrightMCP: %v", err)
	}
	lease := newBrowserTestLease(t)
	session, err := backend.Start(context.Background(), SessionConfig{Lease: lease})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer session.Close(context.Background())

	if got := session.Capabilities(); !got.StorageState {
		t.Fatalf("playwright-mcp storage-caps Capabilities = %+v, want StorageState true", got)
	}
	if err := session.SetStorageState(context.Background(), testStorageState()); err != nil {
		t.Fatalf("SetStorageState: %v", err)
	}
	got, err := session.StorageState(context.Background())
	if err != nil {
		t.Fatalf("StorageState: %v", err)
	}
	if canonStorageState(t, got) != canonStorageState(t, testStorageState()) {
		t.Fatalf("playwright-mcp storage state round trip mismatch:\ngot  %s\nwant %s", canonStorageState(t, got), canonStorageState(t, testStorageState()))
	}
}

func TestPlaywrightMCPRejectsInvalidWorkspace(t *testing.T) {
	if _, err := NewPlaywrightMCP("http://127.0.0.1:8930", "/nonexistent-workspace-dir"); err == nil {
		t.Fatal("NewPlaywrightMCP accepted a workspace directory that does not exist")
	}
	if _, err := NewPlaywrightMCP("://bad", t.TempDir()); err == nil {
		t.Fatal("NewPlaywrightMCP accepted an unparseable endpoint")
	}
}

// ---------------------------------------------------------------------------
// Identity audit tests
// ---------------------------------------------------------------------------

func TestAuditIdentityConsistentDefaultChrome(t *testing.T) {
	session := &identityStubSession{probeJSON: consistentChromeProbeJSON(), configuredUA: requestpolicy.DefaultAssessmentUserAgent}
	report, err := AuditIdentity(session)
	if err != nil {
		t.Fatalf("AuditIdentity: %v", err)
	}
	if !report.Consistent || report.Degraded || len(report.Warnings) != 0 {
		t.Fatalf("consistent identity reported %+v with warnings %v", report, report.Warnings)
	}
	if report.UserAgent != requestpolicy.DefaultAssessmentUserAgent {
		t.Fatalf("report userAgent = %q", report.UserAgent)
	}
	if report.Webdriver {
		t.Fatal("report webdriver = true")
	}
	if report.ClientHints == nil || report.ClientHints.Platform != "Windows" {
		t.Fatalf("report client hints = %+v", report.ClientHints)
	}
	if report.WireUserAgent != requestpolicy.DefaultAssessmentUserAgent {
		t.Fatalf("report wire userAgent = %q", report.WireUserAgent)
	}
}

func TestAuditIdentityFlagsWebdriver(t *testing.T) {
	session := &identityStubSession{
		probeJSON:    probeJSON(requestpolicy.DefaultAssessmentUserAgent, true, "Win32", nil, "", nil),
		configuredUA: requestpolicy.DefaultAssessmentUserAgent,
	}
	report, err := AuditIdentity(session)
	if err != nil {
		t.Fatalf("AuditIdentity: %v", err)
	}
	if report.Consistent || !report.Degraded {
		t.Fatalf("webdriver=true audit = %+v, want degraded", report)
	}
	if len(report.Warnings) == 0 || !strings.Contains(report.Warnings[0], "navigator.webdriver is true") {
		t.Fatalf("warnings = %v, want a navigator.webdriver warning", report.Warnings)
	}
}

func TestAuditIdentityFlagsHeadlessMarker(t *testing.T) {
	headlessUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/158.0.0.0 Safari/537.36"
	brands := []map[string]string{{"brand": "HeadlessChromium", "version": "158"}}
	session := &identityStubSession{
		probeJSON:    probeJSON(headlessUA, false, "Win32", brands, "Windows", boolPtr(false)),
		configuredUA: headlessUA,
	}
	report, err := AuditIdentity(session)
	if err != nil {
		t.Fatalf("AuditIdentity: %v", err)
	}
	if !report.Degraded {
		t.Fatalf("headless audit = %+v, want degraded", report)
	}
	joined := strings.Join(report.Warnings, "; ")
	if !strings.Contains(joined, "headless marker") {
		t.Fatalf("warnings = %v, want a headless marker warning", report.Warnings)
	}
}

func TestAuditIdentityFlagsHintMismatches(t *testing.T) {
	defaultUA := requestpolicy.DefaultAssessmentUserAgent
	matchingBrands := []map[string]string{{"brand": "Chromium", "version": "158"}, {"brand": "Google Chrome", "version": "158"}}
	cases := []struct {
		name    string
		probe   string
		wantSub string
	}{
		{
			name:    "brand version mismatch",
			probe:   probeJSON(defaultUA, false, "Win32", []map[string]string{{"brand": "Chromium", "version": "120"}, {"brand": "Google Chrome", "version": "120"}}, "Windows", boolPtr(false)),
			wantSub: "client hint brand version",
		},
		{
			name:    "chrome ua without client hints",
			probe:   probeJSON(defaultUA, false, "Win32", nil, "", nil),
			wantSub: "chrome-family user agent without client hints",
		},
		{
			name: "non-chrome ua carries chrome client hints",
			probe: probeJSON("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0", false, "Win32",
				matchingBrands, "Windows", boolPtr(false)),
			wantSub: "non-chrome user agent carries client hints",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			session := &identityStubSession{probeJSON: tc.probe, configuredUA: defaultUA}
			if tc.name == "non-chrome ua carries chrome client hints" {
				session.configuredUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0"
			}
			report, err := AuditIdentity(session)
			if err != nil {
				t.Fatalf("AuditIdentity: %v", err)
			}
			if !report.Degraded {
				t.Fatalf("%s: report = %+v, want degraded", tc.name, report)
			}
			joined := strings.Join(report.Warnings, "; ")
			if !strings.Contains(joined, tc.wantSub) {
				t.Fatalf("%s: warnings = %v, want one containing %q", tc.name, report.Warnings, tc.wantSub)
			}
		})
	}
}

func TestAuditIdentityFlagsUserAgentMismatch(t *testing.T) {
	session := &identityStubSession{
		probeJSON:    probeJSON(requestpolicy.DefaultAssessmentUserAgent, false, "Win32", nil, "", nil),
		configuredUA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
	}
	report, err := AuditIdentity(session)
	if err != nil {
		t.Fatalf("AuditIdentity: %v", err)
	}
	if !report.Degraded {
		t.Fatal("wire/navigator mismatch was not flagged")
	}
	joined := strings.Join(report.Warnings, "; ")
	if !strings.Contains(joined, "wire user agent") {
		t.Fatalf("warnings = %v, want a wire user agent warning", report.Warnings)
	}
}

func TestAuditIdentityFlagsPlatformMismatches(t *testing.T) {
	defaultUA := requestpolicy.DefaultAssessmentUserAgent
	brands := []map[string]string{{"brand": "Chromium", "version": "158"}, {"brand": "Google Chrome", "version": "158"}}
	cases := []struct {
		name    string
		probe   string
		wantSub string
	}{
		{
			name:    "client hints platform mismatch",
			probe:   probeJSON(defaultUA, false, "Win32", brands, "Android", boolPtr(false)),
			wantSub: "client hints platform",
		},
		{
			name:    "navigator platform mismatch",
			probe:   probeJSON(defaultUA, false, "Linux x86_64", brands, "Windows", boolPtr(false)),
			wantSub: "navigator.platform",
		},
		{
			name:    "mobile hints on a desktop user agent",
			probe:   probeJSON(defaultUA, false, "Win32", brands, "Windows", boolPtr(true)),
			wantSub: "mobile",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			session := &identityStubSession{probeJSON: tc.probe, configuredUA: defaultUA}
			report, err := AuditIdentity(session)
			if err != nil {
				t.Fatalf("AuditIdentity: %v", err)
			}
			if !report.Degraded {
				t.Fatalf("%s: report = %+v, want degraded", tc.name, report)
			}
			joined := strings.Join(report.Warnings, "; ")
			if !strings.Contains(joined, tc.wantSub) {
				t.Fatalf("%s: warnings = %v, want one containing %q", tc.name, report.Warnings, tc.wantSub)
			}
		})
	}
}

func TestAuditIdentityWithoutWireProvider(t *testing.T) {
	// A session that cannot report its configured wire user agent cannot
	// prove the wire leg of the invariant; the audit says so instead of
	// silently skipping it.
	session := &identityForeignSession{probeJSON: consistentChromeProbeJSON()}
	report, err := AuditIdentity(session)
	if err != nil {
		t.Fatalf("AuditIdentity: %v", err)
	}
	if !report.Degraded {
		t.Fatalf("report = %+v, want degraded for the missing wire comparison", report)
	}
	joined := strings.Join(report.Warnings, "; ")
	if !strings.Contains(joined, "configured wire user agent is unavailable") {
		t.Fatalf("warnings = %v, want the unavailable wire comparison warning", report.Warnings)
	}
}

func TestAuditIdentityEvaluateErrorPropagates(t *testing.T) {
	session := &identityStubSession{evalErr: errors.New("page crashed")}
	if _, err := AuditIdentity(session); err == nil {
		t.Fatal("AuditIdentity swallowed the evaluate error")
	}
}

func TestAuditIdentityProbeIsDataOnly(t *testing.T) {
	// The probe reads navigator state only: no network, no storage mutation,
	// no cookie access, no dialog interaction. It must stay a fixed,
	// side-effect-free expression.
	for _, forbidden := range []string{"fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "document.cookie", "localStorage", "sessionStorage", "postMessage", "window.open", "Notification"} {
		if strings.Contains(identityProbeExpression, forbidden) {
			t.Fatalf("identity probe touches %q, which is not read-only navigation data", forbidden)
		}
	}
	for _, required := range []string{"navigator.userAgent", "navigator.webdriver", "navigator.platform", "userAgentData"} {
		if !strings.Contains(identityProbeExpression, required) {
			t.Fatalf("identity probe does not observe %s", required)
		}
	}
}

func TestAuditIdentityThroughObscuraCDPSession(t *testing.T) {
	fake := newFakeCDPServer(t, "cdp-bearer-value", false)
	backend, err := NewObscuraCDP(fake.srv.URL)
	if err != nil {
		t.Fatalf("NewObscuraCDP: %v", err)
	}
	lease := newBrowserTestLease(t)

	t.Run("default chrome identity", func(t *testing.T) {
		// Pin the global UA policy so the resolved default is deterministic
		// regardless of the environment this test runs in.
		t.Setenv("OBSIDRA_HTTP_USER_AGENT", requestpolicy.DefaultAssessmentUserAgent)
		session, err := backend.Start(context.Background(), SessionConfig{Lease: lease, BearerCDP: "cdp-bearer-value"})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer session.Close(context.Background())
		report, err := AuditIdentity(session)
		if err != nil {
			t.Fatalf("AuditIdentity: %v", err)
		}
		if !report.Consistent || report.Degraded {
			t.Fatalf("default identity audit = %+v, warnings %v", report, report.Warnings)
		}
	})

	t.Run("explicit chrome override with matching hints", func(t *testing.T) {
		ua := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
		session, err := backend.Start(context.Background(), SessionConfig{Lease: lease, BearerCDP: "cdp-bearer-value", UA: ua})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer session.Close(context.Background())
		report, err := AuditIdentity(session)
		if err != nil {
			t.Fatalf("AuditIdentity: %v", err)
		}
		if !report.Consistent || report.Degraded {
			t.Fatalf("linux chrome override audit = %+v, warnings %v", report, report.Warnings)
		}
		if report.ClientHints == nil {
			t.Fatal("linux chrome override lost its client hints")
		}
		for _, brand := range report.ClientHints.Brands {
			if strings.Contains(brand.Brand, "Chrome") && brand.Version != "120" {
				t.Fatalf("chrome hint brand version = %q, want 120", brand.Version)
			}
		}
	})

	t.Run("deliberate non-chrome override carries no chrome hints", func(t *testing.T) {
		ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0"
		session, err := backend.Start(context.Background(), SessionConfig{Lease: lease, BearerCDP: "cdp-bearer-value", UA: ua})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer session.Close(context.Background())
		report, err := AuditIdentity(session)
		if err != nil {
			t.Fatalf("AuditIdentity: %v", err)
		}
		if !report.Consistent || report.Degraded {
			t.Fatalf("firefox override audit = %+v, warnings %v", report, report.Warnings)
		}
		if report.ClientHints != nil {
			t.Fatalf("firefox override carries client hints: %+v", report.ClientHints)
		}
	})
}

func TestAuditIdentityThroughPlaywrightMCPSession(t *testing.T) {
	workspace := t.TempDir()
	fake := newFakePlaywrightMCP(t, workspace, false)
	backend, err := NewPlaywrightMCP(fake.srv.URL, workspace)
	if err != nil {
		t.Fatalf("NewPlaywrightMCP: %v", err)
	}
	lease := newBrowserTestLease(t)
	session, err := backend.Start(context.Background(), SessionConfig{Lease: lease, UA: requestpolicy.DefaultAssessmentUserAgent})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer session.Close(context.Background())
	report, err := AuditIdentity(session)
	if err != nil {
		t.Fatalf("AuditIdentity: %v", err)
	}
	if !report.Consistent || report.Degraded {
		t.Fatalf("playwright identity audit = %+v, warnings %v", report, report.Warnings)
	}
}

// ---------------------------------------------------------------------------
// Artifact tests
// ---------------------------------------------------------------------------

func TestArtifactOptionalIDsNormalizeZeroToNil(t *testing.T) {
	lease := newBrowserTestLease(t)
	lease.IntentID = int64Ptr(0) // 0 must normalize to nil, never anchor intent 0
	lease.FindingID = int64Ptr(19)
	leaseID, taskID, intentID, findingID := artifactProvenance(lease)
	if leaseID != lease.ID || taskID != lease.TaskID {
		t.Fatalf("provenance ids = %d/%d, want %d/%d", leaseID, taskID, lease.ID, lease.TaskID)
	}
	if intentID != nil {
		t.Fatalf("zero IntentID normalized to %v, want nil", *intentID)
	}
	if findingID == nil || *findingID != 19 {
		t.Fatalf("FindingID = %v, want 19", findingID)
	}

	lease.IntentID = nil
	_, _, intentID, _ = artifactProvenance(lease)
	if intentID != nil {
		t.Fatalf("absent IntentID normalized to %v, want nil", *intentID)
	}
}

func TestPNGDimensions(t *testing.T) {
	data := testPNGBytes(t, 13, 7)
	width, height, err := pngDimensions(data)
	if err != nil {
		t.Fatalf("pngDimensions: %v", err)
	}
	if width != 13 || height != 7 {
		t.Fatalf("pngDimensions = %dx%d, want 13x7", width, height)
	}
	if _, _, err := pngDimensions([]byte("not a png")); err == nil {
		t.Fatal("pngDimensions accepted garbage")
	}
	if _, _, err := pngDimensions(data[:10]); err == nil {
		t.Fatal("pngDimensions accepted a truncated png")
	}
}

// ---------------------------------------------------------------------------
// Secret canary tests
// ---------------------------------------------------------------------------

func TestSessionConfigRedactsBearersEverywhere(t *testing.T) {
	const cdpCanary = "canary-cdp-bearer-0123456789abcdef"
	const mcpCanary = "canary-mcp-bearer-fedcba9876543210"
	cfg := SessionConfig{
		Lease:     newBrowserTestLease(t),
		UA:        requestpolicy.DefaultAssessmentUserAgent,
		BearerCDP: cdpCanary,
		BearerMCP: mcpCanary,
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal SessionConfig: %v", err)
	}
	for _, surface := range []string{
		string(raw),
		fmt.Sprintf("%v", cfg),
		fmt.Sprintf("%+v", cfg),
		fmt.Sprintf("%s", cfg),
		fmt.Sprintf("%d %s", 1, cfg),
	} {
		if strings.Contains(surface, cdpCanary) || strings.Contains(surface, mcpCanary) {
			t.Fatalf("SessionConfig leaked a bearer on surface %q", surface)
		}
		if strings.Contains(surface, "BearerCDP") || strings.Contains(surface, "BearerMCP") {
			t.Fatalf("SessionConfig serialized a bearer field name on surface %q", surface)
		}
	}
}

func TestSessionCanaryAbsentFromAllSurfaces(t *testing.T) {
	const cdpCanary = "canary-cdp-bearer-0123456789abcdef"
	const mcpCanary = "canary-mcp-bearer-fedcba9876543210"
	const wrongBearer = "wrong-bearer-aaaaaaaaaaaaaaaa"
	var surfaces []string
	add := func(surface string) {
		surfaces = append(surfaces, surface)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// --- Obscura CDP: failed auth surfaces, then a live canary session ---
	cdpFake := newFakeCDPServer(t, cdpCanary, false)
	cdpBackend, err := NewObscuraCDP(cdpFake.srv.URL)
	if err != nil {
		t.Fatalf("NewObscuraCDP: %v", err)
	}
	lease := newBrowserTestLease(t)
	_, err = cdpBackend.Start(ctx, SessionConfig{Lease: lease, BearerCDP: wrongBearer})
	add(fmt.Sprintf("cdp wrong bearer error: %v", err))
	if err == nil {
		t.Fatal("cdp Start with a wrong bearer unexpectedly succeeded")
	}
	session, err := cdpBackend.Start(ctx, SessionConfig{Lease: lease, BearerCDP: cdpCanary})
	if err != nil {
		t.Fatalf("cdp Start: %v", err)
	}
	if err := session.Navigate(ctx, "https://scope.test/canary"); err != nil {
		add(fmt.Sprintf("cdp navigate error: %v", err))
		t.Fatalf("cdp Navigate: %v", err)
	}
	if err := session.Navigate(ctx, "https://broken.invalid/"); err == nil {
		t.Fatal("navigate to an invalid host unexpectedly succeeded")
	} else {
		add(fmt.Sprintf("cdp navigate failure error: %v", err))
	}
	artifact, err := session.Screenshot(ctx, ScreenshotOptions{})
	if err != nil {
		t.Fatalf("cdp Screenshot: %v", err)
	}
	artifactRaw, _ := json.Marshal(artifact)
	surfaces = append(surfaces, string(artifactRaw))
	if err := session.SetStorageState(ctx, testStorageState()); err != nil {
		t.Fatalf("cdp SetStorageState: %v", err)
	}
	state, err := session.StorageState(ctx)
	if err != nil {
		t.Fatalf("cdp StorageState: %v", err)
	}
	surfaces = append(surfaces, string(state))
	report, err := AuditIdentity(session)
	if err != nil {
		t.Fatalf("cdp AuditIdentity: %v", err)
	}
	reportRaw, _ := json.Marshal(report)
	surfaces = append(surfaces, string(reportRaw))
	surfaces = append(surfaces, fmt.Sprintf("%v", session), fmt.Sprintf("%+v", session))
	cfgRaw, _ := json.Marshal(SessionConfig{Lease: lease, BearerCDP: cdpCanary, BearerMCP: mcpCanary})
	surfaces = append(surfaces, string(cfgRaw))
	if err := session.Close(ctx); err != nil {
		t.Fatalf("cdp Close: %v", err)
	}

	// --- Playwright MCP has no bearer by design; its surfaces stay clean ---
	workspace := t.TempDir()
	pwFake := newFakePlaywrightMCP(t, workspace, false)
	pwBackend, err := NewPlaywrightMCP(pwFake.srv.URL, workspace)
	if err != nil {
		t.Fatalf("NewPlaywrightMCP: %v", err)
	}
	pwSession, err := pwBackend.Start(ctx, SessionConfig{Lease: lease, UA: requestpolicy.DefaultAssessmentUserAgent})
	if err != nil {
		t.Fatalf("playwright Start: %v", err)
	}
	pwArtifact, err := pwSession.Screenshot(ctx, ScreenshotOptions{})
	if err != nil {
		t.Fatalf("playwright Screenshot: %v", err)
	}
	pwArtifactRaw, _ := json.Marshal(pwArtifact)
	surfaces = append(surfaces, string(pwArtifactRaw))
	surfaces = append(surfaces, fmt.Sprintf("%+v", pwSession))
	if err := pwSession.Close(ctx); err != nil {
		t.Fatalf("playwright Close: %v", err)
	}

	for i, surface := range surfaces {
		if strings.Contains(surface, cdpCanary) {
			t.Fatalf("surface %d leaked the CDP canary: %q", i, surface)
		}
		if strings.Contains(surface, mcpCanary) {
			t.Fatalf("surface %d leaked the MCP canary: %q", i, surface)
		}
		if strings.Contains(surface, wrongBearer) {
			t.Fatalf("surface %d leaked the wrong-bearer value: %q", i, surface)
		}
	}
}
