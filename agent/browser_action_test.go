package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"obsidra-sdk/agentcore"
	"obsidra-sdk/llm"
	acperm "obsidra-sdk/permission"
	"obsidra-sdk/tool"
	"obsidra/browser"
	"obsidra/db"
	"obsidra/intercept"
	"obsidra/mcphttp"
)

// matrixSensitiveActions is the sensitive half of the verified
// @playwright/mcp@0.0.83 tool vocabulary (see browser/policy.go for the
// ledger). The matrix below proves every one of them is denied without
// authorization in every production context, even under ModeBypass.
var matrixSensitiveActions = []string{
	"browser_evaluate", "browser_run_code_unsafe",
	"browser_click",
	"browser_fill_form", "browser_type", "browser_press_key", "browser_select_option",
	"browser_file_upload", "browser_drop",
	"browser_cookie_set", "browser_cookie_delete", "browser_cookie_clear",
	"browser_set_storage_state",
	"browser_localstorage_set", "browser_localstorage_delete", "browser_localstorage_clear",
	"browser_sessionstorage_set", "browser_sessionstorage_delete", "browser_sessionstorage_clear",
}

// browserFakeMCP serves the Streamable HTTP JSON-RPC handshake plus a real
// tools/list for the browser vocabulary, and records every tools/call that
// reaches the (fake) browser backend.
type browserFakeMCP struct {
	mu     sync.Mutex
	srv    *httptest.Server
	calls  []string
	nextID int
}

func newBrowserFakeMCP(t *testing.T) *browserFakeMCP {
	t.Helper()
	f := &browserFakeMCP{}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *browserFakeMCP) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID     int             `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	switch req.Method {
	case "initialize":
		f.write(w, req.ID, map[string]any{"serverInfo": map[string]any{"name": "Playwright-fake", "version": "0.0.83"}})
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		served := append([]string{}, matrixSensitiveActions...)
		served = append(served, "browser_navigate", "browser_take_screenshot")
		entries := make([]any, 0, len(served))
		for _, name := range served {
			entries = append(entries, map[string]any{
				"name":        name,
				"description": "browser fake tool " + name,
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
			})
		}
		f.write(w, req.ID, map[string]any{"tools": entries})
	case "tools/call":
		var params struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(req.Params, &params)
		f.mu.Lock()
		f.calls = append(f.calls, params.Name)
		f.mu.Unlock()
		f.write(w, req.ID, map[string]any{
			"content": []any{map[string]any{"type": "text", "text": "called " + params.Name}},
			"isError": false,
		})
	default:
		f.write(w, req.ID, map[string]any{})
	}
}

func (f *browserFakeMCP) write(w http.ResponseWriter, id int, result any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (f *browserFakeMCP) resetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

func (f *browserFakeMCP) backendCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.calls...)
}

// wrappedBrowserTools connects one mcphttp client to the fake browser MCP and
// returns its wrapped tools keyed by full name (mcp__server__tool).
func wrappedBrowserTools(t *testing.T, backend *browserFakeMCP) map[string]tool.CoreTool {
	t.Helper()
	client, err := mcphttp.New(t.Context(), "browser", backend.srv.URL, nil, false)
	if err != nil {
		t.Fatalf("mcphttp.New: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	tools, err := client.Tools(t.Context())
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	out := map[string]tool.CoreTool{}
	for _, coreTool := range tools {
		out[coreTool.Name()] = coreTool
	}
	return out
}

// driveBrowserToolUse runs one production-shaped agent turn whose only tool
// call is the named tool, and returns the resulting tool_result activity.
// deferred drives the call through ExecuteExtraTool (the nested/deferred MCP
// path) instead of a direct tool_use.
func driveBrowserToolUse(t *testing.T, tools map[string]tool.CoreTool, productionContext, toolName string, raw json.RawMessage, mode acperm.Mode, deferred bool) db.Activity {
	t.Helper()
	coreTool, ok := tools[toolName]
	if !ok {
		t.Fatalf("wrapped tool %q was not served", toolName)
	}
	emittedName, emittedInput := toolName, string(raw)
	if deferred {
		emittedName = "ExecuteExtraTool"
		wrapped, err := json.Marshal(map[string]any{"tool_name": toolName, "params": json.RawMessage(raw)})
		if err != nil {
			t.Fatalf("marshal deferred input: %v", err)
		}
		emittedInput = string(wrapped)
	}
	turn := 0
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		turn++
		var events []llm.StreamEvent
		if turn == 1 {
			events = []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "preparing browser action"},
				{Type: llm.SEToolUseStart, ToolID: "browser-matrix-probe", ToolName: emittedName},
				{Type: llm.SEToolInputJSON, Text: emittedInput},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		} else {
			events = []llm.StreamEvent{
				{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 1}},
				{Type: llm.SETextDelta, Text: "finished"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 1}},
			}
		}
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}}
	opts := agentcore.Options{
		Provider: provider, Tools: []tool.CoreTool{coreTool}, PermissionMode: mode,
		CanUseTool: func(context.Context, string, json.RawMessage, acperm.Context) acperm.Decision {
			return acperm.Allowed()
		},
		WorkingDir: t.TempDir(), MaxTurns: 2,
	}
	if deferred {
		opts.DeferredTools = []string{toolName}
		opts.UnlockSet = tool.NewUnlockSet(toolName)
	}
	var results []db.Activity
	ctx := intercept.WithTaskContext(context.Background(), "", productionContext, nil)
	if _, _, err := captureRun(ctx, opts, "exercise browser action", func(activity db.Activity) {
		if activity.Kind == "tool_result" {
			results = append(results, activity)
		}
	}); err != nil {
		t.Fatalf("captureRun failed: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("tool results = %d, want exactly one", len(results))
	}
	return results[0]
}

func TestAuthorizeBrowserActionHookAccessorsMirrorHostHooks(t *testing.T) {
	prior := CurrentAuthorizeBrowserAction()
	t.Cleanup(func() { SetAuthorizeBrowserAction(prior) })

	SetAuthorizeBrowserAction(nil)
	if CurrentAuthorizeBrowserAction() != nil {
		t.Fatal("cleared hook must read as nil")
	}
	SetAuthorizeBrowserAction(func(context.Context, string, json.RawMessage) browser.ActionDecision {
		return browser.ActionDenied("probe")
	})
	installed := CurrentAuthorizeBrowserAction()
	if installed == nil {
		t.Fatal("setter did not install the hook")
	}
	if decision := installed(t.Context(), "browser_evaluate", nil); decision.Allowed || decision.Message != "probe" {
		t.Fatalf("installed hook decision = %+v, want the probe verdict", decision)
	}
	SetAuthorizeBrowserAction(nil)
	if CurrentAuthorizeBrowserAction() != nil {
		t.Fatal("setter did not clear the hook")
	}
}

func TestAuthorizeBrowserActionHookSwapIsSynchronized(t *testing.T) {
	prior := CurrentAuthorizeBrowserAction()
	t.Cleanup(func() { SetAuthorizeBrowserAction(prior) })

	SetAuthorizeBrowserAction(func(context.Context, string, json.RawMessage) browser.ActionDecision {
		return browser.ActionAllowedWithToken("tok")
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			SetAuthorizeBrowserAction(func(context.Context, string, json.RawMessage) browser.ActionDecision {
				return browser.ActionApprovalRequired("op", "ask")
			})
		}
	}()
	for i := 0; i < 200; i++ {
		if CurrentAuthorizeBrowserAction() == nil {
			t.Error("hook read as nil during a swap")
		}
	}
	<-done
}

func TestBrowserSensitiveCallFilterFailsClosedWithoutAuthorizer(t *testing.T) {
	prior := CurrentAuthorizeBrowserAction()
	t.Cleanup(func() { SetAuthorizeBrowserAction(prior) })
	SetAuthorizeBrowserAction(nil)

	filter := BrowserSensitiveCallFilter()

	if verdict := filter(t.Context(), "browser", "browser_navigate", json.RawMessage(`{}`)); verdict.Sensitive {
		t.Fatalf("ordinary tool verdict = %+v, want not sensitive (landing covered by the navigation gate)", verdict)
	}
	verdict := filter(t.Context(), "browser", "browser_evaluate", json.RawMessage(`{"function":"1"}`))
	if !verdict.Sensitive || verdict.Allowed {
		t.Fatalf("sensitive tool without authorizer = %+v, want fail-closed denial", verdict)
	}
	if !strings.Contains(verdict.Reason, "not authorized") {
		t.Fatalf("denial reason = %q, want the fail-closed message", verdict.Reason)
	}
}

func TestBrowserSensitiveCallFilterMapsDecisionsToVerdicts(t *testing.T) {
	prior := CurrentAuthorizeBrowserAction()
	t.Cleanup(func() { SetAuthorizeBrowserAction(prior) })

	filter := BrowserSensitiveCallFilter()

	var gotAction string
	var gotMetadata json.RawMessage
	SetAuthorizeBrowserAction(func(_ context.Context, action string, metadata json.RawMessage) browser.ActionDecision {
		gotAction, gotMetadata = action, append(json.RawMessage(nil), metadata...)
		return browser.ActionApprovalRequired("op-41", "approval pending")
	})
	verdict := filter(t.Context(), "browser", "browser_type", json.RawMessage(`{"target":"a","text":"hi"}`))
	if !verdict.Sensitive || verdict.Allowed {
		t.Fatalf("approval_required verdict = %+v, want denied pending approval", verdict)
	}
	if !strings.Contains(verdict.Reason, "APPROVAL_REQUIRED") || !strings.Contains(verdict.Reason, "op-41") {
		t.Fatalf("approval reason = %q, want APPROVAL_REQUIRED naming the operation", verdict.Reason)
	}
	if gotAction != "browser_type" || string(gotMetadata) != `{"target":"a","text":"hi"}` {
		t.Fatalf("authorizer saw (%q, %s), want the raw action and tool input", gotAction, gotMetadata)
	}

	SetAuthorizeBrowserAction(func(context.Context, string, json.RawMessage) browser.ActionDecision {
		return browser.ActionAllowedWithToken("signed-token")
	})
	if verdict := filter(t.Context(), "browser", "browser_type", json.RawMessage(`{}`)); !verdict.Sensitive || !verdict.Allowed {
		t.Fatalf("allowed verdict = %+v, want authorized", verdict)
	}

	SetAuthorizeBrowserAction(func(context.Context, string, json.RawMessage) browser.ActionDecision {
		return browser.ActionDenied("rejected by operator")
	})
	if verdict := filter(t.Context(), "browser", "browser_type", json.RawMessage(`{}`)); !verdict.Sensitive || verdict.Allowed || !strings.Contains(verdict.Reason, "rejected by operator") {
		t.Fatalf("denied verdict = %+v, want the rejection to fail closed", verdict)
	}
}

func TestBrowserSensitiveCallFilterScopesNavigateURLsAndNormalizesPrefix(t *testing.T) {
	priorNav := BrowserNavigationCheck
	priorAuth := CurrentAuthorizeBrowserAction()
	t.Cleanup(func() {
		SetBrowserNavigationCheck(priorNav)
		SetAuthorizeBrowserAction(priorAuth)
	})
	SetBrowserNavigationCheck(func(_ context.Context, rawURL string) error {
		if strings.Contains(rawURL, "allowed.example") {
			return nil
		}
		return fmt.Errorf("host is outside scope")
	})
	filter := BrowserSensitiveCallFilter()
	if verdict := filter(t.Context(), "browser", "browser_navigate", json.RawMessage(`{"url":"https://allowed.example/x"}`)); verdict.Sensitive {
		t.Fatalf("allowed navigate verdict = %+v, want pass", verdict)
	}
	if verdict := filter(t.Context(), "browser", "browser_navigate", json.RawMessage(`{"url":"https://evil.example/x"}`)); !verdict.Sensitive || verdict.Allowed {
		t.Fatalf("out-of-scope navigate verdict = %+v, want refusal", verdict)
	}
	if verdict := filter(t.Context(), "browser", "browser_navigate", json.RawMessage(`{}`)); !verdict.Sensitive || verdict.Allowed {
		t.Fatalf("URL-less navigate verdict = %+v, want refusal", verdict)
	}
	// The stdio wrapper passes the prefixed name; it must still match the
	// sensitive-action vocabulary (and reach the authorizer with the bare name).
	var gotAction string
	SetAuthorizeBrowserAction(func(_ context.Context, action string, _ json.RawMessage) browser.ActionDecision {
		gotAction = action
		return browser.ActionDenied("denied")
	})
	verdict := filter(t.Context(), "browser", "mcp__browser__browser_evaluate", json.RawMessage(`{}`))
	if !verdict.Sensitive || verdict.Allowed || gotAction != "browser_evaluate" {
		t.Fatalf("prefixed evaluate verdict = %+v action=%q, want denied with bare action", verdict, gotAction)
	}
}

func TestBrowserSensitiveNestedMCPMatrixNeedsExplicitAuthorization(t *testing.T) {
	priorHook := CurrentAuthorizeBrowserAction()
	priorFilter := mcphttp.CurrentSensitiveCallFilter()
	t.Cleanup(func() {
		SetAuthorizeBrowserAction(priorHook)
		mcphttp.SetSensitiveCallFilter(priorFilter)
	})

	backend := newBrowserFakeMCP(t)
	tools := wrappedBrowserTools(t, backend)

	// The production wiring installs exactly this filter: browser-keyed by
	// the verified tool vocabulary, enforced inside the mcphttp wrap.
	mcphttp.SetSensitiveCallFilter(BrowserSensitiveCallFilter())

	for _, productionContext := range []string{"worker", "mainagent", "chat"} {
		for _, rawName := range matrixSensitiveActions {
			fullName := mcphttp.ToolName("browser", rawName)
			t.Run(productionContext+"/"+rawName, func(t *testing.T) {
				// No authorizer installed: the sensitive call must be
				// denied even though the loop runs in ModeBypass, and the
				// browser backend must never see it.
				SetAuthorizeBrowserAction(nil)
				backend.resetCalls()
				denied := driveBrowserToolUse(t, tools, productionContext, fullName, json.RawMessage(`{}`), acperm.ModeBypass, false)
				if !denied.IsError {
					t.Fatalf("ModeBypass bypassed missing browser authorization: %+v", denied)
				}
				if !strings.Contains(denied.Detail, "not authorized") {
					t.Fatalf("denial detail = %q, want the fail-closed authorization message", denied.Detail)
				}
				if calls := backend.backendCalls(); len(calls) != 0 {
					t.Fatalf("unauthorized %s reached the browser backend: %v", rawName, calls)
				}

				// An explicit allowed decision authorizes exactly this call.
				var authorizedAction string
				SetAuthorizeBrowserAction(func(_ context.Context, action string, _ json.RawMessage) browser.ActionDecision {
					authorizedAction = action
					return browser.ActionAllowedWithToken("matrix-signed-token")
				})
				backend.resetCalls()
				allowed := driveBrowserToolUse(t, tools, productionContext, fullName, json.RawMessage(`{}`), acperm.ModeBypass, false)
				if allowed.IsError {
					t.Fatalf("explicit authorization did not allow %s: %+v", rawName, allowed)
				}
				if authorizedAction != rawName {
					t.Fatalf("authorizer action = %q, want the raw tool name %q", authorizedAction, rawName)
				}
				if calls := backend.backendCalls(); len(calls) != 1 || calls[0] != rawName {
					t.Fatalf("authorized %s produced backend calls %v", rawName, calls)
				}
			})
		}
	}

	// Control: ordinary browser actions are not authorization-gated at the
	// MCP layer (their landing is covered by the navigation gate instead).
	SetAuthorizeBrowserAction(nil)
	backend.resetCalls()
	ordinary := driveBrowserToolUse(t, tools, "worker", mcphttp.ToolName("browser", "browser_navigate"), json.RawMessage(`{"url":"https://target.example/"}`), acperm.ModeBypass, false)
	if ordinary.IsError {
		t.Fatalf("ordinary navigation denied at the MCP layer: %+v", ordinary)
	}
	if calls := backend.backendCalls(); len(calls) != 1 || calls[0] != "browser_navigate" {
		t.Fatalf("ordinary navigation backend calls = %v", calls)
	}
}

func TestNestedBrowserSensitiveCallDeniedInEveryPermissionModeIncludingDeferred(t *testing.T) {
	priorHook := CurrentAuthorizeBrowserAction()
	priorFilter := mcphttp.CurrentSensitiveCallFilter()
	t.Cleanup(func() {
		SetAuthorizeBrowserAction(priorHook)
		mcphttp.SetSensitiveCallFilter(priorFilter)
	})

	backend := newBrowserFakeMCP(t)
	tools := wrappedBrowserTools(t, backend)

	mcphttp.SetSensitiveCallFilter(BrowserSensitiveCallFilter())
	SetAuthorizeBrowserAction(nil) // fail closed

	modes := []acperm.Mode{
		acperm.ModeDefault, acperm.ModeAcceptEdits, acperm.ModeBypass,
		acperm.ModePlan, acperm.ModeDontAsk, acperm.ModeAuto,
	}
	fullName := mcphttp.ToolName("browser", "browser_evaluate")
	for _, mode := range modes {
		for _, deferred := range []bool{false, true} {
			name := string(mode) + "/direct"
			if deferred {
				name = string(mode) + "/deferred"
			}
			t.Run(name, func(t *testing.T) {
				backend.resetCalls()
				result := driveBrowserToolUse(t, tools, "worker", fullName, json.RawMessage(`{"function":"1+1"}`), mode, deferred)
				if !result.IsError {
					t.Fatalf("sensitive browser call succeeded in mode %s (deferred=%v): %+v", mode, deferred, result)
				}
				if calls := backend.backendCalls(); len(calls) != 0 {
					t.Fatalf("sensitive browser call reached the backend in mode %s (deferred=%v): %v", mode, deferred, calls)
				}
				// Where the call reaches the tool (every mode except the
				// ones that deny non-read-only tools before Run), the
				// denial must be the wrap-level authorization message —
				// proving the filter, not an unrelated failure, refused it.
				reachesRun := mode == acperm.ModeBypass || mode == acperm.ModeDefault || mode == acperm.ModeAcceptEdits
				if reachesRun && !strings.Contains(result.Detail, "not authorized") {
					t.Fatalf("mode %s (deferred=%v) denial detail = %q, want the wrap-level authorization message", mode, deferred, result.Detail)
				}
			})
		}
	}

	// Positive control for the deferred path: with an explicit allowed
	// decision the deferred call reaches the browser backend, so the
	// denials above prove the filter fired and not a broken registration.
	SetAuthorizeBrowserAction(func(context.Context, string, json.RawMessage) browser.ActionDecision {
		return browser.ActionAllowedWithToken("deferred-signed-token")
	})
	backend.resetCalls()
	authorized := driveBrowserToolUse(t, tools, "worker", fullName, json.RawMessage(`{"function":"1+1"}`), acperm.ModeBypass, true)
	if authorized.IsError {
		t.Fatalf("authorized deferred call was denied: %+v", authorized)
	}
	if calls := backend.backendCalls(); len(calls) != 1 || calls[0] != "browser_evaluate" {
		t.Fatalf("authorized deferred call backend calls = %v, want exactly browser_evaluate", calls)
	}
}

func TestBrowserSensitiveCallFilterNoLeaseGuidanceUsesValidOpenAction(t *testing.T) {
	prior := CurrentAuthorizeBrowserAction()
	t.Cleanup(func() { SetAuthorizeBrowserAction(prior) })
	SetAuthorizeBrowserAction(func(context.Context, string, json.RawMessage) browser.ActionDecision {
		return browser.ActionDenied("browser action has no lease; sensitive browser actions are only available through a held lease")
	})

	verdict := BrowserSensitiveCallFilter()(t.Context(), "browser", "browser_evaluate", json.RawMessage(`{"function":"1+1"}`))
	if verdict.Allowed || !verdict.Sensitive {
		t.Fatalf("no-lease verdict = %+v, want denied sensitive", verdict)
	}
	if strings.Contains(verdict.Reason, `action="acquire"`) {
		t.Fatalf("no-lease guidance must not recommend nonexistent action=acquire: %q", verdict.Reason)
	}
	if !strings.Contains(verdict.Reason, `browser_session`) || !strings.Contains(verdict.Reason, `"action":"open"`) {
		t.Fatalf("no-lease guidance must recommend browser_session(action open): %q", verdict.Reason)
	}
	// Task-2540 postmortem: mainagent read the old guidance as the MCP-prefixed
	// name, got "unknown tool mcp__browser__browser_session", and never opened a
	// lease. The guidance must name the exact callable form and the discovery path.
	if !strings.Contains(verdict.Reason, "NO mcp__browser__ prefix") {
		t.Fatalf("no-lease guidance must warn that the tool name has no mcp__browser__ prefix: %q", verdict.Reason)
	}
	if !strings.Contains(verdict.Reason, `SearchExtraTools {"query":"browser_session"}`) {
		t.Fatalf("no-lease guidance must point to SearchExtraTools discovery: %q", verdict.Reason)
	}
}
