package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"obsidra-sdk/llm"
	acperm "obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/db"
)

func browserRequirementIntent(t *testing.T, payload map[string]any) *db.Node {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return &db.Node{ID: 41007, Kind: db.KindIntent, Payload: raw}
}

func TestIntentRequiresBrowser(t *testing.T) {
	cases := []struct {
		name    string
		payload map[string]any
		want    bool
	}{
		{name: "kind browser", payload: map[string]any{"kind": "browser", "summary": "walk the UI"}, want: true},
		{name: "detail names browser_session", payload: map[string]any{"kind": "recon", "detail": "Task: browser_session open -> navigate -> walk max_pages 10"}, want: true},
		{name: "summary names browser_session", payload: map[string]any{"kind": "recon", "summary": "Scout with browser_session"}, want: true},
		{name: "explicit require_browser", payload: map[string]any{"require_browser": true}, want: true},
		{name: "plain curl recon", payload: map[string]any{"kind": "recon", "detail": "curl the API and test idor"}, want: false},
	}
	for _, tc := range cases {
		if got := intentRequiresBrowser(browserRequirementIntent(t, tc.payload)); got != tc.want {
			t.Errorf("%s: intentRequiresBrowser = %v, want %v", tc.name, got, tc.want)
		}
	}
	if intentRequiresBrowser(nil) {
		t.Fatal("nil intent must not require browser")
	}
}

func TestBrowserRequirementTrackerRequiresSuccessfulOpenAndUse(t *testing.T) {
	tr := &browserRequirementTracker{}
	tr.observe(db.Activity{Kind: "tool_result", Tool: "browser_session", IsError: true, Summary: `{"action":"open","error":"browser engine could not start"}`})
	if tr.satisfied() {
		t.Fatal("failed browser_session open must not satisfy the requirement")
	}
	tr.observe(db.Activity{Kind: "tool_result", Tool: "browser_session", Summary: `{"action":"open","lease_id":41007,"status":"active"}`})
	if tr.satisfied() {
		t.Fatal("open alone must not satisfy the requirement; navigate or walk is required")
	}
	tr.observe(db.Activity{Kind: "tool_result", Tool: "browser_session", Summary: `{"action":"navigate","lease_id":41007,"status":"ok"}`})
	if !tr.satisfied() {
		t.Fatal("successful open + navigate must satisfy the requirement")
	}

	walk := &browserRequirementTracker{}
	walk.observe(db.Activity{Kind: "tool_result", Tool: "browser_session", Summary: `{"action":"open","lease_id":41007,"status":"active"}`})
	walk.observe(db.Activity{Kind: "tool_result", Tool: "browser_session", Summary: `{"action":"walk","lease_id":41007,"status":"ok"}`})
	if !walk.satisfied() {
		t.Fatal("successful open + walk must satisfy the requirement")
	}
}

func TestBrowserRequirementTrackerReadsWrappedAndTruncatedActivity(t *testing.T) {
	tr := &browserRequirementTracker{}
	openDetail := `<UNTRUSTED_TARGET_DATA source="browser_session" risk="low">
{"action":"open","capabilities":{"storage_state":true},"engine":"obscura-cdp","identity":{"consistent":true,"degraded":false,"wire_user_agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"},"lease_id":41007,"resumed_from":0,"status":"active","task_id":148}
</UNTRUSTED_TARGET_DATA>`
	tr.observe(db.Activity{
		Kind:    "tool_result",
		Tool:    "browser_session",
		Summary: `{"action":"open","capabilities":{"storage_state":true},"engine":"obscura-cdp","identity":{"consistent":true,"degraded":false,"wire_user_agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/53…`,
		Detail:  openDetail,
	})
	if !tr.opened {
		t.Fatal("wrapped detail did not record the successful browser_session open")
	}
	if tr.satisfied() {
		t.Fatal("open alone must not satisfy the requirement")
	}
	tr.observe(db.Activity{
		Kind:    "tool_result",
		Tool:    "browser_session",
		Summary: `{"action":"navigate","final_url":"https://scope.test/","lease_id":41007,"note":"subresources the page loads m…`,
		Detail: `<UNTRUSTED_TARGET_DATA source="browser_session" risk="low">
{"action":"navigate","final_url":"https://scope.test/","lease_id":41007,"outcome":"allowed","status":"performed"}
</UNTRUSTED_TARGET_DATA>`,
	})
	if !tr.satisfied() {
		t.Fatal("wrapped open + navigate must satisfy the browser requirement")
	}

	approval := &browserRequirementTracker{}
	approval.observe(db.Activity{Kind: "tool_result", Tool: "browser_session", Summary: `{"action":"open","lease_id":41007,"status":"active"}`})
	approval.observe(db.Activity{
		Kind: "tool_result",
		Tool: "browser_session",
		Detail: `<UNTRUSTED_TARGET_DATA source="browser_session" risk="low">
{"action":"navigate","expires_in":300,"lease_id":41007,"operation_id":"01b2","status":"APPROVED","token":"approval-token"}
</UNTRUSTED_TARGET_DATA>`,
	})
	if approval.satisfied() {
		t.Fatal("an approval-required navigate response must not count as a completed navigation")
	}

	spilled := &browserRequirementTracker{}
	spilled.observe(db.Activity{Kind: "tool_result", Tool: "browser_session", Detail: `<UNTRUSTED_TARGET_DATA source="browser_session" risk="low">
{"action":"open","capabilities":{"storage_state":true},"lease_id":41007,"status":"active"}
</UNTRUSTED_TARGET_DATA>`})
	spilled.observe(db.Activity{
		Kind: "tool_result",
		Tool: "browser_session",
		Detail: `<UNTRUSTED_TARGET_DATA source="browser_session" risk="low">
{"action":"walk","canonical_routes_ingested":52,"forms":[{"action":"https://scope.test/login"}

... [single-page budget: full 108301 bytes (1 lines) saved byte-exact to /tmp/spill/browser_session.txt]
,"start_url":"https://scope.test","status":"performed","truncated":true}
</UNTRUSTED_TARGET_DATA>`,
	})
	if !spilled.satisfied() {
		t.Fatal("an oversized spilled walk result with a performed status must satisfy the requirement")
	}

	prefixOnly := &browserRequirementTracker{}
	prefixOnly.observe(db.Activity{
		Kind:    "tool_result",
		Tool:    "browser_session",
		Summary: `{"action":"open","capabilities":{"storage_state":true},"engine":"obscura-cdp","identity":{"consistent":true…`,
	})
	if !prefixOnly.opened {
		t.Fatal("truncated summary without detail must still preserve the open action prefix")
	}
}

func TestBrowserRequirementContractIsExplicitAndPreservesLastError(t *testing.T) {
	intent := browserRequirementIntent(t, map[string]any{"kind": "recon", "detail": "Task: browser_session open -> navigate -> walk"})
	contract := browserRequirementContract(intent)
	for _, want := range []string{"Mandatory browser requirement", "browser_session", "open", "navigate", "walk", "server-rendered"} {
		if !strings.Contains(contract, want) {
			t.Errorf("contract missing %q:\n%s", want, contract)
		}
	}
	if got := browserRequirementContract(browserRequirementIntent(t, map[string]any{"kind": "recon", "detail": "curl only"})); got != "" {
		t.Fatalf("non-browser intent received browser contract: %q", got)
	}
	tr := &browserRequirementTracker{}
	tr.observe(db.Activity{Kind: "tool_result", Tool: "browser_session", IsError: true, Summary: `{"action":"open","error":"engine unavailable"}`})
	if !strings.Contains(tr.lastError, "engine unavailable") {
		t.Fatalf("tracker did not preserve browser error: %q", tr.lastError)
	}
}

type browserSessionStub struct {
	calls int
}

func (b *browserSessionStub) Name() string                           { return "browser_session" }
func (b *browserSessionStub) Description() string                    { return "stub browser session" }
func (b *browserSessionStub) Prompt() string                         { return "" }
func (b *browserSessionStub) InputSchema() map[string]any            { return map[string]any{"type": "object"} }
func (b *browserSessionStub) IsReadOnly(json.RawMessage) bool        { return false }
func (b *browserSessionStub) IsConcurrencySafe(json.RawMessage) bool { return false }
func (b *browserSessionStub) CheckPermissions(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
	return acperm.Allowed()
}
func (b *browserSessionStub) Call(_ context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	b.calls++
	var req struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal(input, &req)
	// Long enough that the output-budget wrapper's Activity.Summary truncates
	// mid-JSON while Activity.Detail keeps the complete wrapped payload.
	status := "performed"
	if req.Action == "open" {
		status = "active"
	}
	payload := fmt.Sprintf(`{"action":%q,"lease_id":1,"status":%q,"note":%q}`, req.Action, status, strings.Repeat("x", 260))
	return actool.Text(payload), nil
}

func browserRequirementWorkerTestSetup(t *testing.T) {
	t.Helper()
	oldAug := CurrentToolAugment()
	oldRes := CurrentToolResolve()
	t.Cleanup(func() {
		SetToolAugment(oldAug)
		SetToolResolve(oldRes)
	})
	SetToolAugment(nil)
	SetToolResolve(nil)
}

func TestWorkerCorrectsCompletionThatSkippedRequiredBrowser(t *testing.T) {
	browserRequirementWorkerTestSetup(t)
	browserTool := &browserSessionStub{}
	var calls int
	prov := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		calls++
		switch calls {
		case 1:
			// First completion skips the required browser entirely.
			yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "I mapped the server-rendered app with curl only."}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		case 2:
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "browser-open", ToolName: "browser_session"}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"action":"open","profile_slot":"unauth"}`}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
		case 3:
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "browser-nav", ToolName: "browser_session"}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"action":"navigate","lease_id":1,"url":"https://scope.test/"}`}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
		default:
			yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "Browser navigation complete."}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}
	}}
	intent := browserRequirementIntent(t, map[string]any{"kind": "recon", "detail": "Task: browser_session open -> navigate -> walk"})
	w := NewWorker(prov, "test-model", t.TempDir(), nil, 0, 10, browserTool)
	_, _, err := w.Execute(context.Background(), "work#1", 55, nil, nil, intent, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("Worker.Execute error = %v; the corrective turn should satisfy the browser requirement", err)
	}
	if browserTool.calls < 2 || calls < 4 {
		t.Fatalf("browser calls=%d provider calls=%d; want a corrective browser open+navigate", browserTool.calls, calls)
	}
}

func TestWorkerBlocksCompletionWhenRequiredBrowserRemainsUnused(t *testing.T) {
	browserRequirementWorkerTestSetup(t)
	browserTool := &browserSessionStub{}
	var calls int
	prov := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		calls++
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "curl only again"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}}
	intent := browserRequirementIntent(t, map[string]any{"kind": "recon", "detail": "Task: browser_session open -> navigate -> walk"})
	w := NewWorker(prov, "test-model", t.TempDir(), nil, 0, 10, browserTool)
	_, _, err := w.Execute(context.Background(), "work#1", 55, nil, nil, intent, nil, nil, nil, nil)
	if !errors.Is(err, ErrBrowserRequirementNotMet) {
		t.Fatalf("Worker.Execute error = %v, want ErrBrowserRequirementNotMet", err)
	}
	if calls != 2 {
		t.Fatalf("provider calls = %d, want exactly one corrective turn after the first completion", calls)
	}
}
