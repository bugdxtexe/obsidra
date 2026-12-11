package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra-sdk/hook"
	"obsidra-sdk/tool"
	"obsidra/intercept"
	"obsidra/runctx"
)

// deferredToolEvent builds the PreToolUse event the model's deferred call
// produces: the wrapper name plus the {tool_name, params} envelope the SDK's
// ExecuteExtraTool expects.
func deferredToolEvent(t *testing.T, inner string, params any) hook.Event {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"tool_name": inner, "params": params})
	if err != nil {
		t.Fatalf("marshal deferred payload: %v", err)
	}
	return hook.Event{Type: hook.PreToolUse, ToolName: tool.ExecuteExtraToolName, Input: payload}
}

// TestDeferredCallRecordsInnerToolName: an allowed deferred call must reach the
// audit log under the real tool's name, so history and review pages show what
// ran instead of the wrapper.
func TestDeferredCallRecordsInnerToolName(t *testing.T) {
	for name, payload := range map[string]string{
		"with params":    `{"tool_name":"Read","params":{"file_path":"notes.txt"}}`,
		"missing params": `{"tool_name":"Read"}`,
	} {
		t.Run(name, func(t *testing.T) {
			g := New()
			ev := hook.Event{Type: hook.PreToolUse, ToolName: tool.ExecuteExtraToolName, Input: json.RawMessage(payload)}
			res := g.preToolUse(context.Background(), ev)
			if res.Decision == "block" {
				t.Fatalf("an ordinary deferred Read was blocked: %+v", res)
			}
			audit := g.Audit()
			if len(audit) != 1 {
				t.Fatalf("audit entries = %d, want one: %+v", len(audit), audit)
			}
			if audit[0].Tool != "Read" {
				t.Fatalf("audit tool = %q, want the inner tool %q", audit[0].Tool, "Read")
			}
			if audit[0].Action != "allow" {
				t.Fatalf("audit action = %q, want allow", audit[0].Action)
			}
		})
	}
}

// TestDeferredCallToDeniedInnerToolIsBlocked: the intercept rules must judge the
// real tool and its real input. Before the fix the wrapper was the only thing
// evaluated, IsToolEnabled("ExecuteExtraTool") came back false, and the inner
// tool ran with no rule applied.
func TestDeferredCallToDeniedInnerToolIsBlocked(t *testing.T) {
	d := defaultAllowDB(t)
	marker := fmt.Sprintf("deferred-deny-%d", time.Now().UnixNano())
	rule, err := d.CreateInterceptRule("deferred policy test", "tool_input", "string", marker,
		"deny", "deferred inner deny", 900, true, false, 0, "deny")
	if err != nil {
		t.Fatalf("create deny rule: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(rule.ID) })

	g := NewWithInterceptor(intercept.New(d))
	taskID := fmt.Sprintf("guard-deferred-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, taskID) })
	ctx := intercept.WithTaskContext(context.Background(), taskID, "worker-deferred", nil)

	res := g.preToolUse(ctx, deferredToolEvent(t, "Bash", map[string]string{"command": "echo " + marker}))
	if res.Decision != "block" {
		t.Fatalf("the deny rule matched the inner tool's input but the call was not blocked: %+v", res)
	}
	if !strings.Contains(res.Message, "deferred inner deny") {
		t.Fatalf("block message does not name the rule: %q", res.Message)
	}
	audit := g.Audit()
	if len(audit) == 0 {
		t.Fatal("no audit entry was recorded")
	}
	for _, e := range audit {
		if e.Tool != "Bash" {
			t.Fatalf("audit names %q, want the inner tool %q: %+v", e.Tool, "Bash", audit)
		}
	}
	// Command extraction must also see the real tool's input.
	if audit[0].Command != "echo "+marker {
		t.Fatalf("audit command = %q, want the inner command", audit[0].Command)
	}
	var toolName, status, reason string
	err = d.QueryRow(`SELECT tool_name, status, reason FROM intercept_pending WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, taskID).
		Scan(&toolName, &status, &reason)
	if err != nil {
		t.Fatalf("no intercept history row was written: %v", err)
	}
	if toolName != "Bash" {
		t.Fatalf("history tool_name = %q, want the inner tool %q", toolName, "Bash")
	}
	if status != "denied" {
		t.Fatalf("history status = %q, want denied", status)
	}
	if !strings.Contains(reason, "deferred inner deny") {
		t.Fatalf("history reason = %q, want the rule message", reason)
	}
}

// TestDeferredFileToolOnProtectedPathIsBlocked: the protected-path check is the
// deterministic barrier for the file tools, so it must run against the file path
// inside the deferred payload too.
func TestDeferredFileToolOnProtectedPathIsBlocked(t *testing.T) {
	g, workDir, secret := pathGuardFixture(t)
	ctx := intercept.WithReviewWorkingDirectory(context.Background(), workDir)
	res := g.preToolUse(ctx, deferredToolEvent(t, "Read", map[string]string{"file_path": secret}))
	if res.Decision != "block" {
		t.Fatalf("deferred Read of a control-plane secret was not blocked: %+v", res)
	}
	if !strings.Contains(res.Message, "control-plane secret") {
		t.Fatalf("block message does not name the control-plane check: %q", res.Message)
	}
	audit := g.Audit()
	if len(audit) != 1 || audit[0].Tool != "Read" || audit[0].Action != "block" {
		t.Fatalf("audit = %+v, want one block entry for Read", audit)
	}
}

// TestDeferredCallRejectsNestedWrapper: a wrapper inside a wrapper has no
// legitimate use and must be blocked before the guard can recurse or the SDK can
// dispatch a second wrapper.
func TestDeferredCallRejectsNestedWrapper(t *testing.T) {
	g := New()
	inner := deferredToolEvent(t, "Read", map[string]string{"file_path": "notes.txt"})
	payload, err := json.Marshal(map[string]any{
		"tool_name": tool.ExecuteExtraToolName,
		"params":    json.RawMessage(inner.Input),
	})
	if err != nil {
		t.Fatalf("marshal nested payload: %v", err)
	}
	res := g.preToolUse(context.Background(), hook.Event{
		Type: hook.PreToolUse, ToolName: tool.ExecuteExtraToolName, Input: payload,
	})
	if res.Decision != "block" {
		t.Fatalf("nested %s was not rejected: %+v", tool.ExecuteExtraToolName, res)
	}
	if !strings.Contains(strings.ToLower(res.Message), "nested") {
		t.Fatalf("block message does not explain the nesting rejection: %q", res.Message)
	}
}

// deferredEnvelopeForms renders one inner call in every envelope form the SDK's
// ExecuteExtraTool accepts: params object, params as a JSON string, params_json,
// and flat sibling keys. The guard and the SDK must resolve all four to the same
// inner call, or the forms the guard cannot see become execution paths it never
// judged (GD-1).
func deferredEnvelopeForms(t *testing.T, inner string, params map[string]any) map[string]string {
	t.Helper()
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}
	flat := map[string]any{"tool_name": inner}
	for k, v := range params {
		flat[k] = v
	}
	flatJSON, err := json.Marshal(flat)
	if err != nil {
		t.Fatalf("marshal flat envelope: %v", err)
	}
	objectJSON, err := json.Marshal(map[string]any{"tool_name": inner, "params": json.RawMessage(paramsJSON)})
	if err != nil {
		t.Fatalf("marshal object envelope: %v", err)
	}
	stringJSON, err := json.Marshal(map[string]any{"tool_name": inner, "params": string(paramsJSON)})
	if err != nil {
		t.Fatalf("marshal string envelope: %v", err)
	}
	paramsJSONEnv, err := json.Marshal(map[string]any{"tool_name": inner, "params_json": string(paramsJSON)})
	if err != nil {
		t.Fatalf("marshal params_json envelope: %v", err)
	}
	return map[string]string{
		"params object":      string(objectJSON),
		"params JSON string": string(stringJSON),
		"params_json string": string(paramsJSONEnv),
		"flat sibling keys":  string(flatJSON),
	}
}

// TestDeferredEnvelopeFormsBlockExcludedBashHost (GD-1): every envelope form the
// SDK executes must be resolved by the guard to the real Bash call, so an
// out-of-scope destination is blocked however the model wrapped it.
func TestDeferredEnvelopeFormsBlockExcludedBashHost(t *testing.T) {
	for name, payload := range deferredEnvelopeForms(t, "Bash", map[string]any{
		"command": "curl -s https://authenticator.cursor.sh/login",
	}) {
		t.Run(name, func(t *testing.T) {
			g := New()
			g.SetScopeMode(ScopeModeBlock)
			g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) {
				return host == "in.example" || strings.HasSuffix(host, ".in.example"), true, nil
			})
			g.SetExclusionCheck(func(_ int64, host string) (bool, string, error) {
				if host == "authenticator.cursor.sh" {
					return true, "program out-of-scope exclusion (authenticator.cursor.sh)", nil
				}
				return false, "", nil
			})
			ctx := runctx.With(context.Background(), runctx.Info{TaskID: 2518})
			res := g.preToolUse(ctx, hook.Event{Type: hook.PreToolUse, ToolName: tool.ExecuteExtraToolName, Input: json.RawMessage(payload)})
			if res.Decision != "block" {
				t.Fatalf("deferred Bash to an excluded host in %q envelope was not blocked: %+v", name, res)
			}
		})
	}
	// The same forms carrying an in-scope destination must stay allowed: the
	// shared resolver must not turn the guard into a blanket wrapper ban.
	for name, payload := range deferredEnvelopeForms(t, "Bash", map[string]any{
		"command": "curl -s https://in.example/api",
	}) {
		t.Run("allowed/"+name, func(t *testing.T) {
			g := New()
			g.SetScopeMode(ScopeModeBlock)
			g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) {
				return host == "in.example" || strings.HasSuffix(host, ".in.example"), true, nil
			})
			ctx := runctx.With(context.Background(), runctx.Info{TaskID: 2518})
			res := g.preToolUse(ctx, hook.Event{Type: hook.PreToolUse, ToolName: tool.ExecuteExtraToolName, Input: json.RawMessage(payload)})
			if res.Decision == "block" {
				t.Fatalf("deferred Bash to an in-scope host in %q envelope was blocked: %+v", name, res)
			}
		})
	}
}

// TestDeferredEnvelopeFormsBlockProtectedRead (GD-1): the control-plane path
// check must see the real file path in every envelope form, not just the
// params-object shape.
func TestDeferredEnvelopeFormsBlockProtectedRead(t *testing.T) {
	// One fixture supplies both the guard and the secret it protects; the
	// envelope forms are rebuilt per subtest against that secret.
	for name := range deferredEnvelopeForms(t, "Read", map[string]any{"file_path": "placeholder"}) {
		t.Run(name, func(t *testing.T) {
			g, workDir, secret := pathGuardFixture(t)
			payload := deferredEnvelopeForms(t, "Read", map[string]any{"file_path": secret})[name]
			ctx := intercept.WithReviewWorkingDirectory(context.Background(), workDir)
			res := g.preToolUse(ctx, hook.Event{Type: hook.PreToolUse, ToolName: tool.ExecuteExtraToolName, Input: json.RawMessage(payload)})
			if res.Decision != "block" {
				t.Fatalf("deferred Read of a control-plane secret in %q envelope was not blocked: %+v", name, res)
			}
			if !strings.Contains(res.Message, "control-plane secret") {
				t.Fatalf("block message does not name the control-plane check: %q", res.Message)
			}
		})
	}
}

// TestDeferredCallRejectsMalformedPayload: a payload the guard cannot read must
// block, never fall through as an allow that records the wrapper name.
func TestDeferredCallRejectsMalformedPayload(t *testing.T) {
	for name, raw := range map[string]string{
		"not json":        `not-json`,
		"null payload":    `null`,
		"empty object":    `{}`,
		"empty tool name": `{"tool_name":"","params":{}}`,
		"non-string name": `{"tool_name":42,"params":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			g := New()
			res := g.preToolUse(context.Background(), hook.Event{
				Type: hook.PreToolUse, ToolName: tool.ExecuteExtraToolName, Input: json.RawMessage(raw),
			})
			if res.Decision != "block" {
				t.Fatalf("malformed deferred payload %q was not rejected: %+v", raw, res)
			}
			audit := g.Audit()
			if len(audit) != 1 || audit[0].Action != "block" {
				t.Fatalf("audit = %+v, want one block entry", audit)
			}
		})
	}
}
