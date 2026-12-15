package guard

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"obsidra-sdk/hook"
	"obsidra/intercept"
	"obsidra/runctx"
)

// A task guard with a sealed policy stamps every decision with the policy
// revision/digest, blocks tamper that bypassed the revision counter, and
// live-follows legitimate mutations as a new sealed revision.
func TestGuardSealedPolicyAttributionAndTamperFailClosed(t *testing.T) {
	d := defaultAllowDB(t)
	ic := intercept.New(d)
	task, err := d.CreateTask("guard seal test", "sealed policy", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_guard_policy WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, strconv.FormatInt(task.ID, 10))
		_ = d.DeleteTask(task.ID)
	})
	tid := strconv.FormatInt(task.ID, 10)
	rule, err := d.CreateInterceptRule("guard-seal deny Bash", "tool_name", "string", "Bash", "deny", "sealed policy blocks Bash", 200, true, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.CreateInterceptRule("guard-seal deny Write", "tool_name", "string", "Write", "deny", "sealed policy blocks Write", 200, true, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_rules WHERE id IN ($1,$2)`, rule.ID, second.ID)
		_, _ = d.BumpGuardPolicyGlobalRevision(context.Background())
	})
	// Sealed policy is built from the effective rules at the first ensure.
	// Remove the second rule from the initial scope by toggling before sealing;
	// its later creation is outside this test's scope.
	g := NewWithInterceptor(ic)
	g.SetScopeCheck(nil)
	g.SetPolicyLoader(func(ctx context.Context) (intercept.PolicySnapshot, error) {
		return ic.EnsureTaskGuardPolicy(ctx, tid)
	})
	// Start from a clean rule set for this shared DB: disable the second rule
	// through the official path (which bumps the global revision) before sealing.
	if err := d.ToggleInterceptRule(second.ID, false); err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithTaskContext(runctx.With(context.Background(), runctx.Info{TaskID: task.ID, ExplorationID: task.ExplorationID}), tid, "worker", nil)

	ev := hook.Event{Type: hook.PreToolUse, ToolName: "Bash", Input: json.RawMessage(`{"command":"echo sealed-policy"}`)}
	res := g.preToolUse(ctx, ev)
	if res.Decision != "block" || !strings.Contains(res.Message, "guard policy.v1") {
		t.Fatalf("sealed deny = %+v (want block with policy.v1)", res)
	}
	snap1, err := ic.EnsureTaskGuardPolicy(ctx, tid)
	if err != nil {
		t.Fatal(err)
	}
	var auditRaw []byte
	if err := d.QueryRow(`SELECT audit FROM intercept_pending WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, tid).Scan(&auditRaw); err != nil {
		t.Fatalf("read decision audit: %v", err)
	}
	var audit struct {
		PolicyRevision int64  `json:"policy_revision"`
		PolicyDigest   string `json:"policy_digest"`
		InitialAction  string `json:"initial_action"`
		RuleName       string `json:"rule_name"`
	}
	if err := json.Unmarshal(auditRaw, &audit); err != nil {
		t.Fatal(err)
	}
	if audit.PolicyRevision != 1 || audit.PolicyDigest != snap1.Digest || audit.RuleName == "" {
		t.Fatalf("audit attribution = %+v, want rev=1 digest=%s", audit, snap1.Digest)
	}

	// Tamper: disable the rule directly in the DB, bypassing the revision bump.
	if _, err := d.Exec(`UPDATE intercept_rules SET enabled=false WHERE id=$1`, rule.ID); err != nil {
		t.Fatal(err)
	}
	res = g.preToolUse(ctx, ev)
	if res.Decision != "block" || !strings.Contains(res.Message, "guard policy unavailable") {
		t.Fatalf("tampered policy = %+v (want fail-closed policy block)", res)
	}

	// Official mutation (enable second rule) advances the global revision; after
	// cache invalidation the next call live-follows as sealed revision 2.
	if err := d.ToggleInterceptRule(rule.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.ToggleInterceptRule(second.ID, true); err != nil {
		t.Fatal(err)
	}
	ic.Invalidate()
	writeEv := hook.Event{Type: hook.PreToolUse, ToolName: "Write", Input: json.RawMessage(`{"file_path":"/tmp/guard-seal.txt","content":"x"}`)}
	res = g.preToolUse(ctx, writeEv)
	if res.Decision != "block" || !strings.Contains(res.Message, "guard policy.v2") {
		t.Fatalf("live update = %+v (want block with policy.v2)", res)
	}
	snap2, err := ic.EnsureTaskGuardPolicy(ctx, tid)
	if err != nil {
		t.Fatal(err)
	}
	if snap2.Revision != 2 || snap2.Digest == snap1.Digest {
		t.Fatalf("live snapshot rev=%d digest=%s (want rev2, digest change)", snap2.Revision, snap2.Digest)
	}
}

// The guard must evaluate the sealed snapshot, not the interceptor's live
// rule cache: a stale cache (loaded before an operator added a deny rule) must
// not let the call pass under the new policy revision.
func TestGuardEvaluatesSealedRulesNotStaleCache(t *testing.T) {
	d := defaultAllowDB(t)
	task, err := d.CreateTask("guard stale cache", "sealed rules", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	rule, err := d.CreateInterceptRule("guard-seal stale-cache deny Bash", "tool_name", "string", "Bash", "deny", "sealed rule blocks Bash despite stale cache", 200, true, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	// Warm the interceptor's rule cache BEFORE the rule exists (create a
	// temporary pre-rule state by deleting and reloading via a second task).
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_guard_policy WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, strconv.FormatInt(task.ID, 10))
		_, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID)
		_, _ = d.BumpGuardPolicyGlobalRevision(context.Background())
		_ = d.DeleteTask(task.ID)
	})
	// Simulate a second process/path: stale cache has no custom rule. We cannot
	// easily unload after CreateInterceptRule, so create a fresh interceptor that
	// reads rules while the custom rule is disabled, then enable it directly.
	if err := d.ToggleInterceptRule(rule.ID, false); err != nil {
		t.Fatal(err)
	}
	stale := intercept.New(d)
	stale.MatchInDir("", "Bash", json.RawMessage(`{"command":"echo stale-cache"}`))
	if err := d.ToggleInterceptRule(rule.ID, true); err != nil {
		t.Fatal(err)
	}
	tid := strconv.FormatInt(task.ID, 10)
	g := NewWithInterceptor(stale)
	g.SetPolicyLoader(func(ctx context.Context) (intercept.PolicySnapshot, error) {
		return stale.EnsureTaskGuardPolicy(ctx, tid)
	})
	ctx := intercept.WithTaskContext(runctx.With(context.Background(), runctx.Info{TaskID: task.ID}), tid, "worker", nil)
	ev := hook.Event{Type: hook.PreToolUse, ToolName: "Bash", Input: json.RawMessage(`{"command":"echo stale-cache"}`)}
	res := g.preToolUse(ctx, ev)
	if res.Decision != "block" || !strings.Contains(res.Message, "policy.v1") {
		t.Fatalf("stale-cache call = %+v (want sealed-policy block)", res)
	}
}
