package intercept

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
)

func TestGuardPolicySealingLifecycleAndTamperFailClosed(t *testing.T) {
	pg := testDB(t)
	task, err := pg.CreateTask("guard policy sealing", "test task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM task_guard_policy WHERE task_id=$1`, task.ID)
		_ = pg.DeleteTask(task.ID)
	})
	tid := strconv.FormatInt(task.ID, 10)
	ctx := context.Background()
	ic := New(pg)

	s1, err := ic.EnsureTaskGuardPolicy(ctx, tid)
	if err != nil {
		t.Fatal(err)
	}
	if s1.Revision != 1 || s1.TaskID != tid || s1.Digest == "" || s1.Source != PolicySourceSystemDefault {
		t.Fatalf("first seal = %+v", s1)
	}
	// Idempotent while the effective policy did not change.
	s1b, err := ic.EnsureTaskGuardPolicy(ctx, tid)
	if err != nil || s1b.Digest != s1.Digest || s1b.Revision != 1 {
		t.Fatalf("second ensure = %+v, %v", s1b, err)
	}
	var rows int
	if err := pg.QueryRow(`SELECT count(*) FROM task_guard_policy WHERE task_id=$1`, task.ID).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("policy history rows = %d, %v", rows, err)
	}

	// A legitimate rule mutation bumps the global revision and seals rev 2 on the
	// next ensure; the history keeps both snapshots.
	rule, err := pg.CreateInterceptRule("seal-test rule", "tool_name", "string", "^Bash$", "deny", "blocked by sealed test policy", 100, true, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID)
		_, _ = pg.BumpGuardPolicyGlobalRevision(context.Background())
	})
	s2, err := ic.EnsureTaskGuardPolicy(ctx, tid)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Revision != 2 || s2.Source != PolicySourceLiveUpdate || s2.Digest == s1.Digest {
		t.Fatalf("live update seal = %+v (s1 digest %s)", s2, s1.Digest)
	}
	foundRule := false
	for _, r := range s2.Rules {
		if r.ID == rule.ID && r.Action == "deny" {
			foundRule = true
		}
	}
	if !foundRule {
		t.Fatalf("rev2 snapshot lacks the new rule: %+v", s2.Rules)
	}
	if err := pg.QueryRow(`SELECT count(*) FROM task_guard_policy WHERE task_id=$1`, task.ID).Scan(&rows); err != nil || rows != 2 {
		t.Fatalf("policy history rows after live update = %d, %v", rows, err)
	}

	// The agent-facing prompt carries the same revision/digest.
	prompt := TaskGuardPolicyPrompt(ctx, pg, task.ExplorationID)
	if !strings.Contains(prompt, "policy.v2") || !strings.Contains(prompt, s2.Digest) {
		t.Fatalf("prompt lacks sealed identity: %s", prompt)
	}

	// Direct DB change without a revision bump is tamper: fail closed.
	if _, err := pg.Exec(`UPDATE intercept_rules SET enabled=false WHERE id=$1`, rule.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ic.EnsureTaskGuardPolicy(ctx, tid); !errors.Is(err, ErrGuardPolicyMismatch) {
		t.Fatalf("tamper without bump error = %v, want ErrGuardPolicyMismatch", err)
	}

	// Restoring through the official path bumps the revision; a new revision seals.
	if err := pg.ToggleInterceptRule(rule.ID, true); err != nil {
		t.Fatal(err)
	}
	// Restoring the same content bumps the global revision but changes no
	// behaviour-bearing field; the existing sealed revision stays authoritative
	// (content comparison ignores the global-revision counter).
	s3, err := ic.EnsureTaskGuardPolicy(ctx, tid)
	if err != nil {
		t.Fatal(err)
	}
	if s3.Revision != s2.Revision || s3.Digest != s2.Digest {
		t.Fatalf("restore with unchanged content resealed: rev=%d digest=%s (want rev=%d digest=%s)", s3.Revision, s3.Digest, s2.Revision, s2.Digest)
	}

	// A tampered stored snapshot/digest fails closed even if the live effective
	// policy matches.
	if _, err := pg.Exec(`UPDATE task_guard_policy SET digest='tampered' WHERE task_id=$1 AND revision=$2`, task.ID, s3.Revision); err != nil {
		t.Fatal(err)
	}
	if _, err := ic.EnsureTaskGuardPolicy(ctx, tid); !errors.Is(err, ErrGuardPolicyInvalid) {
		t.Fatalf("tampered snapshot error = %v, want ErrGuardPolicyInvalid", err)
	}
}
