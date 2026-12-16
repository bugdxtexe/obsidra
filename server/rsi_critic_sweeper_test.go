package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"obsidra/db"
)

func TestCriticSweeperModesPauseFailClosedAndIdempotency(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	// Clean critic mode / pause settings for this test.
	_, _ = pg.ExecContext(ctx, `DELETE FROM settings WHERE key = ANY($1)`, []string{db.SettingRSICriticMode, db.SettingRSIAutomationPaused})
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM settings WHERE key = ANY($1)`, []string{db.SettingRSICriticMode, db.SettingRSIAutomationPaused})
	})
	_ = pg.SetSetting(db.SettingRSICriticMode, db.RSICriticModeShadow)
	_ = pg.SetSetting(db.SettingRSIAutomationPaused, "false")
	task, err := pg.CreateTask("critic sweeper server", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	mkDowngraded := func(name string) int64 {
		fid, err := pg.AddFinding(task.ID, 0, "idor", name, "high", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })
		if err := pg.SetFindingVerification(fid, db.VerificationVerified, 3, "proof"); err != nil {
			t.Fatal(err)
		}
		if _, err := pg.ExecContext(ctx, `UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		if _, err := pg.SetFindingStatus(fid, db.FindingConfirmed); err != nil {
			t.Fatal(err)
		}
		r, _, _, err := pg.CreateFindingRetest(ctx, fid, "recheck")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pg.StartFindingRetest(ctx, r.ID); err != nil {
			t.Fatal(err)
		}
		if err := pg.RecordFindingRetestResult(ctx, *r.ConversationID, "inconclusive", "summary", "evidence"); err != nil {
			t.Fatal(err)
		}
		if err := pg.FinishFindingRetest(r.ID, "completed", ""); err != nil {
			t.Fatal(err)
		}
		return fid
	}
	now := time.Now().UTC().Add(3 * time.Second)
	// Shadow mode: records review, no finding mutation; second tick idempotent.
	fid1 := mkDowngraded("sweeper shadow finding")
	oldHook := s.criticChallengeFn
	s.criticChallengeFn = func(context.Context, string) (string, string, error) {
		return db.CriticVerdictDowngrade, "sweeper downgrade", nil
	}
	reviews := s.runRSICriticSweeperTick(ctx, now)
	s.criticChallengeFn = oldHook
	if len(reviews) != 1 || reviews[0].FindingID != fid1 || reviews[0].Mode != db.RSICriticModeShadow || reviews[0].Trigger != db.CriticTriggerRetestDowngrade {
		t.Fatalf("shadow sweep reviews = %+v", reviews)
	}
	f, _ := pg.GetFinding(fid1)
	if f.Status != db.FindingNeedsReview {
		// retest inconclusive itself moves finding to needs_review; shadow must not change severity/status further.
		if f.Status != db.FindingNeedsReview {
			t.Fatalf("shadow sweep finding status = %s", f.Status)
		}
	}
	if again := s.runRSICriticSweeperTick(ctx, now.Add(time.Minute)); len(again) != 0 {
		t.Fatalf("second shadow sweep not idempotent: %+v", again)
	}
	// On mode with provider: applies downgrade transition (severity high -> medium, needs_review).
	_ = pg.SetSetting(db.SettingRSICriticMode, db.RSICriticModeOn)
	fid2 := mkDowngraded("sweeper on finding")
	s.criticChallengeFn = func(context.Context, string) (string, string, error) {
		return db.CriticVerdictDowngrade, "sweeper on downgrade", nil
	}
	reviews = s.runRSICriticSweeperTick(ctx, now.Add(2*time.Minute))
	s.criticChallengeFn = oldHook
	if len(reviews) != 1 || reviews[0].FindingID != fid2 || reviews[0].Mode != db.RSICriticModeOn {
		t.Fatalf("on-mode sweep reviews = %+v", reviews)
	}
	f2, _ := pg.GetFinding(fid2)
	if f2.Status != db.FindingNeedsReview {
		t.Fatalf("on-mode sweep status = %s", f2.Status)
	}
	if f2.Severity == "high" {
		t.Fatalf("on-mode sweep did not downgrade severity: %s", f2.Severity)
	}
	// Pause suppresses sweep.
	fid3 := mkDowngraded("sweeper paused finding")
	_ = pg.SetSetting(db.SettingRSIAutomationPaused, "true")
	if got := s.runRSICriticSweeperTick(ctx, now.Add(3*time.Minute)); len(got) != 0 {
		t.Fatalf("paused sweep fired: %+v", got)
	}
	_ = pg.SetSetting(db.SettingRSIAutomationPaused, "false")
	// Provider failure fails closed: blocked review, no finding mutation.
	fid4 := mkDowngraded("sweeper provider failure")
	s.criticChallengeFn = func(context.Context, string) (string, string, error) {
		return "", "", errors.New("provider down")
	}
	reviews = s.runRSICriticSweeperTick(ctx, now.Add(4*time.Minute))
	s.criticChallengeFn = oldHook
	foundBlocked := false
	for _, rv := range reviews {
		if rv.FindingID == fid4 && rv.Verdict == db.CriticVerdictBlocked {
			foundBlocked = true
			if rv.Reason == "" || !containsSubstring(rv.Reason, "provider_error") {
				t.Fatalf("blocked sweep reason = %q", rv.Reason)
			}
		}
	}
	if !foundBlocked {
		t.Fatalf("provider failure sweep reviews = %+v", reviews)
	}
	f4, _ := pg.GetFinding(fid4)
	if f4 != nil && f4.Severity != "high" {
		t.Fatalf("blocked sweep mutated severity: %s", f4.Severity)
	}
	// Critic mode off skips sweep entirely.
	_ = pg.SetSetting(db.SettingRSICriticMode, db.RSICriticModeOff)
	fid5 := mkDowngraded("sweeper off finding")
	if got := s.runRSICriticSweeperTick(ctx, now.Add(5*time.Minute)); len(got) != 0 {
		t.Fatalf("off-mode sweep fired: %+v", got)
	}
	_ = fid5
	_ = fid3
}

func containsSubstring(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
