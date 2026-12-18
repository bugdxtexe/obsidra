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
	// Mode-scoped idempotency: fid1's shadow review does not settle its evidence
	// version for on-mode, so switching to on re-reviews fid1 and applies the
	// transition; fid2 is reviewed in the same tick.
	var reviewedFid1, reviewedFid2 bool
	for _, rv := range reviews {
		switch rv.FindingID {
		case fid1:
			reviewedFid1 = rv.Mode == db.RSICriticModeOn && rv.Verdict == db.CriticVerdictDowngrade
		case fid2:
			reviewedFid2 = rv.Mode == db.RSICriticModeOn && rv.Verdict == db.CriticVerdictDowngrade
		}
	}
	if len(reviews) != 2 || !reviewedFid1 || !reviewedFid2 {
		t.Fatalf("on-mode sweep reviews = %+v", reviews)
	}
	f1After, _ := pg.GetFinding(fid1)
	if f1After == nil || f1After.Status != db.FindingNeedsReview || f1After.Severity != "medium" {
		t.Fatalf("fid1 after on-mode re-review = %+v", f1After)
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

// H6 regression: a fixed finding whose completed fixed retest invalidated a
// cold acceptance matches both sweep triggers. It must produce one review and
// one severity step (high -> medium), not a duplicate review that double
// downgrades to low. The recorded new_status must match
// ApplyCriticFindingTransition (fixed stays fixed on downgrade).
func TestCriticSweeperFixedRetestColdAcceptanceSingleDowngrade(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	rsiCleanupSetting(t, pg, db.SettingRSICriticMode, db.SettingRSIAutomationPaused)
	if err := pg.SetSetting(db.SettingRSICriticMode, db.RSICriticModeOn); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(db.SettingRSIAutomationPaused, "false"); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("critic sweeper fixed retest", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "idor", "fixed retest cold acceptance", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetFindingVerification(fid, db.VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ExecContext(ctx, `UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SetFindingStatus(fid, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	// Bind a cold acceptance, then complete a fixed retest: the status change to
	// fixed invalidates the binding (cold_acceptance.invalidated audit) and the
	// retest itself is a downgrade trigger, so both sweep queries match.
	seedServerColdReviews(t, pg, fid)
	if b, err := pg.RecordColdAcceptanceBinding(ctx, fid, "operator", "cold acceptance"); err != nil || !b.Valid {
		t.Fatalf("cold acceptance bind = %+v err=%v", b, err)
	}
	r, _, _, err := pg.CreateFindingRetest(ctx, fid, "recheck")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.StartFindingRetest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := pg.RecordFindingRetestResult(ctx, *r.ConversationID, "fixed", "summary", "evidence"); err != nil {
		t.Fatal(err)
	}
	if err := pg.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(2 * time.Second)
	oldHook := s.criticChallengeFn
	s.criticChallengeFn = func(context.Context, string) (string, string, error) {
		return db.CriticVerdictDowngrade, "fixed retest weakens evidence", nil
	}
	reviews := s.runRSICriticSweeperTick(ctx, now)
	s.criticChallengeFn = oldHook
	if len(reviews) != 1 {
		t.Fatalf("fixed retest + cold acceptance sweep reviews = %+v, want exactly one", reviews)
	}
	rv := reviews[0]
	if rv.FindingID != fid || rv.Trigger != db.CriticTriggerRetestDowngrade || rv.Mode != db.RSICriticModeOn {
		t.Fatalf("sweep review = %+v", rv)
	}
	if rv.PreviousStatus != db.FindingFixed || rv.NewStatus != db.FindingFixed {
		t.Fatalf("review status prediction = %q -> %q, want fixed -> fixed", rv.PreviousStatus, rv.NewStatus)
	}
	f, err := pg.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("get finding: %v", err)
	}
	if f.Status != db.FindingFixed {
		t.Fatalf("sweep status = %q, want fixed", f.Status)
	}
	if f.Severity != "medium" {
		t.Fatalf("sweep severity = %q, want medium (one downgrade step)", f.Severity)
	}
	var n int
	if err := pg.QueryRowContext(ctx, `SELECT count(*) FROM finding_critic_reviews WHERE finding_id=$1`, fid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("critic reviews for finding = %d, want 1", n)
	}
	// A second tick is idempotent: no new review and no further severity change.
	if again := s.runRSICriticSweeperTick(ctx, now.Add(time.Minute)); len(again) != 0 {
		t.Fatalf("second sweep not idempotent: %+v", again)
	}
	f2, _ := pg.GetFinding(fid)
	if f2 == nil || f2.Severity != "medium" || f2.Status != db.FindingFixed {
		t.Fatalf("finding after second sweep = %+v", f2)
	}
}
