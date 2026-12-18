package server

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"obsidra/db"
)

// EV-11 fault injection: a BEFORE INSERT trigger on findings_events raises for
// critic_* transition events, so the transition fails after the review row has
// been written. The review insert and transition must be one transaction: on
// failure the review must not be committed, and a retry after the fault clears
// must apply the downgrade. Before the EV-11 fix the review committed, the next
// sweep found the trigger already settled (created=false), and the downgrade
// never applied.
func TestAuditCriticTransitionAtomicityR12SweeperRetry(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	t.Setenv("OBSIDRA_CRITIC", "")
	rsiCleanupSetting(t, pg, db.SettingRSICriticMode, db.SettingRSIAutomationPaused)
	if err := pg.SetSetting(db.SettingRSICriticMode, db.RSICriticModeOn); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(db.SettingRSIAutomationPaused, "false"); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("EV-11 critic atomicity sweeper", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "idor", "EV-11 atomic critic downgrade", "high", "summary", "evidence", "worker", nil)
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
	// A completed inconclusive retest creates a durable retest_downgrade
	// critic trigger at the current evidence version.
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
	before, err := pg.GetFinding(fid)
	if err != nil || before == nil {
		t.Fatalf("load finding before sweep: %v %v", before, err)
	}
	if before.Severity != "high" {
		t.Fatalf("fixture severity=%q, want high", before.Severity)
	}
	oldHook := s.criticChallengeFn
	s.criticChallengeFn = func(context.Context, string) (string, string, error) {
		return db.CriticVerdictDowngrade, "EV-11 atomic downgrade", nil
	}
	t.Cleanup(func() { s.criticChallengeFn = oldHook })

	restoreEvents := failCriticTransitionEventsTx(t, pg)
	now := time.Now().UTC().Add(2 * time.Second)
	if got := s.runRSICriticSweeperTick(ctx, now); len(got) != 0 {
		t.Fatalf("sweep returned reviews despite transition failure: %+v", got)
	}
	mid, err := pg.GetFinding(fid)
	if err != nil || mid == nil {
		t.Fatalf("load finding after failed transition: %v %v", mid, err)
	}
	if mid.Severity != "high" {
		t.Fatalf("failed transition changed severity to %q; expected transaction rollback to keep high", mid.Severity)
	}
	reviewsAfterFailure, _, rerr := pg.ListCriticReviews(ctx, fid, 20, 0)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(reviewsAfterFailure) != 0 {
		t.Fatalf("EV-11: settled review committed although its transition failed (next retry sees created=false and never applies): %+v", reviewsAfterFailure)
	}

	restoreEvents()
	if got := s.runRSICriticSweeperTick(ctx, now.Add(time.Minute)); len(got) != 1 {
		t.Fatalf("retry sweep after fault cleared returned %d reviews, want 1: %+v", len(got), got)
	}
	after, err := pg.GetFinding(fid)
	if err != nil || after == nil {
		t.Fatalf("load finding after retry: %v %v", after, err)
	}
	if after.Severity != "medium" || after.Status != db.FindingNeedsReview {
		t.Fatalf("retry sweep did not apply downgrade: severity=%q status=%q, want medium/needs_review", after.Severity, after.Status)
	}
	reviews, _, err := pg.ListCriticReviews(ctx, fid, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(reviews) != 1 || reviews[0].Verdict != db.CriticVerdictDowngrade || reviews[0].Mode != db.RSICriticModeOn {
		t.Fatalf("retry sweep reviews = %+v; want one on-mode downgrade", reviews)
	}
}

// EV-11 operator path: the REST challenge commits the review and applies its
// overturn in one transaction. If the transition fails, the review rolls back;
// the retry must apply the overturn instead of being treated as an idempotent
// replay of an orphaned review.
func TestAuditCriticTransitionAtomicityR12OperatorRetry(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	t.Setenv("OBSIDRA_CRITIC", "") // no-op; the real env switch is cleared below
	rsiCleanupSetting(t, pg, db.SettingRSICriticMode, db.SettingRSIAutomationPaused)
	if err := pg.SetSetting(db.SettingRSICriticMode, db.RSICriticModeOn); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("EV-11 critic atomicity operator", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "idor", "EV-11 atomic operator overturn", "high", "summary", "evidence", "worker", nil)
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
	oldHook := s.criticChallengeFn
	s.criticChallengeFn = func(context.Context, string) (string, string, error) {
		return db.CriticVerdictOverturn, "EV-11 atomic overturn", nil
	}
	t.Cleanup(func() { s.criticChallengeFn = oldHook })

	body := `{"reason":"operator asks for EV-11 check","evidence":"operator challenge evidence EV-11"}`
	call := func() int {
		rec := rsiMemoryCall(s.rsiFindingChallenge, http.MethodPost,
			fmt.Sprintf("/api/rsi/findings/%d/challenge", fid), body, map[string]string{"id": fmt.Sprint(fid)})
		t.Logf("EV-11 operator challenge response: HTTP %d body=%s", rec.Code, rec.Body.String())
		return rec.Code
	}
	restoreEvents := failCriticTransitionEventsTx(t, pg)
	if code := call(); code != http.StatusInternalServerError {
		t.Fatalf("challenge with failing transition returned HTTP %d, want 500", code)
	}
	reviewsAfterFailure, _, rerr := pg.ListCriticReviews(ctx, fid, 20, 0)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(reviewsAfterFailure) != 0 {
		t.Fatalf("EV-11 operator: review committed although transition failed; retry would see idempotent replay and never overturn: %+v", reviewsAfterFailure)
	}
	mid, _ := pg.GetFinding(fid)
	if mid == nil || mid.Status != db.FindingConfirmed {
		t.Fatalf("failed operator overturn changed finding status: %+v", mid)
	}

	restoreEvents()
	if code := call(); code != http.StatusOK {
		t.Fatalf("retry operator challenge after fault cleared returned HTTP %d, want 200", code)
	}
	after, err := pg.GetFinding(fid)
	if err != nil || after == nil {
		t.Fatalf("load finding after operator retry: %v %v", after, err)
	}
	if after.Status != db.FindingFalsePositive {
		t.Fatalf("retry operator challenge did not apply overturn: status=%q, want false_positive", after.Status)
	}
	reviews, _, err := pg.ListCriticReviews(ctx, fid, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(reviews) != 1 || reviews[0].Verdict != db.CriticVerdictOverturn {
		t.Fatalf("operator retry reviews = %+v; want one overturn review", reviews)
	}
}

// failCriticTransitionEventsTx installs a transient trigger that aborts only
// critic_* findings_events inserts. Candidate selection can still read
// findings_events (whereas renaming the table aborted the sweep before any
// review/transition attempt). The returned function removes the trigger;
// t.Cleanup also removes it on early failure.
func failCriticTransitionEventsTx(t *testing.T, pg *db.DB) func() {
	t.Helper()
	if _, err := pg.ExecContext(context.Background(), `
CREATE OR REPLACE FUNCTION ev11_fail_critic_events() RETURNS trigger AS $$
BEGIN
  IF NEW.kind IN ('critic_downgrade','critic_overturn','critic_verdict') THEN
    RAISE EXCEPTION 'EV-11 injected critic transition failure';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql`); err != nil {
		t.Fatalf("create EV-11 fault-injection function: %v", err)
	}
	if _, err := pg.ExecContext(context.Background(), `
CREATE TRIGGER ev11_fail_critic_events_trg BEFORE INSERT ON findings_events
FOR EACH ROW EXECUTE FUNCTION ev11_fail_critic_events()`); err != nil {
		_, _ = pg.ExecContext(context.Background(), `DROP FUNCTION IF EXISTS ev11_fail_critic_events()`)
		t.Fatalf("create EV-11 fault-injection trigger: %v", err)
	}
	restored := false
	restore := func() {
		if restored {
			return
		}
		restored = true
		if _, err := pg.ExecContext(context.Background(), `DROP TRIGGER IF EXISTS ev11_fail_critic_events_trg ON findings_events`); err != nil {
			t.Errorf("drop EV-11 fault-injection trigger: %v", err)
		}
		if _, err := pg.ExecContext(context.Background(), `DROP FUNCTION IF EXISTS ev11_fail_critic_events()`); err != nil {
			t.Errorf("drop EV-11 fault-injection function: %v", err)
		}
	}
	t.Cleanup(func() {
		if !restored {
			restored = true
			_, _ = pg.ExecContext(context.Background(), `DROP TRIGGER IF EXISTS ev11_fail_critic_events_trg ON findings_events`)
			_, _ = pg.ExecContext(context.Background(), `DROP FUNCTION IF EXISTS ev11_fail_critic_events()`)
		}
	})
	return restore
}
