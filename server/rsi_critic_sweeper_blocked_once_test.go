package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

func criticReviewsForFinding(reviews []db.CriticReview, findingID int64) []db.CriticReview {
	var out []db.CriticReview
	for _, rv := range reviews {
		if rv.FindingID == findingID {
			out = append(out, rv)
		}
	}
	return out
}

func criticSweeperFixture(t *testing.T) (*Server, *db.DB, int64) {
	t.Helper()
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	rsiCleanupSetting(t, pg, db.SettingRSICriticMode, db.SettingRSIAutomationPaused)
	if err := pg.SetSetting(db.SettingRSICriticMode, db.RSICriticModeOn); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(db.SettingRSIAutomationPaused, "false"); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("critic sweeper blocked once task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "idor", "blocked retry finding", "high", "summary", "evidence", "worker", nil)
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
	if _, err := pg.RecordFindingCounterevidence(ctx, fid, "durable counterevidence needs review", "operator"); err != nil {
		t.Fatal(err)
	}
	return s, pg, fid
}

func criticReviewCountForFinding(t *testing.T, pg *db.DB, fid int64) int {
	t.Helper()
	var n int
	if err := pg.QueryRowContext(context.Background(), `SELECT count(*) FROM finding_critic_reviews WHERE finding_id=$1`, fid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// EVAL-08: with critic mode on and no wired provider, each 2-minute sweep
// tick used to append another blocked review for the same retained candidate.
// A no-provider blocked state is recorded once per evidence version; the
// candidate stays retryable so a later configured provider still reviews it.
func TestCriticSweeperNoProviderBlockedReviewIsBoundedPerVersion(t *testing.T) {
	s, pg, fid := criticSweeperFixture(t)
	ctx := context.Background()
	oldHook := s.criticChallengeFn
	s.criticChallengeFn = nil
	t.Cleanup(func() { s.criticChallengeFn = oldHook })
	if _, _, ok := s.providerForTaskBackground(0); ok {
		t.Fatal("test premise: a provider is configured; no-provider path not exercised")
	}
	now := time.Now().UTC().Add(2 * time.Second)

	reviews := s.runRSICriticSweeperTick(ctx, now)
	got := criticReviewsForFinding(reviews, fid)
	if len(got) != 1 || got[0].Verdict != db.CriticVerdictBlocked || !strings.Contains(got[0].Reason, "provider_unconfigured") {
		t.Fatalf("first no-provider tick = %+v, want one provider_unconfigured blocked review", got)
	}
	if n := criticReviewCountForFinding(t, pg, fid); n != 1 {
		t.Fatalf("review rows after first no-provider tick = %d, want 1", n)
	}
	// Repeated ticks must not append the same blocked review again.
	for i, at := range []time.Time{now.Add(2 * time.Minute), now.Add(4 * time.Minute), now.Add(6 * time.Minute)} {
		reviews = s.runRSICriticSweeperTick(ctx, at)
		if again := criticReviewsForFinding(reviews, fid); len(again) != 0 {
			t.Fatalf("no-provider tick #%d appended another blocked review: %+v", i+1, again)
		}
		if n := criticReviewCountForFinding(t, pg, fid); n != 1 {
			t.Fatalf("review rows after no-provider tick #%d = %d, want 1", i+1, n)
		}
	}
	if f, err := pg.GetFinding(fid); err != nil || f == nil || f.Status != db.FindingConfirmed || f.Severity != "high" {
		t.Fatalf("blocked no-provider sweep mutated finding: %+v err=%v", f, err)
	}

	// Once a provider is available the retained candidate is reviewed with a
	// real verdict; the prior blocked row is not a settled review and does not
	// suppress it.
	s.criticChallengeFn = func(context.Context, string) (string, string, error) {
		return db.CriticVerdictUpheld, "provider configured: evidence still supports finding", nil
	}
	reviews = s.runRSICriticSweeperTick(ctx, now.Add(8*time.Minute))
	got = criticReviewsForFinding(reviews, fid)
	if len(got) != 1 || got[0].Verdict != db.CriticVerdictUpheld || got[0].Mode != db.RSICriticModeOn {
		t.Fatalf("provider-recovery tick = %+v, want one on-mode upheld review", got)
	}
	if n := criticReviewCountForFinding(t, pg, fid); n != 2 {
		t.Fatalf("review rows after provider recovery = %d, want 2 (one blocked + one upheld)", n)
	}
	// The upheld on-mode review now settles the version: no further review.
	reviews = s.runRSICriticSweeperTick(ctx, now.Add(10*time.Minute))
	if again := criticReviewsForFinding(reviews, fid); len(again) != 0 {
		t.Fatalf("settled finding re-reviewed: %+v", again)
	}
	if n := criticReviewCountForFinding(t, pg, fid); n != 2 {
		t.Fatalf("review rows after settled tick = %d, want 2", n)
	}
}

// A configured provider that keeps failing is retried with a bounded backoff
// instead of recording a blocked row on every 2-minute tick.
func TestCriticSweeperProviderErrorsUseRetryBackoff(t *testing.T) {
	s, pg, fid := criticSweeperFixture(t)
	ctx := context.Background()
	oldHook := s.criticChallengeFn
	t.Cleanup(func() { s.criticChallengeFn = oldHook })
	calls := 0
	s.criticChallengeFn = func(context.Context, string) (string, string, error) {
		calls++
		return "", "", errors.New("provider down")
	}
	now := time.Now().UTC().Add(3 * time.Second)

	got := criticReviewsForFinding(s.runRSICriticSweeperTick(ctx, now), fid)
	if len(got) != 1 || got[0].Verdict != db.CriticVerdictBlocked || !strings.Contains(got[0].Reason, "provider_error") {
		t.Fatalf("first provider-error tick = %+v, want one provider_error blocked review", got)
	}
	if n := criticReviewCountForFinding(t, pg, fid); n != 1 {
		t.Fatalf("blocked rows after first provider error = %d, want 1", n)
	}
	// Within the backoff window the sweep must not append another blocked row.
	got = criticReviewsForFinding(s.runRSICriticSweeperTick(ctx, now.Add(2*time.Minute)), fid)
	if len(got) != 0 {
		t.Fatalf("provider-error retry inside backoff appended review: %+v", got)
	}
	if n := criticReviewCountForFinding(t, pg, fid); n != 1 {
		t.Fatalf("blocked rows inside backoff = %d, want 1", n)
	}
	// After the backoff another bounded retry is recorded.
	got = criticReviewsForFinding(s.runRSICriticSweeperTick(ctx, now.Add(62*time.Minute)), fid)
	if len(got) != 1 || got[0].Verdict != db.CriticVerdictBlocked {
		t.Fatalf("provider-error retry after backoff = %+v, want one blocked review", got)
	}
	if n := criticReviewCountForFinding(t, pg, fid); n != 2 {
		t.Fatalf("blocked rows after backoff retry = %d, want 2", n)
	}
	if calls < 2 {
		t.Fatalf("provider was called %d times, want at least 2", calls)
	}
}

// EVAL-05 end-to-end: after the first counterevidence review settles, a second
// counterevidence submission at the same finding evidence_version must be
// reviewed by the next sweep, supersede the prior review row, and (on-mode)
// apply the new verdict to the finding.
func TestCriticSweeperReviewsSecondCounterevidenceAtSameVersion(t *testing.T) {
	s, pg, fid := criticSweeperFixture(t)
	ctx := context.Background()
	oldHook := s.criticChallengeFn
	t.Cleanup(func() { s.criticChallengeFn = oldHook })
	s.criticChallengeFn = func(_ context.Context, evidence string) (string, string, error) {
		if strings.Contains(evidence, "second stronger counterevidence") {
			return db.CriticVerdictOverturn, "second counterevidence falsifies the finding", nil
		}
		return db.CriticVerdictUpheld, "first counterevidence reviewed: claim still supported", nil
	}
	now := time.Now().UTC().Add(4 * time.Second)

	got := criticReviewsForFinding(s.runRSICriticSweeperTick(ctx, now), fid)
	if len(got) != 1 || got[0].Verdict != db.CriticVerdictUpheld || got[0].Trigger != db.CriticTriggerCounterevidence {
		t.Fatalf("first counterevidence sweep = %+v, want one upheld counterevidence review", got)
	}
	if f, _ := pg.GetFinding(fid); f == nil || f.Status != db.FindingConfirmed || f.Severity != "high" {
		t.Fatalf("first upheld review mutated finding: %+v", f)
	}
	secondID, err := pg.RecordFindingCounterevidence(ctx, fid, "second stronger counterevidence", "operator")
	if err != nil || secondID <= 0 {
		t.Fatalf("second counterevidence = id %d err=%v", secondID, err)
	}
	// Same finding evidence_version: new durable evidence must still be reviewed.
	if ev, _, _, _ := pg.FindingEvidenceVersion(ctx, fid); ev != 0 {
		t.Fatalf("second counterevidence changed evidence_version to %d, want same-version coverage", ev)
	}
	got = criticReviewsForFinding(s.runRSICriticSweeperTick(ctx, now.Add(2*time.Minute)), fid)
	if len(got) != 1 || got[0].Verdict != db.CriticVerdictOverturn || got[0].Trigger != db.CriticTriggerCounterevidence {
		t.Fatalf("second counterevidence sweep = %+v, want one overturn review", got)
	}
	f, err := pg.GetFinding(fid)
	if err != nil || f == nil || f.Status != db.FindingFalsePositive {
		t.Fatalf("second counterevidence sweep did not apply overturn: %+v err=%v", f, err)
	}
	reviews, _, err := pg.ListCriticReviews(ctx, fid, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(reviews) != 1 || reviews[0].Verdict != db.CriticVerdictOverturn || !strings.Contains(reviews[0].Reason, "second counterevidence") {
		t.Fatalf("superseding review rows = %+v, want one updated overturn review", reviews)
	}
	// Settled for the latest evidence: no further re-review loop.
	if again := criticReviewsForFinding(s.runRSICriticSweeperTick(ctx, now.Add(4*time.Minute)), fid); len(again) != 0 {
		t.Fatalf("latest counterevidence re-reviewed after settlement: %+v", again)
	}
}
