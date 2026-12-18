package db

import (
	"context"
	"testing"
	"time"
)

func TestCriticSweepCandidatesAndRetraction(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_sweep_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic sweep task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Finding with a lesson whose only evidence is this finding.
	seedLesson := func(key string, findingID int64) int64 {
		lid, err := upsertLessonQ(ctx, d, key, "caution", "critic retraction cue", "critic retraction action", 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail) VALUES($1,'finding',$2,'fixture')`, lid, findingID); err != nil {
			t.Fatal(err)
		}
		return lid
	}
	mkConfirmed := func(name string) int64 {
		fid, err := d.AddFinding(task.ID, 0, "idor", name, "high", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
			t.Fatal(err)
		}
		return fid
	}
	// 1) Retest downgrade retracts lesson evidence and retires the lesson.
	fid1 := mkConfirmed("sweep retest finding")
	lid1 := seedLesson("fb:sweep:retest", fid1)
	r, _, _, err := d.CreateFindingRetest(ctx, fid1, "recheck")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "inconclusive", "summary", "evidence"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	l1, _ := d.GetLesson(ctx, lid1)
	if l1.Status != "retired" || l1.Support != 0 {
		t.Fatalf("retest downgrade did not retract lesson claims: %+v", l1)
	}
	var live int
	_ = d.QueryRow(`SELECT count(*) FROM rsi_lesson_evidence WHERE lesson_id=$1 AND withdrawn_at IS NULL`, lid1).Scan(&live)
	if live != 0 {
		t.Fatalf("live finding evidence after retest downgrade = %d", live)
	}
	// Sweep candidate picks the downgrading retest and excludes it after a review.
	now := time.Now().UTC().Add(2 * time.Second)
	cands, err := d.CriticSweepCandidates(ctx, now.Add(-time.Hour), 20, "shadow")
	if err != nil {
		t.Fatal(err)
	}
	foundRetest := false
	for _, c := range cands {
		if c.FindingID == fid1 && c.Trigger == CriticTriggerRetestDowngrade && c.EvidenceVersion == 0 {
			foundRetest = true
			if c.Evidence["retest_id"] == nil || c.Evidence["verdict"] != "inconclusive" {
				t.Fatalf("retest candidate evidence = %+v", c.Evidence)
			}
		}
	}
	if !foundRetest {
		t.Fatalf("retest downgrade candidate missing: %+v", cands)
	}
	if _, created, err := d.RecordCriticReview(ctx, CriticReviewInput{FindingID: fid1, Trigger: CriticTriggerRetestDowngrade, EvidenceVersion: 0, Verdict: CriticVerdictBlocked, Reason: "provider_unconfigured", Actor: "critic", Mode: "shadow"}); err != nil || !created {
		t.Fatalf("record sweep review = %v err=%v", created, err)
	}
	// A blocked shadow review settles the evidence version for shadow sweeps so
	// a missing provider records at most one blocked review per version.
	cands2, _ := d.CriticSweepCandidates(ctx, now.Add(-time.Hour), 20, "shadow")
	for _, c := range cands2 {
		if c.FindingID == fid1 {
			t.Fatalf("reviewed finding still selected as candidate: %+v", c)
		}
	}
	// 2) Critic overturn retracts lesson claims and transitions finding.
	fid2 := mkConfirmed("sweep overturn finding")
	lid2 := seedLesson("fb:sweep:overturn", fid2)
	prev, newStatus, applied, err := d.ApplyCriticFindingTransition(ctx, fid2, CriticVerdictOverturn, "falsified", "critic")
	if err != nil || !applied || prev != FindingConfirmed || newStatus != FindingFalsePositive {
		t.Fatalf("overturn transition = prev=%q new=%q applied=%v err=%v", prev, newStatus, applied, err)
	}
	l2, _ := d.GetLesson(ctx, lid2)
	if l2.Status != "retired" || l2.Support != 0 {
		t.Fatalf("critic overturn did not retract lesson claims: %+v", l2)
	}
	// 3) Post-accept evidence audit selects the finding for review.
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "system", Action: "finding.cold_acceptance.invalidated", ObjectKind: "finding", ObjectID: itoa64(fid2), Reason: "evidence version changed"}); err != nil {
		t.Fatal(err)
	}
	fid3 := mkConfirmed("sweep post accept finding")
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "system", Action: "finding.cold_acceptance.invalidated", ObjectKind: "finding", ObjectID: itoa64(fid3), Reason: "report changed"}); err != nil {
		t.Fatal(err)
	}
	cands3, err := d.CriticSweepCandidates(ctx, now.Add(-time.Minute), 20, "shadow")
	if err != nil {
		t.Fatal(err)
	}
	foundPost := false
	for _, c := range cands3 {
		if c.FindingID == fid3 && c.Trigger == CriticTriggerPostAcceptEvidence {
			foundPost = true
		}
	}
	if !foundPost {
		t.Fatalf("post-accept evidence candidate missing: %+v", cands3)
	}
}

// H6 regression: a fixed finding whose cold acceptance was invalidated by its
// completed fixed retest matches both retest_downgrade and post_accept_evidence.
// It must be selected once, with retest_downgrade taking priority.
func TestCriticSweepDedupesFixedRetestAndColdAcceptance(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_sweep_dedupe_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic sweep dedupe task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	mkConfirmed := func(name string) int64 {
		fid, err := d.AddFinding(task.ID, 0, "idor", name, "high", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
			t.Fatal(err)
		}
		return fid
	}
	bindCold := func(fid int64) {
		t.Helper()
		seedAuditColdReviews(t, d, fid)
		if b, err := d.RecordColdAcceptanceBinding(ctx, fid, "operator", "cold acceptance"); err != nil || !b.Valid {
			t.Fatalf("cold acceptance bind = %+v err=%v", b, err)
		}
	}
	runRetest := func(fid int64, verdict string) int64 {
		t.Helper()
		r, _, _, err := d.CreateFindingRetest(ctx, fid, "recheck")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
			t.Fatal(err)
		}
		if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, verdict, "summary", "evidence"); err != nil {
			t.Fatal(err)
		}
		if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	// Fixture: cold acceptance is bound, then a completed fixed retest moves
	// confirmed -> fixed and invalidates the binding (audit + event).
	fid := mkConfirmed("fixed retest cold acceptance")
	bindCold(fid)
	runRetest(fid, "fixed")
	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("get finding: %v", err)
	}
	if f.Status != FindingFixed || f.Severity != "high" {
		t.Fatalf("fixture finding = status=%q severity=%q, want fixed/high", f.Status, f.Severity)
	}
	now := time.Now().UTC().Add(2 * time.Second)
	cands, err := d.CriticSweepCandidates(ctx, now.Add(-time.Hour), 20)
	if err != nil {
		t.Fatal(err)
	}
	var got []CriticSweepCandidate
	for _, c := range cands {
		if c.FindingID == fid {
			got = append(got, c)
		}
	}
	if len(got) != 1 {
		t.Fatalf("fixed retest + cold acceptance candidates = %+v, want exactly one", got)
	}
	if got[0].Trigger != CriticTriggerRetestDowngrade {
		t.Fatalf("candidate trigger = %q, want %q", got[0].Trigger, CriticTriggerRetestDowngrade)
	}
	if got[0].Evidence["verdict"] != "fixed" || got[0].Evidence["retest_id"] == nil {
		t.Fatalf("retest candidate evidence = %+v", got[0].Evidence)
	}
	// Idempotency: a non-blocked on-mode review at the current evidence version
	// excludes the finding for on-mode sweeps.
	if _, created, err := d.RecordCriticReview(ctx, CriticReviewInput{
		FindingID: fid, Trigger: got[0].Trigger, EvidenceVersion: got[0].EvidenceVersion, Verdict: CriticVerdictUpheld,
		Reason: "records still support the finding", Actor: "critic", Mode: "on",
	}); err != nil || !created {
		t.Fatalf("record review created=%v err=%v", created, err)
	}
	again, err := d.CriticSweepCandidates(ctx, now.Add(-time.Hour), 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range again {
		if c.FindingID == fid {
			t.Fatalf("reviewed finding still selected: %+v", c)
		}
	}
}

// H6: a finding already selected by an earlier trigger must not consume a
// remaining limit slot in a later query.
func TestCriticSweepDedupeDoesNotConsumeLimit(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_sweep_limit_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic sweep limit task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	mkConfirmed := func(name string) int64 {
		fid, err := d.AddFinding(task.ID, 0, "idor", name, "high", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
			t.Fatal(err)
		}
		return fid
	}
	bindCold := func(fid int64) {
		t.Helper()
		seedAuditColdReviews(t, d, fid)
		if b, err := d.RecordColdAcceptanceBinding(ctx, fid, "operator", "cold acceptance"); err != nil || !b.Valid {
			t.Fatalf("cold acceptance bind = %+v err=%v", b, err)
		}
	}
	// b is created first (lower id) and matches only post_accept_evidence.
	b := mkConfirmed("cold acceptance only")
	bindCold(b)
	if ok, err := d.InvalidateColdAcceptance(ctx, b, "report changed", "system"); err != nil || !ok {
		t.Fatalf("invalidate cold acceptance = %v err=%v", ok, err)
	}
	// a is created second (higher id) and matches retest_downgrade plus
	// post_accept_evidence. Before dedupe the post-accept query returns a again
	// (ordered by id DESC) and the remaining limit slot never reaches b.
	a := mkConfirmed("fixed retest and cold acceptance")
	bindCold(a)
	r, _, _, err := d.CreateFindingRetest(ctx, a, "recheck")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "fixed", "summary", "evidence"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(2 * time.Second)
	cands, err := d.CriticSweepCandidates(ctx, now.Add(-time.Hour), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 2 {
		t.Fatalf("limit-2 candidates = %+v, want two distinct findings", cands)
	}
	triggers := map[int64]string{}
	for _, c := range cands {
		triggers[c.FindingID] = c.Trigger
	}
	if triggers[a] != CriticTriggerRetestDowngrade || triggers[b] != CriticTriggerPostAcceptEvidence {
		t.Fatalf("limit-2 triggers = %+v, want a=retest_downgrade b=post_accept_evidence", triggers)
	}
}

// H6: multiple completed downgrading retests on one finding are one candidate
// and must not consume limit slots ahead of another finding's retest.
func TestCriticSweepDedupeRetestRowsAndLimit(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_sweep_retest_dedupe_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic sweep retest dedupe task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	mkConfirmed := func(name string) int64 {
		fid, err := d.AddFinding(task.ID, 0, "idor", name, "high", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
			t.Fatal(err)
		}
		return fid
	}
	runRetest := func(fid int64, verdict string) int64 {
		t.Helper()
		r, _, _, err := d.CreateFindingRetest(ctx, fid, "recheck")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
			t.Fatal(err)
		}
		if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, verdict, "summary", "evidence"); err != nil {
			t.Fatal(err)
		}
		if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	// a accumulates two downgrading retests: fixed on confirmed, then
	// inconclusive on fixed.
	a := mkConfirmed("two downgrading retests")
	aFixed := runRetest(a, "fixed")
	aInconclusive := runRetest(a, "inconclusive")
	b := mkConfirmed("one downgrading retest")
	bFixed := runRetest(b, "fixed")
	// Make both of a's retests more recent than b's so a raw LIMIT 2 over the
	// retest rows would return a twice and drop b.
	if _, err := d.Exec(`UPDATE finding_retests SET finished_at=now()-interval '10 seconds' WHERE id=$1`, aInconclusive); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE finding_retests SET finished_at=now()-interval '20 seconds' WHERE id=$1`, aFixed); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE finding_retests SET finished_at=now()-interval '60 seconds' WHERE id=$1`, bFixed); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(2 * time.Second)
	cands, err := d.CriticSweepCandidates(ctx, now.Add(-time.Hour), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 2 {
		t.Fatalf("retest-dedupe limit-2 candidates = %+v, want two distinct findings", cands)
	}
	triggers := map[int64]string{}
	for _, c := range cands {
		triggers[c.FindingID] = c.Trigger
	}
	if triggers[a] != CriticTriggerRetestDowngrade || triggers[b] != CriticTriggerRetestDowngrade {
		t.Fatalf("retest-dedupe triggers = %+v, want both retest_downgrade", triggers)
	}
}

// H6: a post_accept_evidence candidate that is also due for periodic review
// keeps the higher-priority post-accept trigger and does not consume the limit
// slot owed to the next periodic finding.
func TestCriticSweepDedupePostAcceptBeforePeriodic(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_sweep_periodic_dedupe_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic sweep periodic dedupe task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	mkOldReviewed := func(name string) int64 {
		t.Helper()
		fid, err := d.AddFinding(task.ID, 0, "idor", name, "high", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO finding_critic_reviews(finding_id,trigger,evidence_version,verdict,reason,actor,mode) VALUES($1,'periodic',0,'upheld','old review','critic','shadow')`, fid); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE finding_critic_reviews SET created_at=now()-interval '8 days' WHERE finding_id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE findings SET created_at=now()-interval '8 days', evidence_version=1 WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		return fid
	}
	// b is created first (lower id) and matches only periodic review.
	b := mkOldReviewed("periodic only")
	// a is created second (higher id) and also has a recent post-accept
	// invalidation, so it matches post_accept_evidence plus periodic review.
	a := mkOldReviewed("post accept plus periodic")
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{
		Actor: "system", Action: "finding.cold_acceptance.invalidated", ObjectKind: "finding",
		ObjectID: itoa64(a), Reason: "report changed",
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(2 * time.Second)
	cands, err := d.CriticSweepCandidates(ctx, now.Add(-time.Hour), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 2 {
		t.Fatalf("periodic-dedupe limit-2 candidates = %+v, want two distinct findings", cands)
	}
	triggers := map[int64]string{}
	for _, c := range cands {
		triggers[c.FindingID] = c.Trigger
	}
	if triggers[a] != CriticTriggerPostAcceptEvidence || triggers[b] != CriticTriggerPeriodic {
		t.Fatalf("periodic-dedupe triggers = %+v, want a=post_accept_evidence b=periodic", triggers)
	}
}

// H6: a retest candidate that also has counterevidence must not be selected
// again by the counterevidence query in place of the next finding.
func TestCriticSweepDedupeCounterevidenceDoesNotConsumeLimit(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_sweep_counter_dedupe_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic sweep counterevidence dedupe task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	mkConfirmed := func(name string) int64 {
		t.Helper()
		fid, err := d.AddFinding(task.ID, 0, "idor", name, "high", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
			t.Fatal(err)
		}
		return fid
	}
	// b is created first (lower id) and matches only counterevidence.
	b := mkConfirmed("counterevidence only")
	if _, err := d.RecordFindingCounterevidence(ctx, b, "replay shows payload rejected", "operator"); err != nil {
		t.Fatal(err)
	}
	// a is created second (higher id) and matches retest_downgrade plus
	// counterevidence; before dedupe the counterevidence query returns a again
	// (ordered by id DESC) and the remaining limit slot never reaches b.
	a := mkConfirmed("fixed retest plus counterevidence")
	r, _, _, err := d.CreateFindingRetest(ctx, a, "recheck")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "fixed", "summary", "evidence"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordFindingCounterevidence(ctx, a, "replay shows payload rejected", "operator"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(2 * time.Second)
	cands, err := d.CriticSweepCandidates(ctx, now.Add(-time.Hour), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 2 {
		t.Fatalf("counterevidence-dedupe limit-2 candidates = %+v, want two distinct findings", cands)
	}
	triggers := map[int64]string{}
	for _, c := range cands {
		triggers[c.FindingID] = c.Trigger
	}
	if triggers[a] != CriticTriggerRetestDowngrade || triggers[b] != CriticTriggerCounterevidence {
		t.Fatalf("counterevidence-dedupe triggers = %+v, want a=retest_downgrade b=counterevidence", triggers)
	}
}

// H6: the sweeper records the status that ApplyCriticFindingTransition actually
// leaves. Downgrade keeps fixed/false_positive findings in place while still
// lowering severity; other deliverable statuses move to needs_review.
func TestCriticTransitionNewStatusMatchesApply(t *testing.T) {
	d := openScratchDB(t, "_rsi_critic_status_predict_it")
	ctx := context.Background()
	task, err := d.CreateTask("critic status prediction task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	mkFinding := func(name, status string) int64 {
		t.Helper()
		fid, err := d.AddFinding(task.ID, 0, "idor", name, "high", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetFindingStatus(fid, status); err != nil {
			t.Fatal(err)
		}
		return fid
	}
	cases := []struct {
		name    string
		status  string
		verdict string
		want    string
	}{
		{"downgrade fixed keeps fixed", FindingFixed, CriticVerdictDowngrade, FindingFixed},
		{"downgrade false positive keeps false positive", FindingFalsePositive, CriticVerdictDowngrade, FindingFalsePositive},
		{"downgrade confirmed needs review", FindingConfirmed, CriticVerdictDowngrade, FindingNeedsReview},
		{"overturn fixed false positive", FindingFixed, CriticVerdictOverturn, FindingFalsePositive},
		{"upheld keeps status", FindingFixed, CriticVerdictUpheld, FindingFixed},
	}
	for _, tc := range cases {
		fid := mkFinding(tc.name, tc.status)
		predicted := CriticTransitionNewStatus(tc.status, tc.verdict)
		if predicted != tc.want {
			t.Fatalf("%s: predicted status = %q, want %q", tc.name, predicted, tc.want)
		}
		prev, got, applied, err := d.ApplyCriticFindingTransition(ctx, fid, tc.verdict, "status prediction fixture", "critic")
		if err != nil {
			t.Fatalf("%s: apply transition: %v", tc.name, err)
		}
		if tc.verdict == CriticVerdictUpheld {
			if applied || got != tc.status {
				t.Fatalf("%s: upheld applied=%v new=%q, want no-op", tc.name, applied, got)
			}
			continue
		}
		if !applied || prev != tc.status || got != predicted {
			t.Fatalf("%s: apply = prev=%q new=%q applied=%v, prediction=%q", tc.name, prev, got, applied, predicted)
		}
		f, err := d.GetFinding(fid)
		if err != nil || f == nil {
			t.Fatalf("%s: get finding: %v", tc.name, err)
		}
		if f.Status != tc.want {
			t.Fatalf("%s: finding status = %q, want %q", tc.name, f.Status, tc.want)
		}
	}
}
