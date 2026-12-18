package db

import (
	"context"
	"testing"
)

// auditAddFindingWithEvidence creates a finding for taskID. The finding is left
// pending unless the caller transitions it.
func auditAddFindingWithEvidence(t *testing.T, d *DB, taskID int64, vulnClass, name string) int64 {
	t.Helper()
	fid, err := d.AddFinding(taskID, 0, vulnClass, name, "high", "summary", "evidence body", "worker", nil)
	if err != nil {
		t.Fatalf("add finding %s: %v", name, err)
	}
	if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
		t.Fatalf("verify finding %s: %v", name, err)
	}
	if _, err := d.Exec(`UPDATE findings SET report='## proof report for ' || $2 WHERE id=$1`, fid, name); err != nil {
		t.Fatalf("write finding report %s: %v", name, err)
	}
	return fid
}

// auditConfirmFinding adds a finding and moves it to confirmed through the
// production SetFindingStatus path so the finding_status lesson hook runs.
func auditConfirmFinding(t *testing.T, d *DB, taskID int64, vulnClass, name string) int64 {
	t.Helper()
	fid := auditAddFindingWithEvidence(t, d, taskID, vulnClass, name)
	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatalf("confirm finding %s: %v", name, err)
	}
	return fid
}

func auditSeedInjectedLesson(t *testing.T, d *DB, taskID int64, key string) int64 {
	t.Helper()
	lid := rsiSeedFeedbackLesson(t, d, key, "caution", "audit precedence cue "+key, "audit precedence action "+key, 0)
	if err := d.RecordLessonSelection(context.Background(), taskID, []LessonSelection{{LessonID: lid, Rank: 1, Relevance: 0.8, Basis: "audit"}}, "inject"); err != nil {
		t.Fatalf("record lesson selection %s: %v", key, err)
	}
	return lid
}

func auditLessonUsage(t *testing.T, d *DB, lessonID, taskID int64) LessonUsageRow {
	t.Helper()
	rows, err := d.ListLessonUsage(context.Background(), lessonID, taskID, 10)
	if err != nil {
		t.Fatalf("list lesson usage lesson=%d task=%d: %v", lessonID, taskID, err)
	}
	if len(rows) != 1 {
		t.Fatalf("lesson usage lesson=%d task=%d rows=%+v, want exactly one", lessonID, taskID, rows)
	}
	return rows[0]
}

func auditAssertLessonOutcome(t *testing.T, d *DB, lessonID, taskID int64, outcome, refKind string, refID int64) {
	t.Helper()
	row := auditLessonUsage(t, d, lessonID, taskID)
	if row.Outcome != outcome || row.OutcomeRefKind != refKind {
		t.Fatalf("lesson outcome lesson=%d task=%d = %q/%q (ref %v), want %q/%q", lessonID, taskID, row.Outcome, row.OutcomeRefKind, row.OutcomeRefID, outcome, refKind)
	}
	if refID > 0 && (row.OutcomeRefID == nil || *row.OutcomeRefID != refID) {
		t.Fatalf("lesson outcome ref id lesson=%d task=%d = %v, want %d", lessonID, taskID, row.OutcomeRefID, refID)
	}
}

// F-L02 (P1): a correct disposition change must replace the first recorded
// outcome. Confirming a finding records improved; turning it into a false
// positive (or back to confirmed) must update the injected lesson's outcome and
// its effectiveness counts instead of leaving the first answer in place.
func TestFindingDispositionCorrectionsReplaceLessonOutcome(t *testing.T) {
	d := openScratchDB(t, "_audit_lesson_outcome_correction_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit outcome correction task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	lid := auditSeedInjectedLesson(t, d, task.ID, "audit:correction:1")
	fid := auditConfirmFinding(t, d, task.ID, "idor", "audit correction finding")
	auditAssertLessonOutcome(t, d, lid, task.ID, lessonOutcomeImproved, "finding_status", fid)

	if _, err := d.SetFindingStatus(fid, FindingFalsePositive); err != nil {
		t.Fatalf("set false positive: %v", err)
	}
	auditAssertLessonOutcome(t, d, lid, task.ID, lessonOutcomeAdverse, "finding_status", fid)
	l, err := d.GetLesson(ctx, lid)
	if err != nil {
		t.Fatal(err)
	}
	if l.AdverseCount != 1 || l.ImprovedCount != 0 {
		t.Fatalf("after confirmed->false_positive aggregates adverse=%d improved=%d, want 1/0", l.AdverseCount, l.ImprovedCount)
	}

	// A later correction the other way must also win for the same finding.
	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatalf("re-confirm finding: %v", err)
	}
	auditAssertLessonOutcome(t, d, lid, task.ID, lessonOutcomeImproved, "finding_status", fid)
	l, err = d.GetLesson(ctx, lid)
	if err != nil {
		t.Fatal(err)
	}
	if l.AdverseCount != 0 || l.ImprovedCount != 1 {
		t.Fatalf("after false_positive->confirmed aggregates adverse=%d improved=%d, want 0/1", l.AdverseCount, l.ImprovedCount)
	}
}

// OPS-04 (P2, same feedback root): needs_evidence/needs_review are pending
// triage states, not lesson failures. Recording them as neutral must keep a
// later confirmed/improved disposition and prevent a good lesson from being
// auto-retired by three tasks that all ended confirmed.
func TestTransientNeedsEvidenceOutcomeDoesNotRetireImprovedLesson(t *testing.T) {
	d := openScratchDB(t, "_audit_lesson_transient_needs_it")
	ctx := context.Background()
	first, err := d.CreateTask("audit needs_evidence task 0", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	lid := auditSeedInjectedLesson(t, d, first.ID, "audit:transient:1")
	for i := 0; i < 3; i++ {
		task := first
		if i > 0 {
			task, err = d.CreateTask("audit needs_evidence task", "goal", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := d.RecordLessonSelection(ctx, task.ID, []LessonSelection{{LessonID: lid, Rank: 1, Basis: "audit"}}, "inject"); err != nil {
				t.Fatal(err)
			}
		}
		fid := auditAddFindingWithEvidence(t, d, task.ID, "idor", "audit transient finding")
		if _, err := d.SetFindingStatus(fid, FindingNeedsEvidence); err != nil {
			t.Fatalf("needs_evidence: %v", err)
		}
		auditAssertLessonOutcome(t, d, lid, task.ID, lessonOutcomeNeutral, "finding_status", fid)
		if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
			t.Fatalf("confirm after needs_evidence: %v", err)
		}
		auditAssertLessonOutcome(t, d, lid, task.ID, lessonOutcomeImproved, "finding_status", fid)
	}
	l, err := d.GetLesson(ctx, lid)
	if err != nil {
		t.Fatal(err)
	}
	if l.Status != "candidate" || l.RetiredReason != "" {
		t.Fatalf("lesson after three needs_evidence->confirmed tasks = status=%q reason=%q, want candidate", l.Status, l.RetiredReason)
	}
	if l.ImprovedCount != 3 || l.AdverseCount != 0 {
		t.Fatalf("lesson aggregates after transient states adverse=%d improved=%d, want 0/3", l.AdverseCount, l.ImprovedCount)
	}
}

// One task can have several findings. An adverse final disposition on one
// finding must not be masked by an improved disposition on another, while a
// correction to the same finding must replace only that finding's state.
func TestMultipleFindingOutcomesUseAdverseDominanceAndPerFindingCorrection(t *testing.T) {
	d := openScratchDB(t, "_audit_lesson_multi_finding_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit multiple findings task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	lid := auditSeedInjectedLesson(t, d, task.ID, "audit:multi:1")
	f1 := auditConfirmFinding(t, d, task.ID, "idor", "audit multi finding one")
	auditAssertLessonOutcome(t, d, lid, task.ID, lessonOutcomeImproved, "finding_status", f1)

	f2 := auditAddFindingWithEvidence(t, d, task.ID, "xss", "audit multi finding two")
	if _, err := d.SetFindingStatus(f2, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	auditAssertLessonOutcome(t, d, lid, task.ID, lessonOutcomeAdverse, "finding_status", f2)

	// Correcting the second finding to confirmed must NOT hide that the first
	// finding is now a false positive.
	if _, err := d.SetFindingStatus(f1, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(f2, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	auditAssertLessonOutcome(t, d, lid, task.ID, lessonOutcomeAdverse, "finding_status", f1)
	l, err := d.GetLesson(ctx, lid)
	if err != nil {
		t.Fatal(err)
	}
	if l.AdverseCount != 1 || l.ImprovedCount != 0 {
		t.Fatalf("multi-finding aggregates with one false positive = adverse=%d improved=%d, want 1/0", l.AdverseCount, l.ImprovedCount)
	}

	// Once every finding is confirmed again, the task-level outcome is improved.
	if _, err := d.SetFindingStatus(f1, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	auditAssertLessonOutcome(t, d, lid, task.ID, lessonOutcomeImproved, "finding_status", f1)
	l, err = d.GetLesson(ctx, lid)
	if err != nil {
		t.Fatal(err)
	}
	if l.AdverseCount != 0 || l.ImprovedCount != 1 {
		t.Fatalf("multi-finding aggregates after all corrected = adverse=%d improved=%d, want 0/1", l.AdverseCount, l.ImprovedCount)
	}

	// A pending finding is neutral and must not erase the final improved state;
	// then its final adverse disposition must dominate.
	f3 := auditAddFindingWithEvidence(t, d, task.ID, "ssrf", "audit multi finding three")
	if _, err := d.SetFindingStatus(f3, FindingNeedsEvidence); err != nil {
		t.Fatal(err)
	}
	auditAssertLessonOutcome(t, d, lid, task.ID, lessonOutcomeImproved, "finding_status", f1)
	if _, err := d.SetFindingStatus(f3, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	auditAssertLessonOutcome(t, d, lid, task.ID, lessonOutcomeAdverse, "finding_status", f3)
}

// Task-terminal status is a coarse fallback. Once a finding-level disposition
// exists for a task, task completion must not overwrite it in either direction.
func TestTaskTerminalOutcomeDoesNotOverrideFindingOutcome(t *testing.T) {
	d := openScratchDB(t, "_audit_lesson_terminal_guard_it")

	improvedTask, err := d.CreateTask("audit terminal improved task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	improvedLesson := auditSeedInjectedLesson(t, d, improvedTask.ID, "audit:terminal:improved")
	confirmed := auditConfirmFinding(t, d, improvedTask.ID, "idor", "audit terminal confirmed finding")
	if won, err := d.SetTerminalStatusGuarded(improvedTask.ID, "done"); err != nil || !won {
		t.Fatalf("terminal done won=%v err=%v", won, err)
	}
	auditAssertLessonOutcome(t, d, improvedLesson, improvedTask.ID, lessonOutcomeImproved, "finding_status", confirmed)

	adverseTask, err := d.CreateTask("audit terminal adverse task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	adverseLesson := auditSeedInjectedLesson(t, d, adverseTask.ID, "audit:terminal:adverse")
	falsePositive := auditAddFindingWithEvidence(t, d, adverseTask.ID, "xss", "audit terminal false positive")
	if _, err := d.SetFindingStatus(falsePositive, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if won, err := d.SetTerminalStatusGuarded(adverseTask.ID, "done"); err != nil || !won {
		t.Fatalf("terminal done (adverse) won=%v err=%v", won, err)
	}
	auditAssertLessonOutcome(t, d, adverseLesson, adverseTask.ID, lessonOutcomeAdverse, "finding_status", falsePositive)

	pendingTask, err := d.CreateTask("audit terminal pending task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	pendingLesson := auditSeedInjectedLesson(t, d, pendingTask.ID, "audit:terminal:pending")
	pendingFinding := auditAddFindingWithEvidence(t, d, pendingTask.ID, "ssrf", "audit terminal pending finding")
	if _, err := d.SetFindingStatus(pendingFinding, FindingNeedsEvidence); err != nil {
		t.Fatal(err)
	}
	if won, err := d.SetTerminalStatusGuarded(pendingTask.ID, "done"); err != nil || !won {
		t.Fatalf("terminal done (pending) won=%v err=%v", won, err)
	}
	auditAssertLessonOutcome(t, d, pendingLesson, pendingTask.ID, lessonOutcomeNeutral, "finding_status", pendingFinding)
}

// Explicit retest and critic verdicts must replace a prior improved outcome,
// record adverse provisionally where the finding still awaits review, and be
// correctable by the final operator disposition for the same finding.
func TestInconclusiveRetestAndCriticDowngradeAreProvisionalAndCorrectable(t *testing.T) {
	d := openScratchDB(t, "_audit_lesson_explicit_verdict_it")
	ctx := context.Background()

	retestTask, err := d.CreateTask("audit retest correction task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	retestLesson := auditSeedInjectedLesson(t, d, retestTask.ID, "audit:retest:correction")
	retestFinding := auditConfirmFinding(t, d, retestTask.ID, "idor", "audit retest correction finding")
	r, _, _, err := d.CreateFindingRetest(ctx, retestFinding, "audit recheck")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, "inconclusive", "audit inconclusive", "audit evidence"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	row := auditLessonUsage(t, d, retestLesson, retestTask.ID)
	if row.Outcome != lessonOutcomeAdverse || row.OutcomeRefKind != "finding_retest" || row.OutcomeRefID == nil || *row.OutcomeRefID != r.ID || !row.OutcomeProvisional {
		t.Fatalf("inconclusive retest outcome = %+v, want provisional adverse/finding_retest ref %d", row, r.ID)
	}
	if err := d.SetFindingVerification(retestFinding, VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(retestFinding, FindingConfirmed); err != nil {
		t.Fatalf("confirm after inconclusive retest: %v", err)
	}
	auditAssertLessonOutcome(t, d, retestLesson, retestTask.ID, lessonOutcomeImproved, "finding_status", retestFinding)
	if row := auditLessonUsage(t, d, retestLesson, retestTask.ID); row.OutcomeProvisional {
		t.Fatalf("confirmed correction left a provisional outcome: %+v", row)
	}

	criticTask, err := d.CreateTask("audit critic correction task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	criticLesson := auditSeedInjectedLesson(t, d, criticTask.ID, "audit:critic:correction")
	criticFinding := auditConfirmFinding(t, d, criticTask.ID, "xss", "audit critic correction finding")
	prev, newStatus, applied, err := d.ApplyCriticFindingTransition(ctx, criticFinding, CriticVerdictDowngrade, "audit proof weaker", "critic")
	if err != nil || !applied || prev != FindingConfirmed || newStatus != FindingNeedsReview {
		t.Fatalf("critic downgrade = prev=%q new=%q applied=%v err=%v", prev, newStatus, applied, err)
	}
	row = auditLessonUsage(t, d, criticLesson, criticTask.ID)
	if row.Outcome != lessonOutcomeAdverse || row.OutcomeRefKind != "critic_downgrade" || !row.OutcomeProvisional {
		t.Fatalf("critic downgrade outcome = %+v, want provisional adverse/critic_downgrade", row)
	}
	if l, err := d.GetLesson(ctx, criticLesson); err != nil {
		t.Fatal(err)
	} else if l.AdverseCount != 0 || l.ImprovedCount != 0 {
		t.Fatalf("provisional critic downgrade counted toward feedback: adverse=%d improved=%d, want 0/0", l.AdverseCount, l.ImprovedCount)
	}
	if err := d.SetFindingVerification(criticFinding, VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(criticFinding, FindingConfirmed); err != nil {
		t.Fatalf("confirm after critic downgrade: %v", err)
	}
	auditAssertLessonOutcome(t, d, criticLesson, criticTask.ID, lessonOutcomeImproved, "finding_status", criticFinding)

	overturnTask, err := d.CreateTask("audit critic overturn task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	overturnLesson := auditSeedInjectedLesson(t, d, overturnTask.ID, "audit:critic:overturn")
	overturnFinding := auditConfirmFinding(t, d, overturnTask.ID, "ssrf", "audit critic overturn finding")
	if _, _, applied, err := d.ApplyCriticFindingTransition(ctx, overturnFinding, CriticVerdictOverturn, "audit evidence disproved claim", "critic"); err != nil || !applied {
		t.Fatalf("critic overturn applied=%v err=%v", applied, err)
	}
	row = auditLessonUsage(t, d, overturnLesson, overturnTask.ID)
	if row.Outcome != lessonOutcomeAdverse || row.OutcomeRefKind != "critic_overturn" || row.OutcomeProvisional {
		t.Fatalf("critic overturn outcome = %+v, want final adverse/critic_overturn", row)
	}
	overturnLessonState, err := d.GetLesson(ctx, overturnLesson)
	if err != nil {
		t.Fatal(err)
	}
	if overturnLessonState.AdverseCount != 1 || overturnLessonState.ImprovedCount != 0 {
		t.Fatalf("critic overturn aggregates adverse=%d improved=%d, want 1/0", overturnLessonState.AdverseCount, overturnLessonState.ImprovedCount)
	}
}

// F-L12 (P3): risk_accepted is treated as a negative disposition by lesson
// extraction, so the outcome mapping must record it as adverse for the injected
// lesson too (and allow a later confirmed disposition to replace it).
func TestRiskAcceptedDispositionIsAdverseLessonOutcome(t *testing.T) {
	d := openScratchDB(t, "_audit_lesson_risk_accepted_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit risk accepted task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	lid := auditSeedInjectedLesson(t, d, task.ID, "audit:risk_accepted:1")
	fid := auditAddFindingWithEvidence(t, d, task.ID, "idor", "audit risk accepted finding")
	if _, err := d.SetFindingStatus(fid, FindingRiskAccepted); err != nil {
		t.Fatalf("set risk_accepted: %v", err)
	}
	auditAssertLessonOutcome(t, d, lid, task.ID, lessonOutcomeAdverse, "finding_status", fid)
	l, err := d.GetLesson(ctx, lid)
	if err != nil {
		t.Fatal(err)
	}
	if l.AdverseCount != 1 || l.ImprovedCount != 0 {
		t.Fatalf("risk_accepted aggregates adverse=%d improved=%d, want 1/0", l.AdverseCount, l.ImprovedCount)
	}
	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatalf("confirm after risk_accepted: %v", err)
	}
	auditAssertLessonOutcome(t, d, lid, task.ID, lessonOutcomeImproved, "finding_status", fid)
}
