package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestKBUsageRetirementAndReactivation(t *testing.T) {
	d := openScratchDB(t, "_rsi_kb_lifecycle_it")
	ctx := context.Background()
	id, err := d.AddKBEntry(ctx, KBEntry{Title: "Retire Test Technique", Description: "probe export endpoint", Detail: "detail text", Tags: []string{"idor"}, Source: "test"})
	if err != nil {
		t.Fatal(err)
	}
	entry, err := d.GetKBEntry(ctx, id)
	if err != nil || entry == nil || entry.Status != "active" || entry.UsageCount != 0 || entry.UpdatedAt == nil {
		t.Fatalf("new kb entry = %+v err=%v", entry, err)
	}
	if hits, err := d.SearchKBEntries(ctx, "export endpoint", "", 5); err != nil || len(hits) != 1 || hits[0].ID != id {
		t.Fatalf("search active = %+v err=%v", hits, err)
	}
	if fp := KBQueryFingerprint("  Export   ENDPOINT "); fp == "" || fp == "Export   ENDPOINT" || len(fp) < 16 {
		t.Fatalf("fingerprint = %q", fp)
	}
	if KBQueryFingerprint("export endpoint") != KBQueryFingerprint("  export   endpoint ") {
		t.Fatal("fingerprint not normalized")
	}
	// Usage events increment counters/last_used in the same transaction.
	u1, err := d.RecordKBUsage(ctx, KBUsage{KBID: id, EventKind: "search_hit", QueryFingerprint: KBQueryFingerprint("export endpoint"), Score: 0.9})
	if err != nil || u1.ID == 0 {
		t.Fatalf("record usage1 = %+v err=%v", u1, err)
	}
	u2, err := d.RecordKBUsage(ctx, KBUsage{KBID: id, EventKind: "explicit_use", TaskID: 0, AgentKey: "work#1", Outcome: "found-idor"})
	if err != nil {
		t.Fatal(err)
	}
	if u2.ID <= u1.ID {
		t.Fatalf("usage ids not increasing: %d %d", u1.ID, u2.ID)
	}
	entry, _ = d.GetKBEntry(ctx, id)
	if entry.UsageCount != 2 || entry.LastUsedAt == nil {
		t.Fatalf("kb counters = %+v", entry)
	}
	if list, err := d.ListKBUsage(ctx, id, 10); err != nil || len(list) != 2 || list[0].EventKind != "explicit_use" {
		t.Fatalf("usage list = %+v err=%v", list, err)
	}
	if _, err := d.RecordKBUsage(ctx, KBUsage{KBID: 99999999, EventKind: "search_hit"}); !errors.Is(err, ErrKBNotFound) {
		t.Fatalf("missing kb usage err = %v", err)
	}
	if _, err := d.RecordKBUsage(ctx, KBUsage{KBID: id, EventKind: "bogus"}); !errors.Is(err, ErrKBEntryLifecycle) {
		t.Fatalf("bogus event kind err = %v", err)
	}
	// Retire: active search hides it, operator/lib includes it; counters preserved.
	retired, err := d.RetireKBEntry(ctx, id, "operator", "superseded by newer technique")
	if err != nil || retired.Status != "retired" || retired.RetiredBy != "operator" || retired.RetiredAt == nil || retired.RetirementReason == "" || retired.UsageCount != 2 {
		t.Fatalf("retired kb = %+v err=%v", retired, err)
	}
	if hits, _ := d.SearchKBEntries(ctx, "export endpoint", "", 5); len(hits) != 0 {
		t.Fatalf("retired entry returned by default search: %+v", hits)
	}
	if hits, _ := d.SearchKBEntriesOpts(ctx, "export endpoint", "", 5, true); len(hits) != 1 {
		t.Fatalf("include_retired search = %+v", hits)
	}
	if all, hasMore, err := d.ListKBEntries(ctx, "retired", 10, 0); err != nil || len(all) != 1 || hasMore || all[0].ID != id {
		t.Fatalf("list retired = %+v hasMore=%v err=%v", all, hasMore, err)
	}
	if _, err := d.RetireKBEntry(ctx, id, "operator", "again"); !errors.Is(err, ErrKBEntryLifecycle) {
		t.Fatalf("double retire err = %v", err)
	}
	// Reactivate restores search visibility.
	active, err := d.ReactivateKBEntry(ctx, id, "operator", "still useful")
	if err != nil || active.Status != "active" || active.RetiredAt != nil || active.RetiredBy != "" || active.UsageCount != 2 {
		t.Fatalf("reactivated kb = %+v err=%v", active, err)
	}
	if hits, _ := d.SearchKBEntries(ctx, "export endpoint", "", 5); len(hits) != 1 {
		t.Fatalf("reactivated search = %+v", hits)
	}
	if _, err := d.ReactivateKBEntry(ctx, id, "operator", "again"); !errors.Is(err, ErrKBEntryLifecycle) {
		t.Fatalf("reactivate active err = %v", err)
	}
	if _, err := d.RetireKBEntry(ctx, id, "operator", ""); !errors.Is(err, ErrKBEntryLifecycle) {
		t.Fatalf("retire without reason err = %v", err)
	}
	auditRows, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "kb_entry"})
	if err != nil || len(auditRows) != 2 {
		t.Fatalf("kb audit rows = %+v err=%v", auditRows, err)
	}
}

func TestLegislationDismissExpiryAndRollback(t *testing.T) {
	d := openScratchDB(t, "_rsi_legislation_lifecycle_it")
	ctx := context.Background()

	mk := func(title string, expires *time.Time) int64 {
		id, inserted, err := d.InsertLegislationProposal(ctx, LegislationProposal{Title: title, Description: "draft description", Detail: "draft detail", Commands: []string{"echo ok"}, Tags: []string{"idor"}, ExpiresAt: expires})
		if err != nil || !inserted {
			t.Fatalf("insert proposal %q: %v inserted=%v", title, err, inserted)
		}
		return id
	}
	// 1) Apply creates KB; rollback retires it and keeps history.
	applyID := mk("Applied Then Rolled Back", nil)
	applied, err := d.ApplyLegislationProposal(ctx, applyID, "operator", nil)
	if err != nil || applied.Status != "applied" || applied.AppliedKBID == 0 || applied.AppliedAt == nil || applied.AppliedBy != "operator" {
		t.Fatalf("apply proposal = %+v err=%v", applied, err)
	}
	kb, _ := d.GetKBEntry(ctx, applied.AppliedKBID)
	if kb == nil || kb.Status != "active" {
		t.Fatalf("applied kb = %+v", kb)
	}
	if _, err := d.ApplyLegislationProposal(ctx, applyID, "operator", nil); !errors.Is(err, ErrLegislationLifecycle) {
		t.Fatalf("double apply err = %v", err)
	}
	rolled, err := d.RollbackLegislationProposal(ctx, applyID, "operator", "technique was wrong")
	if err != nil || rolled.Status != "rolled_back" || rolled.RolledBackBy != "operator" || rolled.RolledBackAt == nil || rolled.RollbackReason == "" {
		t.Fatalf("rollback proposal = %+v err=%v", rolled, err)
	}
	kb, _ = d.GetKBEntry(ctx, applied.AppliedKBID)
	if kb == nil || kb.Status != "retired" || kb.RetirementReason == "" {
		t.Fatalf("rolled-back kb = %+v", kb)
	}
	if hits, _ := d.SearchKBEntries(ctx, "draft description", "", 5); len(hits) != 0 {
		t.Fatalf("rolled-back KB still searchable: %+v", hits)
	}
	if _, err := d.RollbackLegislationProposal(ctx, applyID, "operator", "again"); !errors.Is(err, ErrLegislationLifecycle) {
		t.Fatalf("double rollback err = %v", err)
	}
	// 2) Dismiss pending.
	dismissID := mk("To Dismiss", nil)
	dismissed, err := d.DismissLegislationProposal(ctx, dismissID, "operator", "duplicate draft")
	if err != nil || dismissed.Status != "dismissed" || dismissed.DismissedBy != "operator" || dismissed.DismissReason != "duplicate draft" || dismissed.DismissedAt == nil {
		t.Fatalf("dismiss = %+v err=%v", dismissed, err)
	}
	if _, err := d.DismissLegislationProposal(ctx, dismissID, "operator", "again"); !errors.Is(err, ErrLegislationLifecycle) {
		t.Fatalf("double dismiss err = %v", err)
	}
	// 3) Pending expiry via lazy evaluation.
	past := time.Now().UTC().Add(-time.Hour)
	expPendingID := mk("Pending Expired", &past)
	// 4) Applied expiry retires its KB entry.
	expAppliedID := mk("Applied Expired", nil)
	expApplied, err := d.ApplyLegislationProposal(ctx, expAppliedID, "operator", &past)
	if err != nil || expApplied.AppliedKBID == 0 {
		t.Fatalf("apply expiring proposal = %+v err=%v", expApplied, err)
	}
	pendingList, err := d.ListLegislationProposals(ctx, "pending", 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pendingList {
		if p.ID == expPendingID || p.ID == expAppliedID {
			t.Fatalf("expired proposal still pending: %+v", p)
		}
	}
	exp1, _ := d.GetLegislationProposal(ctx, expPendingID)
	if exp1 == nil || exp1.Status != "expired" {
		t.Fatalf("pending expiry status = %+v", exp1)
	}
	exp2, _ := d.GetLegislationProposal(ctx, expAppliedID)
	if exp2 == nil || exp2.Status != "expired" || exp2.AppliedKBID == 0 {
		t.Fatalf("applied expiry status = %+v", exp2)
	}
	expKB, _ := d.GetKBEntry(ctx, exp2.AppliedKBID)
	if expKB == nil || expKB.Status != "retired" {
		t.Fatalf("expired applied KB not retired: %+v", expKB)
	}
	// 5) Set expiry on pending proposal and ensure future expiry does not fire.
	futureID := mk("Future Expiry", nil)
	future := time.Now().UTC().Add(2 * time.Hour)
	if _, err := d.SetLegislationExpiry(ctx, futureID, &future, "operator", "expires tomorrow"); err != nil {
		t.Fatalf("set expiry: %v", err)
	}
	if p, _ := d.GetLegislationProposal(ctx, futureID); p == nil || p.Status != "pending" || p.ExpiresAt == nil {
		t.Fatalf("future expiry = %+v", p)
	}
	// Status filter includes new statuses; unknown refused.
	if list, err := d.ListLegislationProposals(ctx, "rolled_back", 10); err != nil || len(list) != 1 {
		t.Fatalf("rolled_back list = %+v err=%v", list, err)
	}
	if _, err := d.ListLegislationProposals(ctx, "bogus", 10); err == nil {
		t.Fatal("bogus status must error")
	}
	auditRows, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "legislation_proposal"})
	if err != nil || len(auditRows) < 5 {
		t.Fatalf("legislation audit rows = %d err=%v", len(auditRows), err)
	}
}

// A proposal that becomes due after the lazy expiry sweep inspected the table
// (its expiry is committed while apply waits on the proposal row lock) must
// still be rejected: apply locks and rechecks pending/expiry inside its own
// transaction before inserting any KB entry.
func TestLegislationApplyRechecksExpiryUnderLock(t *testing.T) {
	d := openScratchDB(t, "_rsi_leg_apply_lock_it")
	ctx := context.Background()
	title := fmt.Sprintf("expires under lock %d", time.Now().UnixNano())
	id, inserted, err := d.InsertLegislationProposal(ctx, LegislationProposal{
		Title: title, Description: "expiry race draft", Detail: "must not become active kb",
		Commands: []string{"echo ok"}, Tags: []string{"idor"},
	})
	if err != nil || !inserted {
		t.Fatalf("insert proposal: id=%d inserted=%v err=%v", id, inserted, err)
	}

	// Hold the row lock and make the proposal due in an uncommitted tx. The
	// lazy sweep (and an apply that does not recheck expiry under the lock)
	// sees the old committed state, where expires_at is still NULL.
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `UPDATE legislation_proposals SET expires_at = clock_timestamp() - interval '1 minute' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}

	type applyResult struct {
		p   LegislationProposal
		err error
	}
	done := make(chan applyResult, 1)
	go func() {
		p, aerr := d.ApplyLegislationProposal(ctx, id, "operator", nil)
		done <- applyResult{p, aerr}
	}()

	// Wait until apply is queued behind the proposal row lock.
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := d.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks WHERE NOT granted`).Scan(&waiting); err != nil {
			_ = tx.Rollback()
			t.Fatalf("inspect pg_locks: %v", err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			_ = tx.Rollback()
			res := <-done
			t.Fatalf("apply did not block on proposal row lock: result=%+v err=%v", res.p, res.err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit expiry tx: %v", err)
	}
	res := <-done
	if res.err == nil {
		t.Fatalf("apply accepted a proposal that expired under the row lock: %+v", res.p)
	}
	if !errors.Is(res.err, ErrLegislationLifecycle) {
		t.Fatalf("expired apply error = %v, want ErrLegislationLifecycle", res.err)
	}
	if !strings.Contains(res.err.Error(), "expired") {
		t.Fatalf("expired apply error = %v, want expired reason", res.err)
	}
	var kbCount int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM kb_entries WHERE title=$1`, title).Scan(&kbCount); err != nil {
		t.Fatal(err)
	}
	if kbCount != 0 {
		t.Fatalf("expired proposal created %d orphan KB entry/entries", kbCount)
	}
	got, err := d.GetLegislationProposal(ctx, id)
	if err != nil || got == nil {
		t.Fatalf("get proposal after expired apply: %+v err=%v", got, err)
	}
	if got.Status != legislationStatusExpired || got.AppliedKBID != 0 {
		t.Fatalf("proposal after expired apply = %+v, want expired with applied_kb_id 0", got)
	}
	audits, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{Action: "legislation.apply", ObjectID: fmt.Sprint(id)})
	if err != nil || len(audits) != 0 {
		t.Fatalf("expired proposal wrote legislation.apply audit: %+v err=%v", audits, err)
	}
}

func TestLegislationApplyOptionsAttributionAndAudit(t *testing.T) {
	d := openScratchDB(t, "_rsi_leg_apply_opts_it")
	ctx := context.Background()
	title := fmt.Sprintf("atomic apply attribution %d", time.Now().UnixNano())
	id, inserted, err := d.InsertLegislationProposal(ctx, LegislationProposal{
		Title: title, Description: "atomic apply description", Detail: "atomic apply detail",
		Commands: []string{"echo atomic"}, Tags: []string{"legislation", "idor"},
	})
	if err != nil || !inserted {
		t.Fatalf("insert proposal: id=%d inserted=%v err=%v", id, inserted, err)
	}
	applied, err := d.ApplyLegislationProposal(ctx, id, "work#42", nil, LegislationApplyOptions{TaskID: 4242, Source: "legislation:kb"})
	if err != nil {
		t.Fatalf("atomic apply: %v", err)
	}
	if applied.Status != legislationStatusApplied || applied.AppliedKBID == 0 || applied.AppliedBy != "work#42" || applied.AppliedAt == nil {
		t.Fatalf("applied proposal = %+v, want applied with kb id/actor/timestamp", applied)
	}
	kb, err := d.GetKBEntry(ctx, applied.AppliedKBID)
	if err != nil || kb == nil {
		t.Fatalf("get applied kb: %+v err=%v", kb, err)
	}
	if kb.Title != title || kb.Description != "atomic apply description" || kb.Detail != "atomic apply detail" ||
		kb.Source != "legislation:kb" || kb.TaskID != 4242 || kb.Status != "active" {
		t.Fatalf("kb attribution = %+v, want source=legislation:kb task_id=4242 active", kb)
	}
	if len(kb.Commands) != 1 || kb.Commands[0] != "echo atomic" || len(kb.Tags) != 2 || kb.Tags[0] != "legislation" || kb.Tags[1] != "idor" {
		t.Fatalf("kb payload = commands=%v tags=%v", kb.Commands, kb.Tags)
	}
	audits, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{Action: "legislation.apply", ObjectKind: "legislation_proposal", ObjectID: fmt.Sprint(id)})
	if err != nil || len(audits) != 1 {
		t.Fatalf("legislation.apply audits = %+v err=%v", audits, err)
	}
	if audits[0].Actor != "work#42" {
		t.Fatalf("legislation.apply audit actor = %q, want work#42", audits[0].Actor)
	}
	var after map[string]any
	if err := json.Unmarshal(audits[0].After, &after); err != nil {
		t.Fatalf("decode apply audit after: %v (%s)", err, audits[0].After)
	}
	if after["status"] != legislationStatusApplied || after["applied_kb_id"] != float64(applied.AppliedKBID) ||
		after["task_id"] != float64(4242) || after["source"] != "legislation:kb" {
		t.Fatalf("legislation.apply audit after = %v, want status/applied_kb_id/task_id/source", after)
	}
	// Rollback reaches the KB entry through the stamped applied_kb_id.
	rolled, err := d.RollbackLegislationProposal(ctx, id, "operator", "atomic apply rollback check")
	if err != nil || rolled.Status != legislationStatusRolledBack {
		t.Fatalf("rollback applied proposal = %+v err=%v", rolled, err)
	}
	kb, _ = d.GetKBEntry(ctx, applied.AppliedKBID)
	if kb == nil || kb.Status != "retired" {
		t.Fatalf("rolled-back kb = %+v, want retired", kb)
	}
}

func TestLegislationApplyRefusesDismissedAndExpiredLeavesNoKB(t *testing.T) {
	d := openScratchDB(t, "_rsi_leg_apply_refuse_it")
	ctx := context.Background()
	mk := func(label string) (int64, string) {
		title := fmt.Sprintf("%s %d", label, time.Now().UnixNano())
		id, inserted, err := d.InsertLegislationProposal(ctx, LegislationProposal{
			Title: title, Description: label + " description", Detail: label + " detail",
			Commands: []string{"echo no"}, Tags: []string{"idor"},
		})
		if err != nil || !inserted {
			t.Fatalf("insert %q: id=%d inserted=%v err=%v", label, id, inserted, err)
		}
		return id, title
	}
	kbCount := func(title string) int {
		t.Helper()
		var n int
		if err := d.QueryRowContext(ctx, `SELECT count(*) FROM kb_entries WHERE title=$1`, title).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	applyAudits := func(id int64) []RSIAuditRow {
		t.Helper()
		rows, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{Action: "legislation.apply", ObjectID: fmt.Sprint(id)})
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}

	// Dismissed proposal (the state a concurrent lookup-then-apply loses to).
	dismissID, dismissTitle := mk("Dismissed Before Apply")
	if _, err := d.DismissLegislationProposal(ctx, dismissID, "operator", "duplicate draft"); err != nil {
		t.Fatal(err)
	}
	applied, err := d.ApplyLegislationProposal(ctx, dismissID, "worker#1", nil, LegislationApplyOptions{TaskID: 7, Source: "legislation:kb"})
	if err == nil || !errors.Is(err, ErrLegislationLifecycle) || !strings.Contains(err.Error(), "dismissed") {
		t.Fatalf("apply dismissed = %+v err=%v, want ErrLegislationLifecycle dismissed", applied, err)
	}
	if n := kbCount(dismissTitle); n != 0 {
		t.Fatalf("dismissed proposal created %d KB entry/entries", n)
	}
	if got, _ := d.GetLegislationProposal(ctx, dismissID); got == nil || got.Status != legislationStatusDismissed || got.AppliedKBID != 0 {
		t.Fatalf("dismissed proposal after apply = %+v, want dismissed with no applied_kb_id", got)
	}
	if audits := applyAudits(dismissID); len(audits) != 0 {
		t.Fatalf("dismissed proposal wrote apply audit: %+v", audits)
	}

	// Pending proposal whose expires_at has already passed but which the lazy
	// sweep has not yet transitioned.
	expiredID, expiredTitle := mk("Expired Before Apply")
	if _, err := d.ExecContext(ctx, `UPDATE legislation_proposals SET expires_at = now() - interval '1 minute' WHERE id=$1`, expiredID); err != nil {
		t.Fatal(err)
	}
	applied, err = d.ApplyLegislationProposal(ctx, expiredID, "worker#1", nil, LegislationApplyOptions{TaskID: 7, Source: "legislation:kb"})
	if err == nil || !errors.Is(err, ErrLegislationLifecycle) || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("apply expired = %+v err=%v, want ErrLegislationLifecycle expired", applied, err)
	}
	if n := kbCount(expiredTitle); n != 0 {
		t.Fatalf("expired proposal created %d KB entry/entries", n)
	}
	if got, _ := d.GetLegislationProposal(ctx, expiredID); got == nil || got.Status != legislationStatusExpired || got.AppliedKBID != 0 {
		t.Fatalf("expired proposal after apply = %+v, want expired with no applied_kb_id", got)
	}
	if audits := applyAudits(expiredID); len(audits) != 0 {
		t.Fatalf("expired proposal wrote apply audit: %+v", audits)
	}
	expireAudits, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{Action: "legislation.expire", ObjectID: fmt.Sprint(expiredID)})
	if err != nil || len(expireAudits) != 1 {
		t.Fatalf("expired-in-apply audits = %+v err=%v, want one legislation.expire audit", expireAudits, err)
	}
	if _, err := d.ApplyLegislationProposal(ctx, 999999999, "worker#1", nil); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing apply err = %v, want not found", err)
	}
}

func TestTargetLearningScopeSelectionAndIsolation(t *testing.T) {
	d := openScratchDB(t, "_rsi_learning_scope_it")
	ctx := context.Background()

	var companyA, companyB, programA, programB int64
	if err := d.QueryRow(`INSERT INTO companies(name,nkey) VALUES('Alpha','alpha') RETURNING id`).Scan(&companyA); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO companies(name,nkey) VALUES('Beta','beta') RETURNING id`).Scan(&companyB); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO bounty_programs(platform,handle,name,company_id) VALUES('h1','alpha-prog','Alpha Program',$1) RETURNING id`, companyA).Scan(&programA); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO bounty_programs(platform,handle,name,company_id) VALUES('h1','beta-prog','Beta Program',$1) RETURNING id`, companyB).Scan(&programB); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO company_programs(company_id,program_id,platform,handle,name) VALUES($1,$2,'h1','alpha-prog','Alpha Program')`, companyA, programA); err != nil {
		t.Fatal(err)
	}
	mkTask := func(desc string, company int64) *Task {
		// F4: use the real creation path (task_scope), not legacy tasks.company_id.
		task, err := d.CreateTaskWithOptions(desc, "goal", TaskCreateOptions{CompanyIDs: []int64{company}})
		if err != nil {
			t.Fatal(err)
		}
		return task
	}
	tA1 := mkTask("alpha task one", companyA)
	tA2 := mkTask("alpha task two", companyA)
	tB := mkTask("beta task", companyB)

	admit := func(task *Task, line string, scope string, company, program int64) TargetLearning {
		l, err := d.AdmitTargetLearning(ctx, TargetLearning{
			TaskID: task.ID, Host: "api.lab.local", Kind: LearningKindFact, Line: line,
			EvidenceExchangeID: "ex:" + line, DeathCondition: DeathCondition{Host: "api.lab.local", ContradictCodes: []int{403}},
			ScopeKind: scope, CompanyID: company, ProgramID: program,
		})
		if err != nil {
			t.Fatalf("admit %q scope=%s: %v", line, scope, err)
		}
		return l
	}
	taskL := admit(tA1, "task-scope-a1", LearningScopeTask, 0, 0)
	companyL := admit(tA1, "company-scope-alpha", LearningScopeCompany, companyA, 0)
	programL := admit(tA1, "program-scope-alpha", LearningScopeProgram, 0, programA)
	betaTaskL := admit(tB, "task-scope-beta", LearningScopeTask, 0, 0)
	betaProgramL := admit(tB, "program-scope-beta", LearningScopeProgram, 0, programB)

	lines := func(taskID int64) map[string]bool {
		rows, err := d.ListActiveTargetLearnings(ctx, taskID, "", "", 50)
		if err != nil {
			t.Fatalf("list for task %d: %v", taskID, err)
		}
		out := map[string]bool{}
		for _, l := range rows {
			out[l.Line] = true
		}
		return out
	}
	a1 := lines(tA1.ID)
	for _, want := range []string{"task-scope-a1", "company-scope-alpha", "program-scope-alpha"} {
		if !a1[want] {
			t.Fatalf("task A1 missing %q: %v", want, a1)
		}
	}
	if a1["task-scope-beta"] || a1["program-scope-beta"] {
		t.Fatalf("task A1 saw beta learning: %v", a1)
	}
	a2 := lines(tA2.ID)
	if a2["task-scope-a1"] || a2["task-scope-beta"] {
		t.Fatalf("task A2 saw task-scoped learning: %v", a2)
	}
	if !a2["company-scope-alpha"] || !a2["program-scope-alpha"] {
		t.Fatalf("task A2 missing company/program learning: %v", a2)
	}
	b := lines(tB.ID)
	if b["company-scope-alpha"] || b["program-scope-alpha"] || b["task-scope-a1"] {
		t.Fatalf("beta task saw alpha learning: %v", b)
	}
	if !b["task-scope-beta"] || !b["program-scope-beta"] {
		t.Fatalf("beta task missing own learning: %v", b)
	}
	// Backfill parity: new task-scope row records owning task company but stays task-only.
	row, _ := d.GetTargetLearningForTest(ctx, taskL.ID)
	if row == nil || row.ScopeKind != LearningScopeTask || row.CompanyID != companyA || row.ProgramID != 0 {
		t.Fatalf("task learning scope fields = %+v", row)
	}
	_ = companyL
	_ = programL
	_ = betaTaskL
	_ = betaProgramL

	// Operator scope change: move task learning to company scope -> second alpha task sees it.
	scoped, err := d.SetTargetLearningScope(ctx, taskL.ID, LearningScopeCompany, companyA, 0, "operator", "share with alpha company tasks")
	if err != nil || scoped.ScopeKind != LearningScopeCompany || scoped.CompanyID != companyA {
		t.Fatalf("set scope = %+v err=%v", scoped, err)
	}
	if !lines(tA2.ID)["task-scope-a1"] {
		t.Fatal("company-scoped learning not visible to sibling task")
	}
	if _, err := d.SetTargetLearningScope(ctx, taskL.ID, "bogus", 0, 0, "operator", ""); !errors.Is(err, ErrTargetLearningLifecycle) {
		t.Fatalf("bogus scope err = %v", err)
	}
	if _, err := d.SetTargetLearningScope(ctx, taskL.ID, LearningScopeProgram, 0, 99999999, "operator", ""); !errors.Is(err, ErrTargetLearningLifecycle) {
		t.Fatalf("missing program err = %v", err)
	}
	// Operator expiry removes it from selection and records audit.
	expired, err := d.ExpireTargetLearningByOperator(ctx, taskL.ID, "operator", "no longer applicable")
	if err != nil || expired.Status != "expired" || expired.ExpiredReason != "no longer applicable" {
		t.Fatalf("expire learning = %+v err=%v", expired, err)
	}
	if lines(tA1.ID)["task-scope-a1"] {
		t.Fatal("expired learning still selected")
	}
	if _, err := d.ExpireTargetLearningByOperator(ctx, taskL.ID, "operator", "again"); !errors.Is(err, ErrTargetLearningLifecycle) {
		t.Fatalf("double expire err = %v", err)
	}
	// Operator listing shows all statuses/scopes.
	all, err := d.ListTargetLearnings(ctx, TargetLearningFilter{CompanyID: companyA}, 50)
	if err != nil || len(all) < 2 {
		t.Fatalf("operator list = %+v err=%v", all, err)
	}
	auditRows, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "target_learning"})
	if err != nil || len(auditRows) < 2 {
		t.Fatalf("learning audit rows = %+v err=%v", auditRows, err)
	}
}
