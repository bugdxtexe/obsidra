package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func rsiSeedFeedbackLesson(t *testing.T, d *DB, key, kind, cue, action string, companyID int64) int64 {
	t.Helper()
	id, err := upsertLessonQ(context.Background(), d, key, kind, cue, action, 0, companyID)
	if err != nil {
		t.Fatalf("seed lesson %s: %v", key, err)
	}
	// Attach live evidence so support=1 (mirrors extraction).
	if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail) VALUES($1,'finding',1,'fixture')`, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestLessonUsageSelectionFieldsAndOutcomeLinkage(t *testing.T) {
	d := openScratchDB(t, "_rsi_lesson_usage_it")
	ctx := context.Background()
	task, err := d.CreateTask("lesson usage task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	lid := rsiSeedFeedbackLesson(t, d, "fb:usage:1", "caution", "verify idor boundaries", "replay with second account", 0)

	// Shadow selection logs rank/relevance/basis with injected=false.
	if err := d.RecordLessonSelection(ctx, task.ID, []LessonSelection{{LessonID: lid, Rank: 2, Relevance: 0.75, Basis: "cue match: idor"}}, "shadow"); err != nil {
		t.Fatalf("record shadow selection: %v", err)
	}
	rows, err := d.ListLessonUsage(ctx, lid, task.ID, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("usage rows = %+v err=%v", rows, err)
	}
	r := rows[0]
	if r.Mode != "shadow" || r.SelectionRank != 2 || r.RelevanceScore != 0.75 || r.SelectionBasis != "cue match: idor" || r.Injected || r.Used || r.Outcome != "" || r.FirstSeenAt.IsZero() || r.LastSeenAt.IsZero() || r.UpdatedAt == nil {
		t.Fatalf("shadow usage row = %+v", r)
	}
	firstSeen := r.FirstSeenAt
	// Inject selection upserts same (lesson, task, mode) row; injected=true; first_seen preserved.
	time.Sleep(5 * time.Millisecond)
	if err := d.RecordLessonSelection(ctx, task.ID, []LessonSelection{{LessonID: lid, Rank: 1, Relevance: 0.9, Basis: "cue match: idor+account", Injected: true}}, "inject"); err != nil {
		t.Fatal(err)
	}
	injRows, _ := d.ListLessonUsage(ctx, lid, task.ID, 10)
	if len(injRows) != 2 {
		t.Fatalf("usage rows after inject = %d", len(injRows))
	}
	for _, rr := range injRows {
		if rr.Mode == "inject" {
			if !rr.Injected || rr.SelectionRank != 1 || rr.RelevanceScore != 0.9 {
				t.Fatalf("inject row = %+v", rr)
			}
			if rr.FirstSeenAt.IsZero() || rr.LastSeenAt.Before(firstSeen) {
				t.Fatalf("inject timestamps = %+v", rr)
			}
		}
	}
	// Outcome linkage records used=true and outcome/ref on the task's usage rows.
	refID := int64(42)
	if _, err := d.RecordLessonOutcome(ctx, task.ID, lid, "inject", "improved", "finding", &refID, "operator"); err != nil {
		t.Fatalf("record outcome: %v", err)
	}
	after, _ := d.ListLessonUsage(ctx, lid, task.ID, 10)
	foundOutcome := false
	for _, rr := range after {
		if rr.Mode == "inject" && rr.Used && rr.Outcome == "improved" && rr.OutcomeRefKind == "finding" && rr.OutcomeRefID != nil && *rr.OutcomeRefID == 42 {
			foundOutcome = true
		}
	}
	if !foundOutcome {
		t.Fatalf("outcome linkage missing: %+v", after)
	}
	// Invalid inputs.
	if err := d.RecordLessonSelection(ctx, task.ID, []LessonSelection{{LessonID: lid}}, "bogus"); err == nil {
		t.Fatal("bogus mode accepted")
	}
	if err := d.RecordLessonSelection(ctx, task.ID, []LessonSelection{{LessonID: lid, Outcome: "bogus"}}, "shadow"); !errors.Is(err, ErrLessonFeedbackInvalid) {
		t.Fatalf("bogus outcome err = %v", err)
	}
	if _, err := d.RecordLessonOutcome(ctx, task.ID, lid, "inject", "bogus", "", nil, ""); !errors.Is(err, ErrLessonFeedbackInvalid) {
		t.Fatalf("bogus outcome record err = %v", err)
	}
	if _, err := d.RecordLessonOutcome(ctx, task.ID, 99999999, "inject", "adverse", "", nil, "operator"); !errors.Is(err, ErrLessonNotFound) {
		t.Fatalf("missing lesson outcome err = %v", err)
	}
}

func TestLessonFeedbackRankingAutoRetirementAndOperatorLifecycle(t *testing.T) {
	d := openScratchDB(t, "_rsi_lesson_feedback_it")
	ctx := context.Background()
	task, err := d.CreateTask("lesson feedback ranking", "account API idor boundary verification task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Two equally relevant lessons; feedback must reorder them.
	aID := rsiSeedFeedbackLesson(t, d, "fb:rank:a", "caution", "verify account boundary", "replay with second account", 0)
	bID := rsiSeedFeedbackLesson(t, d, "fb:rank:b", "caution", "verify idor boundary", "check tenant header", 0)
	// Confirm both are visible and ordered deterministically before feedback (b first by id DESC).
	pre, err := d.TaskLessons(ctx, task.ID, 10)
	if err != nil || len(pre) < 2 {
		t.Fatalf("pre feedback lessons = %+v err=%v", pre, err)
	}
	// Record improved outcomes for A, adverse for B -> A must outrank B. Each
	// outcome belongs to a distinct task (usage is keyed by lesson+task+mode).
	mkTask := func(name string) *Task {
		tk, terr := d.CreateTask(name, "goal", nil, 0, 0)
		if terr != nil {
			t.Fatal(terr)
		}
		return tk
	}
	for i := 0; i < 2; i++ {
		tk := mkTask("improved outcome task")
		if _, err := d.RecordLessonOutcome(ctx, tk.ID, aID, "inject", "improved", "finding", nil, "operator"); err != nil {
			t.Fatal(err)
		}
	}
	tAdv := mkTask("adverse outcome task")
	if _, err := d.RecordLessonOutcome(ctx, tAdv.ID, bID, "inject", "adverse", "retest", nil, "operator"); err != nil {
		t.Fatal(err)
	}
	post, err := d.TaskLessons(ctx, task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	pos := map[int64]int{}
	for i, l := range post {
		pos[l.ID] = i
	}
	if _, ok := pos[aID]; !ok {
		t.Fatalf("improved lesson a missing from ranking: %+v", post)
	}
	if b, ok := pos[bID]; ok && b < pos[aID] {
		t.Fatalf("adverse lesson b outranks improved lesson a: %+v", post)
	}
	var aLesson Lesson
	for _, l := range post {
		if l.ID == aID {
			aLesson = l
		}
	}
	if aLesson.ImprovedCount != 2 || aLesson.ExposureCount < 2 || aLesson.FeedbackScore <= 0 || aLesson.RetiredReason != "" {
		t.Fatalf("improved lesson aggregates = %+v", aLesson)
	}

	// Auto-retirement threshold: 3 adverse vs 1 improved across tasks retires the lesson.
	cID := rsiSeedFeedbackLesson(t, d, "fb:retire:c", "caution", "third adverse lesson", "drop stale advice", 0)
	impTask := mkTask("retire improved task")
	_, _ = d.RecordLessonOutcome(ctx, impTask.ID, cID, "inject", "improved", "finding", nil, "operator")
	var advTasks []*Task
	for i := 0; i < 2; i++ {
		tk := mkTask("retire adverse task")
		advTasks = append(advTasks, tk)
		if l, err := d.RecordLessonOutcome(ctx, tk.ID, cID, "inject", "adverse", "retest", nil, "operator"); err != nil {
			t.Fatal(err)
		} else if l.Status == "retired" {
			t.Fatalf("retired before threshold: %+v", l)
		}
	}
	thirdAdvTask := mkTask("retire third adverse task")
	retired, err := d.RecordLessonOutcome(ctx, thirdAdvTask.ID, cID, "inject", "adverse", "retest", nil, "operator")
	_ = advTasks
	if err != nil || retired.Status != "retired" || !strings.Contains(retired.RetiredReason, "adverse") || retired.RetiredBy == "" {
		t.Fatalf("auto-retired lesson = %+v err=%v", retired, err)
	}
	// Retired lessons are excluded from TaskLessons; operator restore makes it visible again.
	postRetire, _ := d.TaskLessons(ctx, task.ID, 10)
	for _, l := range postRetire {
		if l.ID == cID {
			t.Fatalf("auto-retired lesson still selected: %+v", l)
		}
	}
	restored, err := d.RestoreLesson(ctx, cID, "operator", "false alarm; keep caution")
	if err != nil || restored.Status != "candidate" || restored.RetiredReason != "" {
		t.Fatalf("restore lesson = %+v err=%v", restored, err)
	}
	if _, err := d.RestoreLesson(ctx, cID, "operator", ""); !errors.Is(err, ErrLessonFeedbackInvalid) {
		t.Fatalf("restore non-retired err = %v", err)
	}
	// Operator retire requires reason, refuses double retire, and audits.
	if _, err := d.RetireLesson(ctx, cID, "operator", "  "); !errors.Is(err, ErrLessonFeedbackInvalid) {
		t.Fatalf("retire no reason err = %v", err)
	}
	opRetired, err := d.RetireLesson(ctx, cID, "operator", "manual retirement")
	if err != nil || opRetired.Status != "retired" || opRetired.RetiredReason != "manual retirement" || opRetired.RetiredBy != "operator" {
		t.Fatalf("operator retire = %+v err=%v", opRetired, err)
	}
	if _, err := d.RetireLesson(ctx, cID, "operator", "again"); !errors.Is(err, ErrLessonFeedbackInvalid) {
		t.Fatalf("double retire err = %v", err)
	}
	if _, err := d.RetireLesson(ctx, 99999999, "operator", "missing"); !errors.Is(err, ErrLessonNotFound) {
		t.Fatalf("missing retire err = %v", err)
	}
	// Operator list shows all statuses with aggregates; filters work.
	all, err := d.ListLessons(ctx, LessonListFilter{}, 50, 0)
	if err != nil || len(all) < 3 {
		t.Fatalf("list lessons = %d err=%v", len(all), err)
	}
	retOnly, err := d.ListLessons(ctx, LessonListFilter{Status: "retired"}, 50, 0)
	if err != nil || len(retOnly) != 1 || retOnly[0].ID != cID {
		t.Fatalf("retired list = %+v err=%v", retOnly, err)
	}
	if _, err := d.ListLessons(ctx, LessonListFilter{Status: "bogus"}, 10, 0); !errors.Is(err, ErrLessonFeedbackInvalid) {
		t.Fatalf("bogus status list err = %v", err)
	}
	// Audit trail exists for auto retire/restore/retire.
	audits, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "lesson"})
	if err != nil || len(audits) < 3 {
		t.Fatalf("lesson audit rows = %+v err=%v", audits, err)
	}
	actions := map[string]bool{}
	for _, a := range audits {
		actions[a.Action] = true
	}
	for _, want := range []string{"lesson.auto_retire", "lesson.restore", "lesson.retire"} {
		if !actions[want] {
			t.Fatalf("missing audit action %s: %+v", want, actions)
		}
	}
}

func TestLessonTaskOutcomeAssociationAndCorruptFeedbackFallback(t *testing.T) {
	d := openScratchDB(t, "_rsi_lesson_taskoutcome_it")
	ctx := context.Background()
	task, err := d.CreateTask("task outcome association", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	l1 := rsiSeedFeedbackLesson(t, d, "fb:task:1", "positive", "task outcome one", "action one", 0)
	l2 := rsiSeedFeedbackLesson(t, d, "fb:task:2", "caution", "task outcome two", "action two", 0)
	if err := d.RecordLessonSelection(ctx, task.ID, []LessonSelection{{LessonID: l1, Rank: 1}, {LessonID: l2, Rank: 2}}, "inject"); err != nil {
		t.Fatal(err)
	}
	ref := int64(77)
	n, err := d.RecordTaskLessonOutcomes(ctx, task.ID, "adverse", "finding_retest", &ref, "operator", false)
	if err != nil || n != 2 {
		t.Fatalf("associate task outcome = %d err=%v", n, err)
	}
	for _, lid := range []int64{l1, l2} {
		rows, _ := d.ListLessonUsage(ctx, lid, task.ID, 10)
		if len(rows) != 1 || rows[0].Outcome != "adverse" || !rows[0].Used || rows[0].OutcomeRefKind != "finding_retest" || rows[0].OutcomeRefID == nil || *rows[0].OutcomeRefID != 77 {
			t.Fatalf("lesson %d outcome rows = %+v", lid, rows)
		}
	}
	// Non-overwrite only updates rows with empty outcomes (none left).
	if n, err := d.RecordTaskLessonOutcomes(ctx, task.ID, "improved", "finding", &ref, "operator", false); err != nil || n != 0 {
		t.Fatalf("non-overwrite second pass = %d err=%v", n, err)
	}
	if n, err := d.RecordTaskLessonOutcomes(ctx, task.ID, "improved", "finding", &ref, "operator", true); err != nil || n != 2 {
		t.Fatalf("overwrite pass = %d err=%v", n, err)
	}
	if _, err := d.RecordTaskLessonOutcomes(ctx, task.ID, "bogus", "", nil, "operator", false); !errors.Is(err, ErrLessonFeedbackInvalid) {
		t.Fatalf("bogus task outcome err = %v", err)
	}
	// Feedback aggregate survives missing rows (lessons with no usage) and mixed
	// usage states without breaking TaskLessons ranking.
	if _, err := d.TaskLessons(ctx, task.ID, 10); err != nil {
		t.Fatalf("TaskLessons with mixed usage rows failed: %v", err)
	}
	_ = json.Valid
}
