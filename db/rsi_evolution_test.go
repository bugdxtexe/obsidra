package db

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Schema v61 contract: the two shadow-only evolution tables exist with their
// invariants (candidate status set, pending-title uniqueness, snapshot window
// ordering) so later tasks can rely on them without re-checking DDL behavior.
func TestRSIEvolutionSchemaV61Contract(t *testing.T) {
	if schemaVersion != 69 {
		t.Fatalf("schemaVersion = %d, want 69 (RSI evolution registry + capability snapshots + 62 shared operator audit + 63 benchmark evidence + 64 shadow evaluation/rollback + 65 memory lifecycle + 66 experiments/budgets + 67 lesson/skill feedback + 68 hardening + 69 ops)", schemaVersion)
	}
	d := openScratchDB(t, "_rsi_schema_it")

	for _, tbl := range []string{"rsi_strategy_candidates", "rsi_capability_snapshots"} {
		var exists bool
		if err := d.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, tbl).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Fatalf("table %s does not exist", tbl)
		}
	}

	// Candidate status CHECK rejects an unknown status.
	if _, err := d.Exec(`INSERT INTO rsi_strategy_candidates(title,target,hypothesis,status)
		VALUES('bad-status','planner-prompt','h','bogus')`); err == nil {
		t.Fatal("candidate status CHECK must reject bogus status")
	}
	// Valid pending candidate inserts; a second pending row with the same title
	// violates the partial unique index.
	if _, err := d.Exec(`INSERT INTO rsi_strategy_candidates(title,target,hypothesis)
		VALUES('pending-dup','planner-prompt','hypothesis')`); err != nil {
		t.Fatalf("insert valid candidate: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO rsi_strategy_candidates(title,target,hypothesis)
		VALUES('pending-dup','planner-prompt','hypothesis')`); err == nil {
		t.Fatal("duplicate pending title must be rejected by partial unique index")
	}

	// Snapshot window CHECK requires window_end > window_start.
	if _, err := d.Exec(`INSERT INTO rsi_capability_snapshots(window_start,window_end,metrics)
		VALUES(now(), now(), '{}'::jsonb)`); err == nil {
		t.Fatal("snapshot CHECK must reject window_end <= window_start")
	}
	if _, err := d.Exec(`INSERT INTO rsi_capability_snapshots(window_start,window_end,metrics)
		VALUES(now()-interval '1 hour', now(), '{}'::jsonb)`); err != nil {
		t.Fatalf("insert valid snapshot: %v", err)
	}
}

func TestStrategyCandidateRegistry(t *testing.T) {
	d := openScratchDB(t, "_rsi_candidates_it")
	ctx := context.Background()
	_ = rsiTestArtifactRoot(t)

	// Validation: hypothesis, title, oversized patch, caller-supplied status.
	if _, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{Title: "x", Target: "planner-prompt"}); err == nil {
		t.Fatal("empty hypothesis must be rejected")
	}
	big := `{"x":"` + strings.Repeat("a", 65*1024) + `"}`
	if _, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: "too-big", Target: "planner-prompt", Hypothesis: "h", Patch: json.RawMessage(big),
	}); err == nil {
		t.Fatal("oversized patch must be rejected")
	}
	if _, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: "pre-promoted", Target: "planner-prompt", Hypothesis: "h", Status: "promoted",
	}); err == nil {
		t.Fatal("new candidates must not accept a non-proposed status")
	}

	c := StrategyCandidate{
		Title:      "  tighten idor probe  ",
		Target:     "planner-prompt",
		Hypothesis: "stop spending chain_lead budget on non-discriminating probes",
		Patch:      json.RawMessage(`{"kind":"prompt","text":"add a benign-path control first"}`),
		CreatedBy:  "operator",
	}
	id1, inserted, err := d.InsertStrategyCandidate(ctx, c)
	if err != nil || !inserted || id1 == 0 {
		t.Fatalf("insert candidate: id=%d inserted=%v err=%v", id1, inserted, err)
	}
	rows, err := d.ListStrategyCandidates(ctx, CandidateStatusProposed, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != id1 || rows[0].Title != "tighten idor probe" || rows[0].Status != CandidateStatusProposed {
		t.Fatalf("listed candidate = %+v", rows)
	}
	if string(rows[0].BenchmarkRefs) != "[]" {
		t.Fatalf("normalized benchmark_refs = %q", rows[0].BenchmarkRefs)
	}
	var patchObj map[string]string
	if err := json.Unmarshal(rows[0].Patch, &patchObj); err != nil || patchObj["text"] != "add a benign-path control first" || patchObj["kind"] != "prompt" {
		t.Fatalf("patch = %q err=%v", rows[0].Patch, err)
	}

	// Duplicate pending title resolves to the existing row instead of erroring.
	id2, inserted2, err := d.InsertStrategyCandidate(ctx, c)
	if err != nil || inserted2 || id2 != id1 {
		t.Fatalf("duplicate pending title: id=%d inserted=%v err=%v", id2, inserted2, err)
	}

	// Illegal transitions: skip stages, same-state, unknown-status, blank decider.
	for _, step := range []struct{ to, by, note string }{
		{"promoted", "operator", "skip stages"},
		{"proposed", "operator", "same state"},
		{"bogus", "operator", "unknown"},
		{"benchmarked", "  ", "no decider"},
	} {
		err := d.TransitionStrategyCandidate(ctx, id1, step.to, step.by, step.note)
		if step.to == "benchmarked" {
			if err == nil {
				t.Fatal("blank decided_by must be rejected")
			}
			continue
		}
		if !errors.Is(err, ErrInvalidCandidateTransition) {
			t.Fatalf("transition %q: err=%v want ErrInvalidCandidateTransition", step.to, err)
		}
	}

	// Legal walk through the whole lifecycle. Shadow requires recorded
	// benchmark evidence (S2 gate), so first prove the gate refuses, then
	// record references and continue.
	if err := d.TransitionStrategyCandidate(ctx, id1, CandidateStatusBenchmarked, "operator", "bench selected"); err != nil {
		t.Fatalf("transition to benchmarked: %v", err)
	}
	if err := d.TransitionStrategyCandidate(ctx, id1, CandidateStatusShadow, "operator", "skip benchmark"); !errors.Is(err, ErrBenchmarkEvidenceRequired) {
		t.Fatalf("shadow without benchmark refs: err=%v want ErrBenchmarkEvidenceRequired", err)
	}
	// Legacy/unverifiable refs are flagged and refused; a recorded verified run
	// is required before shadow/promotion will pass the evidence gate.
	run := rsiRecordTestBenchmarkRun(t, d, id1, "bench:registry-1")
	if err := d.SetStrategyCandidateBenchmark(ctx, id1, json.RawMessage(`[{"bench_run":"rsi-bench-2026-12-16","evaluator":"blackboxarena","score":0.42}]`), "legacy ref"); err != nil {
		t.Fatalf("record legacy benchmark refs: %v", err)
	}
	if err := d.TransitionStrategyCandidate(ctx, id1, CandidateStatusShadow, "operator", "legacy ref"); !errors.Is(err, ErrBenchmarkEvidenceRequired) {
		t.Fatalf("shadow with legacy refs: err=%v want ErrBenchmarkEvidenceRequired", err)
	}
	if err := d.SetStrategyCandidateBenchmark(ctx, id1, json.RawMessage(`["`+run.RunKey+`"]`), "bench ref recorded"); err != nil {
		t.Fatalf("record benchmark refs: %v", err)
	}
	if err := d.TransitionStrategyCandidate(ctx, id1, CandidateStatusShadow, "operator", "shadow with verified benchmark"); err != nil {
		t.Fatalf("shadow before evaluation: %v", err)
	}
	_ = rsiRecordTestEvaluation(t, d, id1, BenchmarkVerdictImproved)
	for _, to := range []string{CandidateStatusPromoted, CandidateStatusRolledBack} {
		if err := d.TransitionStrategyCandidate(ctx, id1, to, "operator", "note for "+to); err != nil {
			t.Fatalf("transition to %s: %v", to, err)
		}
	}
	all, err := d.ListStrategyCandidates(ctx, "", 10)
	if err != nil || len(all) != 1 || all[0].Status != CandidateStatusRolledBack || all[0].DecidedBy != "operator" || all[0].DecisionNote != "note for "+CandidateStatusRolledBack {
		t.Fatalf("after walk: err=%v rows=%+v", err, all)
	}

	// Rejected candidates free the pending title: a later proposal with the
	// same title is allowed as a new row.
	c2 := StrategyCandidate{Title: "retry-new", Target: "skill:idor", Hypothesis: "first try", CreatedBy: "operator"}
	cid, _, err := d.InsertStrategyCandidate(ctx, c2)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusRejected, "operator", "no measurable gain"); err != nil {
		t.Fatalf("reject: %v", err)
	}
	cid2, inserted3, err := d.InsertStrategyCandidate(ctx, c2)
	if err != nil || !inserted3 || cid2 == cid {
		t.Fatalf("re-insert after reject: id=%d inserted=%v err=%v", cid2, inserted3, err)
	}

	if err := d.TransitionStrategyCandidate(ctx, 99999999, CandidateStatusBenchmarked, "operator", ""); !errors.Is(err, ErrStrategyCandidateNotFound) {
		t.Fatalf("missing candidate transition err=%v want ErrStrategyCandidateNotFound", err)
	}
	if _, err := d.ListStrategyCandidates(ctx, "bogus", 10); err == nil {
		t.Fatal("invalid status filter must error")
	}
}

func TestStrategyCandidateInsertRace(t *testing.T) {
	d := openScratchDB(t, "_rsi_candidates_race_it")
	ctx := context.Background()
	c := StrategyCandidate{Title: "race-title", Target: "worker-prompt", Hypothesis: "race hypothesis", CreatedBy: "test"}
	type result struct {
		id       int64
		inserted bool
		err      error
	}
	const n = 4
	results := make(chan result, n)
	for range n {
		go func() {
			id, inserted, err := d.InsertStrategyCandidate(ctx, c)
			results <- result{id, inserted, err}
		}()
	}
	ids := map[int64]bool{}
	insertedCount := 0
	for range n {
		r := <-results
		if r.err != nil {
			t.Fatalf("concurrent insert error: %v", r.err)
		}
		ids[r.id] = true
		if r.inserted {
			insertedCount++
		}
	}
	if len(ids) != 1 || insertedCount != 1 {
		t.Fatalf("concurrent duplicate inserts: ids=%v insertedCount=%d, want 1 distinct id and 1 inserted", ids, insertedCount)
	}
}

func TestComputeCalibrationBinsAndBrier(t *testing.T) {
	empty := computeCalibration(nil)
	if empty.Scored != 0 || empty.Brier != nil || empty.Bins == nil || len(empty.Bins) != 0 {
		t.Fatalf("empty calibration = %+v, want scored 0, nil brier, empty non-nil bins", empty)
	}
	two := computeCalibration([]calibrationSample{{0.8, 1}, {0.2, 0}})
	if two.Scored != 2 || two.Brier == nil || *two.Brier != 0.04 {
		t.Fatalf("brier = %v want 0.04", two.Brier)
	}
	wantBins := map[string]BinStats{
		"0.8-1.0": {N: 1, MeanConfidence: 0.8, OutcomeRate: 1},
		"0.2-0.4": {N: 1, MeanConfidence: 0.2, OutcomeRate: 0},
	}
	if !reflect.DeepEqual(two.Bins, wantBins) {
		t.Fatalf("bins = %+v, want %+v", two.Bins, wantBins)
	}

	// Boundaries: [lower, upper) except the last bucket includes 1.0.
	bounds := computeCalibration([]calibrationSample{
		{0.0, 0}, {0.1999, 0}, {0.2, 0}, {0.4, 1}, {0.6, 1}, {0.8, 0}, {0.7999, 0}, {1.0, 1},
	})
	wantCounts := map[string]int{"0.0-0.2": 2, "0.2-0.4": 1, "0.4-0.6": 1, "0.6-0.8": 2, "0.8-1.0": 2}
	gotCounts := map[string]int{}
	for label, b := range bounds.Bins {
		gotCounts[label] = b.N
	}
	if !reflect.DeepEqual(gotCounts, wantCounts) {
		t.Fatalf("boundary bin counts = %v, want %v", gotCounts, wantCounts)
	}
}

func TestComputeCapabilitySnapshot(t *testing.T) {
	d := openScratchDB(t, "_rsi_snapshot_it")
	ctx := context.Background()
	from := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	to := from.Add(2 * time.Hour)

	// Fresh DB: llm_usage may not exist yet; empty window must still succeed
	// with zero metrics and null brier / empty objects.
	empty, err := d.ComputeCapabilitySnapshot(ctx, from, to, "test")
	if err != nil {
		t.Fatalf("empty snapshot on fresh db: %v", err)
	}
	if empty.TasksCreated != 0 || empty.HypothesesCreated != 0 || empty.Calibration.Scored != 0 || empty.Calibration.Brier != nil {
		t.Fatalf("fresh db metrics not zero: %+v", empty)
	}
	emptyBlob, _ := json.Marshal(empty)
	if !strings.Contains(string(emptyBlob), `"brier":null`) || !strings.Contains(string(emptyBlob), `"bins":{}`) {
		t.Fatalf("empty metrics JSON must encode null brier and empty bins object:\n%s", emptyBlob)
	}
	if _, err := d.ComputeCapabilitySnapshot(ctx, to, from, "test"); err == nil {
		t.Fatal("inverted window must be rejected")
	}

	// --- tasks: one created at the inclusive lower boundary with status done,
	// one created at the exclusive upper boundary (excluded).
	taskDone, err := d.CreateTask("snap-a", "desc", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET status='done', created_at=$2 WHERE id=$1`, taskDone.ID, from); err != nil {
		t.Fatal(err)
	}
	taskExcluded, err := d.CreateTask("snap-b", "desc", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET created_at=$2 WHERE id=$1`, taskExcluded.ID, to); err != nil {
		t.Fatal(err)
	}

	// --- findings: 1 verified high + 1 unverified low in window; 1 at `to` excluded.
	f1, err := d.AddFinding(taskDone.ID, 0, "idor", "snap finding verified", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET verification_status='verified', created_at=$2 WHERE id=$1`, f1, from); err != nil {
		t.Fatal(err)
	}
	f2, err := d.AddFinding(taskDone.ID, 0, "idor", "snap finding unverified", "low", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET created_at=$2 WHERE id=$1`, f2, from); err != nil {
		t.Fatal(err)
	}
	f3, err := d.AddFinding(taskDone.ID, 0, "idor", "snap finding excluded", "medium", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET created_at=$2 WHERE id=$1`, f3, to); err != nil {
		t.Fatal(err)
	}

	// --- hypotheses: sibling pair under one intent; closed outcomes:
	// h1 confirmed 0.8, h2 refuted 0.2, h3 blocked 0.9 (excluded from calibration),
	// h4 proposed 0.5 (excluded); h5 refuted 0.5 created outside the window but
	// closed inside it (counts in calibration only).
	var intentID int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
		VALUES($1,'intent','{}'::jsonb,0,'open','planner') RETURNING id`, taskDone.ExplorationID).Scan(&intentID); err != nil {
		t.Fatal(err)
	}
	propose := func(conf float64, parent *int64) int64 {
		t.Helper()
		id, perr := d.ProposeHypothesis(ctx, Hypothesis{
			TaskID: taskDone.ID, ExplorationID: taskDone.ExplorationID,
			ParentIntentID: parent, VulnClass: "idor", ClaimSummary: "snap hypothesis", Confidence: conf,
		})
		if perr != nil {
			t.Fatalf("propose hypothesis: %v", perr)
		}
		return id
	}
	h1 := propose(0.8, &intentID)
	h2 := propose(0.2, &intentID)
	h3 := propose(0.9, nil)
	h4 := propose(0.5, nil)
	h5 := propose(0.5, nil)
	if _, err := d.CloseHypothesis(ctx, h1, "", "filed as finding #1", "finding_filed"); err != nil {
		t.Fatalf("close h1 confirmed: %v", err)
	}
	if _, err := d.CloseHypothesis(ctx, h2, "", "ownership enforced", "clean_negative"); err != nil {
		t.Fatalf("close h2 refuted: %v", err)
	}
	if _, err := d.CloseHypothesis(ctx, h3, "", "edge rejected probes", "waf_filtered"); err != nil {
		t.Fatalf("close h3 blocked: %v", err)
	}
	if _, err := d.CloseHypothesis(ctx, h5, "", "ownership enforced", "clean_negative"); err != nil {
		t.Fatalf("close h5 refuted: %v", err)
	}
	if _, err := d.Exec(`UPDATE hypotheses SET created_at=$2 WHERE id = ANY($1::bigint[])`,
		[]int64{h1, h2, h3, h4}, from); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE hypotheses SET created_at=$2 WHERE id=$1`, h5, from.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}

	// --- lessons + usage in window; second lesson created at `to` excluded.
	var lessonID int64
	if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key, kind, cue, action, created_at)
		VALUES('snap-lesson-1','positive','idor','confirmed idor', $1) RETURNING id`, from).Scan(&lessonID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO rsi_lessons(dedupe_key, kind, cue, action, created_at)
		VALUES('snap-lesson-2','positive','idor','excluded', $1)`, to); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO rsi_lesson_usage(lesson_id, task_id, mode, shown_at) VALUES
		($1,$2,'inject',$3), ($1,$2,'shadow',$3), ($1,$4,'inject',$5)`,
		lessonID, taskDone.ID, from, taskExcluded.ID, to); err != nil {
		t.Fatal(err)
	}

	// --- skill calls: alpha x2, beta x1 in window; "outside" at `to` excluded.
	if _, err := d.Exec(`INSERT INTO skill_usage(skill, ts) VALUES
		('alpha',$1),('alpha',$1),('beta',$1),('outside',$2)`, from, to); err != nil {
		t.Fatal(err)
	}

	// --- llm usage: 2 calls in window, 1 at `to` excluded.
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("ensure llm_usage: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO llm_usage(ts, input_tokens, output_tokens, cost_usd) VALUES
		($1, 100, 20, 0.0125), ($1, 50, 10, 0.0075), ($2, 999, 999, 9.99)`, from, to); err != nil {
		t.Fatal(err)
	}

	got, err := d.ComputeCapabilitySnapshot(ctx, from, to, "test")
	if err != nil {
		t.Fatalf("compute snapshot: %v", err)
	}

	if got.TasksCreated != 1 || !reflect.DeepEqual(got.TasksByStatus, map[string]int{"done": 1}) {
		t.Fatalf("tasks = %d %v", got.TasksCreated, got.TasksByStatus)
	}
	if got.FindingsCreated != 2 {
		t.Fatalf("findings_created = %d, want 2", got.FindingsCreated)
	}
	if got.FindingsByVerification["verified"] != 1 || got.FindingsByVerification["unverified"] != 1 {
		t.Fatalf("findings_by_verification = %v", got.FindingsByVerification)
	}
	if got.FindingsBySeverity["high"] != 1 || got.FindingsBySeverity["low"] != 1 || got.FindingsBySeverity["medium"] != 0 {
		t.Fatalf("findings_by_severity = %v", got.FindingsBySeverity)
	}
	if got.HypothesesCreated != 4 {
		t.Fatalf("hypotheses_created = %d, want 4 (h5 created outside window)", got.HypothesesCreated)
	}
	wantStates := map[string]int{"confirmed": 1, "refuted": 1, "blocked": 1, "proposed": 1}
	if !reflect.DeepEqual(got.HypothesesByState, wantStates) {
		t.Fatalf("hypotheses_by_state = %v, want %v", got.HypothesesByState, wantStates)
	}
	if got.HypothesesClosed != 3 {
		t.Fatalf("hypotheses_closed = %d, want 3", got.HypothesesClosed)
	}
	if got.IntentsWithHypotheses != 1 || got.HypothesesWithSiblings != 1 {
		t.Fatalf("siblings: intents=%d withSiblings=%d, want 1/1", got.IntentsWithHypotheses, got.HypothesesWithSiblings)
	}
	// Calibration: closed in window = h1 (0.8->1), h2 (0.2->0), h5 (0.5->0).
	// Brier = (0.04+0.04+0.25)/3 = 0.11. h3 blocked and h4 proposed excluded.
	if got.Calibration.Scored != 3 || got.Calibration.Brier == nil || *got.Calibration.Brier != 0.11 {
		t.Fatalf("calibration = %+v, want scored 3 brier 0.11", got.Calibration)
	}
	wantCalBins := map[string]BinStats{
		"0.8-1.0": {N: 1, MeanConfidence: 0.8, OutcomeRate: 1},
		"0.2-0.4": {N: 1, MeanConfidence: 0.2, OutcomeRate: 0},
		"0.4-0.6": {N: 1, MeanConfidence: 0.5, OutcomeRate: 0},
	}
	if !reflect.DeepEqual(got.Calibration.Bins, wantCalBins) {
		t.Fatalf("calibration bins = %+v, want %+v", got.Calibration.Bins, wantCalBins)
	}
	if got.LessonsCreated != 1 || !reflect.DeepEqual(got.LessonUsage, map[string]int{"inject": 1, "shadow": 1}) {
		t.Fatalf("lessons = %d %v", got.LessonsCreated, got.LessonUsage)
	}
	if got.SkillCalls != 3 || !reflect.DeepEqual(got.TopSkills, map[string]int{"alpha": 2, "beta": 1}) {
		t.Fatalf("skills = %d %v", got.SkillCalls, got.TopSkills)
	}
	if got.LLMCalls != 2 || got.LLMInputTokens != 150 || got.LLMOutputTokens != 30 || got.LLMCostUSD != 0.02 {
		t.Fatalf("llm = calls %d in %d out %d cost %v, want 2/150/30/0.02", got.LLMCalls, got.LLMInputTokens, got.LLMOutputTokens, got.LLMCostUSD)
	}

	// Insert + list: newest first; second snapshot is the empty future window.
	id1, err := d.InsertCapabilitySnapshot(ctx, from, to, "operator", got)
	if err != nil || id1 == 0 {
		t.Fatalf("insert snapshot 1: id=%d err=%v", id1, err)
	}
	if _, err := d.InsertCapabilitySnapshot(ctx, to, from, "operator", got); err == nil {
		t.Fatal("inverted snapshot insert must be rejected")
	}
	futureFrom, futureTo := to, to.Add(time.Hour)
	futureMetrics, err := d.ComputeCapabilitySnapshot(ctx, futureFrom, futureTo, "operator")
	if err != nil {
		t.Fatal(err)
	}
	id2, err := d.InsertCapabilitySnapshot(ctx, futureFrom, futureTo, "operator", futureMetrics)
	if err != nil {
		t.Fatal(err)
	}
	list, err := d.ListCapabilitySnapshots(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) < 2 || list[0].ID != id2 || list[0].GeneratedBy != "operator" {
		t.Fatalf("snapshots newest-first failed: %+v", list)
	}
	var stored CapabilityMetrics
	if err := json.Unmarshal(list[0].Metrics, &stored); err != nil {
		t.Fatalf("stored metrics JSON invalid: %v", err)
	}
	// Rows created at the previous window's exclusive `to` belong to the future
	// window: taskExcluded + finding f3 + lesson-2 + "outside" skill + the third
	// llm row all flip into [to, to+1h), while closed hypotheses do not.
	if stored.TasksCreated != 1 || stored.FindingsCreated != 1 || stored.LessonsCreated != 1 ||
		stored.SkillCalls != 1 || stored.LLMCalls != 1 || stored.HypothesesCreated != 0 {
		t.Fatalf("future-window stored metrics = %+v", stored)
	}
	if stored.Calibration.Scored != 0 || stored.Calibration.Brier != nil || stored.Calibration.Bins == nil {
		t.Fatalf("future-window calibration = %+v, want scored 0, nil brier, empty non-nil bins", stored.Calibration)
	}
}

func TestStrategyCandidateBenchmarkGate(t *testing.T) {
	d := openScratchDB(t, "_rsi_candidate_gate_it")
	ctx := context.Background()
	_ = rsiTestArtifactRoot(t)
	id, inserted, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: "gate-candidate", Target: "planner-prompt", Hypothesis: "bench gate test", CreatedBy: "operator",
		Patch: json.RawMessage(`{"kind":"prompt","text":"bench gate candidate prompt"}`),
	})
	if err != nil || !inserted {
		t.Fatalf("insert: id=%d inserted=%v err=%v", id, inserted, err)
	}

	// Invalid benchmark inputs are rejected.
	for _, bad := range []json.RawMessage{nil, json.RawMessage(`[]`), json.RawMessage(`{}`), json.RawMessage(`[""]`), json.RawMessage(`"x"`)} {
		if err := d.SetStrategyCandidateBenchmark(ctx, id, bad, ""); err == nil {
			t.Fatalf("benchmark refs %q accepted, want validation error", bad)
		}
	}
	if err := d.TransitionStrategyCandidate(ctx, id, CandidateStatusBenchmarked, "operator", "selected"); err != nil {
		t.Fatalf("benchmarked: %v", err)
	}
	// Shadow without benchmark refs is refused and status is unchanged.
	if err := d.TransitionStrategyCandidate(ctx, id, CandidateStatusShadow, "operator", "no bench"); !errors.Is(err, ErrBenchmarkEvidenceRequired) {
		t.Fatalf("shadow gate err=%v want ErrBenchmarkEvidenceRequired", err)
	}
	rows, err := d.ListStrategyCandidates(ctx, "", 10)
	if err != nil || len(rows) != 1 || rows[0].Status != CandidateStatusBenchmarked {
		t.Fatalf("gate refusal must leave status benchmarked, got %+v err=%v", rows, err)
	}
	// Recording a verified run lets shadow proceed; promotion keeps the refs.
	run := rsiRecordTestBenchmarkRun(t, d, id, "bench:gate-1")
	if err := d.SetStrategyCandidateBenchmark(ctx, id, json.RawMessage(`["`+run.RunKey+`"]`), "fixture benchmark run"); err != nil {
		t.Fatalf("set benchmark: %v", err)
	}
	if err := d.TransitionStrategyCandidate(ctx, id, CandidateStatusShadow, "operator", "bench recorded"); err != nil {
		t.Fatalf("shadow after benchmark: %v", err)
	}
	// Promotion now requires a completed eligible shadow evaluation.
	if err := d.TransitionStrategyCandidate(ctx, id, CandidateStatusPromoted, "operator", "no eval"); !errors.Is(err, ErrPromotionEvaluationRequired) {
		t.Fatalf("promote without evaluation err = %v, want ErrPromotionEvaluationRequired", err)
	}
	_ = rsiRecordTestEvaluation(t, d, id, BenchmarkVerdictImproved)
	if err := d.TransitionStrategyCandidate(ctx, id, CandidateStatusPromoted, "operator", "promote"); err != nil {
		t.Fatalf("promote after shadow: %v", err)
	}
	rows, _ = d.ListStrategyCandidates(ctx, "", 10)
	if len(rows) != 1 || !strings.Contains(string(rows[0].BenchmarkRefs), run.RunKey) || rows[0].BenchmarkEvidence == nil || !rows[0].BenchmarkEvidence.Verified {
		t.Fatalf("stored benchmark refs/evidence = %q / %+v", rows[0].BenchmarkRefs, rows[0].BenchmarkEvidence)
	}
	// Promoted candidates are immutable for benchmark refs.
	if err := d.SetStrategyCandidateBenchmark(ctx, id, json.RawMessage(`["late"]`), ""); err == nil {
		t.Fatal("changing benchmark refs after promotion must be rejected")
	}

	// Rejection does not require benchmark evidence.
	rid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{Title: "reject-unbenched", Target: "planner-prompt", Hypothesis: "no bench needed", CreatedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.TransitionStrategyCandidate(ctx, rid, CandidateStatusRejected, "operator", "not worth bench"); err != nil {
		t.Fatalf("reject without benchmark: %v", err)
	}
	if err := d.SetStrategyCandidateBenchmark(ctx, 99999999, json.RawMessage(`["x"]`), ""); !errors.Is(err, ErrStrategyCandidateNotFound) {
		t.Fatalf("missing id benchmark err=%v want ErrStrategyCandidateNotFound", err)
	}
}
