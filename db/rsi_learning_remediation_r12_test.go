package db

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
)

// r12PayloadHasInt reports whether a decoded fact payload field holds id.
func r12PayloadHasInt(raw json.RawMessage, field string, id int64) bool {
	m := decodeFactPayload(raw)
	switch v := m[field].(type) {
	case []any:
		for _, x := range v {
			if f, ok := x.(float64); ok && int64(f) == id {
				return true
			}
		}
	case float64:
		return int64(v) == id
	}
	return false
}

// F-L04: a relation proposal must never target the task origin fact in either
// direction. The origin is the root of the task's provenance chain and is
// documented as immutable; RecordFactMemory already enforces this, relation
// proposals bypassed it.
func TestLearningR12RelationProposalRejectsOriginEndpoints(t *testing.T) {
	d := openScratchDB(t, "_r12_l04_it")
	ctx := context.Background()
	task, err := d.CreateTask("r12 origin relation", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	expID := task.ExplorationID
	var originID int64
	if err := d.QueryRowContext(ctx, `SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1`, expID).Scan(&originID); err != nil {
		t.Fatalf("find origin fact: %v", err)
	}
	inferred, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "inferred claim about endpoint", ClaimKey: "claim-inferred", Confidence: FactConfidenceInferred})
	if err != nil {
		t.Fatalf("record inferred fact: %v", err)
	}
	mkRel := func(from, to int64, rel string) int64 {
		p, _, err := d.CreateMemoryProposal(ctx, MemoryProposalInput{TaskID: task.ID, ExplorationID: expID, Kind: MemoryProposalKindRelation,
			Payload: jsonRaw(map[string]any{"kind": "relation", "relation": rel, "from_fact_id": from, "to_fact_id": to, "text": "relation " + rel})})
		if err != nil {
			t.Fatalf("create relation proposal: %v", err)
		}
		return p.ID
	}
	edgeCount := func() int {
		var n int
		if err := d.QueryRowContext(ctx, `SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND (src_id=$2 OR dst_id=$2)`, expID, originID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, rel := range []string{"supersedes", "contradicts", "derived_from"} {
		pid := mkRel(inferred.ID, originID, rel)
		if _, err := d.ReviewMemoryProposal(ctx, pid, MemoryProposalApprove, "operator", "try override"); err == nil {
			t.Fatalf("approving %s relation targeting origin succeeded, want refusal", rel)
		} else if !errors.Is(err, ErrFactSupersedeForbidden) && !errors.Is(err, ErrMemoryProposalInvalid) {
			t.Fatalf("approve %s targeting origin err = %v, want forbidden/invalid", rel, err)
		}
		p, _ := d.GetMemoryProposal(ctx, pid)
		if p == nil || p.Status != MemoryProposalStatusPending {
			t.Fatalf("refused %s proposal status = %+v, want pending", rel, p)
		}
	}
	// Origin as the source endpoint is equally forbidden (would mint edges out of
	// the immutable root and annotate the origin as if it superseded/contradicted).
	for _, rel := range []string{"supersedes", "contradicts"} {
		pid := mkRel(originID, inferred.ID, rel)
		if _, err := d.ReviewMemoryProposal(ctx, pid, MemoryProposalApprove, "operator", "try override from origin"); err == nil {
			t.Fatalf("approving %s relation from origin succeeded, want refusal", rel)
		}
	}
	if n := edgeCount(); n != 0 {
		t.Fatalf("origin fact gained %d relation edge(s)", n)
	}
	originRow, err := getFactRowTx(ctx, d, expID, originID)
	if err != nil || originRow == nil {
		t.Fatalf("reload origin fact: %v", err)
	}
	for _, field := range []string{"superseded_by", "contradicted_by", "supersedes", "conflicts_with"} {
		if _, ok := originRow.Payload[field]; ok {
			t.Fatalf("origin payload mutated (%s present): %+v", field, originRow.Payload)
		}
	}
	// Dreamer auto-apply path: refusal leaves the proposal pending for operator review.
	autoPID := mkRel(inferred.ID, originID, "supersedes")
	pAuto, _ := d.GetMemoryProposal(ctx, autoPID)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := autoApplyMemoryProposalTx(ctx, tx, *pAuto); err != nil {
		t.Fatalf("autoApply targeting origin returned error: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	pAuto, _ = d.GetMemoryProposal(ctx, autoPID)
	if pAuto.Status != MemoryProposalStatusPending {
		t.Fatalf("auto-apply targeting origin status = %s, want pending", pAuto.Status)
	}
	if n := edgeCount(); n != 0 {
		t.Fatalf("auto-apply origin intervention created %d edge(s)", n)
	}

	// Fact proposals must also refuse origin supersession/contradiction instead of
	// silently ignoring the target.
	for _, field := range []string{"supersedes_fact_id", "contradicts_fact_id"} {
		raw := map[string]any{"kind": "candidate_fact", "text": "origin override via fact proposal " + field, "claim_key": "claim-origin-" + field}
		raw[field] = originID
		p, _, err := d.CreateMemoryProposal(ctx, MemoryProposalInput{TaskID: task.ID, ExplorationID: expID, Kind: MemoryProposalKindFact, Payload: jsonRaw(raw)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.ReviewMemoryProposal(ctx, p.ID, MemoryProposalApprove, "operator", "try override"); err == nil {
			t.Fatalf("fact proposal %s targeting origin approved, want refusal", field)
		}
		got, _ := d.GetMemoryProposal(ctx, p.ID)
		if got == nil || got.Status != MemoryProposalStatusPending {
			t.Fatalf("refused %s fact proposal status = %+v, want pending", field, got)
		}
	}
	originRow, _ = getFactRowTx(ctx, d, expID, originID)
	if _, ok := originRow.Payload["superseded_by"]; ok {
		t.Fatalf("origin superseded after fact proposal: %+v", originRow.Payload)
	}
	if n := edgeCount(); n != 0 {
		t.Fatalf("origin gained %d edge(s) after fact proposals", n)
	}
}

// F-L09: approving a fact proposal that names a contradiction target with a
// different claim must persist the contradiction edge and annotations.
func TestLearningR12FactProposalHonorsDifferentClaimContradiction(t *testing.T) {
	d := openScratchDB(t, "_r12_l09_it")
	ctx := context.Background()
	task, err := d.CreateTask("r12 fact contradiction", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	expID := task.ExplorationID
	alpha, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "alpha endpoint requires auth", ClaimKey: "claim-alpha", Confidence: FactConfidenceObserved, Origin: "operator"})
	if err != nil {
		t.Fatalf("record alpha: %v", err)
	}
	p, _, err := d.CreateMemoryProposal(ctx, MemoryProposalInput{TaskID: task.ID, ExplorationID: expID, Kind: MemoryProposalKindFact,
		Payload: jsonRaw(map[string]any{"kind": "candidate_fact", "text": "beta endpoint is public without auth", "claim_key": "claim-beta", "contradicts_fact_id": alpha.ID})})
	if err != nil {
		t.Fatal(err)
	}
	applied, err := d.ReviewMemoryProposal(ctx, p.ID, MemoryProposalApprove, "operator", "approve contradiction")
	if err != nil {
		t.Fatalf("approve contradiction proposal: %v", err)
	}
	if applied.Status != MemoryProposalStatusApplied || applied.AppliedFactNodeID == nil || *applied.AppliedFactNodeID <= 0 {
		t.Fatalf("applied proposal = %+v", applied)
	}
	newID := *applied.AppliedFactNodeID
	var edgeCount int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel='contradicts' AND dst_id=$3`, expID, newID, alpha.ID).Scan(&edgeCount); err != nil {
		t.Fatal(err)
	}
	if edgeCount != 1 {
		t.Fatalf("contradicts edge count = %d, want 1", edgeCount)
	}
	alphaRow, err := getFactRowTx(ctx, d, expID, alpha.ID)
	if err != nil || alphaRow == nil {
		t.Fatalf("reload alpha: %v", err)
	}
	if !r12PayloadHasInt(alphaRow.Raw, "contradicted_by", newID) {
		t.Fatalf("alpha contradicted_by missing new fact %d: %+v", newID, alphaRow.Payload)
	}
	newRow, err := getFactRowTx(ctx, d, expID, newID)
	if err != nil || newRow == nil {
		t.Fatalf("reload new fact: %v", err)
	}
	if !r12PayloadHasInt(newRow.Raw, "conflicts_with", alpha.ID) {
		t.Fatalf("new fact conflicts_with missing %d: %+v", alpha.ID, newRow.Payload)
	}
	if newRow.Conf != FactConfidenceInferred {
		t.Fatalf("proposal fact confidence = %q, want inferred", newRow.Conf)
	}
	// A contradiction target outside the exploration must refuse and roll back
	// without leaving an orphan node or applied proposal row.
	var nodesBefore int
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, expID).Scan(&nodesBefore)
	bad, _, err := d.CreateMemoryProposal(ctx, MemoryProposalInput{TaskID: task.ID, ExplorationID: expID, Kind: MemoryProposalKindFact,
		Payload: jsonRaw(map[string]any{"kind": "candidate_fact", "text": "dangling contradiction fact", "claim_key": "claim-dangling", "contradicts_fact_id": 987654321})})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReviewMemoryProposal(ctx, bad.ID, MemoryProposalApprove, "operator", "approve dangling"); !errors.Is(err, ErrFactMemoryInvalid) {
		t.Fatalf("dangling contradiction err = %v, want invalid", err)
	}
	var nodesAfter int
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, expID).Scan(&nodesAfter)
	if nodesAfter != nodesBefore {
		t.Fatalf("dangling contradiction left nodes: before=%d after=%d", nodesBefore, nodesAfter)
	}
	badNow, _ := d.GetMemoryProposal(ctx, bad.ID)
	if badNow == nil || badNow.Status != MemoryProposalStatusPending || badNow.AppliedFactNodeID != nil {
		t.Fatalf("dangling contradiction proposal mutated: %+v", badNow)
	}
}

// F-L14 companion: KB search must consider the newest entries past the 5,000-row
// load cap, not only the oldest ids.
func TestLearningR12KBSearchLoadsNewestEntriesPastCap(t *testing.T) {
	d := openScratchDB(t, "_r12_l14_it")
	ctx := context.Background()
	// Shrink nothing: insert kbSearchLoadLimit older entries plus one newest
	// targeted entry. A naive "oldest 5000" load never sees the newest entry.
	oldest := kbSearchLoadLimit
	baseTitle := "r12 kb filler entry "
	for i := 0; i < oldest; i++ {
		if _, err := d.ExecContext(ctx, `INSERT INTO kb_entries(title,description,detail,commands,tags) VALUES($1,$2,$3,$4::jsonb,$5::jsonb)`,
			baseTitle+jsonInt(i), "filler description", "filler detail", "[]", `["r12"]`); err != nil {
			t.Fatalf("insert filler kb %d: %v", i, err)
		}
	}
	needleID, err := d.AddKBEntry(ctx, KBEntry{Title: "r12 newest needle entry", Description: "unique needlepastcap technique", Detail: "newest detail", Tags: []string{"r12"}})
	if err != nil {
		t.Fatal(err)
	}
	briefs, err := d.SearchKBEntries(ctx, "needlepastcap", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, b := range briefs {
		if b.ID == needleID {
			found = true
		}
	}
	if !found {
		t.Fatalf("newest KB entry %d not searchable past %d older rows (hits=%d)", needleID, oldest, len(briefs))
	}
}

// F-L11: operator list pagination must apply before_id (and q) inside SQL so an
// older page/search is not lost to a post-LIMIT filter.
func TestLearningR12OperatorListKeysetPaginationAndSearch(t *testing.T) {
	d := openScratchDB(t, "_r12_l11_it")
	ctx := context.Background()
	task, err := d.CreateTask("r12 pagination", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Legislation: 5 pending proposals, newest page first with a real cursor.
	var ids []int64
	for i := 0; i < 5; i++ {
		id, _, err := d.InsertLegislationProposal(ctx, LegislationProposal{Title: "R12 Leg " + jsonInt(i) + " " + timeStampUnique(), Description: "desc", Detail: "detail", Commands: []string{"echo ok"}})
		if err != nil {
			t.Fatalf("insert legislation %d: %v", i, err)
		}
		ids = append(ids, id)
	}
	page1, more1, err := d.ListLegislationProposalsPage(ctx, "pending", 2, 0)
	if err != nil || len(page1) != 2 || !more1 {
		t.Fatalf("legislation page1 len=%d more=%v err=%v", len(page1), more1, err)
	}
	if page1[0].ID != ids[4] || page1[1].ID != ids[3] {
		t.Fatalf("legislation page1 ids = %d,%d want newest first %d,%d", page1[0].ID, page1[1].ID, ids[4], ids[3])
	}
	seenL := map[int64]bool{page1[0].ID: true, page1[1].ID: true}
	page2, more2, err := d.ListLegislationProposalsPage(ctx, "pending", 2, page1[1].ID)
	if err != nil || len(page2) != 2 || !more2 || page2[0].ID != ids[2] || page2[1].ID != ids[1] {
		t.Fatalf("legislation page2=%+v more=%v err=%v", page2, more2, err)
	}
	for _, p := range page2 {
		seenL[p.ID] = true
	}
	// Older-than-before rows must exist beyond a full first page (the old
	// post-LIMIT filter returned an empty page here when before_id was below the page).
	firstID := ids[0]
	page3, more3, err := d.ListLegislationProposalsPage(ctx, "pending", 2, ids[1])
	if err != nil || len(page3) != 1 || more3 || page3[0].ID != firstID {
		t.Fatalf("legislation page3=%+v more=%v err=%v", page3, more3, err)
	}
	seenL[firstID] = true
	if len(seenL) != 5 {
		t.Fatalf("legislation keyset pagination saw %d/5 proposals", len(seenL))
	}

	// Learnings: 5 rows for one task, keyset pages newest first.
	var learningIDs []int64
	for i := 0; i < 5; i++ {
		l, err := d.AdmitTargetLearning(ctx, TargetLearning{
			TaskID: task.ID, Host: "api.lab.local", Kind: LearningKindFact, Line: "r12 learning line " + jsonInt(i),
			EvidenceExchangeID: "ex:r12:" + jsonInt(i), DeathCondition: DeathCondition{Host: "api.lab.local", ContradictCodes: []int{403}},
		})
		if err != nil {
			t.Fatalf("admit learning %d: %v", i, err)
		}
		learningIDs = append(learningIDs, l.ID)
	}
	lp1, lmore1, err := d.ListTargetLearningsPage(ctx, TargetLearningFilter{TaskID: task.ID}, 2, 0)
	if err != nil || len(lp1) != 2 || !lmore1 || lp1[0].ID != learningIDs[4] || lp1[1].ID != learningIDs[3] {
		t.Fatalf("learnings page1=%+v more=%v err=%v", lp1, lmore1, err)
	}
	lp2, lmore2, err := d.ListTargetLearningsPage(ctx, TargetLearningFilter{TaskID: task.ID}, 2, lp1[1].ID)
	if err != nil || len(lp2) != 2 || !lmore2 || lp2[0].ID != learningIDs[2] || lp2[1].ID != learningIDs[1] {
		t.Fatalf("learnings page2=%+v more=%v err=%v", lp2, lmore2, err)
	}
	lp3, lmore3, err := d.ListTargetLearningsPage(ctx, TargetLearningFilter{TaskID: task.ID}, 2, lp2[1].ID)
	if err != nil || len(lp3) != 1 || lmore3 || lp3[0].ID != learningIDs[0] {
		t.Fatalf("learnings page3=%+v more=%v err=%v", lp3, lmore3, err)
	}

	// KB: newest entries hide the matching needle behind the first page; q must
	// be evaluated in SQL so the older match is returned on page 1.
	var kbIDs []int64
	for i := 0; i < 5; i++ {
		id, err := d.AddKBEntry(ctx, KBEntry{Title: "R12 KB " + jsonInt(i) + " " + timeStampUnique(), Description: "filler desc", Detail: "filler detail", Tags: []string{"r12"}})
		if err != nil {
			t.Fatalf("add kb %d: %v", i, err)
		}
		kbIDs = append(kbIDs, id)
	}
	needleID, err := d.AddKBEntry(ctx, KBEntry{Title: "R12 KB needle " + timeStampUnique(), Description: "unique newest technique text", Detail: "detail", Tags: []string{"r12"}})
	if err != nil {
		t.Fatal(err)
	}
	// Older matching entry beneath newer non-matching entries.
	olderMatchID, err := d.AddKBEntry(ctx, KBEntry{Title: "archive " + timeStampUnique(), Description: "older needlewordinolderpage record", Detail: "detail", Tags: []string{"r12"}})
	if err != nil {
		t.Fatal(err)
	}
	// Put newer filler rows on top of olderMatch by id, then query with a small limit.
	for i := 0; i < 4; i++ {
		if _, err := d.AddKBEntry(ctx, KBEntry{Title: "R12 KB newer filler " + jsonInt(i) + " " + timeStampUnique(), Description: "nothing matching", Detail: "detail", Tags: []string{"r12"}}); err != nil {
			t.Fatal(err)
		}
	}
	_ = needleID
	kbPage, kbMore, err := d.ListKBEntriesFiltered(ctx, "", 2, 0, "needlewordinolderpage")
	if err != nil || len(kbPage) != 1 || kbPage[0].ID != olderMatchID || kbMore {
		t.Fatalf("kb q page=%+v more=%v err=%v, want only older match %d", kbPage, kbMore, err, olderMatchID)
	}
	kbPage, kbMore, err = d.ListKBEntriesFiltered(ctx, "", 2, 0, "")
	if err != nil || len(kbPage) != 2 || !kbMore {
		t.Fatalf("kb default page=%+v more=%v err=%v", kbPage, kbMore, err)
	}
	kbPage2, kbMore2, err := d.ListKBEntriesFiltered(ctx, "", 2, kbPage[1].ID, "")
	if err != nil || len(kbPage2) != 2 || !kbMore2 {
		t.Fatalf("kb second page=%+v more=%v err=%v", kbPage2, kbMore2, err)
	}
	seenKB := map[int64]bool{}
	for _, e := range append(kbPage, kbPage2...) {
		seenKB[e.ID] = true
	}
	if len(seenKB) != 4 {
		t.Fatalf("kb keyset pagination repeated/duplicated ids: %+v", seenKB)
	}
	if kbIDs[0] > kbPage[0].ID {
		t.Fatalf("kb page not newest first: %d > %d", kbIDs[0], kbPage[0].ID)
	}
}

// F-L05: skill routing decisions must receive outcomes from real finding/task
// dispositions, and metered Skill usage rows must be linked to the routing
// decision that selected them (same task/agent/skill).
func TestLearningR12SkillRoutingFeedbackLoopWired(t *testing.T) {
	d := openScratchDB(t, "_r12_l05_it")
	ctx := context.Background()
	task, err := d.CreateTask("r12 skill feedback loop", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := d.RecordSkillRoutingDecision(ctx, SkillRoutingDecisionInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, AgentKey: "work#1", Context: "idor export",
		Selected: []SelectedSkill{{Skill: "auth-matrix-systematic", Rank: 1, Score: 1}}, Rejected: []RejectedSkill{{Skill: "other-skill", Reason: "lower_rank"}},
	})
	if err != nil {
		t.Fatalf("record decision: %v", err)
	}
	if dec.Outcome != "" {
		t.Fatalf("new decision outcome = %q, want empty", dec.Outcome)
	}
	// A metered Skill call from the same task/agent/skill must link automatically.
	if err := d.InsertSkillUsage(&SkillUsage{Skill: "auth-matrix-systematic", AgentKey: "work#1", TaskID: task.ID, ExplorationID: task.ExplorationID, Found: true}); err != nil {
		t.Fatalf("insert metered skill usage: %v", err)
	}
	var linkedDecision int64
	if err := d.QueryRowContext(ctx, `SELECT COALESCE(decision_id,0) FROM skill_usage WHERE task_id=$1 AND skill='auth-matrix-systematic' ORDER BY id DESC LIMIT 1`, task.ID).Scan(&linkedDecision); err != nil {
		t.Fatal(err)
	}
	if linkedDecision != dec.ID {
		t.Fatalf("metered skill usage decision_id = %d, want %d", linkedDecision, dec.ID)
	}
	// A usage row for a different task/agent must NOT be linked to this decision.
	other, err := d.CreateTask("r12 skill feedback other task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.InsertSkillUsage(&SkillUsage{Skill: "auth-matrix-systematic", AgentKey: "work#1", TaskID: other.ID, Found: true}); err != nil {
		t.Fatal(err)
	}
	var otherLinked int64
	if err := d.QueryRowContext(ctx, `SELECT COALESCE(decision_id,0) FROM skill_usage WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, other.ID).Scan(&otherLinked); err != nil {
		t.Fatal(err)
	}
	if otherLinked != 0 {
		t.Fatalf("cross-task skill usage linked to decision %d", otherLinked)
	}

	// Finding disposition outcome must assign the routing decision outcome.
	fid, err := d.AddFinding(task.ID, 0, "idor", "r12 skill outcome finding", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatalf("add finding: %v", err)
	}
	if err := d.SetFindingVerification(fid, VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatalf("confirm finding (wires outcome): %v", err)
	}
	got, err := d.GetSkillRoutingDecision(ctx, dec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Outcome != "improved" {
		t.Fatalf("decision outcome after confirmed finding = %q, want improved", got.Outcome)
	}
	adj, err := d.SkillFeedbackAdjustmentsChecked(ctx, "work#1")
	if err != nil {
		t.Fatalf("adjustments: %v", err)
	}
	if adj["auth-matrix-systematic"] <= 0 {
		t.Fatalf("expected positive adjustment for improved skill, got %v", adj)
	}
	// Corrective adverse disposition must flip the decision outcome and the bounded adjustment.
	if _, err := d.RecordTaskFindingLessonOutcome(ctx, task.ID, fid, lessonOutcomeAdverse, "finding_status", &fid, false, "operator"); err != nil {
		t.Fatalf("record adverse finding outcome: %v", err)
	}
	got, _ = d.GetSkillRoutingDecision(ctx, dec.ID)
	if got.Outcome != "adverse" {
		t.Fatalf("decision outcome after adverse finding disposition = %q, want adverse", got.Outcome)
	}
	adj, _ = d.SkillFeedbackAdjustmentsChecked(ctx, "work#1")
	if adj["auth-matrix-systematic"] >= 0 {
		t.Fatalf("expected negative adjustment after adverse disposition, got %v", adj)
	}
}

func jsonInt(i int) string { return strconv.Itoa(i) }

var r12TimestampSeq int

func timeStampUnique() string {
	r12TimestampSeq++
	return strconv.FormatInt(int64(1700000000000+r12TimestampSeq), 10)
}

// F-L13 schema upgrade: a v72-shaped database (old source CHECK without worker)
// must gain the worker-allowing constraint when reopened by the v73 binary.
func TestLearningR12SchemaV73MigrationAllowsWorkerBlindspotSource(t *testing.T) {
	if schemaVersion != 74 {
		t.Fatalf("schemaVersion = %d, want 74 (hypotheses.terminal_cause needs_source)", schemaVersion)
	}
	d := openScratchDB(t, "_r12_l13_upgrade_it")
	ctx := context.Background()
	// Fresh v73 schema accepts worker provenance.
	if _, _, err := d.UpsertBlindspot(ctx, BlindspotInput{Source: BlindspotSourceWorker, Category: BlindspotCategoryGap, Summary: "fresh worker blindspot"}); err != nil {
		t.Fatalf("fresh v73 worker blindspot insert: %v", err)
	}
	// Simulate a v72 database: remove the worker row, restore the old CHECK (no
	// worker) and record version 72.
	if _, err := d.ExecContext(ctx, `DELETE FROM rsi_blindspots WHERE source='worker'`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `ALTER TABLE rsi_blindspots DROP CONSTRAINT IF EXISTS rsi_blindspots_source_check`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `ALTER TABLE rsi_blindspots ADD CONSTRAINT rsi_blindspots_source_check CHECK (source IN ('dreamer','reviewer','planner','conflict','edge','operator'))`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version > 72`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version,checksum) VALUES(72,'')`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.UpsertBlindspot(ctx, BlindspotInput{Source: BlindspotSourceWorker, Category: BlindspotCategoryGap, Summary: "pre-upgrade old constraint"}); err == nil {
		t.Fatal("old v72 constraint unexpectedly accepted worker source before migration")
	}
	// Reopen the same database: migration must rerun schema.sql and replace the CHECK.
	d2 := openScratchDB(t, "_r12_l13_upgrade_it")
	var stored int
	if err := d2.QueryRowContext(ctx, `SELECT COALESCE(max(version),0) FROM schema_migrations`).Scan(&stored); err != nil || stored != schemaVersion {
		t.Fatalf("schema version after reopen = %d err=%v, want %d", stored, err, schemaVersion)
	}
	if _, _, err := d2.UpsertBlindspot(ctx, BlindspotInput{Source: BlindspotSourceWorker, Category: BlindspotCategoryGap, Summary: "migrated worker blindspot"}); err != nil {
		t.Fatalf("worker blindspot rejected after v72->v73 migration: %v", err)
	}
	// Invalid sources remain rejected.
	if _, _, err := d2.UpsertBlindspot(ctx, BlindspotInput{Source: "spoofed-unknown", Category: BlindspotCategoryGap, Summary: "bad source blindspot"}); err == nil {
		t.Fatal("unknown blindspot source accepted after migration")
	}
}
