package db

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
)

func TestSlice3F1F2ProposalRejectionAndRelationGuards(t *testing.T) {
	d := openScratchDB(t, "_rsi_s3_fixes_it")
	ctx := context.Background()
	task, err := d.CreateTask("slice3 fixes", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	expID := task.ExplorationID
	fact := func(summary, claim, conf string) int64 {
		res, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: summary, ClaimKey: claim, Confidence: conf})
		if err != nil {
			t.Fatalf("record fact %s: %v", summary, err)
		}
		return res.ID
	}
	aID := fact("old behavior alpha", "claim-alpha", FactConfidenceInferred)
	bID := fact("new behavior beta", "claim-beta", FactConfidenceInferred)
	obsID := fact("observed evidence", "claim-observed", FactConfidenceObserved)

	// F1: relation proposal with stale target (superseded fact) refused.
	oldID := fact("superseded old", "claim-old", FactConfidenceInferred)
	_, err = d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "new superseding", ClaimKey: "claim-old", Confidence: FactConfidenceInferred, SupersedesFactID: oldID})
	if err != nil {
		t.Fatal(err)
	}
	mkRel := func(from, to int64, rel string) int64 {
		raw := map[string]any{"kind": "relation", "relation": rel, "from_fact_id": from, "to_fact_id": to, "text": "relation " + rel}
		p, _, err := d.CreateMemoryProposal(ctx, MemoryProposalInput{TaskID: task.ID, ExplorationID: expID, Kind: MemoryProposalKindRelation, Payload: jsonRaw(raw)})
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	apply := func(pid int64) error {
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		p, err := d.GetMemoryProposal(ctx, pid)
		if err != nil || p == nil {
			return err
		}
		_, _, err = applyRelationProposalTx(ctx, tx, *p, "operator", "test")
		if err != nil {
			return err
		}
		return tx.Commit()
	}
	staleRel := mkRel(bID, oldID, "supersedes")
	if err := apply(staleRel); !errors.Is(err, ErrMemoryProposalInvalid) {
		t.Fatalf("stale target relation err = %v, want invalid", err)
	}
	obsRel := mkRel(bID, obsID, "supersedes")
	if err := apply(obsRel); !errors.Is(err, ErrFactSupersedeForbidden) {
		t.Fatalf("observed target relation err = %v, want forbidden", err)
	}
	// F2: applied relation rejection removes edge + restores target; rejected relation doesn't reapply.
	goodRel := mkRel(bID, aID, "supersedes")
	if err := apply(goodRel); err != nil {
		t.Fatalf("apply current relation: %v", err)
	}
	// Mark applied as the approve path would (applied_fact_node_id nil, supersedes target).
	if _, err := d.Exec(`UPDATE rsi_memory_proposals SET status='applied', supersedes_fact_id=$2, reviewed_by='operator', reviewed_at=now() WHERE id=$1`, goodRel, aID); err != nil {
		t.Fatal(err)
	}
	aRow, _ := getFactRowTx(ctx, d, expID, aID)
	if factSupersededBy(aRow.Payload) != bID {
		t.Fatalf("relation not applied: %+v", aRow.Payload)
	}
	if _, err := d.ReviewMemoryProposal(ctx, goodRel, MemoryProposalReject, "operator", "reject relation"); err != nil {
		t.Fatalf("reject relation: %v", err)
	}
	aRow, _ = getFactRowTx(ctx, d, expID, aID)
	if factSupersededBy(aRow.Payload) != 0 {
		t.Fatalf("rejected relation did not restore target: %+v", aRow.Payload)
	}
	var edgeCount int
	_ = d.QueryRow(`SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND dst_id=$3 AND rel='supersedes'`, expID, bID, aID).Scan(&edgeCount)
	if edgeCount != 0 {
		t.Fatalf("rejected relation edge remains: %d", edgeCount)
	}
	// Same relation re-proposed after rejection must not auto-apply.
	againRel := mkRel(bID, aID, "supersedes")
	tx, _ := d.BeginTx(ctx, nil)
	pAgain, _ := d.GetMemoryProposal(ctx, againRel)
	if _, err := autoApplyMemoryProposalTx(ctx, tx, *pAgain); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	_ = tx.Commit()
	pAgain, _ = d.GetMemoryProposal(ctx, againRel)
	if pAgain.Status != MemoryProposalStatusPending {
		t.Fatalf("rejected relation re-applied: %+v", pAgain)
	}

	// F2: applied fact proposal superseding prior inferred fact; rejecting restores prior fact.
	cID := fact("prior inferred fact", "claim-gamma", FactConfidenceInferred)
	rawFact := map[string]any{"kind": "candidate_fact", "text": "replacement inferred fact", "claim_key": "claim-gamma", "supersedes_fact_id": cID}
	fp, _, err := d.CreateMemoryProposal(ctx, MemoryProposalInput{TaskID: task.ID, ExplorationID: expID, Kind: MemoryProposalKindFact, Payload: jsonRaw(rawFact)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReviewMemoryProposal(ctx, fp.ID, MemoryProposalApprove, "operator", "approve"); err != nil {
		t.Fatalf("approve fact proposal: %v", err)
	}
	applied, _ := d.GetMemoryProposal(ctx, fp.ID)
	if applied.AppliedFactNodeID == nil || *applied.AppliedFactNodeID == 0 {
		t.Fatalf("applied fact node missing: %+v", applied)
	}
	if cur, _, _ := d.ListFacts(ctx, FactListFilter{ExplorationID: expID}); factInNodes(cur, cID) {
		t.Fatalf("prior fact should be hidden after supersession: %+v", cur)
	}
	if _, err := d.ReviewMemoryProposal(ctx, fp.ID, MemoryProposalReject, "operator", "reject fact"); err != nil {
		t.Fatalf("reject fact proposal: %v", err)
	}
	arow, _ := getFactRowTx(ctx, d, expID, *applied.AppliedFactNodeID)
	if arow == nil || arow.Payload["retracted"] != true {
		t.Fatalf("applied fact not retracted: %+v", arow)
	}
	if cur, _, _ := d.ListFacts(ctx, FactListFilter{ExplorationID: expID}); !factInNodes(cur, cID) {
		t.Fatalf("prior fact not restored after rejection: %+v", cur)
	}
	// F3 DB defense: non-operator equal-rank verified override records conflict, never supersedes.
	vRes, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "verified source", ClaimKey: "claim-ver", Confidence: FactConfidenceVerified, Origin: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	chall, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "agent verified attempt", ClaimKey: "claim-ver", Confidence: FactConfidenceVerified, Origin: "work#1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(chall.BlockedVerifiedIDs) == 0 || len(chall.SupersededFactIDs) > 0 {
		t.Fatalf("non-operator equal-rank verified override allowed: %+v", chall)
	}
	vRow, _ := getFactRowTx(ctx, d, expID, vRes.ID)
	if factSupersededBy(vRow.Payload) != 0 {
		t.Fatalf("verified fact was superseded by non-operator: %+v", vRow.Payload)
	}

	// F8: concurrent identical fact records yield exactly one current claim fact.
	const workers = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _ = d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "concurrent same claim summary", ClaimKey: "claim-concurrent", Confidence: FactConfidenceObserved, Origin: "work#1"})
		}()
	}
	close(start)
	wg.Wait()
	var current int
	_ = d.QueryRow(`SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=$1 AND n.kind='fact' AND COALESCE(n.payload->>'claim_key','')='claim concurrent' AND COALESCE(n.payload->>'superseded_by','')='' AND COALESCE(n.payload->>'retracted','false')<>'true'`, expID).Scan(&current)
	if current != 1 {
		t.Fatalf("concurrent same-claim current facts = %d, want 1", current)
	}
}

func jsonRaw(m map[string]any) []byte {
	raw, _ := json.Marshal(m)
	return raw
}

func factInNodes(nodes []Node, id int64) bool {
	for _, n := range nodes {
		if n.ID == id {
			return true
		}
	}
	return false
}

func TestSlice3F4F11TargetLearningScope(t *testing.T) {
	d := openScratchDB(t, "_rsi_s3_learnings_it")
	ctx := context.Background()
	var ca, cb, progA int64
	_ = d.QueryRow(`INSERT INTO companies(name,nkey) VALUES('Alpha','alpha') RETURNING id`).Scan(&ca)
	_ = d.QueryRow(`INSERT INTO companies(name,nkey) VALUES('Beta','beta') RETURNING id`).Scan(&cb)
	_ = d.QueryRow(`INSERT INTO bounty_programs(platform,handle,name,company_id) VALUES('h1','alpha-p','Alpha P',$1) RETURNING id`, ca).Scan(&progA)
	taskA, err := d.CreateTaskWithOptions("alpha real task", "goal", TaskCreateOptions{CompanyIDs: []int64{ca}})
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := d.CreateTaskWithOptions("beta real task", "goal", TaskCreateOptions{CompanyIDs: []int64{cb}})
	if err != nil {
		t.Fatal(err)
	}
	learnA, err := d.AdmitTargetLearning(ctx, TargetLearning{TaskID: taskA.ID, Host: "api.lab.local", Kind: LearningKindFact, Line: "alpha company learning", EvidenceExchangeID: "ex:a", ScopeKind: LearningScopeCompany, CompanyID: ca, DeathCondition: DeathCondition{Host: "api.lab.local", ContradictCodes: []int{403}}})
	if err != nil {
		t.Fatal(err)
	}
	progLearn, err := d.AdmitTargetLearning(ctx, TargetLearning{TaskID: taskA.ID, Host: "api.lab.local", Kind: LearningKindFact, Line: "alpha program learning", EvidenceExchangeID: "ex:p", ScopeKind: LearningScopeProgram, ProgramID: progA, DeathCondition: DeathCondition{Host: "api.lab.local", ContradictCodes: []int{403}}})
	if err != nil {
		t.Fatal(err)
	}
	taskLearn, err := d.AdmitTargetLearning(ctx, TargetLearning{TaskID: taskA.ID, Host: "api.lab.local", Kind: LearningKindFact, Line: "alpha task learning", EvidenceExchangeID: "ex:t", ScopeKind: LearningScopeTask, DeathCondition: DeathCondition{Host: "api.lab.local", ContradictCodes: []int{403}}})
	if err != nil {
		t.Fatal(err)
	}
	lines := func(taskID int64) map[string]bool {
		rows, err := d.ListActiveTargetLearnings(ctx, taskID, "", "", 50)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, r := range rows {
			out[r.Line] = true
		}
		return out
	}
	a := lines(taskA.ID)
	if !a["alpha company learning"] || !a["alpha program learning"] || !a["alpha task learning"] {
		t.Fatalf("real task_scope selection missed alpha learnings: %v", a)
	}
	// Legacy tasks.company_id on beta task must NOT leak alpha learnings.
	if _, err := d.Exec(`UPDATE tasks SET company_id=$2 WHERE id=$1`, taskB.ID, ca); err != nil {
		t.Fatal(err)
	}
	b := lines(taskB.ID)
	if b["alpha company learning"] || b["alpha program learning"] || b["alpha task learning"] {
		t.Fatalf("beta task saw alpha learning via legacy column: %v", b)
	}
	// F11: no cross-company / cross-program transfer.
	if _, err := d.SetTargetLearningScope(ctx, learnA.ID, LearningScopeCompany, cb, 0, "operator", "move to beta"); !errors.Is(err, ErrTargetLearningLifecycle) {
		t.Fatalf("cross-company transfer err = %v", err)
	}
	if _, err := d.SetTargetLearningScope(ctx, learnA.ID, LearningScopeProgram, 0, progA, "operator", "move to program"); !errors.Is(err, ErrTargetLearningLifecycle) {
		t.Fatalf("company->program transfer err = %v", err)
	}
	if _, err := d.SetTargetLearningScope(ctx, progLearn.ID, LearningScopeProgram, 0, progA, "operator", "same scope"); err != nil {
		t.Fatalf("same-scope update refused: %v", err)
	}
	// Task learning may move to a company in its task_scope, but not to an unrelated one.
	if _, err := d.SetTargetLearningScope(ctx, taskLearn.ID, LearningScopeCompany, cb, 0, "operator", "beta unauthorized"); !errors.Is(err, ErrTargetLearningLifecycle) {
		t.Fatalf("task->unrelated company err = %v", err)
	}
	if _, err := d.SetTargetLearningScope(ctx, taskLearn.ID, LearningScopeCompany, ca, 0, "operator", "share alpha"); err != nil {
		t.Fatalf("task->authorized company refused: %v", err)
	}
}
