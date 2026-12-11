package db

// PG-GATED tests for the Pass-2 DB fixes (DB-2/5/10/15/16/18/19/21/22/23).
// They skip cleanly while PostgreSQL is unavailable (Open error -> Skipf, the
// package-wide convention) and must be run for real in an environment with PG
// before this pass is called verified end-to-end. Each test name carries
// Pass2 so `go test ./db/ -run Pass2` selects exactly this set.

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func openPass2DB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("PG-GATED: postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// DB-5: CHECK constraints + duplicate cycle guard + same-tx events.
func TestPass2FindingsIntegrityPG(t *testing.T) {
	d := openPass2DB(t)
	expID, err := d.CreateExploration("pass2 integrity", "findings checks")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE node_id IN (SELECT id FROM exploration_nodes WHERE exploration_id=$1)`, expID)
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	mk := func(name string) (findingID, nodeID int64) {
		rec, err := d.Exploration(expID).RecordFinding(t.Context(), RecordFindingInput{
			ExplorationID: expID, VulnClass: "idor", Name: name, Severity: "high",
			Summary: "summary " + name, Evidence: "evidence " + name,
		})
		if err != nil {
			t.Fatal(err)
		}
		return rec.FindingID, rec.NodeID
	}
	aID, _ := mk("finding A")
	bID, _ := mk("finding B")

	// Raw bogus status/severity must be rejected by the CHECKs.
	if _, err := d.Exec(`INSERT INTO findings(vulnclass,severity,status) VALUES('x','high','bogus_status')`); err == nil {
		t.Fatal("bogus status inserted, want ck_findings_status violation")
	}
	if _, err := d.Exec(`INSERT INTO findings(vulnclass,severity,status) VALUES('x','bogus_sev','pending')`); err == nil {
		t.Fatal("bogus severity inserted, want ck_findings_severity violation")
	}
	// Self-duplicate rejected.
	if _, err := d.Exec(`UPDATE findings SET duplicate_of=id WHERE id=$1`, aID); err == nil {
		t.Fatal("self duplicate_of accepted, want ck_findings_duplicate_not_self violation")
	}
	// Dangling duplicate_of rejected by FK.
	if _, err := d.Exec(`UPDATE findings SET duplicate_of=999999999 WHERE id=$1`, aID); err == nil {
		t.Fatal("dangling duplicate_of accepted, want fk_findings_duplicate_of violation")
	}
	// Go-side: self-duplicate triage verdict -> ErrDuplicateCycle.
	if _, err := d.SetFindingTriageWithEvidence(aID, FindingDuplicate, "dup", nil, "triager", aID); !errors.Is(err, ErrDuplicateCycle) {
		t.Fatalf("self-dup triage err = %v, want ErrDuplicateCycle", err)
	}
	// Cycle: A dup-of B, then B dup-of A must be refused.
	if _, err := d.SetFindingTriageWithEvidence(aID, FindingDuplicate, "A is dup of B", nil, "triager", bID); err != nil {
		t.Fatalf("A dup-of B: %v", err)
	}
	if _, err := d.SetFindingTriageWithEvidence(bID, FindingDuplicate, "B is dup of A", nil, "triager", aID); !errors.Is(err, ErrDuplicateCycle) {
		t.Fatalf("cycle triage err = %v, want ErrDuplicateCycle", err)
	}
	// Severity validation.
	if _, err := d.SetFindingSeverity(aID, "bogus"); err == nil {
		t.Fatal("bogus severity accepted by SetFindingSeverity")
	}
	// Triage event landed in the same tx as the transition.
	events, err := d.FindingEvents(aID, 50)
	if err != nil {
		t.Fatal(err)
	}
	sawTriage := false
	for _, e := range events {
		if e.Kind == "triage" {
			sawTriage = true
		}
	}
	if !sawTriage {
		t.Fatalf("no triage event recorded for finding %d: %+v", aID, events)
	}
}

// DB-2: UNIQUE(prev_hash) makes a forked tail a hard error; the chain still
// verifies after sequential appends.
func TestPass2AuditChainUniquePrevPG(t *testing.T) {
	d := openScratchDB(t, "_audit2_it")
	for i := 0; i < 3; i++ {
		if err := d.AppendAuditChain(ChainLink{ToolName: "bash", Status: "allowed", Reason: "pass2 test"}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := d.VerifyAuditChain()
	if err != nil || !res.OK {
		t.Fatalf("VerifyAuditChain = %+v, %v", res, err)
	}
	var tail string
	if err := d.QueryRow(`SELECT hash FROM audit_chain_log ORDER BY id DESC LIMIT 1`).Scan(&tail); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO audit_chain_log(tool_name,status,prev_hash,hash) VALUES('bash','allowed',$1,'forged-1')`, tail); err != nil {
		t.Fatalf("first extension of tail failed: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO audit_chain_log(tool_name,status,prev_hash,hash) VALUES('bash','allowed',$1,'forged-2')`, tail); err == nil {
		t.Fatal("second link with same prev_hash inserted, want UNIQUE(prev_hash) violation")
	}
}

// DB-19: exclusions unique per (task, lower(domain)); AddScopeExclusion
// idempotent under mixed case.
func TestPass2ExclusionsUniquePG(t *testing.T) {
	d := openPass2DB(t)
	task, err := d.CreateTask("pass2 exclusions", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	as := d.Assets()
	if err := as.AddScopeExclusion(task.ID, "Bad.Example.COM", "test", "policy"); err != nil {
		t.Fatal(err)
	}
	if err := as.AddScopeExclusion(task.ID, "bad.example.com", "again", "policy"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope_exclusion WHERE task_id=$1`, task.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("exclusions = %d, want 1 (case-insensitive dedupe)", n)
	}
}

// DB-22 + DB-3: Start supersedes a stale active run; fenced commit/finish
// reject the wrong owner and accept the lease holder.
func TestPass2ReconSupersedeAndFencePG(t *testing.T) {
	d := openPass2DB(t)
	store := d.Recon()
	target := "pass2-recon-target.example"
	taskID := int64(0)
	_ = taskID
	r1, err := store.Start(ReconRun{Source: "pass2src", Target: target})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM recon_source_runs WHERE source='pass2src' AND target=$1`, target)
	})
	// Make the first run stale (never claimed, started long ago); a fresh
	// active run must still reject a second Start (lifecycle semantics),
	// while a stale one is superseded instead of 23505-ing forever.
	if _, err := d.Exec(`UPDATE recon_source_runs SET started_at = now() - interval '11 minutes' WHERE id=$1`, r1.ID); err != nil {
		t.Fatal(err)
	}
	// Second Start for the same active slot must supersede, not 23505.
	r2, err := store.Start(ReconRun{Source: "pass2src", Target: target})
	if err != nil {
		t.Fatalf("second Start (supersede): %v", err)
	}
	if r2.ID == r1.ID {
		t.Fatal("superseding Start returned the stale run id")
	}
	var st string
	if err := d.QueryRow(`SELECT status FROM recon_source_runs WHERE id=$1`, r1.ID).Scan(&st); err != nil {
		t.Fatal(err)
	}
	if st != "superseded" {
		t.Fatalf("stale run status = %q, want superseded", st)
	}
	if _, err := store.ClaimRun(r2.ID, "owner-a", 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	obs := []Observation{{Kind: "endpoint", Canonical: "https://pass2-recon-target.example/x", Method: "GET"}}
	if err := store.CommitBatchFenced(r2.ID, "owner-b", obs, nil, nil); !errors.Is(err, ErrReconLeaseLost) {
		t.Fatalf("wrong-owner commit err = %v, want ErrReconLeaseLost", err)
	}
	if err := store.CommitBatchFenced(r2.ID, "owner-a", obs, map[string]any{"p": 1}, map[string]any{"pages": 1}); err != nil {
		t.Fatalf("lease-holder commit: %v", err)
	}
	if err := store.FinishFenced(ReconRun{ID: r2.ID, Status: "done"}, "owner-b"); !errors.Is(err, ErrReconLeaseLost) {
		t.Fatalf("wrong-owner finish err = %v, want ErrReconLeaseLost", err)
	}
	if err := store.FinishFenced(ReconRun{ID: r2.ID, Status: "done"}, "owner-a"); err != nil {
		t.Fatalf("lease-holder finish: %v", err)
	}
}

// DB-4: MCP env values sealed at rest, transparently opened by ListMCP.
func TestPass2MCPSaveListSealingPG(t *testing.T) {
	d := openPass2DB(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 3)
	}
	d.SetMasterKey(key)
	envJSON, _ := json.Marshal(map[string]string{"API_KEY": "pass2-secret-value", "REGION": "eu"})
	id, err := d.SaveMCP(&MCPServer{Name: "pass2-seal-test", Transport: "stdio", Command: "true", Args: json.RawMessage(`[]`), Env: envJSON, Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteMCP(id) })
	var raw string
	if err := d.QueryRow(`SELECT env::text FROM mcp_servers WHERE id=$1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "pass2-secret-value") {
		t.Fatalf("stored env contains plaintext secret: %s", raw)
	}
	servers, err := d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range servers {
		if s.ID == id {
			found = true
			var env map[string]string
			if err := json.Unmarshal(s.Env, &env); err != nil {
				t.Fatalf("ListMCP env unmarshal: %v (%s)", err, s.Env)
			}
			if env["API_KEY"] != "pass2-secret-value" || env["REGION"] != "eu" {
				t.Fatalf("ListMCP env = %+v", env)
			}
		}
	}
	if !found {
		t.Fatal("saved MCP server missing from ListMCP")
	}
}

// DB-18: CAS watermark helper.
func TestPass2SchedStateCASPG(t *testing.T) {
	d := openPass2DB(t)
	key := "pass2_cas_test"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scheduler_state WHERE key=$1`, key) })
	ok, err := d.SetSchedStateIfCurrent(key, "", "100")
	if err != nil || !ok {
		t.Fatalf("insert-if-absent = %v, %v, want true", ok, err)
	}
	ok, err = d.SetSchedStateIfCurrent(key, "", "200")
	if err != nil || ok {
		t.Fatalf("second insert-if-absent = %v, %v, want false (key exists)", ok, err)
	}
	ok, err = d.SetSchedStateIfCurrent(key, "999", "200")
	if err != nil || ok {
		t.Fatalf("stale-expected CAS = %v, %v, want false", ok, err)
	}
	ok, err = d.SetSchedStateIfCurrent(key, "100", "200")
	if err != nil || !ok {
		t.Fatalf("matching CAS = %v, %v, want true", ok, err)
	}
}

// DB-21: escalation transition guard + RowsAffected errors.
func TestPass2EscalationGuardPG(t *testing.T) {
	d := openPass2DB(t)
	expID, err := d.CreateExploration("pass2 escalation", "guard table")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE node_id IN (SELECT id FROM exploration_nodes WHERE exploration_id=$1)`, expID)
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	rec, err := d.Exploration(expID).RecordFinding(t.Context(), RecordFindingInput{
		ExplorationID: expID, VulnClass: "ssrf", Name: "pass2 esc", Severity: "low",
		Summary: "s", Evidence: "e",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertFindingEscalation(&FindingEscalation{FindingID: rec.FindingID, Status: EscalationCandidateStatus, Hypothesis: "chain it"}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingEscalationStatus(rec.FindingID, EscalationRunning, ""); err != nil {
		t.Fatalf("candidate->running: %v", err)
	}
	if err := d.SetFindingEscalationStatus(rec.FindingID, EscalationEscalated, "done"); err != nil {
		t.Fatalf("running->escalated: %v", err)
	}
	if err := d.SetFindingEscalationStatus(rec.FindingID, EscalationCandidateStatus, "again"); !errors.Is(err, ErrEscalationTransitionRefused) {
		t.Fatalf("escalated->candidate err = %v, want ErrEscalationTransitionRefused", err)
	}
	if err := d.SetFindingEscalationStatus(999999999, EscalationRunning, ""); err == nil {
		t.Fatal("status set on missing escalation succeeded, want error")
	}
}

// DB-16: CancelIntent exclusive closure via SQL frontier expansion — an
// exclusively-owned fact is deleted with the intent, a shared fact survives.
func TestPass2CancelIntentClosurePG(t *testing.T) {
	d := openPass2DB(t)
	expID, err := d.CreateExploration("pass2 cancel", "closure")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	es := d.Exploration(expID)

	rootIntent := mustIntent(t, es, "cancel me")
	exclusiveFact := mustNode(t, es, KindFact, "only reachable from rootIntent")
	sharedFact := mustNode(t, es, KindFact, "also used by survivor")
	survivor := mustIntent(t, es, "survivor intent")
	mustLink(t, es, rootIntent, RelYields, exclusiveFact)
	mustLink(t, es, rootIntent, RelYields, sharedFact)
	mustLink(t, es, survivor, RelYields, sharedFact)

	if _, err := es.CancelIntent(rootIntent); err != nil {
		t.Fatalf("CancelIntent: %v", err)
	}
	if !gone(t, es, exclusiveFact) {
		t.Error("exclusive fact survived CancelIntent, want deleted")
	}
	if gone(t, es, sharedFact) {
		t.Error("shared fact was deleted by CancelIntent, want kept")
	}
	if gone(t, es, survivor) {
		t.Error("survivor intent was deleted, want kept")
	}
}

// DB-10: generic-principal cap is atomic — concurrent mints cannot exceed it.
func TestPass2GenericPrincipalCapPG(t *testing.T) {
	d := openPass2DB(t)
	task, err := d.CreateTask("pass2 generic cap", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM test_principals WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	// 16 distinct fingerprints concurrently-ish (sequential calls still race
	// the old count-then-insert across goroutines in production; here we at
	// least pin the cap invariant after many mints).
	for i := 0; i < 16; i++ {
		fp := "fp-" + strings.Repeat("ab", 4) + string(rune('a'+i)) + string(rune('0'+i%10))
		if _, _, _, err := d.RecordTrafficAuthArtifact(t.Context(), task.ID, "api.example.com", "ex1", fp, "bearer", "", "member", nil); err != nil {
			t.Fatalf("mint %d: %v", i, err)
		}
	}
	var generic int
	if err := d.QueryRow(`SELECT count(*) FROM test_principals WHERE task_id=$1 AND tenant_label LIKE 'principal_%'`, task.ID).Scan(&generic); err != nil {
		t.Fatal(err)
	}
	if generic > genericPrincipalCap {
		t.Fatalf("generic principals = %d, want <= cap %d", generic, genericPrincipalCap)
	}
}

// DB-15: portfolio finding attribution via asset links (not name/summary
// substring), with the findings load capped.
func TestPass2PortfolioAttributionPG(t *testing.T) {
	d := openPass2DB(t)
	task, err := d.CreateTask("pass2 portfolio", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	host := "attr-pass2.example.com"
	var assetID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain) VALUES('subdomain',$1) RETURNING id`, host).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	if _, err := d.Exec(`INSERT INTO task_asset_links(task_id,asset_id,source) VALUES($1,$2,'manual')`, task.ID, assetID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'subdomain',$2,'agent')`, task.ID, host); err != nil {
		t.Fatal(err)
	}
	// Finding whose name/summary NEVER mention the host: only the asset link
	// can attribute it (the old substring scan would miss it entirely).
	if _, err := d.Exec(`INSERT INTO findings(task_id,vulnclass,name,severity,summary,status,asset_ids)
VALUES($1,'idor','cross-tenant object read','high','summary without hostname','confirmed', jsonb_build_array($2::bigint))`, task.ID, assetID); err != nil {
		t.Fatal(err)
	}
	p, err := d.ListWildcardHostPortfolio(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range p.RankedAll {
		if h.Authority == host {
			found = true
			if h.ConfirmedFindings != 1 {
				t.Fatalf("host %s ConfirmedFindings = %d, want 1 via asset link", host, h.ConfirmedFindings)
			}
		}
	}
	if !found {
		t.Fatalf("host %s missing from portfolio: %+v", host, p.RankedAll)
	}
}

// DB-20: sync trigger preserves non-system provenance; soft-delete clears links.
func TestPass2ProvenanceTriggerPG(t *testing.T) {
	d := openPass2DB(t)
	task, err := d.CreateTask("pass2 provenance", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	var assetID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,task_ids) VALUES('subdomain','prov-pass2.example', ARRAY[$1]::bigint[]) RETURNING id`, task.ID).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	// Mark the link as manual provenance, then rewrite task_ids to empty:
	// the manual row must survive (old trigger wiped it).
	if _, err := d.Exec(`UPDATE task_asset_links SET source='manual' WHERE task_id=$1 AND asset_id=$2`, task.ID, assetID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE assets SET task_ids='{}' WHERE id=$1`, assetID); err != nil {
		t.Fatal(err)
	}
	var source string
	if err := d.QueryRow(`SELECT source FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, task.ID, assetID).Scan(&source); err != nil {
		t.Fatalf("manual link wiped by sync trigger: %v", err)
	}
	if source != "manual" {
		t.Fatalf("link source = %q, want manual", source)
	}
	// Soft-delete the task: links clear.
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_asset_links WHERE task_id=$1`, task.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("links after soft-delete = %d, want 0", n)
	}
}
