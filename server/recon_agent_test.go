package server

import (
	"testing"

	"obsidra/db"
)

func TestShouldAutoDispatchReconWideScopeVsSingleHost(t *testing.T) {
	// Single-host lab (even with seed()-created root_domain row in task_scope!) -> MUST NOT auto-dispatch
	if roots, ok := shouldAutoDispatchRecon("Test https://app.example.test for IDOR", "",
		[]db.TaskScope{{Kind: "root_domain", Domain: "example.test", Source: "manual"}, {Kind: "subdomain", Domain: "app.example.test", Source: "manual"}}, nil); ok || len(roots) != 0 {
		t.Fatalf("single non-wildcard domain must NOT trigger recon_hunter: ok=%v roots=%v", ok, roots)
	}
	// Company-linked task with only 1 non-wildcard domain -> MUST NOT auto-dispatch
	cid := int64(2)
	if roots, ok := shouldAutoDispatchRecon("Single-App Program", "Test login",
		[]db.TaskScope{{Kind: "company", CompanyID: &cid}},
		[]string{"app.singlecorp.test"}); ok || len(roots) != 0 {
		t.Fatalf("single-domain company without wildcard must NOT trigger recon_hunter: ok=%v roots=%v", ok, roots)
	}
	// Wildcard HackerOne scope -> MUST auto-dispatch
	roots, ok := shouldAutoDispatchRecon("Scope: *.plasma.org and *.plasma.to", "Find critical bugs", nil, nil)
	if !ok || len(roots) != 2 {
		t.Fatalf("wildcard scope should trigger recon_hunter: ok=%v roots=%v", ok, roots)
	}
	// Company-linked wildcard program scope -> MUST auto-dispatch
	roots, ok = shouldAutoDispatchRecon("LG UPlus Bug Bounty", "Hunt web services",
		[]db.TaskScope{{Kind: "company", CompanyID: &cid}},
		[]string{"*.lguplus.com", "*.uplus.co.kr"})
	if !ok || len(roots) != 2 {
		t.Fatalf("company wildcard scope should trigger recon_hunter: ok=%v roots=%v", ok, roots)
	}
	// Program-wide non-wildcard company with >=3 distinct hosts -> MUST auto-dispatch
	roots, ok = shouldAutoDispatchRecon("Enterprise Wide Scope", "Hunt web services",
		[]db.TaskScope{{Kind: "company", CompanyID: &cid}},
		[]string{"app.corp.test", "api.corp.test", "portal.corp.test"})
	if !ok || len(roots) != 3 {
		t.Fatalf("program-wide (>=3 hosts) scope should trigger recon_hunter: ok=%v roots=%v", ok, roots)
	}
	// Single-host HackerOne description that also cites hackerone.com & apps.apple.com -> MUST NOT count platform links as 3 targets!
	if roots, ok := shouldAutoDispatchRecon(
		"Program URL: https://hackerone.com/acme_app App Store: https://apps.apple.com/app/id123 Target: https://app.acme.test",
		"Find IDOR on app.acme.test", nil, nil); ok || len(roots) != 0 {
		t.Fatalf("single-domain H1 description with platform/store links must NOT trigger recon_hunter: ok=%v roots=%v", ok, roots)
	}
	// Explicit request_deep_recon instruction -> defer to caller, no duplicate auto-dispatch
	if _, ok := shouldAutoDispatchRecon("*.example.com - call request_deep_recon yourself", "", nil, nil); ok {
		t.Fatalf("explicit request_deep_recon description should not auto-dispatch")
	}
}

func TestSeedReconHunterAgentIdempotent(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedReconHunterAgent()
	s.seedReconHunterAgent()

	a, err := f.pg.GetAgentByKey(reconHunterAgentKey)
	if err != nil || a == nil || !a.Enabled {
		t.Fatalf("recon_hunter agent not seeded/enabled: a=%+v err=%v", a, err)
	}
	prompt, err := f.pg.CurrentPrompt(a.ID)
	if err != nil || prompt == "" {
		t.Fatalf("recon_hunter prompt missing: err=%v", err)
	}
	for _, forbid := range []string{"report_finding", httpSessionToolName, diffResponsesToolName} {
		for _, bound := range reconHunterTools {
			if bound == forbid {
				t.Fatalf("recon_hunter must be pure recon & ranking only; forbidden tool %q was bound", forbid)
			}
		}
	}
}

func TestReconConversationCompletionContract(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedReconHunterAgent()
	conv, err := f.pg.CreateConversation(reconHunterAgentKey, "contract test", nil)
	if err != nil {
		t.Fatal(err)
	}
	appendAct := func(a db.Activity) {
		t.Helper()
		if _, err := f.pg.AppendConvActivity(conv.ID, a); err != nil {
			t.Fatal(err)
		}
	}
	// A normal end with no recon work and no handoff needs a continuation.
	appendAct(db.Activity{Worker: reconHunterAgentKey, Kind: "result", Summary: "stopped after planning"})
	if !s.reconConversationNeedsContinuation(conv.ID) {
		t.Fatal("a normal run with no hidden_gem_recon/add_task_hint must need continuation")
	}
	// Recon work alone still owes the handoff.
	appendAct(db.Activity{Worker: reconHunterAgentKey, Kind: "tool_use", Tool: "hidden_gem_recon"})
	if s.reconConversationCompleted(conv.ID) {
		t.Fatal("recon call without add_task_hint is not complete")
	}
	if !s.reconConversationNeedsContinuation(conv.ID) {
		t.Fatal("missing handoff must still need continuation")
	}
	appendAct(db.Activity{Worker: reconHunterAgentKey, Kind: "tool_use", Tool: "ExecuteExtraTool", Summary: `ExecuteExtraTool {"tool_name":"add_task_hint","params":{}}`})
	if !s.reconConversationCompleted(conv.ID) {
		t.Fatal("hidden_gem_recon + add_task_hint must count as complete")
	}
	if s.reconConversationNeedsContinuation(conv.ID) {
		t.Fatal("completed run must not need continuation")
	}
}

func TestReconConversationInterruptedDoesNotContinue(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedReconHunterAgent()
	conv, err := f.pg.CreateConversation(reconHunterAgentKey, "interrupted", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.pg.AppendConvActivity(conv.ID, db.Activity{Worker: reconHunterAgentKey, Kind: "tool_use", Tool: "hidden_gem_recon"})
	_, _ = f.pg.AppendConvActivity(conv.ID, db.Activity{Worker: reconHunterAgentKey, Kind: "result", IsError: true, Summary: "(run interrupted: Task pause aborted the conversation)"})
	if s.reconConversationNeedsContinuation(conv.ID) {
		t.Fatal("an interrupted run is re-armed by the resume/startup path, not nudged in the cancelled context")
	}
}

func TestReconAutoDispatchIncomplete(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedReconHunterAgent()
	const taskID = "987654"
	// A prior run on the shared test database can leave an "auto recon dispatch ·
	// task#987654" conversation behind; its presence would flip the first
	// assertion (the fixed taskID collides across runs). Clear it first.
	if _, err := f.pg.Exec(`DELETE FROM conversations WHERE title LIKE 'auto recon dispatch · task#987654%'`); err != nil {
		t.Fatal(err)
	}
	// No auto conversation at all: the marker was written but the trigger never
	// produced a conversation. The lane must be considered incomplete.
	if !s.reconAutoDispatchIncomplete(taskID) {
		t.Fatal("a missing auto-dispatch conversation must be incomplete")
	}
	conv, err := f.pg.CreateConversation(reconHunterAgentKey, "auto recon dispatch · task#"+taskID, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.pg.AppendConvActivity(conv.ID, db.Activity{Worker: reconHunterAgentKey, Kind: "tool_use", Tool: "hidden_gem_recon"})
	if !s.reconAutoDispatchIncomplete(taskID) {
		t.Fatal("auto conversation without a handoff must be incomplete")
	}
	_, _ = f.pg.AppendConvActivity(conv.ID, db.Activity{Worker: reconHunterAgentKey, Kind: "tool_use", Tool: "add_task_hint"})
	if s.reconAutoDispatchIncomplete(taskID) {
		t.Fatal("auto conversation with recon + handoff must be complete")
	}
}
