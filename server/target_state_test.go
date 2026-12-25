package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"obsidra/db"
)

// A 503 carrying a startup/restart page is the observed signature of a state wipe;
// a plain 503 must not be mistaken for it, and a 410 means the instance is gone.
func TestClassifyTargetProbe(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"healthy", 200, "<title>Example</title>", targetHealthy},
		{"redirect", 302, "", targetHealthy},
		{"restart page", 503, `<title>Your instance is still starting</title>`, targetStarting},
		{"generic initializing", 503, `service initializing`, targetStarting},
		{"plain 503", 503, "upstream unavailable", targetUnknown},
		{"stopped", 410, "", targetStopped},
		{"not found", 404, "", targetUnknown},
	}
	for _, c := range cases {
		got, _ := classifyTargetProbe(c.status, c.body)
		if got != c.want {
			t.Fatalf("%s: classify(%d) = %q, want %q", c.name, c.status, got, c.want)
		}
	}
}

// The identity ledger is fed from successful registration bodies; a password field or a
// body-less hook must never be recorded as an identity.
func TestIdentityCandidatesFromRegistrationBodies(t *testing.T) {
	got := identityCandidates([]byte(`{"email":"alpha@example.com","name":"Alpha Centre","password":"x"}`))
	if len(got) != 2 {
		t.Fatalf("candidates = %+v, want account + centre", got)
	}
	if got[0].Kind != "account" || got[0].Identifier != "alpha@example.com" {
		t.Fatalf("account candidate wrong: %+v", got[0])
	}
	if got[1].Kind != "centre" || got[1].Identifier != "Alpha Centre" {
		t.Fatalf("centre candidate wrong: %+v", got[1])
	}
	if out := identityCandidates([]byte("not json")); out != nil {
		t.Fatalf("non-JSON body produced identities: %+v", out)
	}
	if out := identityCandidates([]byte(`{"password":"only"}`)); len(out) != 0 {
		t.Fatalf("password-only body minted identities: %+v", out)
	}
}

func TestIdentityCreationPathAllowedRejectsSearches(t *testing.T) {
	for _, u := range []string{
		"https://api.example.test/accounts/search",
		"https://api.example.test/api/v1/tenants/find",
		"https://api.example.test/stores/check",
		"https://api.example.test/accounts/123",
	} {
		if identityCreationPathAllowed(u) {
			t.Errorf("non-creation path accepted: %s", u)
		}
	}
	for _, u := range []string{
		"https://api.example.test/accounts",
		"https://api.example.test/api/v1/signup",
		"https://api.example.test/register",
		"https://api.example.test/centres",
		"https://api.example.test/api/v1/tenants",
	} {
		if !identityCreationPathAllowed(u) {
			t.Errorf("creation path rejected: %s", u)
		}
	}
}

func TestPrimaryTargetHostResolvesRootSubdomainIPCIDRAndCompany(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatalf("finding task: %+v err=%v", finding, err)
	}
	taskID := *finding.TaskID
	task, ok := s.m.Task(fmt.Sprint(taskID))
	if !ok || task == nil {
		t.Fatal("live task handle missing")
	}
	e := NewEngine(s.m)
	clearScopes := func() {
		if _, err := s.m.pg.Exec(`DELETE FROM task_scope WHERE task_id=$1`, taskID); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(clearScopes)

	if _, err := s.m.Assets().AddAgentScope(taskID, "root_domain", "example.test", "root fixture", "manual"); err != nil {
		t.Fatal(err)
	}
	if got := e.primaryTargetHost(task); got != "example.test" {
		t.Fatalf("root_domain host = %q, want example.test", got)
	}
	if _, err := s.m.Assets().AddAgentScope(taskID, "subdomain", "api.example.test", "subdomain fixture", "manual"); err != nil {
		t.Fatal(err)
	}
	if got := e.primaryTargetHost(task); got != "api.example.test" {
		t.Fatalf("subdomain host = %q, want api.example.test (subdomain/dependency preferred)", got)
	}

	clearScopes()
	if _, err := s.m.Assets().AddAgentScope(taskID, "ip", "10.9.8.7", "ip fixture", "manual"); err != nil {
		t.Fatal(err)
	}
	if got := e.primaryTargetHost(task); got != "10.9.8.7" {
		t.Fatalf("ip host = %q, want 10.9.8.7", got)
	}

	clearScopes()
	if _, err := s.m.Assets().AddAgentScope(taskID, "cidr", "10.20.0.0/24", "cidr fixture", "manual"); err != nil {
		t.Fatal(err)
	}
	if got := e.primaryTargetHost(task); got != "10.20.0.0" {
		t.Fatalf("cidr host = %q, want 10.20.0.0", got)
	}

	clearScopes()
	companyName := fmt.Sprintf("Target State Company %d", time.Now().UnixNano())
	companyID, _, err := s.m.pg.Companies().UpsertCompany(companyName, "")
	if err != nil {
		t.Fatal(err)
	}
	var assetID int64
	if err := s.m.pg.QueryRow(`INSERT INTO assets(type,domain,root_domain,company_id,company_source)
		VALUES('root_domain','company.example.test','company.example.test',$1,'explicit') RETURNING id`, companyID).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		clearScopes()
		_, _ = s.m.pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
		_, _ = s.m.pg.Exec(`DELETE FROM companies WHERE id=$1`, companyID)
	})
	if _, err := s.m.Assets().AddAgentScope(taskID, "company", fmt.Sprint(companyID), "company fixture", "manual"); err != nil {
		t.Fatal(err)
	}
	if got := e.primaryTargetHost(task); got != "company.example.test" {
		t.Fatalf("company host = %q, want company.example.test", got)
	}
}

func TestTargetStateTickReresolvesHostAfterScopeChange(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatalf("finding task: %+v err=%v", finding, err)
	}
	taskID := *finding.TaskID
	task, ok := s.m.Task(fmt.Sprint(taskID))
	if !ok || task == nil {
		t.Fatal("live task handle missing")
	}
	e := NewEngine(s.m)
	if _, err := s.m.Assets().AddAgentScope(taskID, "subdomain", "old.example.test", "scope change fixture", "manual"); err != nil {
		t.Fatal(err)
	}
	var probed []string
	probe := func(_ context.Context, _ *Task, host string) { probed = append(probed, host) }
	if got := e.targetStateTick(context.Background(), task, "", probe); got != "old.example.test" {
		t.Fatalf("initial resolved host = %q, want old.example.test", got)
	}
	if _, err := s.m.pg.Exec(`UPDATE task_scope SET domain='new.example.test' WHERE task_id=$1 AND domain='old.example.test'`, taskID); err != nil {
		t.Fatal(err)
	}
	if got := e.targetStateTick(context.Background(), task, "old.example.test", probe); got != "new.example.test" {
		t.Fatalf("cached old host was not re-resolved after scope edit: got %q", got)
	}
	if _, err := s.m.pg.Exec(`DELETE FROM task_scope WHERE task_id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	if got := e.targetStateTick(context.Background(), task, "new.example.test", probe); got != "" {
		t.Fatalf("scope removal kept stale host %q", got)
	}
	if len(probed) != 2 || probed[0] != "old.example.test" || probed[1] != "new.example.test" {
		t.Fatalf("probes = %v, want [old.example.test new.example.test]", probed)
	}
}

func TestRecordTargetEpochMonotonicAcrossRestartAndDeepFacts(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatalf("finding task: %+v err=%v", finding, err)
	}
	taskID := *finding.TaskID
	task, ok := s.m.Task(fmt.Sprint(taskID))
	if !ok || task == nil {
		t.Fatal("live task handle missing")
	}
	// Existing epoch 5, followed by more than 200 newer non-epoch facts: a
	// newest-200 scan would miss it, but the payload-key query must find it.
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary": "prior target epoch", "target_epoch": 5,
	}, 0, "confirmed", "system", nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 230; i++ {
		if _, err := task.Store.AddNode(db.KindFact, map[string]any{
			"summary": fmt.Sprintf("ordinary fact %d", i),
		}, 0, "confirmed", "test", nil); err != nil {
			t.Fatal(err)
		}
	}
	// New engine simulates a process restart: the in-memory epoch map is empty.
	e := NewEngine(s.m)
	e.recordTargetEpoch(task, "api.example.test", targetStarting, "restart fixture")
	if v, ok := e.targetEpoch.Load(task.ID); !ok || v.(int64) != 6 {
		t.Fatalf("epoch after restart = %v, want 6 (monotonic from persisted 5)", v)
	}
	var persisted int64
	if err := s.m.pg.QueryRow(`SELECT COALESCE(MAX(CASE WHEN payload->>'target_epoch' ~ '^[0-9]+$' THEN (payload->>'target_epoch')::bigint ELSE 0 END),0)
		FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND jsonb_exists(payload,'target_epoch')`, task.ExpID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != 6 {
		t.Fatalf("persisted max epoch = %d, want 6", persisted)
	}
	e2 := NewEngine(s.m)
	e2.recordTargetEpoch(task, "api.example.test", targetStopped, "second restart fixture")
	if err := s.m.pg.QueryRow(`SELECT (payload->>'target_epoch')::bigint FROM exploration_nodes
		WHERE exploration_id=$1 AND kind='fact' AND jsonb_exists(payload,'target_epoch')
		ORDER BY id DESC LIMIT 1`, task.ExpID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != 7 {
		t.Fatalf("second restart epoch = %d, want 7", persisted)
	}
}
