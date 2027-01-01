package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"obsidra/db"
)

func TestBuildCoverageWorklistIncludesObjectIDInputsAndRanksByEV(t *testing.T) {
	routes := []db.CanonicalRoute{
		{ID: 1, Authority: "app.example.com", Method: "GET", PathTemplate: "/api/orders/{id}"},
		{ID: 2, Authority: "app.example.com", Method: "GET", PathTemplate: "/api/search"},
		{ID: 3, Authority: "app.example.com", Method: "POST", PathTemplate: "/api/upload"},
	}
	inputs := []db.CanonicalInput{
		{ID: 10, RouteID: 1, Location: "path", ParamName: "id", IsObjectID: true},
	}
	items := BuildCoverageWorklist(routes, inputs, map[string]int{}, nil, 12)
	if len(items) < 2 {
		t.Fatalf("want class-gap and untested-object-id items, got %+v", items)
	}
	for i := 1; i < len(items); i++ {
		if items[i-1].EVScore < items[i].EVScore {
			t.Fatalf("worklist not sorted by EV: %v before %v", items[i-1], items[i])
		}
	}
	var idorInput *CoverageWorkItem
	classes := map[string]bool{}
	for i := range items {
		classes[items[i].VulnClass] = true
		if items[i].Kind == "untested_object_id" {
			idorInput = &items[i]
		}
		if items[i].SuggestedIntent == "" || utf8.RuneCountInString(items[i].SuggestedIntent) > 280 {
			t.Errorf("suggested_intent must be a non-empty <=280-rune gist: %q", items[i].SuggestedIntent)
		}
	}
	if idorInput == nil {
		t.Fatalf("untested object-ID input produced no untested_object_id item: %+v", items)
	}
	if idorInput.RouteID != 1 || idorInput.InputID != 10 || idorInput.ParamName != "id" || idorInput.VulnClass != "idor" {
		t.Fatalf("untested object-id item fields wrong: %+v", idorInput)
	}
	if !classes["idor"] || !classes["sqli"] || !classes["file-upload"] {
		t.Fatalf("expected signal-driven class gaps idor/sqli/file-upload, got %+v", classes)
	}

	// A tested class must stop producing the class gap AND the input gap.
	testedInputs := []db.CanonicalInput{
		{ID: 10, RouteID: 1, Location: "path", ParamName: "id", IsObjectID: true, TestedClasses: []string{"idor"}},
	}
	tested := BuildCoverageWorklist(routes, testedInputs, map[string]int{}, nil, 12)
	for _, it := range tested {
		if it.VulnClass == "idor" || it.Kind == "untested_object_id" {
			t.Fatalf("idor must be suppressed once tested_classes covers it: %+v", it)
		}
	}

	if limited := BuildCoverageWorklist(routes, inputs, map[string]int{}, nil, 1); len(limited) != 1 {
		t.Fatalf("limit not applied: %d items", len(limited))
	}
}

func TestBuildAuthzSweepPlanCarriesCellsAndProcedure(t *testing.T) {
	oid := int64(77)
	pid := int64(5)
	cells := []db.AuthMatrixUntestedCell{{
		CellID: 9, RouteID: 3, Method: "GET", Authority: "app.example.com",
		PathTemplate: "/api/orders/{id}", OwnerExchangeID: "1798000000000000000-1",
		ObjectID: &oid, ObjectType: "order",
		ObjectIdentifier: "order-77", ActorPrincipalID: &pid, ActorRole: "user",
		ActorTenant: "tenant-b", Relation: "cross_tenant", Verdict: "untested",
	}}
	plan := buildAuthzSweepPlan(db.AuthMatrixSummary{TotalCells: 4, UntestedCells: 1, AnomalyCells: 0}, cells)
	if plan["untested_cells"] != 1 || plan["total_cells"] != 4 {
		t.Fatalf("summary counts lost: %+v", plan)
	}
	if plan["procedure"] != authzSweepProcedure {
		t.Fatalf("plan must carry the exact sweep procedure")
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatalf("plan must marshal: %v", err)
	}
	for _, want := range []string{"cross_tenant", "order-77", "tenant-b", "1798000000000000000-1", "owner_exchange_id"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("plan missing cell context %q: %s", want, raw)
		}
	}
	if !strings.Contains(authzSweepProcedure, "AuthMatrix") || !strings.Contains(authzSweepProcedure, "owner_exchange_id") {
		t.Fatalf("authzSweepProcedure must direct workers to AuthMatrix via owner_exchange_id: %q", authzSweepProcedure)
	}
	if !strings.Contains(authzSweepProcedure, "two ordinary accounts in different tenants") ||
		!strings.Contains(authzSweepProcedure, "every HTTP method") {
		t.Fatalf("authzSweepProcedure lost its procedural contract: %q", authzSweepProcedure)
	}
}

func TestCoverageWorklistCapsLowYieldClassGaps(t *testing.T) {
	routes := []db.CanonicalRoute{
		{ID: 1, Authority: "app.example.com", Method: "GET", PathTemplate: "/api/redirect"},
		{ID: 2, Authority: "app.example.com", Method: "GET", PathTemplate: "/api/search"},
		{ID: 3, Authority: "app.example.com", Method: "GET", PathTemplate: "/api/orders/{id}"},
	}
	for i := 0; i < 9; i++ {
		routes = append(routes, db.CanonicalRoute{ID: int64(100 + i), Authority: "app.example.com", Method: "GET", PathTemplate: "/api/items/" + strings.Repeat("x", i+1)})
	}
	items := BuildCoverageWorklist(routes, nil, map[string]int{}, nil, 20)
	lowYield := 0
	for _, it := range items {
		if it.YieldTier == "low_yield" {
			lowYield++
		}
		if it.VulnClass == "open-redirect" && it.YieldTier != "low_yield" {
			t.Fatalf("open-redirect must be tagged low_yield: %+v", it)
		}
		if it.VulnClass == "idor" && it.YieldTier != "impact_bearing" {
			t.Fatalf("idor must be tagged impact_bearing: %+v", it)
		}
	}
	if lowYield > maxLowYieldWorklistItems {
		t.Fatalf("worklist returned %d low-yield class gaps, cap %d: %+v", lowYield, maxLowYieldWorklistItems, items)
	}
}

func TestBugBountyHarnessToolsRegisteredAndPromptGuidance(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	workerTools := ts.WorkerTools()
	plannerTools := ts.PlannerTools()
	for _, name := range []string{"coverage_worklist", "authz_sweep_plan"} {
		if findTool(workerTools, name) == nil {
			t.Fatalf("WorkerTools() missing %q", name)
		}
		if findTool(plannerTools, name) == nil {
			t.Fatalf("PlannerTools() missing %q", name)
		}
		if !ts.RequiresExploration(name) {
			t.Fatalf("RequiresExploration(%q) = false, want true", name)
		}
		res, err := findTool(workerTools, name).Call(context.Background(), json.RawMessage(`{}`), nil)
		if err != nil {
			t.Fatalf("%s transport error: %v", name, err)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "needs task context") {
			t.Fatalf("%s should refuse without task context, got IsError=%v %q", name, res.IsError, res.Flatten())
		}
	}

	worker := workerSystem("127.0.0.1:8788", "", "/data", "/data/tasks/1/i2")
	for _, want := range []string{
		"Proof-first standard (bug bounty): a symptom is a lead, not a finding",
		"Authorization sweep (when the intent is about objects, roles or tenants)",
		"Hold at least two ordinary accounts in different tenants",
		"authz_sweep_plan",
	} {
		if !strings.Contains(worker, want) {
			t.Errorf("worker prompt missing %q", want)
		}
	}
	planner := plannerSystem("goal", "/data", "/data")
	for _, want := range []string{
		"Bug-bounty coverage discipline (code-owned)",
		"coverage_worklist",
		"authz_sweep_plan",
		"API-first opening",
		"auth_matrix_summary.untested_cells > 0",
	} {
		if !strings.Contains(planner, want) {
			t.Errorf("planner prompt missing %q", want)
		}
	}
}

func TestDispatchedClassesForWorklist(t *testing.T) {
	nodes := []*db.Node{
		{ID: 1, Kind: db.KindIntent, Payload: json.RawMessage(`{"vuln_class":"idor","summary":"IDOR on app.example.com /api/orders"}`)},
		{ID: 2, Kind: db.KindIntent, Payload: json.RawMessage(`{"summary":"SQL injection on app.example.com search"}`)},
	}
	byClass, byHost := dispatchedClassesForWorklist(nodes)
	if byClass["idor"] != 1 || byClass["sqli"] != 1 {
		t.Fatalf("class histogram wrong: %+v", byClass)
	}
	if byHost["idor"]["app.example.com"] != 1 {
		t.Fatalf("per-host dispatch map wrong: %+v", byHost)
	}
}

// A historical run: a class sweep whose summary names paths but not the
// authority host (the host is in detail / asset ids) was never credited to the
// host, so coverage_worklist kept recommending the same already-finished
// classes for 67 minutes. Host attribution must read the whole payload.
func TestWorklistCreditsClassDispatchHostFromDetail(t *testing.T) {
	const host = "app.example.test"
	routes := []db.CanonicalRoute{
		{ID: 1, Authority: host, Method: "POST", PathTemplate: "/api/v1/certificates/upload"},
	}
	// Shape of intent 27725: vuln_class set, host only in detail.
	withDetail := &db.Node{ID: 27725, Kind: db.KindIntent, Payload: json.RawMessage(`{"vuln_class":"file-upload","summary":"Sweep non-JSON binding on POST /api/v1/certificates/upload, /certificates/request and /api/v1/contacts","detail":"Target: https://` + host + `/ and https://api-` + host + ` — multipart/form-data, form-urlencoded, filename path traversal, polyglot label/fingerprint payloads."}`)}
	byClass, byHost := dispatchedClassesForWorklist([]*db.Node{withDetail})
	if byClass["file-upload"] != 1 {
		t.Fatalf("class histogram wrong: %+v", byClass)
	}
	if byHost["file-upload"][host] == 0 {
		t.Fatalf("host in detail must be credited for the class, got byHost=%+v", byHost)
	}
	for _, it := range BuildCoverageWorklist(routes, nil, byClass, byHost, 12) {
		if it.VulnClass == "file-upload" {
			t.Fatalf("file-upload must be suppressed once its intent names the host in detail: %+v", it)
		}
	}

	// Control: with no host anywhere in the payload the gap is still recommended.
	noHost := &db.Node{ID: 27726, Kind: db.KindIntent, Payload: json.RawMessage(`{"vuln_class":"file-upload","summary":"Sweep non-JSON binding on POST /api/v1/certificates/upload"}`)}
	byClass2, byHost2 := dispatchedClassesForWorklist([]*db.Node{noHost})
	if len(byHost2["file-upload"]) != 0 {
		t.Fatalf("control: no host in payload should credit no host, got %+v", byHost2)
	}
	still := false
	for _, it := range BuildCoverageWorklist(routes, nil, byClass2, byHost2, 12) {
		if it.VulnClass == "file-upload" {
			still = true
		}
	}
	if !still {
		t.Fatalf("control: a dispatch with no host attribution must not suppress the class gap")
	}
}

func TestWorklistCreditsClassDispatchHostFromAssetIDs(t *testing.T) {
	const host = "app.example.com"
	routes := []db.CanonicalRoute{
		{ID: 1, Authority: host, Method: "POST", PathTemplate: "/api/upload"},
	}
	// asset_ids decode to []any{float64(42)} through map[string]any.
	node := &db.Node{ID: 7, Kind: db.KindIntent, Payload: json.RawMessage(`{"vuln_class":"file-upload","summary":"Sweep non-JSON binding on upload","asset_ids":[42]}`)}
	resolver := func(ids []int64) []string {
		for _, id := range ids {
			if id == 42 {
				return []string{host}
			}
		}
		return nil
	}
	byClass, byHost := dispatchedClassesForWorklistWithAssets([]*db.Node{node}, resolver)
	if byHost["file-upload"][host] == 0 {
		t.Fatalf("asset id 42 must resolve to %s and credit the class, got byHost=%+v", host, byHost)
	}
	for _, it := range BuildCoverageWorklist(routes, nil, byClass, byHost, 12) {
		if it.VulnClass == "file-upload" {
			t.Fatalf("file-upload must be suppressed after asset-id host attribution: %+v", it)
		}
	}
	// Nil resolver keeps the old behaviour (no asset attribution).
	_, byHostNil := dispatchedClassesForWorklistWithAssets([]*db.Node{node}, nil)
	if len(byHostNil["file-upload"]) != 0 {
		t.Fatalf("nil resolver must not credit any host, got %+v", byHostNil)
	}
}

// The Drost Red methodology is additive code-owned guidance: the planner gets a
// compact decision contract (within the 4500-char budget) and the worker gets the
// full procedures. None of the rules may silently disappear.
func TestRedMethodologyGuidancePresent(t *testing.T) {
	plannerRules := []string{
		"two independent methods",
		"complete-and-crude",
		"bundle=ground truth",
		"undocumented=high priority",
		"Interpreter-shaped params",
		"expression/filter/formula/query/predicate/eval/template",
		"discovered/tested/disproved/unresolved",
		"state what a negative can't see",
		"audit own pipeline first",
		"hypothesis to falsify",
	}
	for _, want := range plannerRules {
		if !strings.Contains(bugBountyPlannerGuidance, want) {
			t.Errorf("planner Red guidance missing %q", want)
		}
	}
	if n := len(bugBountyPlannerGuidance); n > 4500 {
		t.Errorf("planner guidance grew to %d chars (budget 4500)", n)
	}
	workerRules := []string{
		"Two-method rule for negatives",
		"Complete-and-crude JS/endpoint extraction",
		"Client bundle is ground truth",
		"Interpreter-shaped parameters are first-class candidates",
		"Coverage and blind-spot accounting",
		"Pushback/contradiction protocol",
		"what the negative method cannot see",
		"audit your own pipeline first",
	}
	for _, want := range workerRules {
		if !strings.Contains(bugBountyWorkerProofGuidance, want) {
			t.Errorf("worker Red guidance missing %q", want)
		}
	}
	// The worker prompt assembly must actually carry the detailed block.
	sys := workerSystem("127.0.0.1:8788", "/ca.pem", "/data", "/data/tasks/1/i2")
	for _, want := range []string{"Drost Red methodology (code-owned)", "Two-method rule for negatives", "Client bundle is ground truth"} {
		if !strings.Contains(sys, want) {
			t.Errorf("workerSystem missing Red methodology block %q", want)
		}
	}
}

// Compression of the planner guidance must not silently drop original rules.
func TestPlannerGuidancePreservesOriginalCoverageRules(t *testing.T) {
	for _, want := range []string{
		"coverage_audit",
		"missing evidence/reason = claimed",
		"<=50 blind guesses/family",
		"exhausted wait = record fact/checkpoint",
		"honeypot_check",
		"prompt-injection-w/o-sink",
		"cloud-bucket-list",
		"record unreached work as needs_follow_up fact",
	} {
		if !strings.Contains(bugBountyPlannerGuidance, want) {
			t.Errorf("planner guidance dropped original rule %q", want)
		}
	}
}

// TestDrostRedRulesInPlannerAndWorkerPrompts pins each of the six Drost Red
// rules to both code-owned prompt blocks: the planner's compact decision
// contract and the worker's detailed procedure. Every rule must survive in the
// constants and in the assembled plannerSystem/workerSystem prompts, and the
// planner block must stay within its 4500-char context budget.
func TestDrostRedRulesInPlannerAndWorkerPrompts(t *testing.T) {
	planner := plannerSystem("goal", "/data", "/data")
	worker := workerSystem("127.0.0.1:8788", "", "/data", "/data/tasks/1/i2")
	rules := []struct {
		name        string
		plannerWant []string
		workerWant  []string
	}{
		{
			name:        "two-method negatives",
			plannerWant: []string{"two independent methods", "never same tool/method", "record both"},
			workerWant:  []string{"Two-method rule for negatives", "never confirm a negative with the same tool or method", "independent, simpler method", "record both methods and both results"},
		},
		{
			name:        "complete-and-crude JS extraction",
			plannerWant: []string{"complete-and-crude raw extraction", "manual review over lossy parsing"},
			workerWant:  []string{"Complete-and-crude JS/endpoint extraction", "minified bundles", "manual review over fragile lossy parsing", "delete endpoints from the inventory"},
		},
		{
			name:        "client bundle is ground truth",
			plannerWant: []string{"bundle=ground truth", "diff vs OpenAPI/docs", "undocumented=high priority"},
			workerWant:  []string{"Client bundle is ground truth", "Diff JS-discovered routes", "OpenAPI/Swagger/docs", "undocumented routes and high priority"},
		},
		{
			name:        "interpreter-shaped parameters",
			plannerWant: []string{"Interpreter-shaped params", "expression/filter/formula/query/predicate/eval/template/template-like", "first-class RCE/injection"},
			workerWant:  []string{"Interpreter-shaped parameters are first-class candidates", "expression, filter, formula, query, predicate, eval, template, template-like", "RCE/injection candidates"},
		},
		{
			name:        "coverage and blind spots",
			plannerWant: []string{"discovered/tested/disproved/unresolved", "state what a negative can't see"},
			workerWant:  []string{"Coverage and blind-spot accounting", "discovered", "tested", "disproved", "unresolved", "what the negative method cannot see"},
		},
		{
			name:        "pushback pipeline audit",
			plannerWant: []string{"audit own pipeline first", "hypothesis to falsify"},
			workerWant:  []string{"Pushback/contradiction protocol", "audit your own pipeline first", "what was actually requested and what actually came back", "the target is hardened", "hypothesis to falsify"},
		},
	}
	for _, rule := range rules {
		t.Run(rule.name, func(t *testing.T) {
			for _, want := range rule.plannerWant {
				if !strings.Contains(bugBountyPlannerGuidance, want) {
					t.Errorf("bugBountyPlannerGuidance missing %q", want)
				}
				if !strings.Contains(planner, want) {
					t.Errorf("plannerSystem prompt missing %q", want)
				}
			}
			for _, want := range rule.workerWant {
				if !strings.Contains(bugBountyWorkerProofGuidance, want) {
					t.Errorf("bugBountyWorkerProofGuidance missing %q", want)
				}
				if !strings.Contains(worker, want) {
					t.Errorf("workerSystem prompt missing %q", want)
				}
			}
		})
	}
	if n := len(bugBountyPlannerGuidance); n > 4500 {
		t.Fatalf("bugBountyPlannerGuidance = %d chars, budget is 4500", n)
	}
}
