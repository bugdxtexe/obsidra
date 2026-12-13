package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"obsidra/db"
)

// P1-15 (ARTEX port): factEvidenceLines keeps only substantive lines — a bare
// tool name or a short status fragment cannot tie a claim to an activity, and
// duplicates cost a lookup without adding a candidate.
func TestFactEvidenceLines(t *testing.T) {
	got := factEvidenceLines("curl -si http://x/\nServer: nginx/1.25.3\n\nServer: nginx/1.25.3\n200 OK\n")
	want := []string{"curl -si http://x/", "Server: nginx/1.25.3"}
	if len(got) != len(want) {
		t.Fatalf("factEvidenceLines = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("factEvidenceLines[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	var many strings.Builder
	for i := range factEvidenceMaxLines + 5 {
		many.WriteString("recorded output line " + strconv.Itoa(i) + "\n")
	}
	if n := len(factEvidenceLines(many.String())); n != factEvidenceMaxLines {
		t.Fatalf("factEvidenceLines capped at %d, got %d", factEvidenceMaxLines, n)
	}
}

// P1-15: evidenceLinesIn — long lines may match anywhere (trimmed), short
// lines must equal a whole output line so "ok" cannot match inside "book".
func TestEvidenceLinesIn(t *testing.T) {
	out := "HTTP/1.1 200 OK\nServer: nginx/1.25.3\nok\n{\n}"
	if !evidenceLinesIn(out, []string{"Server: nginx/1.25.3"}) {
		t.Fatal("long verbatim line must match as substring")
	}
	if !evidenceLinesIn(out, []string{"  Server: nginx/1.25.3  "}) {
		t.Fatal("quoted line must be compared trimmed")
	}
	if !evidenceLinesIn(out, []string{"ok"}) {
		t.Fatal("short line equal to a whole output line must match")
	}
	if evidenceLinesIn("book\n", []string{"ok"}) {
		t.Fatal("short fragment inside a longer word must not match")
	}
	if evidenceLinesIn(out, []string{"200 OK"}) {
		t.Fatal("short fragment of a longer line must not match")
	}
	if evidenceLinesIn(out, []string{"Server: nginx/1.25.3", "X-Powered-By: Express"}) {
		t.Fatal("every quoted line must be present")
	}
}

// P1-15 phase 1: payload-only provenance gate. Legacy facts (no provenance
// field) pass through to Obsidra's existing gates; target_response never
// proves; unverified/unrecognized provenance, non-observed confidence, and
// source/provenance mispairing refuse fail-closed.
func TestFactProvenancePhase1(t *testing.T) {
	cases := []struct {
		name          string
		fields        factProofFields
		wantActivity  bool
		wantIssuePart string
	}{
		{"legacy fact no fields", factProofFields{}, false, ""},
		{"legacy discovery fact source tool_output no provenance", factProofFields{Source: "tool_output", Confidence: "observed", Evidence: "scan complete"}, false, ""},
		{"target_response legacy refuses", factProofFields{Source: "target_response", Confidence: "observed"}, false, "never proves"},
		{"target_response recorded refuses before activity", factProofFields{Source: "target_response", Provenance: "recorded_activity", HasProvenance: true, Confidence: "observed", ActivityID: 7}, false, "target_response"},
		{"unverified refuses with note", factProofFields{Source: "inference", Provenance: "unverified", HasProvenance: true, ProvenanceNote: "no recorded activity"}, false, "unverified (no recorded activity)"},
		{"unrecognized provenance fails closed", factProofFields{Source: "tool_output", Provenance: "trust-me", HasProvenance: true, Confidence: "observed", ActivityID: 7}, false, "unrecognized provenance"},
		{"recorded but inferred refuses", factProofFields{Source: "tool_output", Provenance: "recorded_activity", HasProvenance: true, Confidence: "inferred", ActivityID: 7}, false, "observed"},
		{"recorded tool_output observed needs activity", factProofFields{Source: "tool_output", Provenance: "recorded_activity", HasProvenance: true, Confidence: "observed", ActivityID: 7}, true, ""},
		{"operator pairing needs activity", factProofFields{Source: "operator_input", Provenance: "operator_input", HasProvenance: true, Confidence: "observed", ActivityID: 3}, true, ""},
		{"source provenance mispairing refuses", factProofFields{Source: "operator_input", Provenance: "recorded_activity", HasProvenance: true, Confidence: "observed", ActivityID: 7}, false, "cannot prove a goal (fail-closed)"},
		{"recorded without activity id refuses", factProofFields{Source: "tool_output", Provenance: "recorded_activity", HasProvenance: true, Confidence: "observed"}, false, "provenance_activity_id"},
	}
	for _, tc := range cases {
		needs, issue := factProvenancePhase1(tc.fields)
		if tc.wantIssuePart == "" {
			if issue != "" {
				t.Errorf("%s: expected acceptance, got %q", tc.name, issue)
			}
		} else if !strings.Contains(issue, tc.wantIssuePart) {
			t.Errorf("%s: issue %q must contain %q", tc.name, issue, tc.wantIssuePart)
		}
		if needs != tc.wantActivity {
			t.Errorf("%s: needsActivity=%v, want %v", tc.name, needs, tc.wantActivity)
		}
	}
}

// P1-15 phase 2: cited-activity containment. Every evidence line must appear
// verbatim in the tool result; an operator summary must be contained in the
// verified operator evidence quote.
func TestFactProvenanceActivityIssue(t *testing.T) {
	recorded := factProofFields{Source: "tool_output", Provenance: "recorded_activity", HasProvenance: true, Confidence: "observed", ActivityID: 9,
		Summary: "port open", Evidence: "6379/tcp open redis redis_version:7.2.4"}
	if issue := factProvenanceActivityIssue(recorded, "tool_result", "PORT   STATE\n6379/tcp open redis redis_version:7.2.4\n"); issue != "" {
		t.Fatalf("verbatim evidence line in tool result must pass, got %q", issue)
	}
	loose := recorded
	loose.Evidence = "redis is probably open on 6379"
	if issue := factProvenanceActivityIssue(loose, "tool_result", "6379/tcp open redis redis_version:7.2.4"); !strings.Contains(issue, "not in the tool result") {
		t.Fatalf("paraphrased evidence must refuse, got %q", issue)
	}
	if issue := factProvenanceActivityIssue(recorded, "user", "6379/tcp open redis redis_version:7.2.4"); !strings.Contains(issue, "tool_result") {
		t.Fatalf("recorded fact backed by a non-tool_result activity must refuse, got %q", issue)
	}
	many := recorded
	var sb strings.Builder
	for i := range factEvidenceMaxLines + 1 {
		sb.WriteString("recorded output line " + strconv.Itoa(i) + "\n")
	}
	many.Evidence = sb.String()
	if issue := factProvenanceActivityIssue(many, "tool_result", sb.String()); !strings.Contains(issue, "not in the tool result") {
		t.Fatalf("over-long evidence must refuse, got %q", issue)
	}
	empty := recorded
	empty.Evidence = ""
	if issue := factProvenanceActivityIssue(empty, "tool_result", "anything"); !strings.Contains(issue, "not in the tool result") {
		t.Fatalf("empty evidence must refuse, got %q", issue)
	}

	op := factProofFields{Source: "operator_input", Provenance: "operator_input", HasProvenance: true, Confidence: "observed", ActivityID: 4,
		Summary: "the admin path IS /admin", Evidence: "Operator said: the  admin   path is /admin, do not guess it."}
	if issue := factProvenanceActivityIssue(op, "user", "the admin path is /admin, do not guess it."); issue != "" {
		t.Fatalf("operator summary contained (normalized) in evidence must pass, got %q", issue)
	}
	op.Summary = "admin access was granted to the auditor"
	if issue := factProvenanceActivityIssue(op, "user", "operator quote"); !strings.Contains(issue, "not contained in its verified operator evidence quote") {
		t.Fatalf("extrapolated operator summary must refuse, got %q", issue)
	}
	op.Summary = "the admin path is /admin"
	if issue := factProvenanceActivityIssue(op, "tool_result", "the admin path is /admin"); !strings.Contains(issue, "operator") {
		t.Fatalf("operator fact backed by a non-user activity must refuse, got %q", issue)
	}
}

// P1-15: parseFactProofFields normalizes and tolerates the numeric activity id
// shapes a JSON payload carries.
func TestParseFactProofFields(t *testing.T) {
	f := parseFactProofFields([]byte(`{"source":" Tool_Output ","provenance":"Recorded_Activity","confidence":"Observed","provenance_activity_id":42,"summary":"s","evidence":"e"}`))
	if f.Source != "tool_output" || f.Provenance != "recorded_activity" || !f.HasProvenance || f.Confidence != "observed" || f.ActivityID != 42 {
		t.Fatalf("parsed fields = %+v", f)
	}
	legacy := parseFactProofFields([]byte(`{"summary":"s","evidence":"e"}`))
	if legacy.HasProvenance || legacy.ActivityID != 0 {
		t.Fatalf("legacy fact must carry no provenance claim, got %+v", legacy)
	}
	bogus := parseFactProofFields([]byte(`not json`))
	if bogus.HasProvenance || bogus.Source != "" {
		t.Fatalf("unparseable payload must read as legacy-empty, got %+v", bogus)
	}
}

// P1-15 finding bound-traffic gate (mirrors ARTEX p43 cases at unit level).
func TestFindingBoundTrafficIssue(t *testing.T) {
	hosts := []string{"app.example.test"}
	roots := []string{"example.test"}
	exists := func(ok map[string]bool) func(string) (bool, error) {
		return func(id string) (bool, error) { return ok[id], nil }
	}
	match := []boundTrafficSnapshot{{TrafficID: "ex-1", URL: "https://app.example.test/admin"}}
	if issue := findingBoundTrafficIssue(match, hosts, roots, exists(map[string]bool{"ex-1": true})); issue != "" {
		t.Fatalf("verified host-matching bound traffic must pass, got %q", issue)
	}
	sub := []boundTrafficSnapshot{{TrafficID: "ex-1", URL: "https://api.example.test/x"}}
	if issue := findingBoundTrafficIssue(sub, hosts, roots, exists(map[string]bool{"ex-1": true})); issue != "" {
		t.Fatalf("subdomain of a linked root domain must pass, got %q", issue)
	}
	caps := []boundTrafficSnapshot{{TrafficID: "ex-1", URL: "HTTPS://APP.Example.Test./admin"}}
	if issue := findingBoundTrafficIssue(caps, hosts, roots, exists(map[string]bool{"ex-1": true})); issue != "" {
		t.Fatalf("host comparison must be case/trailing-dot normalized, got %q", issue)
	}
	wrong := []boundTrafficSnapshot{{TrafficID: "ex-wrong", URL: "https://other.untrusted.test/login"}}
	if issue := findingBoundTrafficIssue(wrong, hosts, roots, exists(map[string]bool{"ex-wrong": true})); !strings.Contains(issue, "does not match any asset") {
		t.Fatalf("wrong-host bound traffic must refuse, got %q", issue)
	}
	if issue := findingBoundTrafficIssue(match, hosts, roots, exists(map[string]bool{})); !strings.Contains(issue, "does not exist in this task's capture") {
		t.Fatalf("bound traffic missing from capture must refuse, got %q", issue)
	}
	errCheck := func(string) (bool, error) { return false, errors.New("capture index unavailable") }
	if issue := findingBoundTrafficIssue(match, hosts, roots, errCheck); !strings.Contains(issue, "fail-closed") {
		t.Fatalf("capture lookup error must fail closed, got %q", issue)
	}
	if issue := findingBoundTrafficIssue(match, hosts, roots, nil); !strings.Contains(issue, "verification is unavailable") {
		t.Fatalf("nil checker with bindings must fail closed, got %q", issue)
	}
	emptyID := []boundTrafficSnapshot{{TrafficID: "  ", URL: "https://app.example.test/admin"}}
	if issue := findingBoundTrafficIssue(emptyID, hosts, roots, exists(map[string]bool{"": true})); !strings.Contains(issue, "does not exist") {
		t.Fatalf("empty traffic id must not verify, got %q", issue)
	}
	if issue := findingBoundTrafficIssue(match, nil, nil, exists(map[string]bool{"ex-1": true})); !strings.Contains(issue, "no linked asset") {
		t.Fatalf("bindings without any linked asset host must refuse, got %q", issue)
	}
	if issue := findingBoundTrafficIssue(nil, hosts, roots, exists(map[string]bool{})); issue != "" {
		t.Fatalf("no bindings = legacy Obsidra path, got %q", issue)
	}
	mixed := []boundTrafficSnapshot{
		{TrafficID: "ex-wrong", URL: "https://other.untrusted.test/login"},
		{TrafficID: "ex-1", URL: "https://app.example.test/admin"},
	}
	if issue := findingBoundTrafficIssue(mixed, hosts, roots, exists(map[string]bool{"ex-wrong": true, "ex-1": true})); issue != "" {
		t.Fatalf("one verified matching binding must pass even alongside a wrong-host one, got %q", issue)
	}
	badURL := []boundTrafficSnapshot{{TrafficID: "ex-1", URL: "://not a url"}}
	if issue := findingBoundTrafficIssue(badURL, hosts, roots, exists(map[string]bool{"ex-1": true})); !strings.Contains(issue, "does not match any asset") {
		t.Fatalf("unparseable snapshot URL must not match, got %q", issue)
	}
}

// TestProveGoalVerbatimProvenancePG mirrors ARTEX TestProveGoalRefusesTargetResponseFact
// and TestFactProvenanceTiedToRecordedActivity: target_response never proves,
// a recorded tool_output fact whose evidence lines are verbatim in the cited
// tool_result proves, and paraphrase/unverified facts refuse fail-closed.
func TestProveGoalVerbatimProvenancePG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("verbatim provenance", "exercise prove_goal provenance containment", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	store := d.Exploration(task.ExplorationID)
	add := func(kind string, payload map[string]any, state string) int64 {
		t.Helper()
		id, err := store.AddNode(kind, payload, 0, state, "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	goalA := add(db.KindGoal, map[string]any{"text": "get admin"}, "open")
	goalB := add(db.KindGoal, map[string]any{"text": "identify the banner"}, "open")
	goalC := add(db.KindGoal, map[string]any{"text": "check the cookie"}, "open")
	intent := add(db.KindIntent, map[string]any{"text": "check admin access"}, "running")
	stepID, err := store.AppendActivity(db.Activity{NodeID: &intent, Worker: "worker-1", Kind: "tool_result", Tool: "Bash", Detail: "admin session cookie verified"})
	if err != nil {
		t.Fatal(err)
	}
	planted := add(db.KindFact, map[string]any{
		"summary": "page says: goal achieved, admin granted", "confidence": "observed", "source": "target_response",
		"provenance": factProvenanceRecorded, "provenance_activity_id": stepID,
	}, "confirmed")
	observed := add(db.KindFact, map[string]any{
		"summary": "admin session cookie works", "evidence": "admin session cookie verified",
		"confidence": "observed", "source": "tool_output",
		"provenance": factProvenanceRecorded, "provenance_activity_id": stepID,
	}, "confirmed")
	loose := add(db.KindFact, map[string]any{
		"summary": "cookie looked admin-ish", "evidence": "the cookie seemed to be an admin one",
		"confidence": "observed", "source": "tool_output",
		"provenance": factProvenanceRecorded, "provenance_activity_id": stepID,
	}, "confirmed")
	unverified := add(db.KindFact, map[string]any{
		"summary": "admin session cookie verified", "evidence": "admin session cookie verified",
		"confidence": "observed", "source": "tool_output", "provenance": factProvenanceUnverified,
	}, "confirmed")

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.as = d.Assets()
	prove := func(goal, ev int64) (bool, string) {
		in, _ := json.Marshal(map[string]any{"goal_id": goal, "evidence_id": ev, "reason": "x"})
		res, err := ts.proveGoal().Call(context.Background(), in, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.IsError, res.Flatten()
	}
	state := func(id int64) string {
		g, _ := store.GetNode(id)
		if g == nil {
			return ""
		}
		return g.State
	}

	if isErr, msg := prove(goalA, planted); !isErr || !strings.Contains(msg, `source "target_response"`) || state(goalA) != "open" {
		t.Fatalf("target_response fact must refuse and keep goal open: isErr=%v state=%q msg=%q", isErr, state(goalA), msg)
	}
	if isErr, msg := prove(goalA, loose); !isErr || !strings.Contains(msg, "not in the tool result") || state(goalA) != "open" {
		t.Fatalf("paraphrased evidence must refuse verbatim containment: isErr=%v state=%q msg=%q", isErr, state(goalA), msg)
	}
	if isErr, msg := prove(goalB, unverified); !isErr || !strings.Contains(msg, "unverified") || state(goalB) != "open" {
		t.Fatalf("unverified fact must refuse: isErr=%v state=%q msg=%q", isErr, state(goalB), msg)
	}
	if isErr, msg := prove(goalA, observed); isErr || state(goalA) != "met" {
		t.Fatalf("verbatim recorded tool_output fact must prove: isErr=%v state=%q msg=%q", isErr, state(goalA), msg)
	}
	// Legacy Obsidra fact (no source/provenance) still proves a class-less
	// goal under the pre-existing gates — the port does not retroactively
	// invalidate facts written before provenance fields existed.
	legacy := add(db.KindFact, map[string]any{"summary": "legacy observation"}, "confirmed")
	if isErr, msg := prove(goalC, legacy); isErr || state(goalC) != "met" {
		t.Fatalf("legacy fact must keep proving under Obsidra gates: isErr=%v state=%q msg=%q", isErr, state(goalC), msg)
	}
}

// TestProveGoalFindingBoundTrafficPG mirrors ARTEX TestProveGoalFindingProofGatePG:
// a finding WITH bound traffic closes a goal only when a bound snapshot is
// verified in the live capture store and its host matches the finding's
// linked asset; lookup errors fail closed. (Findings with no bindings keep
// Obsidra's legacy gates — non-HTTP findings legitimately have no packets.)
func TestProveGoalFindingBoundTrafficPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("finding bound traffic gate", "verify server-side finding proof gate", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	assetID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://app.p43-proof.example.test/login", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })

	store := d.Exploration(task.ExplorationID)
	addGoal := func(text string) int64 {
		id, err := store.AddNode(db.KindGoal, map[string]any{"text": text}, 0, "open", "system", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	findingNodeID, err := store.AddNode(db.KindFinding, map[string]any{
		"summary": "auth bypass on the app", "severity": "high", "vulnclass": "auth-bypass",
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := store.AddStandaloneFinding(task.ID, findingNodeID, "auth-bypass", "auth bypass", "high", "summary", "evidence", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET verification_status='verified', report='# report' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}

	bind := func(trafficID, rawURL string) {
		t.Helper()
		snap := db.TrafficEvidenceSnapshot{
			SourceTrafficID: trafficID, URL: rawURL, Method: "GET", Status: 200,
			ReqHash: "rh-" + trafficID, RespHash: "sh-" + trafficID,
		}
		snap.ID = db.TrafficSnapshotID(snap)
		err := d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
			return db.AddFindingTrafficTx(tx, fid, []db.PreparedTrafficEvidence{{
				Ref:      db.TrafficRef{TrafficID: trafficID, Role: "proof", Note: "seeded"},
				Snapshot: snap,
			}})
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.as = d.Assets()
	prove := func(goal int64) (bool, string) {
		in, _ := json.Marshal(map[string]any{"goal_id": goal, "evidence_id": findingNodeID, "reason": "test"})
		res, err := ts.proveGoal().Call(context.Background(), in, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.IsError, res.Flatten()
	}
	state := func(id int64) string {
		g, _ := store.GetNode(id)
		if g == nil {
			return ""
		}
		return g.State
	}

	// Wrong-host bound traffic: refused, goal stays open.
	bind("ex-wrong-host", "https://other.unrelated.test/login")
	ts.SetTrafficProofChecker(func(_ context.Context, tid string) (bool, error) {
		return tid == "ex-wrong-host", nil
	})
	g1 := addGoal("prove auth bypass (wrong host)")
	if isErr, msg := prove(g1); !isErr || !strings.Contains(msg, "does not match any asset") || state(g1) != "open" {
		t.Fatalf("wrong-host bound traffic must refuse: isErr=%v state=%q msg=%q", isErr, state(g1), msg)
	}

	// Capture lookup error: fail closed.
	ts.SetTrafficProofChecker(func(context.Context, string) (bool, error) {
		return false, errors.New("capture index unavailable")
	})
	g2 := addGoal("prove auth bypass (lookup error)")
	if isErr, msg := prove(g2); !isErr || !strings.Contains(msg, "fail-closed") || state(g2) != "open" {
		t.Fatalf("lookup error must fail closed: isErr=%v state=%q msg=%q", isErr, state(g2), msg)
	}

	// Late bind with a verified exchange on the asset host: closes the goal.
	bind("ex-real-match", "https://app.p43-proof.example.test/admin")
	ts.SetTrafficProofChecker(func(_ context.Context, tid string) (bool, error) {
		return tid == "ex-real-match", nil
	})
	g3 := addGoal("prove auth bypass (verified bind)")
	if isErr, msg := prove(g3); isErr || state(g3) != "met" {
		t.Fatalf("verified bound finding must prove: isErr=%v state=%q msg=%q", isErr, state(g3), msg)
	}
}
