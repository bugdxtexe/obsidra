package server

import (
	"context"
	"database/sql"
	"fmt"
	"iter"
	"strings"
	"testing"
	"time"

	"obsidra-sdk/llm"

	"obsidra/db"
	"obsidra/llmrec"
)

type coldReaderCaptureProvider struct {
	reqs    []llm.CompletionRequest
	reply   string
	workers []string
	tasks   []string
}

func (p *coldReaderCaptureProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.reqs = append(p.reqs, req)
	p.workers = append(p.workers, llmrec.WorkerFrom(ctx))
	p.tasks = append(p.tasks, llmrec.TaskIDFrom(ctx))
	reply := p.reply
	if reply == "" {
		if strings.Contains(strings.Join(req.System, "\n"), "independent validator") {
			reply = `{"verdict":"accept","confidence":"high","severity_ok":true,"summary":"VALIDATOR_ONLY_SUMMARY_9f3","issues":[]}`
		} else {
			reply = `{"verdict":"accept","confidence":"high","summary":"OWNER_ONLY_SUMMARY_7c1","objections":[]}`
		}
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(reply)}}, "end_turn", llm.Usage{}, nil
}

func (p *coldReaderCaptureProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestColdReaderZeroToolsAndJSONParsing(t *testing.T) {
	prov := &coldReaderCaptureProvider{
		reply: `{"verdict":"intended_behavior","confidence":"high","summary":"Response returns a public decoy marker with no negative-control diff.","objections":["No unauthorized cross-account read proven"]}`,
	}
	v, err := callColdReader(context.Background(), prov, coldComponentOwnerSystemPrompt, "Finding #1: Decoy flag in public page")
	if err != nil {
		t.Fatalf("callColdReader failed: %v", err)
	}
	if len(prov.reqs) != 1 || len(prov.reqs[0].Tools) != 0 {
		t.Fatalf("cold reader reqs=%d tools=%d; want 1 call with zero tools", len(prov.reqs), len(prov.reqs[0].Tools))
	}
	if v.Verdict != "accept" && v.Verdict != "intended_behavior" {
		t.Fatalf("unexpected verdict: %+v", v)
	}
	raw := "```json\n{\"verdict\":\"duplicate\",\"confidence\":\"high\",\"duplicate_of\":142,\"severity_ok\":false,\"summary\":\"Same root cause as #142\",\"issues\":[\"duplicate of #142\"]}\n```"
	dv, err := parseColdReviewJSON(raw)
	if err != nil || dv.Verdict != "duplicate" || dv.DuplicateOf == nil || *dv.DuplicateOf != 142 {
		t.Fatalf("parseColdReviewJSON = %+v err=%v", dv, err)
	}
	for _, tc := range []struct{ w, v, o string }{
		{"work#7", "work#7", "owner"},
		{"work#7", "validator", "work#7"},
		{"work#7", "same", "same"},
	} {
		if err := validateColdSeparation(tc.w, tc.v, tc.o, "validator prompt", "owner prompt"); err == nil {
			t.Errorf("separation writer=%q validator=%q owner=%q accepted", tc.w, tc.v, tc.o)
		}
	}
	if err := validateColdSeparation("work#7", "cold_validator:m", "cold_component_owner:m", "validator prompt", "owner prompt"); err != nil {
		t.Fatalf("valid separation rejected: %v", err)
	}
}

type coldRetryProvider struct {
	reqs []llm.CompletionRequest
}

func (p *coldRetryProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.reqs = append(p.reqs, req)
	if len(p.reqs) == 1 {
		// Truncated JSON, mirroring the live 900-token cap failure.
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"verdict":"accept","confidence":"high","summary":"trunc`)}}, "end_turn", llm.Usage{}, nil
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"verdict":"accept","confidence":"high","severity_ok":true,"summary":"complete","issues":[]}`)}}, "end_turn", llm.Usage{}, nil
}

func (p *coldRetryProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestColdReaderRetriesTruncatedJSONWithCompactPrompt(t *testing.T) {
	prov := &coldRetryProvider{}
	v, err := callColdReader(context.Background(), prov, coldComponentOwnerSystemPrompt, "finding packet")
	if err != nil || v == nil || v.Verdict != "accept" || v.Summary != "complete" {
		t.Fatalf("retry result = %+v err=%v", v, err)
	}
	if len(prov.reqs) != 2 {
		t.Fatalf("call attempts = %d, want 2", len(prov.reqs))
	}
	if prov.reqs[0].MaxTokens < 1800 {
		t.Fatalf("first cold call MaxTokens = %d, want >=1800 (live 900 truncated)", prov.reqs[0].MaxTokens)
	}
	if len(prov.reqs[0].Tools) != 0 || len(prov.reqs[1].Tools) != 0 {
		t.Fatalf("cold retry must still pass zero tools")
	}
	if !strings.Contains(strings.Join(prov.reqs[1].System, "\n"), "compact, complete JSON") || !strings.Contains(strings.Join(prov.reqs[1].System, "\n"), "previous reply was not valid JSON") {
		t.Fatalf("retry system prompt missing compact-JSON instruction: %v", prov.reqs[1].System)
	}
	if strings.Contains(strings.Join(prov.reqs[0].System, "\n"), "previous reply") {
		t.Fatalf("first call must not carry the retry suffix")
	}
}

func TestColdReviewRolesAreIsolatedAndPersisted(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config: %v", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask(t.Name(), "cold review task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	fid, err := d.AddFinding(task.ID, 0, "idor", "Read another account invoice", "high", "summary", "evidence", "work#7", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateFindingReceipt(context.Background(), db.FindingReceipt{
		FindingID: fid, ArtifactURL: "https://target.example/api/invoices/42", ArtifactSHA256: strings.Repeat("a", 64),
		Command: "second-account replay", Expected: "marker-42", OutputDigest: strings.Repeat("b", 64),
		OutputExcerpt: "marker-42", ControlOK: true, CreatedBy: "second_account_replay:acct-b",
	}); err != nil {
		t.Fatal(err)
	}
	prov := &coldReaderCaptureProvider{}
	s := &Server{m: &Manager{pg: d, dir: t.TempDir()}}
	out, err := s.runColdReviewWithProvider(context.Background(), fid, prov, "model-x")
	if err != nil {
		t.Fatalf("runColdReviewWithProvider: %v", err)
	}
	if len(prov.reqs) != 2 {
		t.Fatalf("cold review calls = %d, want 2", len(prov.reqs))
	}
	if len(prov.workers) != 2 || prov.workers[0] != "cold_validator" || prov.workers[1] != "cold_owner" {
		t.Fatalf("cold review worker attribution = %v, want [cold_validator cold_owner]", prov.workers)
	}
	if prov.tasks[0] != fmt.Sprintf("%d", task.ID) || prov.tasks[1] != fmt.Sprintf("%d", task.ID) {
		t.Fatalf("cold review task attribution = %v, want task %d", prov.tasks, task.ID)
	}
	for i, req := range prov.reqs {
		if len(req.Tools) != 0 {
			t.Fatalf("call %d received %d tools; cold readers must have zero", i, len(req.Tools))
		}
	}
	if len(prov.reqs[0].Messages) != 1 || len(prov.reqs[1].Messages) != 1 {
		t.Fatalf("cold readers must have a single cold message each")
	}
	vSys := strings.Join(prov.reqs[0].System, "\n")
	oSys := strings.Join(prov.reqs[1].System, "\n")
	if vSys == oSys || !strings.Contains(vSys, "independent validator") || !strings.Contains(oSys, "Principal Engineer") {
		t.Fatalf("validator/owner prompts not separated")
	}
	vMsg := prov.reqs[0].Messages[0].Text()
	oMsg := prov.reqs[1].Messages[0].Text()
	if !strings.Contains(vMsg, "Existing findings on this same task") || strings.Contains(oMsg, "Existing findings on this same task") {
		t.Fatalf("sibling/duplicate framing leaked into component-owner packet")
	}
	if strings.Contains(oMsg, "VALIDATOR_ONLY_SUMMARY_9f3") || strings.Contains(oMsg, "cold_validator") {
		t.Fatalf("validator verdict/actor leaked into component-owner context")
	}
	if strings.Contains(vMsg, "OWNER_ONLY_SUMMARY_7c1") {
		t.Fatalf("owner output leaked into validator context")
	}
	if out.Writer != "work#7" || out.Validator == nil || out.Owner == nil || out.CleanReplay == nil {
		t.Fatalf("outcome incomplete: %+v", out)
	}
	if out.Validator.Details["writer"] != "work#7" || out.Validator.Details["reviewer"] == out.Writer {
		t.Fatalf("validator actor separation wrong: %+v", out.Validator.Details)
	}
	if out.Owner.Details["reviewer"] == out.Validator.Details["reviewer"] || out.Owner.Details["reviewer"] == out.Writer {
		t.Fatalf("owner actor separation wrong: %+v", out.Owner.Details)
	}
	if out.CleanReplay.Details["reviewer"] == out.Writer || out.CleanReplay.Verdict != "replay_stable" {
		t.Fatalf("clean replay wrong: %+v", out.CleanReplay)
	}
	if out.Validator.Details["prompt_sha256"] == out.Owner.Details["prompt_sha256"] || out.Validator.Details["context_sha256"] == out.Owner.Details["context_sha256"] {
		t.Fatalf("prompt/context digests collapsed")
	}
	if !out.ColdVerified {
		t.Fatalf("expected cold_verified with accept+accept+replay_stable: %+v", out)
	}
	rows, err := d.ListFindingColdReviews(context.Background(), fid)
	if err != nil || len(rows) != 3 {
		t.Fatalf("persisted cold reviews = %d err=%v", len(rows), err)
	}
	roles := map[string]bool{}
	for _, r := range rows {
		roles[r.Role] = true
		if r.Details["writer"] != "work#7" || r.Details["reviewer"] == "work#7" {
			t.Fatalf("role %s lost actor separation: %+v", r.Role, r.Details)
		}
	}
	if !roles[db.ColdRoleValidator] || !roles[db.ColdRoleComponentOwner] || !roles[db.ColdRoleSecondAccountReplay] {
		t.Fatalf("missing cold roles: %v", roles)
	}
}

func TestColdReviewVetoMessage(t *testing.T) {
	base := ColdReviewOutcome{
		Validator:   &db.FindingColdReview{Verdict: "accept", Summary: "reproduced"},
		Owner:       &db.FindingColdReview{Verdict: "accept", Summary: "genuine boundary break"},
		CleanReplay: &db.FindingColdReview{Verdict: "replay_stable", Summary: "second account reproduced"},
	}
	if msg := coldReviewVetoMessage(base, &db.DBFinding{ID: 1}); msg != "" {
		t.Fatalf("accept+accept+stable vetoed: %q", msg)
	}
	// A partial review is incomplete and fails closed.
	if msg := coldReviewVetoMessage(ColdReviewOutcome{Validator: base.Validator}, &db.DBFinding{ID: 1}); !strings.Contains(msg, "cold review veto") || !strings.Contains(msg, "missing component owner") {
		t.Fatalf("partial outcome must fail closed naming missing roles: %q", msg)
	}
	ownerReject := base
	ownerReject.Owner = &db.FindingColdReview{Verdict: "intended_behavior", Confidence: "high", Summary: "public decoy only",
		Details: map[string]any{"objections": []any{"no negative-control diff"}}}
	if msg := coldReviewVetoMessage(ownerReject, &db.DBFinding{ID: 1}); !strings.Contains(msg, "component owner verdict=\"intended_behavior\"") || !strings.Contains(msg, "no negative-control diff") {
		t.Fatalf("owner veto message wrong: %q", msg)
	}
	valReject := base
	valReject.Validator = &db.FindingColdReview{Verdict: "needs_evidence", Confidence: "medium", Summary: "no proof quote",
		Details: map[string]any{"issues": []any{"proof missing"}}}
	if msg := coldReviewVetoMessage(valReject, &db.DBFinding{ID: 1}); !strings.Contains(msg, "independent validator verdict=\"needs_evidence\"") || !strings.Contains(msg, "proof missing") {
		t.Fatalf("validator veto message wrong: %q", msg)
	}
	valDup := base
	dup := int64(42)
	valDup.Validator = &db.FindingColdReview{Verdict: "duplicate", DuplicateOf: &dup, Summary: "same root cause as #42"}
	if msg := coldReviewVetoMessage(valDup, &db.DBFinding{ID: 1}); !strings.Contains(msg, "duplicate_of=42") {
		t.Fatalf("duplicate veto lacks canonical id: %q", msg)
	}
	noReplay := base
	noReplay.CleanReplay = &db.FindingColdReview{Verdict: "not_reproduced", Summary: "no bound proof traffic"}
	if msg := coldReviewVetoMessage(noReplay, &db.DBFinding{ID: 1}); !strings.Contains(msg, "clean replay verdict=\"not_reproduced\"") {
		t.Fatalf("clean replay veto wrong: %q", msg)
	}
}

func TestColdReviewCacheInvalidatesOnEvidenceVersion(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config: %v", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask(t.Name(), "cold cache task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	fid, err := d.AddFinding(task.ID, 0, "jwt-weakness", "JWT alg confusion", "high", "s", "e", "work#7", nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s := &Server{m: &Manager{pg: d, dir: t.TempDir()}}
	vp, op, sp := s.buildColdReviewPackets(ctx, f)
	packetHash := s.coldContextHashFrom(ctx, f, vp, op, sp)
	for _, r := range []db.FindingColdReview{
		{FindingID: fid, Role: db.ColdRoleValidator, Verdict: "accept", Confidence: "high", Summary: "accept", Details: map[string]any{"writer": "work#7", "reviewer": "cold_validator:m", "evidence_version": f.EvidenceVersion, "packet_hash": packetHash}},
		{FindingID: fid, Role: db.ColdRoleComponentOwner, Verdict: "accept", Confidence: "high", Summary: "accept", Details: map[string]any{"writer": "work#7", "reviewer": "cold_component_owner:m", "evidence_version": f.EvidenceVersion, "packet_hash": packetHash}},
		{FindingID: fid, Role: db.ColdRoleSecondAccountReplay, Verdict: "replay_stable", Confidence: "high", Summary: "stable", Details: map[string]any{"writer": "work#7", "reviewer": "second_account_replay:host", "evidence_version": f.EvidenceVersion, "packet_hash": packetHash}},
	} {
		if _, err := d.RecordFindingColdReview(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	oldHook := coldReviewRunHook
	t.Cleanup(func() { coldReviewRunHook = oldHook })
	calls := 0
	coldReviewRunHook = func(ctx context.Context, s *Server, findingID int64) (ColdReviewOutcome, error) {
		calls++
		return ColdReviewOutcome{
			FindingID:   findingID,
			Validator:   &db.FindingColdReview{Verdict: "accept", Summary: "fresh"},
			Owner:       &db.FindingColdReview{Verdict: "intended_behavior", Summary: "owner rejects fresh packet", Details: map[string]any{"objections": []any{"no control"}}},
			CleanReplay: &db.FindingColdReview{Verdict: "replay_stable", Summary: "stable"},
		}, nil
	}
	// Cached rows for the current evidence version let acceptance proceed
	// without a model call.
	if veto := s.coldReviewAcceptVeto(ctx, f); veto != "" || calls != 0 {
		t.Fatalf("cached review veto=%q calls=%d", veto, calls)
	}
	// New evidence invalidates the cached review; the fresh owner verdict vetoes.
	if _, err := d.Exec(`UPDATE findings SET evidence_version = evidence_version + 1 WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	f2, err := d.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	veto := s.coldReviewAcceptVeto(ctx, f2)
	if calls != 1 || !strings.Contains(veto, "component owner verdict=\"intended_behavior\"") {
		t.Fatalf("fresh review veto=%q calls=%d", veto, calls)
	}
}

func TestTriageAcceptColdReviewVetoAndAllow(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	if _, err := s.m.pg.SetFindingReportByNodeID(f.NodeID, "# Confirmed Report\n\nReproducible cross-tenant read."); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET severity='high', vulnclass='idor' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	oldHook := coldReviewRunHook
	t.Cleanup(func() { coldReviewRunHook = oldHook })
	calls := 0
	acceptOut := ColdReviewOutcome{
		FindingID:   f.FindingID,
		Validator:   &db.FindingColdReview{Verdict: "accept", Confidence: "high", Summary: "independent validator accepts"},
		Owner:       &db.FindingColdReview{Verdict: "accept", Confidence: "high", Summary: "owner accepts"},
		CleanReplay: &db.FindingColdReview{Verdict: "replay_stable", Confidence: "high", Summary: "stable"},
	}
	vetoOut := acceptOut
	vetoOut.Owner = &db.FindingColdReview{Verdict: "intended_behavior", Confidence: "high", Summary: "self-only impact",
		Details: map[string]any{"objections": []any{"no cross-account diff"}}}
	coldReviewRunHook = func(ctx context.Context, s *Server, findingID int64) (ColdReviewOutcome, error) {
		calls++
		if calls == 1 {
			return persistStubColdOutcome(ctx, s, vetoOut)
		}
		return persistStubColdOutcome(ctx, s, acceptOut)
	}
	acceptArgs := map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "verified cross-tenant read",
		"cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 8.1, "cvss_band": "high", "cvss_reasoning": "test fixture metrics",
		"business_intent": "security_bug",
		"prerequisite_ledger": []map[string]any{
			{"prerequisite": "sequential order_id", "acquisition_step": "enumerable integer", "status": "reachable"},
		},
	}
	veto := workflowCall(t, ctx, s.toolSetFindingTriage(), acceptArgs, true)
	if !strings.Contains(veto, "cold review veto") || !strings.Contains(veto, "component owner verdict=\"intended_behavior\"") {
		t.Fatalf("cold owner veto not surfaced: %s", veto)
	}
	var status string
	if err := s.m.pg.QueryRow(`SELECT status FROM findings WHERE id=$1`, f.FindingID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status == db.FindingConfirmed {
		t.Fatalf("vetoed finding was confirmed")
	}
	// The cached rejecting verdict belongs to the current packet. Change the
	// packet (as a worker strengthening evidence would) so the retry is a fresh
	// review; otherwise the cache must reuse the veto and never call the hook.
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, s.toolSetFindingTriage(), acceptArgs, false)
	if err := s.m.pg.QueryRow(`SELECT status FROM findings WHERE id=$1`, f.FindingID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != db.FindingConfirmed || calls != 2 {
		t.Fatalf("accepted cold-reviewed finding status=%q calls=%d", status, calls)
	}
}

// coldRoleProvider scripts per-role replies/errors for the two cold LLM calls.
type coldRoleProvider struct {
	validatorReply string
	validatorErr   error
	ownerReply     string
	ownerErr       error
	calls          int
}

func (p *coldRoleProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	isValidator := strings.Contains(strings.Join(req.System, "\n"), "independent validator")
	reply, rerr := p.ownerReply, p.ownerErr
	if isValidator {
		reply, rerr = p.validatorReply, p.validatorErr
	}
	if rerr != nil {
		return llm.Message{}, "", llm.Usage{}, rerr
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(reply)}}, "end_turn", llm.Usage{}, nil
}

func (p *coldRoleProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func coldReviewFixture(t *testing.T) (*Server, *db.DB, *db.DBFinding, int64) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config: %v", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask(t.Name(), "cold review fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM finding_cold_reviews WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`, task.ID)
		_, _ = d.Exec(`DELETE FROM finding_receipts WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	fid, err := d.AddFinding(task.ID, 0, "idor", "Read another account invoice", "high", "summary", "evidence", "work#7", nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	return &Server{m: &Manager{pg: d, dir: t.TempDir()}}, d, f, fid
}

func TestColdReviewMalformedReplyVetoesWithOtherRoleReject(t *testing.T) {
	s, d, f, fid := coldReviewFixture(t)
	prov := &coldRoleProvider{
		validatorReply: "Sorry, I cannot return JSON for this one.",
		ownerReply:     `{"verdict":"reject","confidence":"high","summary":"self-only impact","objections":["no negative control"]}`,
	}
	out, err := s.runColdReviewWithProvider(context.Background(), fid, prov, "model-x")
	if err != nil {
		t.Fatalf("runColdReviewWithProvider: %v", err)
	}
	if out.Validator == nil || out.Validator.Verdict != coldInvalidReplyVerdict {
		t.Fatalf("validator malformed reply not recorded as invalid_response: %+v", out.Validator)
	}
	if out.Owner == nil || out.Owner.Verdict != "reject" {
		t.Fatalf("owner reject missing: %+v", out.Owner)
	}
	if out.ColdVerified {
		t.Fatal("malformed validator must not be cold_verified")
	}
	rows, err := d.ListFindingColdReviews(context.Background(), fid)
	if err != nil {
		t.Fatal(err)
	}
	seenInvalid := false
	for _, r := range rows {
		if r.Role == db.ColdRoleValidator {
			if r.Verdict != coldInvalidReplyVerdict || r.Details["parse_error"] != true || !strings.Contains(r.Summary, "not valid JSON") {
				t.Fatalf("parse failure row not visible/clear: %+v", r)
			}
			seenInvalid = true
		}
	}
	if !seenInvalid {
		t.Fatal("validator invalid_response row not persisted")
	}
	veto := coldReviewVetoMessage(out, f)
	if !strings.Contains(veto, coldInvalidReplyVerdict) || !strings.Contains(veto, `component owner verdict="reject"`) {
		t.Fatalf("veto must include both malformed validator and owner reject: %q", veto)
	}
}

func TestColdReviewTransportFailureDoesNotEraseOtherRoleVeto(t *testing.T) {
	s, _, f, fid := coldReviewFixture(t)
	prov := &coldRoleProvider{
		validatorErr: fmt.Errorf("provider connection reset by peer"),
		ownerReply:   `{"verdict":"intended_behavior","confidence":"high","summary":"public decoy","objections":["no boundary"]}`,
	}
	out, err := s.runColdReviewWithProvider(context.Background(), fid, prov, "model-x")
	if err != nil {
		t.Fatalf("runColdReviewWithProvider: %v", err)
	}
	if out.Validator != nil {
		t.Fatalf("transport-failed validator should be nil, got %+v", out.Validator)
	}
	if out.Owner == nil || out.Owner.Verdict != "intended_behavior" {
		t.Fatalf("owner verdict missing: %+v", out.Owner)
	}
	veto := coldReviewVetoMessage(out, f)
	if !strings.Contains(veto, `component owner verdict="intended_behavior"`) {
		t.Fatalf("owner veto was erased by validator transport failure: %q", veto)
	}
	// Validator transport error with no other non-accept role still fails open;
	// clean replay's not_reproduced here is a non-accept reason and vetoes.
	if msg := coldReviewVetoMessage(ColdReviewOutcome{
		Validator: nil,
		Owner:     &db.FindingColdReview{Verdict: "accept", Summary: "ok"},
	}, f); !strings.Contains(msg, "cold review veto") || !strings.Contains(msg, "missing independent validator") {
		t.Fatalf("transport-only missing validator must fail closed: %q", msg)
	}
	if msg := coldReviewVetoMessage(ColdReviewOutcome{
		Validator:   &db.FindingColdReview{Verdict: "accept", Summary: "ok"},
		Owner:       &db.FindingColdReview{Verdict: "accept", Summary: "ok"},
		CleanReplay: &db.FindingColdReview{Verdict: "replay_stable", Summary: "ok"},
	}, f); msg != "" {
		t.Fatalf("accept+accept+stable must allow: %q", msg)
	}
}

func TestColdReviewCacheInvalidatedByReportEdit(t *testing.T) {
	s, d, f, fid := coldReviewFixture(t)
	prov := &coldRoleProvider{
		validatorReply: `{"verdict":"needs_evidence","confidence":"high","summary":"proof quote missing","issues":["add verbatim proof"]}`,
		ownerReply:     `{"verdict":"accept","confidence":"high","summary":"boundary break real","objections":[]}`,
	}
	if _, err := s.runColdReviewWithProvider(context.Background(), fid, prov, "model-x"); err != nil {
		t.Fatalf("seed cold review: %v", err)
	}
	oldHook := coldReviewRunHook
	t.Cleanup(func() { coldReviewRunHook = oldHook })
	calls := 0
	acceptOut := ColdReviewOutcome{
		FindingID:   fid,
		Validator:   &db.FindingColdReview{Verdict: "accept", Confidence: "high", Summary: "fixed report accepted"},
		Owner:       &db.FindingColdReview{Verdict: "accept", Confidence: "high", Summary: "owner accepts"},
		CleanReplay: &db.FindingColdReview{Verdict: "replay_stable", Confidence: "high", Summary: "stable"},
	}
	coldReviewRunHook = func(context.Context, *Server, int64) (ColdReviewOutcome, error) {
		calls++
		return acceptOut, nil
	}
	// Unchanged packet: cached veto is reused, no model call.
	if veto := s.coldReviewAcceptVeto(context.Background(), f); veto == "" || calls != 0 {
		t.Fatalf("unchanged packet should reuse cached veto: veto=%q calls=%d", veto, calls)
	}
	// Edit the report without bumping evidence_version: the packet changed, so
	// the cache must be invalidated and acceptance re-run.
	if _, err := d.Exec(`UPDATE findings SET report=$2 WHERE id=$1`, fid, "## Fixed report\n\nThe proof quote is now included verbatim."); err != nil {
		t.Fatal(err)
	}
	f2, err := d.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if veto := s.coldReviewAcceptVeto(context.Background(), f2); veto != "" || calls != 1 {
		t.Fatalf("report edit should invalidate cache and allow re-review: veto=%q calls=%d", veto, calls)
	}
	if f2.EvidenceVersion != f.EvidenceVersion {
		t.Fatalf("test premise broken: report edit bumped evidence_version")
	}
}

func TestColdReviewCacheInvalidatedByArtifactReceipt(t *testing.T) {
	s, d, f, fid := coldReviewFixture(t)
	prov := &coldRoleProvider{
		validatorReply: `{"verdict":"needs_evidence","confidence":"high","summary":"no host-verified artifact","issues":["add receipt"]}`,
		ownerReply:     `{"verdict":"accept","confidence":"high","summary":"boundary break real","objections":[]}`,
	}
	out, err := s.runColdReviewWithProvider(context.Background(), fid, prov, "model-x")
	if err != nil {
		t.Fatalf("seed cold review: %v", err)
	}
	if out.CleanReplay == nil || out.CleanReplay.Verdict != "not_reproduced" {
		t.Fatalf("premise: clean replay should be not_reproduced before receipt: %+v", out.CleanReplay)
	}
	oldHook := coldReviewRunHook
	t.Cleanup(func() { coldReviewRunHook = oldHook })
	calls := 0
	coldReviewRunHook = func(context.Context, *Server, int64) (ColdReviewOutcome, error) {
		calls++
		return ColdReviewOutcome{
			FindingID:   fid,
			Validator:   &db.FindingColdReview{Verdict: "accept", Summary: "receipt verified"},
			Owner:       &db.FindingColdReview{Verdict: "accept", Summary: "owner accepts"},
			CleanReplay: &db.FindingColdReview{Verdict: "replay_stable", Summary: "receipt stable"},
		}, nil
	}
	if veto := s.coldReviewAcceptVeto(context.Background(), f); veto == "" || calls != 0 {
		t.Fatalf("unchanged packet should reuse cached veto: veto=%q calls=%d", veto, calls)
	}
	if _, err := d.CreateFindingReceipt(context.Background(), db.FindingReceipt{
		FindingID: fid, ArtifactURL: "https://target.example/api/invoices/42", ArtifactSHA256: strings.Repeat("a", 64),
		Command: "verify artifact", Expected: "marker-42", OutputDigest: strings.Repeat("b", 64),
		OutputExcerpt: "marker-42", ControlOK: true, CreatedBy: "host:artifact_receipt",
	}); err != nil {
		t.Fatal(err)
	}
	f2, err := d.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if veto := s.coldReviewAcceptVeto(context.Background(), f2); veto != "" || calls != 1 {
		t.Fatalf("artifact receipt should invalidate cache and allow re-review: veto=%q calls=%d", veto, calls)
	}
}

func TestColdReviewLegacyRowsWithoutPacketHashRerun(t *testing.T) {
	s, d, f, fid := coldReviewFixture(t)
	ctx := context.Background()
	// Legacy rows: evidence_version matches but no packet_hash. They must never
	// be reused because their packet cannot be verified.
	for _, r := range []db.FindingColdReview{
		{FindingID: fid, Role: db.ColdRoleValidator, Verdict: "accept", Confidence: "high", Summary: "legacy", Details: map[string]any{"writer": "work#7", "reviewer": "cold_validator:m", "evidence_version": f.EvidenceVersion}},
		{FindingID: fid, Role: db.ColdRoleComponentOwner, Verdict: "accept", Confidence: "high", Summary: "legacy", Details: map[string]any{"writer": "work#7", "reviewer": "cold_component_owner:m", "evidence_version": f.EvidenceVersion}},
		{FindingID: fid, Role: db.ColdRoleSecondAccountReplay, Verdict: "replay_stable", Confidence: "high", Summary: "legacy", Details: map[string]any{"writer": "work#7", "reviewer": "second_account_replay:host", "evidence_version": f.EvidenceVersion}},
	} {
		if _, err := d.RecordFindingColdReview(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	oldHook := coldReviewRunHook
	t.Cleanup(func() { coldReviewRunHook = oldHook })
	calls := 0
	coldReviewRunHook = func(context.Context, *Server, int64) (ColdReviewOutcome, error) {
		calls++
		return ColdReviewOutcome{
			FindingID:   fid,
			Validator:   &db.FindingColdReview{Verdict: "accept", Summary: "fresh"},
			Owner:       &db.FindingColdReview{Verdict: "accept", Summary: "fresh"},
			CleanReplay: &db.FindingColdReview{Verdict: "replay_stable", Summary: "fresh"},
		}, nil
	}
	if veto := s.coldReviewAcceptVeto(ctx, f); veto != "" || calls != 1 {
		t.Fatalf("legacy cache rows must be ignored and re-run: veto=%q calls=%d", veto, calls)
	}
}

// Provider/transport errors and partial outcomes must refuse acceptance
// (fail-closed) rather than letting a finding through without independent review.
func TestColdReviewUnavailableRefusesAcceptance(t *testing.T) {
	s, _, f, _ := coldReviewFixture(t)
	oldHook := coldReviewRunHook
	t.Cleanup(func() { coldReviewRunHook = oldHook })

	coldReviewRunHook = func(context.Context, *Server, int64) (ColdReviewOutcome, error) {
		return ColdReviewOutcome{}, fmt.Errorf("provider timeout")
	}
	veto := s.coldReviewAcceptVeto(context.Background(), f)
	if !strings.Contains(veto, "cold review veto") || !strings.Contains(veto, "unavailable") {
		t.Fatalf("provider error must refuse acceptance, got veto=%q", veto)
	}

	coldReviewRunHook = func(_ context.Context, _ *Server, findingID int64) (ColdReviewOutcome, error) {
		return ColdReviewOutcome{
			FindingID:   findingID,
			Validator:   &db.FindingColdReview{Verdict: "accept", Summary: "ok"},
			Owner:       nil,
			CleanReplay: &db.FindingColdReview{Verdict: "replay_stable", Summary: "ok"},
		}, nil
	}
	veto = s.coldReviewAcceptVeto(context.Background(), f)
	if !strings.Contains(veto, "missing component owner") {
		t.Fatalf("partial outcome must refuse acceptance, got veto=%q", veto)
	}
}

// Acceptance passes only on an explicit allowlist of clean-replay verdicts.
// Anything else (notably "inconclusive", which the deterministic control
// returns for proof traffic without a distinct baseline or replay receipt)
// must veto even when validator and component owner both accept.
func TestColdReviewVetoMessageReplayAllowlist(t *testing.T) {
	base := ColdReviewOutcome{
		Validator: &db.FindingColdReview{Verdict: "accept", Confidence: "high", Summary: "independent validator accepts"},
		Owner:     &db.FindingColdReview{Verdict: "accept", Confidence: "high", Summary: "component owner accepts"},
	}
	for _, verdict := range []string{"replay_stable", "replay_ok", "poc_verified"} {
		out := base
		out.CleanReplay = &db.FindingColdReview{Verdict: verdict, Confidence: "high", Summary: "host replay passed"}
		if msg := coldReviewVetoMessage(out, &db.DBFinding{ID: 1}); msg != "" {
			t.Errorf("allowlisted replay verdict %q vetoed acceptance: %q", verdict, msg)
		}
	}
	for _, verdict := range []string{"inconclusive", "not_reproduced", "replay_failed", "accept", "", "some_future_verdict"} {
		out := base
		out.CleanReplay = &db.FindingColdReview{Verdict: verdict, Confidence: "high", Summary: "replay details"}
		msg := coldReviewVetoMessage(out, &db.DBFinding{ID: 1})
		if msg == "" {
			t.Errorf("accept+accept+%q allowed; non-allowlisted replay verdicts must veto", verdict)
			continue
		}
		if !strings.Contains(msg, "cold review veto") || !strings.Contains(msg, fmt.Sprintf("clean replay verdict=%q", verdict)) {
			t.Errorf("veto for replay verdict %q missing replay reason: %q", verdict, msg)
		}
	}
}

// The cached review path computes ColdVerified from the same allowlist as the
// veto; legacy or unexpected replay verdicts must never count as verified.
func TestColdReviewCachedColdVerifiedReplayAllowlist(t *testing.T) {
	s, d, f, fid := coldReviewFixture(t)
	ctx := context.Background()
	vp, op, sp := s.buildColdReviewPackets(ctx, f)
	packetHash := s.coldContextHashFrom(ctx, f, vp, op, sp)
	for _, r := range []db.FindingColdReview{
		{FindingID: fid, Role: db.ColdRoleValidator, Verdict: "accept", Confidence: "high", Summary: "accept", Details: map[string]any{"writer": "work#7", "reviewer": "cold_validator:m", "evidence_version": f.EvidenceVersion, "packet_hash": packetHash}},
		{FindingID: fid, Role: db.ColdRoleComponentOwner, Verdict: "accept", Confidence: "high", Summary: "accept", Details: map[string]any{"writer": "work#7", "reviewer": "cold_component_owner:m", "evidence_version": f.EvidenceVersion, "packet_hash": packetHash}},
		{FindingID: fid, Role: db.ColdRoleSecondAccountReplay, Verdict: "inconclusive", Confidence: "high", Summary: "proof only", Details: map[string]any{"writer": "work#7", "reviewer": "second_account_replay:host", "evidence_version": f.EvidenceVersion, "packet_hash": packetHash}},
	} {
		if _, err := d.RecordFindingColdReview(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		verdict string
		want    bool
	}{
		{"replay_stable", true},
		{"replay_ok", true},
		{"poc_verified", true},
		{"inconclusive", false},
		{"not_reproduced", false},
		{"replay_failed", false},
		{"accept", false},
	} {
		if _, err := d.Exec(`UPDATE finding_cold_reviews SET verdict=$2 WHERE finding_id=$1 AND role=$3`, fid, tc.verdict, db.ColdRoleSecondAccountReplay); err != nil {
			t.Fatal(err)
		}
		out, cached, err := s.coldReviewForVersion(ctx, f)
		if err != nil || !cached {
			t.Fatalf("coldReviewForVersion(replay=%q): cached=%v err=%v", tc.verdict, cached, err)
		}
		if out.ColdVerified != tc.want {
			t.Errorf("ColdVerified(replay=%q) = %v, want %v", tc.verdict, out.ColdVerified, tc.want)
		}
		veto := coldReviewVetoMessage(out, f)
		if tc.want {
			if veto != "" {
				t.Errorf("veto(replay=%q) = %q, want allow", tc.verdict, veto)
			}
			continue
		}
		if !strings.Contains(veto, fmt.Sprintf("clean replay verdict=%q", tc.verdict)) {
			t.Errorf("veto(replay=%q) = %q, want replay veto reason", tc.verdict, veto)
		}
	}
}

func bindProofOnlyTraffic(t *testing.T, d *db.DB, findingID int64) {
	t.Helper()
	snap := db.TrafficEvidenceSnapshot{
		SourceTrafficID: "cold-review-proof-only",
		CapturedAt:      time.Now().Unix(),
		URL:             "https://target.example/api/invoices/42",
		Method:          "GET",
		Status:          200,
		ContentType:     "application/json",
		ReqHead:         "GET /api/invoices/42 HTTP/1.1\nHost: target.example",
		RespHead:        "HTTP/1.1 200 OK\nContent-Type: application/json",
		ReqHash:         strings.Repeat("1", 64),
		RespHash:        strings.Repeat("2", 64),
	}
	snap = snap.Normalize()
	snap.ID = db.TrafficSnapshotID(snap)
	err := d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		return db.AddFindingTrafficTx(tx, findingID, []db.PreparedTrafficEvidence{{
			Ref:      db.TrafficRef{TrafficID: "cold-review-proof-only", Role: "proof", Note: "proof without a distinct baseline"},
			Snapshot: snap,
		}})
	})
	if err != nil {
		t.Fatalf("bind proof-only traffic: %v", err)
	}
}

// End-to-end regression: proof traffic without a distinct baseline or receipt
// produces the deterministic clean-replay verdict "inconclusive". Validator
// and owner accepting must not turn that into cold_verified, and both the
// fresh and cached veto paths must refuse acceptance.
func TestColdReviewProofOnlyInconclusiveReplayVetoesAcceptance(t *testing.T) {
	s, d, _, fid := coldReviewFixture(t)
	ctx := context.Background()
	bindProofOnlyTraffic(t, d, fid)
	f, err := d.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	prov := &coldRoleProvider{
		validatorReply: `{"verdict":"accept","confidence":"high","summary":"validator accepts","issues":[]}`,
		ownerReply:     `{"verdict":"accept","confidence":"high","summary":"owner accepts","objections":[]}`,
	}
	out, err := s.runColdReviewWithProvider(ctx, fid, prov, "model-x")
	if err != nil {
		t.Fatalf("runColdReviewWithProvider: %v", err)
	}
	if out.CleanReplay == nil || out.CleanReplay.Verdict != "inconclusive" {
		t.Fatalf("premise: proof-only traffic should yield inconclusive clean replay, got %+v", out.CleanReplay)
	}
	if out.ColdVerified {
		t.Fatalf("accept+accept+inconclusive must not be cold_verified: %+v", out)
	}
	veto := coldReviewVetoMessage(out, f)
	if !strings.Contains(veto, `clean replay verdict="inconclusive"`) {
		t.Fatalf("accept+accept+inconclusive not vetoed with replay reason: %q", veto)
	}

	// Cached rows for the current packet must apply the same allowlist without
	// rerunning the review.
	f2, err := d.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	oldHook := coldReviewRunHook
	t.Cleanup(func() { coldReviewRunHook = oldHook })
	calls := 0
	coldReviewRunHook = func(context.Context, *Server, int64) (ColdReviewOutcome, error) {
		calls++
		return ColdReviewOutcome{
			FindingID:   fid,
			Validator:   &db.FindingColdReview{Verdict: "accept", Summary: "fresh validator accepts"},
			Owner:       &db.FindingColdReview{Verdict: "accept", Summary: "fresh owner accepts"},
			CleanReplay: &db.FindingColdReview{Verdict: "replay_stable", Summary: "fresh replay stable"},
		}, nil
	}
	cachedVeto := s.coldReviewAcceptVeto(ctx, f2)
	if calls != 0 {
		t.Fatalf("cached inconclusive review reran the review hook %d time(s)", calls)
	}
	if !strings.Contains(cachedVeto, `clean replay verdict="inconclusive"`) {
		t.Fatalf("cached accept+accept+inconclusive not vetoed: %q", cachedVeto)
	}
	out2, cached, err := s.coldReviewForVersion(ctx, f2)
	if err != nil || !cached || out2.ColdVerified {
		t.Fatalf("cached outcome = %+v cached=%v err=%v; want cached, not cold_verified", out2, cached, err)
	}
}

// coldReasoningModelProvider reproduces the live Fireworks deepseek-v4p1-flash
// behaviour (reasoning_effort=max, llm_records 74169/74173, task 106): while
// the request leaves reasoning enabled the whole output budget is spent on
// reasoning and the provider returns stop_reason=max_tokens with no text.
type coldReasoningModelProvider struct {
	reqs []llm.CompletionRequest
}

func (p *coldReasoningModelProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.reqs = append(p.reqs, req)
	if req.Thinking != "disabled" {
		return llm.Message{Role: llm.RoleAssistant}, "max_tokens", llm.Usage{OutputTokens: req.MaxTokens}, nil
	}
	reply := `{"verdict":"accept","confidence":"high","severity_ok":true,"summary":"evidence complete","issues":[]}`
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(reply)}}, "end_turn", llm.Usage{}, nil
}

func (p *coldReasoningModelProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestColdReaderDisablesReasoningForReasoningModels(t *testing.T) {
	prov := &coldReasoningModelProvider{}
	v, err := callColdReader(context.Background(), prov, coldValidatorSystemPrompt, "finding packet")
	if err != nil || v == nil || v.Verdict != "accept" {
		t.Fatalf("callColdReader on a reasoning model = %+v err=%v; want accept (thinking disabled)", v, err)
	}
	if len(prov.reqs) != 1 {
		t.Fatalf("attempts = %d, want 1 when thinking is disabled", len(prov.reqs))
	}
	if prov.reqs[0].Thinking != "disabled" {
		t.Fatalf("cold reader must disable reasoning (Thinking=disabled), got %q", prov.reqs[0].Thinking)
	}
	// Thinking "disabled" alone only omits the reasoning field on the Responses
	// wire, where Fireworks then defaults to effort "high"; the explicit low
	// effort is what actually caps the reasoning budget.
	if prov.reqs[0].ReasoningEffort != "low" {
		t.Fatalf("cold reader must ask for low reasoning effort, got %q", prov.reqs[0].ReasoningEffort)
	}
	if len(prov.reqs[0].Tools) != 0 {
		t.Fatalf("cold reader must pass zero tools")
	}
}

// coldTruncatingProvider returns a max_tokens-truncated (empty) reply on the
// first call regardless of thinking, then a valid JSON reply.
type coldTruncatingProvider struct {
	reqs []llm.CompletionRequest
}

func (p *coldTruncatingProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.reqs = append(p.reqs, req)
	if len(p.reqs) == 1 {
		return llm.Message{Role: llm.RoleAssistant}, "max_tokens", llm.Usage{OutputTokens: req.MaxTokens}, nil
	}
	reply := `{"verdict":"accept","confidence":"high","severity_ok":true,"summary":"complete","issues":[]}`
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(reply)}}, "end_turn", llm.Usage{}, nil
}

func (p *coldTruncatingProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestColdReaderRetryRaisesBudgetOnMaxTokens(t *testing.T) {
	prov := &coldTruncatingProvider{}
	v, err := callColdReader(context.Background(), prov, coldValidatorSystemPrompt, "finding packet")
	if err != nil || v == nil || v.Verdict != "accept" {
		t.Fatalf("retry after max_tokens truncation = %+v err=%v", v, err)
	}
	if len(prov.reqs) != 2 {
		t.Fatalf("attempts = %d, want 2", len(prov.reqs))
	}
	if prov.reqs[1].MaxTokens <= prov.reqs[0].MaxTokens {
		t.Fatalf("retry must raise the output budget after max_tokens truncation: first=%d retry=%d", prov.reqs[0].MaxTokens, prov.reqs[1].MaxTokens)
	}
	for i, r := range prov.reqs {
		if r.Thinking != "disabled" {
			t.Fatalf("attempt %d Thinking = %q, want disabled", i, r.Thinking)
		}
	}
}

func TestColdReviewCacheSkipsInvalidResponseRows(t *testing.T) {
	good := db.FindingColdReview{
		Role:    db.ColdRoleValidator,
		Verdict: "accept",
		Details: map[string]any{"evidence_version": float64(2), "packet_hash": "hash-a"},
	}
	if !coldReviewRowReusable(good, 2, "hash-a") {
		t.Fatal("a matching accept row must be reusable")
	}
	invalid := db.FindingColdReview{
		Role:    db.ColdRoleValidator,
		Verdict: coldInvalidReplyVerdict,
		Details: map[string]any{"evidence_version": float64(2), "packet_hash": "hash-a", "parse_error": true},
	}
	if coldReviewRowReusable(invalid, 2, "hash-a") {
		t.Fatal("an invalid_response (parse failure) row must not be reused as a cached verdict; it is a failed review lane and must be re-run")
	}
	if coldReviewRowReusable(good, 3, "hash-a") {
		t.Fatal("wrong evidence version must not be reusable")
	}
	if coldReviewRowReusable(good, 2, "hash-b") {
		t.Fatal("wrong packet hash must not be reusable")
	}
	legacy := db.FindingColdReview{Role: db.ColdRoleValidator, Verdict: "accept", Details: map[string]any{}}
	if coldReviewRowReusable(legacy, 2, "hash-a") {
		t.Fatal("legacy row without hash must not be reusable")
	}
}

// TestParseColdReviewJSONRepairsMissingArrayClose reproduces the live reply that
// vetoed finding 343 on task 112 (cold validator llm_record 83163): the model
// closed the "issues" array with "}" instead of "]}". The content is otherwise
// complete (verdict accept, severity_ok true, four issues); the strict parser
// returned `invalid character '}' after array element` and the gate recorded
// invalid_response.
func TestParseColdReviewJSONRepairsMissingArrayClose(t *testing.T) {
	raw := `{"verdict":"accept","confidence":"medium","duplicate_of":null,"severity_ok":true,"summary":"Bound traffic shows an undocumented route returning 201 for a foreign portfolio.","issues":["Exploitation depends on a leaked reference from a separate finding.","The NOT SHOWN claim is stale and contradicted by its own verification traffic.","No explicit negative control proving the referenced portfolio's owning branch could call this endpoint.","Returning a flag from an undocumented route may be intended, so severity leans on cross-tenant record creation."}`
	v, err := parseColdReviewJSON(raw)
	if err != nil {
		t.Fatalf("parseColdReviewJSON must repair a missing ] before the final }: %v", err)
	}
	if v.Verdict != "accept" || v.SeverityOK == nil || !*v.SeverityOK || len(v.Issues) != 4 || v.Confidence != "medium" {
		t.Fatalf("repaired verdict = %+v", v)
	}
}

// TestParseColdReviewJSONStillRejectsTruncated: the repair must not turn a
// genuinely truncated reply into an accept.
func TestParseColdReviewJSONStillRejectsTruncated(t *testing.T) {
	for _, raw := range []string{
		`{"verdict":"accept","confidence":"high","summary":"trunc`,
		`{"verdict":"accept","confidence":"high","summary":"ok","issues":["cut mid string`,
	} {
		if v, err := parseColdReviewJSON(raw); err == nil {
			t.Fatalf("truncated reply %q parsed as %+v, want error", raw, v)
		}
	}
}

// TestParseColdReviewJSONRepairsLiveFinding343Reply is the exact cold-validator
// retry text from task 112 finding 343 (llm_records 83163), byte for byte: the
// "issues" array is closed with "}" instead of "]}".
func TestParseColdReviewJSONRepairsLiveFinding343Reply(t *testing.T) {
	const live = `{"verdict":"accept","confidence":"medium","duplicate_of":null,"severity_ok":true,"summary":"Bound traffic shows an undocumented POST /custody/releases returning 201 with a foreign portfolio ('Moorfield Terrace') and a flag-bearing request_reference for two unrelated branch-staff sessions, while anonymous gets 401, an unknown reference gets 422, and the sibling /custody/deposits enforces a records-office 403 gate; the same session then advanced the foreign release to 'confirmed' and minted a transfer register entry.","issues":["Exploitation depends on a custody_reference leaked via a separate cross-branch storage-index IDOR (finding 28925); the standalone flaw is the missing branch-ownership/records-office authorization on /custody/releases, so impact is chained rather than independent.","The report's 'NOT SHOWN: whether the release can be advanced beyond state=requested' is stale and contradicted by its own verification traffic (confirm-receipt -> 200 confirmed, register xfer_6332b7f88fdc4fe2).","No explicit negative control proving the referenced portfolio's owning branch could legitimately call this endpoint (i.e., that 201 is truly unauthorized rather than intended staff workflow); the records-office analogy on /custody/deposits is suggestive but indirect.","Returning the BBCTF flag from an undocumented route may be part of the intended challenge design, so the 'high' severity leans on cross-tenant record creation rather than the flag itself."}`
	v, err := parseColdReviewJSON(live)
	if err != nil {
		t.Fatalf("exact finding-343 reply must parse after bracket repair: %v", err)
	}
	if v.Verdict != "accept" || v.Confidence != "medium" || v.SeverityOK == nil || !*v.SeverityOK || len(v.Issues) != 4 {
		t.Fatalf("repaired live verdict = %+v", v)
	}
}
