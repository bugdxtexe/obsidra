package server

import (
	"context"
	"iter"
	"strings"
	"testing"

	"obsidra-sdk/llm"

	"obsidra/db"
)

type coldReaderCaptureProvider struct {
	reqs  []llm.CompletionRequest
	reply string
}

func (p *coldReaderCaptureProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.reqs = append(p.reqs, req)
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
