package db

import (
	"context"
	"strings"
	"testing"
)

func TestValidateColdRoleActors(t *testing.T) {
	if err := ValidateColdRoleActors("work#7", "cold_validator:m", "cold_component_owner:m", "second_account_replay:acct-b"); err != nil {
		t.Fatalf("distinct actors rejected: %v", err)
	}
	for _, tc := range []struct{ w, v, o, r string }{
		{"", "v", "o", ""},
		{"work#7", "work#7", "o", ""},
		{"work#7", "v", "work#7", ""},
		{"work#7", "same", "same", ""},
		{"work#7", "v", "o", "work#7"},
		{"work#7", "v", "o", "v"},
	} {
		if err := ValidateColdRoleActors(tc.w, tc.v, tc.o, tc.r); err == nil {
			t.Errorf("actors writer=%q validator=%q owner=%q replay=%q accepted", tc.w, tc.v, tc.o, tc.r)
		}
	}
}

func TestColdReviewsAndReceiptsPersistence(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := context.Background()
	fid, err := d.AddFinding(task.ID, 0, "idor", "Read another account invoice", "high", "summary", "evidence", "work#7", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, fid) })

	writer := "work#7"
	validator := "cold_validator:model-a"
	owner := "cold_component_owner:model-a"
	replay := "second_account_replay:acct-b"
	if err := ValidateColdRoleActors(writer, validator, owner, replay); err != nil {
		t.Fatal(err)
	}
	val, err := d.RecordFindingColdReview(ctx, FindingColdReview{
		FindingID: fid, Role: ColdRoleValidator, Verdict: "accept", Confidence: "high",
		Summary: "independent validator accepts", Model: "model-a",
		Details: map[string]any{"writer": writer, "reviewer": validator, "role_label": "cold_validator", "issues": []string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	own, err := d.RecordFindingColdReview(ctx, FindingColdReview{
		FindingID: fid, Role: ColdRoleComponentOwner, Verdict: "accept", Confidence: "high",
		Summary: "component owner accepts", Model: "model-a",
		Details: map[string]any{"writer": writer, "reviewer": owner, "role_label": "cold_component_owner", "objections": []string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := d.RecordFindingColdReview(ctx, FindingColdReview{
		FindingID: fid, Role: ColdRoleSecondAccountReplay, Verdict: "replay_stable", Confidence: "high",
		Summary: "second-account replay passed", Model: "host-replay:acct-b",
		Details: map[string]any{"writer": writer, "reviewer": replay, "role_label": "second_account_replay", "replay_kind": "second_account"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if val.ID == 0 || own.ID == 0 || rep.ID == 0 || rep.Role != "clean_replay" {
		t.Fatalf("cold review rows not persisted: %+v %+v %+v", val, own, rep)
	}
	items, err := d.ListFindingColdReviews(ctx, fid)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 || items[0].Role != ColdRoleSecondAccountReplay || items[1].Role != ColdRoleComponentOwner || items[2].Role != ColdRoleValidator {
		t.Fatalf("cold reviews = %+v", items)
	}
	// A reviewer that collapses to the writer is refused by the DB guard too.
	_, err = d.RecordFindingColdReview(ctx, FindingColdReview{
		FindingID: fid, Role: ColdRoleValidator, Verdict: "accept",
		Details: map[string]any{"writer": writer, "reviewer": writer},
	})
	if err == nil || !strings.Contains(err.Error(), "differ from writer") {
		t.Fatalf("reviewer==writer accepted: %v", err)
	}
	_, err = d.RecordFindingColdReview(ctx, FindingColdReview{FindingID: fid, Role: "writer", Verdict: "accept"})
	if err == nil {
		t.Fatalf("invalid cold role accepted")
	}

	receiptID, err := d.CreateFindingReceipt(ctx, FindingReceipt{
		FindingID: fid, ArtifactURL: "https://target.example/api/invoices/42",
		ArtifactSHA256: strings.Repeat("a", 64), Command: "second-account replay: GET /api/invoices/42 (Authorization replaced; account=acct-b)",
		Expected: "invoice-42-owner-note", OutputDigest: strings.Repeat("b", 64), OutputExcerpt: "invoice-42-owner-note",
		ControlOK: true, CreatedBy: "second_account_replay:acct-b",
	})
	if err != nil || receiptID == 0 {
		t.Fatalf("receipt insert id=%d err=%v", receiptID, err)
	}
	ok, rid, err := d.HasPassingReceipt(ctx, fid)
	if err != nil || !ok || rid != receiptID {
		t.Fatalf("HasPassingReceipt ok=%v id=%d err=%v", ok, rid, err)
	}
	receipts, err := d.FindingReceipts(ctx, fid)
	if err != nil || len(receipts) != 1 || receipts[0].CreatedBy != "second_account_replay:acct-b" || !receipts[0].ControlOK {
		t.Fatalf("receipts = %+v err=%v", receipts, err)
	}
}
