package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func markReviewControl(host string, taskID int64, evidenceRef, controlRef string) WorkingControl {
	return WorkingControl{
		Host:        host,
		Name:        "mark_review_payout",
		Line:        "POST /api/partner/v1/export with action=mark_review requires payout; valid payout returns receipt, wrong/missing payout returns 422 invalid_choice.",
		RunTaskID:   taskID,
		EvidenceRef: evidenceRef,
		ControlRef:  controlRef,
		Recipe: WorkingControlRecipe{
			Action:                "mark_review",
			Method:                "POST",
			PathPrefix:            "/api/partner/v1/export",
			RequiredFields:        []string{"format", "ref", "action", "payout"},
			ExpectedStatus:        200,
			ResponseMarker:        "receipt",
			ContradictStatusCodes: []int{401, 403, 404, 500},
		},
	}
}

func TestWorkingControlValidateAndContradiction(t *testing.T) {
	good := markReviewControl("partner.example.test", 74, "activity:772062", "activity:772063")
	if err := ValidateWorkingControl(good); err != nil {
		t.Fatalf("valid working control rejected: %v", err)
	}

	bad := good
	bad.EvidenceRef = ""
	if err := ValidateWorkingControl(bad); err == nil || !strings.Contains(err.Error(), "evidence_ref") {
		t.Fatalf("missing evidence_ref accepted: %v", err)
	}
	bad = good
	bad.ControlRef = good.EvidenceRef
	if err := ValidateWorkingControl(bad); err == nil || !strings.Contains(err.Error(), "distinct") {
		t.Fatalf("same evidence/control accepted: %v", err)
	}
	bad = good
	bad.Recipe.ContradictStatusCodes = nil
	if err := ValidateWorkingControl(bad); err == nil || !strings.Contains(err.Error(), "contradiction trigger") {
		t.Fatalf("missing contradiction trigger accepted: %v", err)
	}
	bad = good
	bad.Line = "POST /export returns BBCTF{00000000000000000000000000000000}"
	if err := ValidateWorkingControl(bad); err == nil || !strings.Contains(err.Error(), "flag/secret") {
		t.Fatalf("flag value accepted into control memory: %v", err)
	}
	bad = good
	bad.Name = "Bad Name"
	if err := ValidateWorkingControl(bad); err == nil {
		t.Fatalf("invalid control name accepted")
	}
	bad = good
	bad.EvidenceRef = "opinion:42"
	if err := ValidateWorkingControl(bad); err == nil {
		t.Fatalf("opinion pointer accepted as evidence")
	}
	bad = good
	bad.RunTaskID = 0
	if err := ValidateWorkingControl(bad); err == nil {
		t.Fatalf("control without a run pointer accepted")
	}

	// Contradiction triggers: only explicit codes/markers on the host/method/
	// path pattern fire; expected working responses and unrelated paths do not.
	mk := func(status int, path, host string, body string) ObservedExchangeSignal {
		return ObservedExchangeSignal{ExchangeID: "ex-later", Host: host, Method: "POST", Path: path, StatusCode: status, BodySnippet: body}
	}
	if dead, _ := EvaluateWorkingControlContradiction(good, mk(404, "/api/partner/v1/export", "partner.example.test", "")); !dead {
		t.Fatalf("404 on control path did not kill control")
	}
	if dead, _ := EvaluateWorkingControlContradiction(good, mk(401, "/api/partner/v1/export", "partner.example.test", "")); !dead {
		t.Fatalf("401 on control path did not kill control")
	}
	if dead, _ := EvaluateWorkingControlContradiction(good, mk(200, "/api/partner/v1/export", "partner.example.test", "receipt")); dead {
		t.Fatalf("working response killed control")
	}
	if dead, _ := EvaluateWorkingControlContradiction(good, mk(422, "/api/partner/v1/export", "partner.example.test", "invalid_choice")); dead {
		t.Fatalf("explicitly non-contradicting control response killed control")
	}
	if dead, _ := EvaluateWorkingControlContradiction(good, mk(404, "/api/v2/other", "partner.example.test", "")); dead {
		t.Fatalf("unrelated path killed control")
	}
	if dead, _ := EvaluateWorkingControlContradiction(good, mk(404, "/api/partner/v1/export", "other.example.test", "")); dead {
		t.Fatalf("other host killed control")
	}
	// The captured evidence exchange itself is never a contradiction.
	exCtrl := good
	exCtrl.EvidenceRef = "exchange:ex-working"
	obs := mk(404, "/api/partner/v1/export", "partner.example.test", "")
	obs.ExchangeID = "ex-working"
	if dead, _ := EvaluateWorkingControlContradiction(exCtrl, obs); dead {
		t.Fatalf("evidence exchange contradicted its own control")
	}
}

func TestWorkingControlRefParsing(t *testing.T) {
	for _, ref := range []string{"activity:772062", "finding:270", "node:24000", "receipt:7", "exchange:1797289029284757501-12"} {
		if _, _, ok := ParseWorkingControlRef(ref); !ok {
			t.Errorf("valid ref %q rejected", ref)
		}
	}
	for _, ref := range []string{"", "opinion:42", "activity:0", "activity:abc", "exchange:", "exchange:has space", "finding:-1"} {
		if _, _, ok := ParseWorkingControlRef(ref); ok {
			t.Errorf("invalid ref %q accepted", ref)
		}
	}
}

func TestWorkingControlMemoryLifecycle(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := context.Background()
	host := fmt.Sprintf("wc-%d.example.test", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM working_controls WHERE host=$1`, host)
	})
	es := d.Exploration(task.ExplorationID)
	ev, err := es.AppendActivity(Activity{Kind: "tool_result", Worker: "work#8", Tool: "Bash", Summary: "POST export action=mark_review payout -> receipt"})
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := es.AppendActivity(Activity{Kind: "tool_result", Worker: "work#8", Tool: "Bash", Summary: "POST export action=mark_review wrong payout -> 422 invalid_choice"})
	if err != nil {
		t.Fatal(err)
	}
	evRef := fmt.Sprintf("activity:%d", ev)
	ctrlRef := fmt.Sprintf("activity:%d", ctrl)

	if ok, verr := d.VerifyWorkingControlRef(ctx, evRef); verr != nil || !ok {
		t.Fatalf("recorded activity ref %s not verified: ok=%v err=%v", evRef, ok, verr)
	}
	if ok, _ := d.VerifyWorkingControlRef(ctx, fmt.Sprintf("activity:%d", ev+999999)); ok {
		t.Fatalf("fabricated activity ref verified")
	}
	if ok, _ := d.VerifyWorkingControlRef(ctx, "exchange:ex-1"); ok {
		t.Fatalf("exchange ref must be verified by the traffic store, not the DB")
	}
	if ok, _ := d.VerifyWorkingControlRef(ctx, "opinion:1"); ok {
		t.Fatalf("unknown ref scheme verified")
	}

	c := markReviewControl(host, task.ID, evRef, ctrlRef)
	saved, err := d.UpsertWorkingControl(ctx, c)
	if err != nil {
		t.Fatalf("upsert control: %v", err)
	}
	if saved.ID == 0 || saved.Confirmations != 1 || saved.Status != "active" || saved.RunTaskID != task.ID {
		t.Fatalf("saved control = %+v", saved)
	}
	if rem := time.Until(saved.ExpiresAt); rem < 23*time.Hour || rem > 25*time.Hour {
		t.Fatalf("default TTL not applied: expires in %v", rem)
	}
	rows, err := d.ListActiveWorkingControls(ctx, host, "", 5)
	if err != nil || len(rows) != 1 || rows[0].ID != saved.ID || rows[0].EvidenceRef != evRef || rows[0].ControlRef != ctrlRef || rows[0].Recipe.Action != "mark_review" {
		t.Fatalf("list active controls = %+v err=%v", rows, err)
	}
	// Cross-run recall: host lookup does not require the proving task id.
	rows, err = d.ListActiveWorkingControls(ctx, "svc."+host, host, 5)
	if err != nil || len(rows) != 1 {
		t.Fatalf("root-domain recall = %+v err=%v", rows, err)
	}

	// Confirmation refreshes last_confirmed and confirmations without creating a row.
	ok, err := d.ConfirmWorkingControl(ctx, saved.ID, evRef, ctrlRef)
	if err != nil || !ok {
		t.Fatalf("confirm = %v err=%v", ok, err)
	}
	rows, _ = d.ListActiveWorkingControls(ctx, host, "", 5)
	if len(rows) != 1 || rows[0].Confirmations != 2 {
		t.Fatalf("confirmation not recorded: %+v", rows)
	}

	// A later 404 on the observed control path kills it.
	n, err := d.ExpireWorkingControlsAgainst(ctx, []ObservedExchangeSignal{{
		ExchangeID: "ex-contradiction", Host: host, Method: "POST", Path: "/api/partner/v1/export", StatusCode: 404,
	}})
	if err != nil || n != 1 {
		t.Fatalf("contradiction expiry n=%d err=%v", n, err)
	}
	if rows, _ := d.ListActiveWorkingControls(ctx, host, "", 5); len(rows) != 0 {
		t.Fatalf("contradicted control still active: %+v", rows)
	}
	var status, reason string
	if err := d.QueryRow(`SELECT status,expired_reason FROM working_controls WHERE id=$1`, saved.ID).Scan(&status, &reason); err != nil || status != "expired" || !strings.Contains(reason, "404") {
		t.Fatalf("expiry state=%q reason=%q err=%v", status, reason, err)
	}

	// Fresh evidence reactivates the row and increments confirmations.
	reactivated, err := d.UpsertWorkingControl(ctx, c)
	if err != nil || reactivated.Status != "active" || reactivated.Confirmations != 3 {
		t.Fatalf("reactivation = %+v err=%v", reactivated, err)
	}
	// TTL expiry: stale controls drop out of list immediately and are recorded by the sweep.
	if _, err := d.Exec(`UPDATE working_controls SET expires_at=now()-interval '1 minute' WHERE id=$1`, saved.ID); err != nil {
		t.Fatal(err)
	}
	if rows, _ := d.ListActiveWorkingControls(ctx, host, "", 5); len(rows) != 0 {
		t.Fatalf("expired control still listed: %+v", rows)
	}
	if n, err := d.ExpireStaleWorkingControls(ctx); err != nil || n < 1 {
		t.Fatalf("TTL sweep n=%d err=%v", n, err)
	}
	if err := d.QueryRow(`SELECT status,expired_reason FROM working_controls WHERE id=$1`, saved.ID).Scan(&status, &reason); err != nil || status != "expired" || reason != "ttl_expired" {
		t.Fatalf("TTL state=%q reason=%q err=%v", status, reason, err)
	}
}

func TestHintTTLExpiryAndPromptFilter(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := context.Background()
	es := d.Exploration(task.ExplorationID)
	id, err := es.AddNode(KindHint, map[string]any{"text": "stale hint from an old round"}, 0, "active", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	var expires time.Time
	if err := d.QueryRow(`SELECT expires_at FROM exploration_nodes WHERE id=$1`, id).Scan(&expires); err != nil || expires.IsZero() {
		t.Fatalf("hint expiry not set: %v err=%v", expires, err)
	}
	if rem := time.Until(expires); rem < 29*time.Minute || rem > 31*time.Minute {
		t.Fatalf("hint TTL = %v, want ~30m", rem)
	}
	if hints, err := es.ListByKind(KindHint, 10); err != nil || len(hints) != 1 {
		t.Fatalf("fresh hint not listed: %v err=%v", hints, err)
	}
	if _, err := d.Exec(`UPDATE exploration_nodes SET expires_at=now()-interval '1 minute' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	// Expired hints disappear from prompts immediately, before the GC sweep records consumption.
	if hints, err := es.ListByKind(KindHint, 10); err != nil || len(hints) != 0 {
		t.Fatalf("expired hint still listed: %v err=%v", hints, err)
	}
	if n, err := es.ExpireStaleHints(ctx, ""); err != nil || n != 1 {
		t.Fatalf("hint GC n=%d err=%v", n, err)
	}
	var state, reason string
	if err := d.QueryRow(`SELECT state,delete_reason FROM exploration_nodes WHERE id=$1`, id).Scan(&state, &reason); err != nil || state != "consumed" || reason != "hint_ttl_expired" {
		t.Fatalf("hint state=%q reason=%q err=%v", state, reason, err)
	}
}
