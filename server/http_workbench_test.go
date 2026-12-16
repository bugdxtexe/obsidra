package server

import (
	"strings"
	"testing"
)

func TestHTTPWorkbenchSessionRedactionAndRingIsolation(t *testing.T) {
	st := newHTTPWorkbenchStore()
	summary := st.setSession(10, "user_a", map[string]string{
		"X-API-Key": "secret-key-999",
		"Origin":    "https://app.example.com",
	}, "jwt_secret_token_abc", "https://app.example.com", map[string]string{"sid": "cookie_val"}, false)

	hdrs, _ := summary["headers"].(map[string]string)
	if strings.Contains(hdrs["Authorization"], "jwt_secret_token_abc") || strings.Contains(hdrs["X-API-Key"], "secret-key-999") {
		t.Fatalf("session summary leaked credentials: %+v", hdrs)
	}
	if hdrs["Origin"] != "https://app.example.com" {
		t.Fatalf("non-secret Origin header should remain readable: %+v", hdrs)
	}

	// Record response for task 10 and verify task 11 cannot read it.
	id := st.recordResponse(&recordedHTTPResponse{TaskID: 10, Session: "user_a", Status: 200, Body: `{"id":1}`, SHA256: "aaa"})
	if st.lookupResponse(10, id) == nil {
		t.Fatalf("task 10 could not look up its own %s", id)
	}
	if st.lookupResponse(11, id) != nil {
		t.Fatalf("task 11 leaked task 10 response %s", id)
	}
}

func TestStructuredResponseDiffDetectsBOLAAndAuthzDenial(t *testing.T) {
	// Case 1: Identical 200 across two different sessions -> BOLA alert
	owner := &recordedHTTPResponse{
		ID: "hr-1", Session: "user_a", Status: 200, BodyBytes: 64, SHA256: "samehash",
		Headers: map[string]string{"Content-Type": "application/json", "Date": "Fri, 04 Dec 2026 10:00:00 GMT"},
		Body:    `{"user_id":101,"email":"victim@corp.test","balance":9500}`,
	}
	crossBOLA := &recordedHTTPResponse{
		ID: "hr-2", Session: "user_b", Status: 200, BodyBytes: 64, SHA256: "samehash",
		Headers: map[string]string{"Content-Type": "application/json", "Date": "Fri, 04 Dec 2026 10:00:05 GMT"},
		Body:    `{"user_id":101,"email":"victim@corp.test","balance":9500}`,
	}
	diff1 := computeStructuredResponseDiff(owner, crossBOLA)
	if diff1["authz_signal"] != "IDENTICAL_2XX_ACROSS_DIFFERENT_SESSIONS_CHECK_BOLA" {
		t.Fatalf("expected BOLA identical-2xx signal, got %+v", diff1)
	}
	if diff1["semantic_verdict"] != "IDENTICAL" {
		t.Fatalf("expected IDENTICAL semantic verdict, got %+v", diff1)
	}
	if hdrDiffs, _ := diff1["header_diffs"].(map[string]map[string]string); len(hdrDiffs) != 0 {
		t.Fatalf("volatile Date header should be ignored, got %+v", hdrDiffs)
	}

	// Case 2: Both 200 with identical JSON schema and different user fields
	otherObj := &recordedHTTPResponse{
		ID: "hr-3", Session: "user_b", Status: 200, BodyBytes: 66, SHA256: "diffhash",
		Body: `{"user_id":202,"email":"attacker@corp.test","balance":10}`,
	}
	diff2 := computeStructuredResponseDiff(owner, otherObj)
	if diff2["authz_signal"] != "BOTH_2XX_SAME_SCHEMA_DIFFERENT_DATA_CHECK_BOLA" {
		t.Fatalf("expected same-schema diff signal, got %+v", diff2)
	}
	if diff2["semantic_verdict"] != "CROSSED_CANDIDATE" {
		t.Fatalf("expected CROSSED_CANDIDATE semantic verdict, got %+v", diff2)
	}
	changed, _ := diff2["json_changed_fields"].(map[string]map[string]string)
	if changed["email"]["a"] != "victim@corp.test" || changed["email"]["b"] != "attacker@corp.test" {
		t.Fatalf("expected email diff, got %+v", changed)
	}

	// Case 3: Owner 200 vs cross-user 403 -> properly denied
	denied := &recordedHTTPResponse{
		ID: "hr-4", Session: "user_b", Status: 403, BodyBytes: 22, SHA256: "errhash",
		Body: `{"error":"forbidden"}`,
	}
	diff3 := computeStructuredResponseDiff(owner, denied)
	if diff3["authz_signal"] != "B_DENIED_OR_NOT_FOUND" {
		t.Fatalf("expected B_DENIED_OR_NOT_FOUND, got %+v", diff3)
	}
	if diff3["semantic_verdict"] != "DENIED_B" {
		t.Fatalf("expected DENIED_B semantic verdict, got %+v", diff3)
	}
	if diff3["kill_signature"] != "authorization_holds" {
		t.Fatalf("expected authorization_holds kill signature, got %+v", diff3)
	}
	if dims, _ := diff3["pivot_dimensions"].([]string); len(dims) == 0 {
		t.Fatalf("expected pivot dimensions for authorization_holds, got %+v", diff3)
	}

	masked := &recordedHTTPResponse{
		ID: "hr-5", Session: "user_b", Status: 200, BodyBytes: 70, SHA256: "maskedhash",
		Body: `{"user_id":101,"email":"v***@corp.test","balance":9500}`,
	}
	diff4 := computeStructuredResponseDiff(owner, masked)
	if diff4["semantic_verdict"] != "MASKED_B" || diff4["kill_signature"] != "masked_data" {
		t.Fatalf("expected MASKED_B/masked_data, got %+v", diff4)
	}

	empty := &recordedHTTPResponse{
		ID: "hr-6", Session: "user_b", Status: 200, BodyBytes: 2, SHA256: "emptyhash",
		Body: `{}`,
	}
	diff5 := computeStructuredResponseDiff(owner, empty)
	if diff5["semantic_verdict"] != "EMPTY_B" || diff5["kill_signature"] != "empty_response" || diff5["skip_similar"] != true {
		t.Fatalf("expected EMPTY_B/empty_response/skip_similar, got %+v", diff5)
	}

	ownSubset := &recordedHTTPResponse{
		ID: "hr-7", Session: "user_b", Status: 200, BodyBytes: 40, SHA256: "subset",
		Body: `{"user_id":101}`,
	}
	diff6 := computeStructuredResponseDiff(owner, ownSubset)
	if diff6["semantic_verdict"] != "ECHO_B" {
		t.Fatalf("expected ECHO_B semantic verdict, got %+v", diff6)
	}

	shell := &recordedHTTPResponse{
		ID: "hr-8", Session: "user_b", Status: 200, BodyBytes: 100, SHA256: "shell",
		Headers: map[string]string{"Content-Type": "text/html"},
		Body:    `<html><body><div id="root"></div><script src="/main.js"></script></body></html>`,
	}
	diff7 := computeStructuredResponseDiff(owner, shell)
	if diff7["semantic_verdict"] != "SPA_SHELL_B" || diff7["kill_signature"] != "spa_shell" || diff7["skip_similar"] != true {
		t.Fatalf("expected SPA_SHELL_B/spa_shell/skip_similar, got %+v", diff7)
	}
}
