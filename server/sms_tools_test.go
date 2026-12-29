package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/runctx"
)

const (
	testPhotonProject  = "pho_prj_0aaaaaaaaaaaaaaaaaaaaaaaaa"
	testPhotonResource = "pho_res_0bbbbbbbbbbbbbbbbbbbbbbbbb"
	testPhotonKey      = "pho_sk_test_key_0123456789abcdef"
)

func fakePhotonServer(t *testing.T, messageText string) (*httptest.Server, *[]string) {
	t.Helper()
	queries := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "only GET allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+testPhotonKey {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		if r.Header.Get("Photon-Version") != photonAPIVersion {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad Photon-Version"}`))
			return
		}
		wantPath := "/v1/projects/" + testPhotonProject + "/messages"
		if r.URL.Path != wantPath {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"unexpected path"}`))
			return
		}
		q := r.URL.Query()
		if q.Get("platform") != "sms" || q.Get("direction") != "received" || q.Get("resourceId") != testPhotonResource {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"missing inbound SMS filter"}`))
			return
		}
		queries = append(queries, r.URL.RawQuery)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []any{map[string]any{
				"id":         "pho_msg_test000000000000000000001",
				"platform":   "sms",
				"projectId":  testPhotonProject,
				"status":     "received",
				"createdAt":  "2026-12-29T12:00:00Z",
				"updatedAt":  "2026-12-29T12:00:01Z",
				"timestamps": map[string]string{"receivedAt": "2026-12-29T12:00:01Z"},
				"content":    map[string]string{"type": "text", "format": "plain", "text": messageText},
				"sentBy":     map[string]any{"handle": "+15551234567"},
				"receivedBy": map[string]any{"handle": "+16063660099"},
				"space":      map[string]any{"id": "pho_spc_test000000000000000000001"},
			}},
		})
	}))
	t.Cleanup(srv.Close)
	prevBase := photonAPIBase
	photonAPIBase = srv.URL
	t.Cleanup(func() { photonAPIBase = prevBase })
	return srv, &queries
}

func setTestPhotonKey(t *testing.T, pg interface{ SetSetting(string, string) error }) {
	t.Helper()
	if err := pg.SetSetting(settingPhotonAPIKey, testPhotonKey); err != nil {
		t.Fatal(err)
	}
}

func clearTestPhotonKey(t *testing.T, pg interface {
	SetSetting(string, string) error
}) {
	t.Helper()
	t.Cleanup(func() { _ = pg.SetSetting(settingPhotonAPIKey, "") })
}

func TestValidatePhotonKeyPrefixesAndOTPExtraction(t *testing.T) {
	if msg := validatePhotonAPIKey("pho_sk_abcdefghijklmnopqrstuvwxyz"); msg != "" {
		t.Fatalf("project API key rejected: %s", msg)
	}
	if msg := validatePhotonAPIKey("pho_ask_abcdefghijklmnopqrstuvwxyz"); msg != "" {
		t.Fatalf("account service key rejected: %s", msg)
	}
	if msg := validatePhotonAPIKey("sk_live_abcdefghijklmnopqrstuv"); msg == "" {
		t.Fatal("non-Photon key accepted")
	}
	if got := smsOTPCandidates("Your verification code is 482 913. It expires in 10 minutes."); len(got) == 0 || got[0] != "482913" {
		t.Fatalf("otp candidates = %v, want 482913", got)
	}
	if got := smsOTPCandidates("No code here, call +16063660099"); len(got) != 0 {
		t.Fatalf("false OTP candidates = %v", got)
	}
}

func TestPhotonSyncReadOnlyAndErrorHandling(t *testing.T) {
	e := newInsightEnv(t)
	clearTestPhotonKey(t, e.pg)
	setTestPhotonKey(t, e.pg)
	srv, queries := fakePhotonServer(t, "Your verification code is 482913")
	_ = srv
	acct := dbSMSAccount("test photon", testPhotonProject, testPhotonResource)
	acctID := saveTestSMSAccount(t, e, acct)
	t.Cleanup(func() { _, _ = e.pg.Exec(`DELETE FROM sms_accounts WHERE id=$1`, acctID) })
	row, err := e.pg.GetSMSAccount(context.Background(), acctID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.syncPhotonAccount(context.Background(), row); err != nil {
		t.Fatalf("syncPhotonAccount: %v", err)
	}
	msgs, err := e.pg.ListSMSMessages(context.Background(), acctID, dbFilterAll(), 10)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("stored messages = %d (%v)", len(msgs), err)
	}
	if msgs[0].Body != "Your verification code is 482913" || msgs[0].Sender != "+15551234567" {
		t.Fatalf("stored message = %+v", msgs[0])
	}
	row, _ = e.pg.GetSMSAccount(context.Background(), acctID)
	if row.LastSyncAt == nil || row.LastSyncError != "" {
		t.Fatalf("sync state = %+v", row)
	}
	// Second sync passes createdSince (the overlap window) and is idempotent.
	if err := e.s.syncPhotonAccount(context.Background(), row); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	if len(*queries) < 2 || !strings.Contains((*queries)[1], "createdSince=") {
		t.Fatalf("second sync query = %v, want createdSince", *queries)
	}
	msgs2, _ := e.pg.ListSMSMessages(context.Background(), acctID, dbFilterAll(), 10)
	if len(msgs2) != 1 {
		t.Fatalf("idempotent sync duplicated rows: %d", len(msgs2))
	}
	goodAt := row.LastSyncAt
	// Provider failure marks the account error while keeping the last good cache.
	photonAPIBase = "http://127.0.0.1:1"
	if err := e.s.syncPhotonAccount(context.Background(), row); err == nil {
		t.Fatal("unreachable Photon API sync unexpectedly succeeded")
	}
	failed, _ := e.pg.GetSMSAccount(context.Background(), acctID)
	if failed.LastSyncError == "" || failed.LastSyncAt == nil || goodAt == nil || !failed.LastSyncAt.Equal(*goodAt) {
		t.Fatalf("failure changed the success watermark or missed last_sync_error: got %+v (goodAt %v)", failed, goodAt)
	}
	kept, _ := e.pg.ListSMSMessages(context.Background(), acctID, dbFilterAll(), 10)
	if len(kept) != 1 || kept[0].Body != "Your verification code is 482913" {
		t.Fatalf("failed sync altered last good cache: %+v", kept)
	}
}

func TestPhotonErrorSummaryRedactsCredentials(t *testing.T) {
	raw := []byte(`{"error":"invalid key ` + testPhotonKey + `; also pho_ask_abcdefghijklmnopqrstuvwxyz"}`)
	got := photonErrorSummary(raw, testPhotonKey)
	if strings.Contains(got, testPhotonKey) || strings.Contains(got, "pho_ask_abcdefghijklmnopqrstuvwxyz") {
		t.Fatalf("error summary leaked credentials: %s", got)
	}
	if !strings.Contains(got, "<redacted photon key>") {
		t.Fatalf("error summary did not mark redaction: %s", got)
	}
	problem := []byte(`{"type":"https://photon.codes/docs/problems/project-not-found","status":404,"title":"Project Not Found","code":"PROJECT_NOT_FOUND","detail":"Project does not exist","requestId":"req_123","extension_secret":"do-not-reflect"}`)
	got = photonErrorSummary(problem, testPhotonKey)
	for _, want := range []string{"PROJECT_NOT_FOUND", "Project Not Found", "Project does not exist"} {
		if !strings.Contains(got, want) {
			t.Fatalf("problem summary = %q, missing %q", got, want)
		}
	}
	if strings.Contains(got, "do-not-reflect") || strings.Contains(got, "photon.codes/docs") {
		t.Fatalf("problem summary reflected extension fields: %q", got)
	}
}

func TestSMSWaitBaselineExcludesHistoryAndReturnsNewestNewMessage(t *testing.T) {
	e := newInsightEnv(t)
	clearTestPhotonKey(t, e.pg)
	setTestPhotonKey(t, e.pg)
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+testPhotonKey {
			http.Error(w, "bad request", http.StatusUnauthorized)
			return
		}
		n := calls.Add(1)
		items := []any{map[string]any{
			"id": "pho_msg_wait0000000000000000000001", "platform": "sms", "status": "received",
			"createdAt": "2026-12-29T12:00:00Z", "timestamps": map[string]string{"receivedAt": "2026-12-29T12:00:01Z"},
			"content": map[string]string{"type": "text", "format": "plain", "text": "old code 111111"},
			"sentBy":  map[string]any{"handle": "+15550001111"},
		}}
		if n > 1 {
			items = append(items,
				map[string]any{
					"id": "pho_msg_wait0000000000000000000002", "platform": "sms", "status": "received",
					"createdAt": "2026-12-29T12:01:00Z", "timestamps": map[string]string{"receivedAt": "2026-12-29T12:01:01Z"},
					"content": map[string]string{"type": "text", "format": "plain", "text": "new one code 222222"},
					"sentBy":  map[string]any{"handle": "+15550002222"},
				},
				map[string]any{
					"id": "pho_msg_wait0000000000000000000003", "platform": "sms", "status": "received",
					"createdAt": "2026-12-29T12:02:00Z", "timestamps": map[string]string{"receivedAt": "2026-12-29T12:02:01Z"},
					"content": map[string]string{"type": "text", "format": "plain", "text": "new two code 333333"},
					"sentBy":  map[string]any{"handle": "+15550003333"},
				},
			)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
	}))
	t.Cleanup(srv.Close)
	prevBase := photonAPIBase
	photonAPIBase = srv.URL
	t.Cleanup(func() { photonAPIBase = prevBase })
	acctID := saveTestSMSAccount(t, e, dbSMSAccount("wait baseline", testPhotonProject, testPhotonResource))
	t.Cleanup(func() { _, _ = e.pg.Exec(`DELETE FROM sms_accounts WHERE id=$1`, acctID) })
	task, err := e.pg.CreateTask("sms wait task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = e.pg.Exec(`DELETE FROM sms_task_bindings WHERE task_id=$1`, task.ID)
		_ = e.pg.DeleteTask(task.ID)
	})
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: task.ID, IntentID: 7})
	raw, _ := json.Marshal(map[string]any{"action": "wait", "wait_seconds": 3})
	res, cerr := e.s.toolSMSInbox().Call(ctx, raw, nil)
	if cerr != nil {
		t.Fatalf("tool.Call error: %v", cerr)
	}
	out := res.Flatten()
	if res.IsError || !strings.Contains(out, `"found":true`) || !strings.Contains(out, "333333") {
		t.Fatalf("wait baseline/newest output = %q (isErr=%v)", out, res.IsError)
	}
	if strings.Contains(out, "111111") || strings.Contains(out, "222222") {
		t.Fatalf("wait returned historical/older message: %q", out)
	}
	if calls.Load() < 2 {
		t.Fatalf("baseline sync + poll requests = %d, want at least 2", calls.Load())
	}
}

func TestSMSWaitDeadlineBoundsSlowProvider(t *testing.T) {
	e := newInsightEnv(t)
	clearTestPhotonKey(t, e.pg)
	setTestPhotonKey(t, e.pg)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	prevBase := photonAPIBase
	photonAPIBase = srv.URL
	t.Cleanup(func() { photonAPIBase = prevBase })
	acctID := saveTestSMSAccount(t, e, dbSMSAccount("wait deadline", testPhotonProject, testPhotonResource))
	t.Cleanup(func() { _, _ = e.pg.Exec(`DELETE FROM sms_accounts WHERE id=$1`, acctID) })
	task, err := e.pg.CreateTask("sms wait deadline task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = e.pg.Exec(`DELETE FROM sms_task_bindings WHERE task_id=$1`, task.ID)
		_ = e.pg.DeleteTask(task.ID)
	})
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: task.ID, IntentID: 8})
	raw, _ := json.Marshal(map[string]any{"action": "wait", "wait_seconds": 1})
	start := time.Now()
	res, cerr := e.s.toolSMSInbox().Call(ctx, raw, nil)
	elapsed := time.Since(start)
	if cerr != nil {
		t.Fatalf("tool.Call error: %v", cerr)
	}
	out := res.Flatten()
	if res.IsError || !strings.Contains(out, `"found":false`) {
		t.Fatalf("slow provider wait = %q (isErr=%v)", out, res.IsError)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("wait overran its 1s deadline: elapsed=%s", elapsed)
	}
}

func TestSMSListFencesLeaseReleasedDuringProviderSync(t *testing.T) {
	e := newInsightEnv(t)
	clearTestPhotonKey(t, e.pg)
	setTestPhotonKey(t, e.pg)
	acctID := saveTestSMSAccount(t, e, dbSMSAccount("fenced lease", testPhotonProject, testPhotonResource))
	t.Cleanup(func() { _, _ = e.pg.Exec(`DELETE FROM sms_accounts WHERE id=$1`, acctID) })
	taskA, err := e.pg.CreateTask("sms fence A", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := e.pg.CreateTask("sms fence B", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = e.pg.Exec(`DELETE FROM sms_task_bindings WHERE task_id IN ($1,$2)`, taskA.ID, taskB.ID)
		_ = e.pg.DeleteTask(taskA.ID)
		_ = e.pg.DeleteTask(taskB.ID)
	})
	if _, err := e.pg.ClaimSMSAccount(context.Background(), acctID, taskA.ID, "task-a", time.Hour); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := e.pg.ReleaseSMSBinding(context.Background(), acctID, taskA.ID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if _, err := e.pg.ClaimSMSAccount(context.Background(), acctID, taskB.ID, "task-b", time.Hour); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{map[string]any{
			"id": "pho_msg_fence0000000000000000000001", "platform": "sms", "status": "received",
			"createdAt": "2026-12-29T12:05:00Z", "timestamps": map[string]string{"receivedAt": "2026-12-29T12:05:01Z"},
			"content": map[string]string{"type": "text", "format": "plain", "text": "leased code 444444"},
			"sentBy":  map[string]any{"handle": "+15550004444"},
		}}})
	}))
	t.Cleanup(srv.Close)
	prevBase := photonAPIBase
	photonAPIBase = srv.URL
	t.Cleanup(func() { photonAPIBase = prevBase })
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: taskA.ID, IntentID: 9})
	raw, _ := json.Marshal(map[string]any{"action": "list"})
	res, cerr := e.s.toolSMSInbox().Call(ctx, raw, nil)
	if cerr != nil {
		t.Fatalf("tool.Call error: %v", cerr)
	}
	out := res.Flatten()
	if !res.IsError || !strings.Contains(out, "lease was released or expired") {
		t.Fatalf("mid-sync lease loss = %q (isErr=%v), want fence error", out, res.IsError)
	}
	if strings.Contains(out, "444444") {
		t.Fatalf("released task received the new owner's message: %q", out)
	}
	owner, err := e.pg.GetSMSAccount(context.Background(), acctID)
	if err != nil || owner.BoundTaskID == nil || *owner.BoundTaskID != taskB.ID {
		t.Fatalf("account owner after fence = %+v (%v), want task %d", owner, err, taskB.ID)
	}
}

func TestPhotonSyncPaginatesUntilNextPageTokenIsEmpty(t *testing.T) {
	e := newInsightEnv(t)
	clearTestPhotonKey(t, e.pg)
	setTestPhotonKey(t, e.pg)
	pageTokens := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+testPhotonKey {
			http.Error(w, "bad request", http.StatusUnauthorized)
			return
		}
		token := r.URL.Query().Get("pageToken")
		pageTokens = append(pageTokens, token)
		items := []any{}
		next := ""
		if token == "" {
			items = append(items, map[string]any{
				"id": "pho_msg_page0000000000000000000001", "platform": "sms", "status": "received",
				"createdAt": "2026-12-29T12:00:00Z", "timestamps": map[string]string{"receivedAt": "2026-12-29T12:00:01Z"},
				"content": map[string]string{"type": "text", "format": "plain", "text": "first page code 111111"},
				"sentBy":  map[string]any{"handle": "+15550001111"},
			})
			next = "opaque.first"
		} else if token == "opaque.first" {
			items = append(items, map[string]any{
				"id": "pho_msg_page0000000000000000000002", "platform": "sms", "status": "received",
				"createdAt": "2026-12-29T11:59:00Z", "timestamps": map[string]string{"receivedAt": "2026-12-29T11:59:01Z"},
				"content": map[string]string{"type": "text", "format": "plain", "text": "second page code 222222"},
				"sentBy":  map[string]any{"handle": "+15550002222"},
			})
		} else {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unexpected pageToken"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items, "nextPageToken": next})
	}))
	t.Cleanup(srv.Close)
	prevBase := photonAPIBase
	photonAPIBase = srv.URL
	t.Cleanup(func() { photonAPIBase = prevBase })
	acct := dbSMSAccount("paged photon", testPhotonProject, testPhotonResource)
	acctID := saveTestSMSAccount(t, e, acct)
	t.Cleanup(func() { _, _ = e.pg.Exec(`DELETE FROM sms_accounts WHERE id=$1`, acctID) })
	row, err := e.pg.GetSMSAccount(context.Background(), acctID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.syncPhotonAccount(context.Background(), row); err != nil {
		t.Fatalf("paginated sync: %v", err)
	}
	msgs, err := e.pg.ListSMSMessages(context.Background(), acctID, dbFilterAll(), 10)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("paginated messages = %d (%v)", len(msgs), err)
	}
	if len(pageTokens) != 2 || pageTokens[0] != "" || pageTokens[1] != "opaque.first" {
		t.Fatalf("pageToken sequence = %v", pageTokens)
	}
}

func dbFilterAll() db.SMSMessageFilter { return db.SMSMessageFilter{} }
func dbSMSAccount(label, projectID, resourceID string) *db.SMSAccount {
	return &db.SMSAccount{Label: label, PhoneE164: "+16063660099", ProjectID: projectID, ResourceID: resourceID, Enabled: true}
}
func saveTestSMSAccount(t *testing.T, e *insightEnv, a *db.SMSAccount) int64 {
	t.Helper()
	if err := e.pg.SaveSMSAccount(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	return a.ID
}

func TestSMSInboxToolTaskScopeReadOnly(t *testing.T) {
	e := newInsightEnv(t)
	clearTestPhotonKey(t, e.pg)
	setTestPhotonKey(t, e.pg)
	fakePhotonServer(t, "Your code is 482913")
	acctID := saveTestSMSAccount(t, e, dbSMSAccount("phone one", testPhotonProject, testPhotonResource))
	t.Cleanup(func() { _, _ = e.pg.Exec(`DELETE FROM sms_accounts WHERE id=$1`, acctID) })
	taskA, err := e.pg.CreateTask("sms task A", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := e.pg.CreateTask("sms task B", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = e.pg.Exec(`DELETE FROM sms_task_bindings WHERE task_id IN ($1,$2)`, taskA.ID, taskB.ID)
		_ = e.pg.DeleteTask(taskA.ID)
		_ = e.pg.DeleteTask(taskB.ID)
	})
	ctxA := runctx.With(context.Background(), runctx.Info{TaskID: taskA.ID, IntentID: 11})
	ctxB := runctx.With(context.Background(), runctx.Info{TaskID: taskB.ID, IntentID: 22})
	tool := e.s.toolSMSInbox()
	call := func(ctx context.Context, args map[string]any) (string, bool) {
		raw, _ := json.Marshal(args)
		res, cerr := tool.Call(ctx, raw, nil)
		if cerr != nil {
			t.Fatalf("tool.Call error: %v", cerr)
		}
		return res.Flatten(), res.IsError
	}
	// list auto-claims the sole available account.
	flat, isErr := call(ctxA, map[string]any{"action": "list"})
	if isErr {
		t.Fatalf("list failed: %s", flat)
	}
	var out struct {
		Action   string           `json:"action"`
		ReadOnly bool             `json:"read_only"`
		Messages []map[string]any `json:"messages"`
	}
	if err := json.Unmarshal([]byte(flat), &out); err != nil {
		t.Fatalf("decode list: %v (%s)", err, flat)
	}
	if out.Action != "list" || !out.ReadOnly || len(out.Messages) != 1 {
		t.Fatalf("list output = %+v", out)
	}
	body, _ := out.Messages[0]["body"].(string)
	if !strings.Contains(body, "482913") || !strings.Contains(body, "<UNTRUSTED_TARGET_DATA") {
		t.Fatalf("message body = %q, want fenced body with code", body)
	}
	otp, _ := out.Messages[0]["otp_candidates"].([]any)
	if len(otp) != 1 || otp[0] != "482913" {
		t.Fatalf("otp candidates = %v", otp)
	}
	msgID, _ := out.Messages[0]["message_id"].(string)
	// Task B cannot see or access the account held by task A.
	flatB, isErrB := call(ctxB, map[string]any{"action": "accounts"})
	if isErrB || !strings.Contains(flatB, `"other_task_accounts":1`) || strings.Contains(flatB, "phone one") {
		t.Fatalf("accounts for B = %s", flatB)
	}
	flatBList, isErrBList := call(ctxB, map[string]any{"action": "list"})
	if !isErrBList || !strings.Contains(flatBList, "no SMS account is available") {
		t.Fatalf("task B list = %q (isErr=%v), want unavailable", flatBList, isErrBList)
	}
	// get by message id works for the owner and returns the same fenced body.
	flatGet, isErrGet := call(ctxA, map[string]any{"action": "get", "message_id": msgID})
	if isErrGet || !strings.Contains(flatGet, "482913") {
		t.Fatalf("get = %s", flatGet)
	}
	// wait with include_existing returns the cached matching message immediately.
	flatWait, isErrWait := call(ctxA, map[string]any{"action": "wait", "wait_seconds": 1, "include_existing": true, "sender_contains": "555123"})
	if isErrWait || !strings.Contains(flatWait, `"found":true`) || !strings.Contains(flatWait, "482913") {
		t.Fatalf("wait = %s", flatWait)
	}
	// Release A, then B can claim the same account.
	flatRel, isErrRel := call(ctxA, map[string]any{"action": "release"})
	if isErrRel || !strings.Contains(flatRel, `"released":true`) {
		t.Fatalf("release = %s", flatRel)
	}
	flatClaimB, isErrClaimB := call(ctxB, map[string]any{"action": "claim"})
	if isErrClaimB || !strings.Contains(flatClaimB, "phone one") {
		t.Fatalf("claim B = %s", flatClaimB)
	}
	// Sending is not an action; no send path exists.
	flatSend, isErrSend := call(ctxB, map[string]any{"action": "send"})
	if !isErrSend {
		t.Fatalf("send action unexpectedly allowed: %s", flatSend)
	}
}

func TestSeedSMSToolsBindsReadOnlyInboxForTaskAgents(t *testing.T) {
	e := newInsightEnv(t)
	original, err := e.pg.GetTool(smsInboxToolName)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if original != nil {
			_ = e.pg.UpsertToolForce(original.Key, original.Description, original.Schema, mustJSON(original.Agents))
		} else {
			_, _ = e.pg.Exec(`DELETE FROM tools WHERE key=$1`, smsInboxToolName)
		}
	})
	// SeedTool is first-insert-only, so simulate a fresh install for this default
	// binding check rather than depending on whatever earlier tests left behind.
	if _, err := e.pg.Exec(`DELETE FROM tools WHERE key=$1`, smsInboxToolName); err != nil {
		t.Fatal(err)
	}
	e.s.seedSMSTools()
	row, err := e.pg.GetTool(smsInboxToolName)
	if err != nil || row == nil {
		t.Fatalf("sms_inbox row = %v (%v)", row, err)
	}
	if !row.Enabled || row.Deferred {
		t.Fatalf("sms_inbox enabled=%v deferred=%v, want enabled and non-deferred", row.Enabled, row.Deferred)
	}
	want := []string{"worker", "planner", "triager", "pentest", "mobile_pentest"}
	for _, a := range want {
		found := false
		for _, got := range row.Agents {
			if got == a {
				found = true
			}
		}
		if !found {
			t.Fatalf("sms_inbox agents = %v, missing %s", row.Agents, a)
		}
	}
}
