package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSMSSettingsAPIValidatesKeyAndNeverEchoesIt(t *testing.T) {
	e := newInsightEnv(t)
	clearTestPhotonKey(t, e.pg)
	put := func(key string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(map[string]any{"api_key": key})
		req := httptest.NewRequest(http.MethodPut, "/api/sms/settings", bytes.NewReader(raw))
		rec := httptest.NewRecorder()
		e.s.smsSettingsPut(rec, req)
		return rec
	}
	rec := put("not-a-photon-key")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid key = %d (%s)", rec.Code, rec.Body.String())
	}
	projectKey := "pho_sk_test_project_key_0123456789"
	rec = put(projectKey)
	if rec.Code != http.StatusOK {
		t.Fatalf("project key = %d (%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), projectKey) {
		t.Fatalf("settings response leaked the Photon key: %s", rec.Body.String())
	}
	var out struct {
		APIKeySet bool `json:"api_key_set"`
		ReadOnly  bool `json:"read_only"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !out.APIKeySet || !out.ReadOnly {
		t.Fatalf("settings payload = %+v (%v)", out, err)
	}
	got, ok, err := e.pg.GetSetting(settingPhotonAPIKey)
	if err != nil || !ok || got != projectKey {
		t.Fatalf("stored key = %q,%v,%v", got, ok, err)
	}
	// Clearing works and flips api_key_set off.
	rec = put("")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"api_key_set":true`) {
		t.Fatalf("clear key = %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestSMSAccountAPIValidationAndSync(t *testing.T) {
	e := newInsightEnv(t)
	clearTestPhotonKey(t, e.pg)
	setTestPhotonKey(t, e.pg)
	fakePhotonServer(t, "Your verification code is 112233")

	saveReq := func(body map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/sms/accounts", bytes.NewReader(raw))
		rec := httptest.NewRecorder()
		e.s.smsAccountSave(rec, req)
		return rec
	}
	bad := saveReq(map[string]any{"label": "bad", "project_id": "nope", "resource_id": testPhotonResource})
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid project id = %d (%s)", bad.Code, bad.Body.String())
	}
	badPhone := saveReq(map[string]any{"label": "bad phone", "phone_e164": "6063660099", "project_id": testPhotonProject, "resource_id": testPhotonResource})
	if badPhone.Code != http.StatusBadRequest {
		t.Fatalf("invalid phone = %d (%s)", badPhone.Code, badPhone.Body.String())
	}
	rec := saveReq(map[string]any{
		"label": "Owned US test phone", "phone_e164": "+16063660099",
		"project_id": testPhotonProject, "resource_id": testPhotonResource,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("save account = %d (%s)", rec.Code, rec.Body.String())
	}
	var saved struct {
		Account struct {
			ID int64 `json:"id"`
		} `json:"account"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil || saved.Account.ID <= 0 {
		t.Fatalf("save account body = %s (%v)", rec.Body.String(), err)
	}
	id := saved.Account.ID
	t.Cleanup(func() { _, _ = e.pg.Exec(`DELETE FROM sms_accounts WHERE id=$1`, id) })

	// The same provider coordinates cannot be registered twice.
	dup := saveReq(map[string]any{
		"label": "Duplicate phone", "phone_e164": "+16063660099",
		"project_id": testPhotonProject, "resource_id": testPhotonResource,
	})
	if dup.Code != http.StatusConflict {
		t.Fatalf("duplicate account = %d (%s)", dup.Code, dup.Body.String())
	}

	// Sync through the route: reads GET messages and caches them.
	syncReq := httptest.NewRequest(http.MethodPost, "/api/sms/accounts/"+itoaTest(id)+"/sync", nil)
	syncReq.SetPathValue("id", itoaTest(id))
	syncRec := httptest.NewRecorder()
	e.s.smsAccountSync(syncRec, syncReq)
	if syncRec.Code != http.StatusOK {
		t.Fatalf("sync = %d (%s)", syncRec.Code, syncRec.Body.String())
	}
	var synced struct {
		Messages []struct {
			MessageID string `json:"message_id"`
			Body      string `json:"body"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(syncRec.Body.Bytes(), &synced); err != nil || len(synced.Messages) != 1 || !strings.Contains(synced.Messages[0].Body, "112233") {
		t.Fatalf("sync payload = %s (%v)", syncRec.Body.String(), err)
	}
	// Operator message list returns cached messages without a task binding.
	msgReq := httptest.NewRequest(http.MethodGet, "/api/sms/accounts/"+itoaTest(id)+"/messages", nil)
	msgReq.SetPathValue("id", itoaTest(id))
	msgRec := httptest.NewRecorder()
	e.s.smsAccountMessages(msgRec, msgReq)
	if msgRec.Code != http.StatusOK || !strings.Contains(msgRec.Body.String(), "112233") {
		t.Fatalf("messages = %d (%s)", msgRec.Code, msgRec.Body.String())
	}
	// Delete removes the account and cached messages.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/sms/accounts/"+itoaTest(id), nil)
	delReq.SetPathValue("id", itoaTest(id))
	delRec := httptest.NewRecorder()
	e.s.smsAccountDelete(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete = %d (%s)", delRec.Code, delRec.Body.String())
	}
	var count int
	if err := e.pg.QueryRow(`SELECT count(*) FROM sms_messages WHERE account_id=$1`, id).Scan(&count); err != nil || count != 0 {
		t.Fatalf("cascade messages = %d (%v)", count, err)
	}
}

func TestPhotonClientRejectsSendAndBadOrigin(t *testing.T) {
	e := newInsightEnv(t)
	ctx := context.Background()
	// No send method exists on the client; verify the shipped operations are GET-only
	// by checking the list request with a bad origin never reaches the network.
	prev := photonAPIBase
	photonAPIBase = "https://evil.example"
	t.Cleanup(func() { photonAPIBase = prev })
	if _, err := e.s.photonListMessages(ctx, "pho_sk_x", testPhotonProject, testPhotonResource, time.Time{}); err == nil || !strings.Contains(err.Error(), "not allowlisted") {
		t.Fatalf("bad photon origin error = %v, want allowlist refusal", err)
	}
}
