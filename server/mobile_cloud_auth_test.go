package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func deleteMobileAuthSettings(t *testing.T, f *apiFixture) {
	t.Helper()
	_, _ = f.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2,$3,$4,$5,$6,$7)`,
		settingMobileVSPhoneToken, settingMobileVSPhoneUserID,
		settingMobileVSPhoneAccessKey, settingMobileVSPhoneSecretKey,
		settingMobileDeviceAgentURL, settingMobileDeviceAgentToken,
		settingMobileDevicePreference)
}

func TestVSPhoneAKSKListSignsRequestAndPrefersAKSK(t *testing.T) {
	f := newAPIFixture(t)
	deleteMobileAuthSettings(t, f)
	t.Cleanup(func() { deleteMobileAuthSettings(t, f) })
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}

	const ak, sk = "AK_TEST_NEVER_ECHO", "SK_TEST_NEVER_ECHO"
	var gotPath, gotAK, gotTS, gotSign, gotBody string
	fakeVS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAK = r.Header.Get("X-Access-Key")
		gotTS = r.Header.Get("X-Timestamp")
		gotSign = r.Header.Get("X-Sign")
		raw, _ := io.ReadAll(r.Body)
		gotBody = string(raw)
		if r.Method != http.MethodPost || r.URL.Path != "/vsphone/api/padApi/infos" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		if r.Header.Get("X-Access-Key") != ak {
			http.Error(w, "bad access key", http.StatusUnauthorized)
			return
		}
		sum := sha256.Sum256([]byte(sk + gotTS + gotPath + gotBody))
		if gotSign != fmt.Sprintf("%x", sum) {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 200, "msg": "success",
			"data": map[string]any{
				"page": 1, "rows": 100, "total": 1, "totalPage": 1,
				"pageData": []map[string]any{{"padCode": "ACP2509293QD0WT2", "imageVersion": "android17", "padStatus": 10}},
			},
		})
	}))
	defer fakeVS.Close()

	webHits := 0
	fakeWeb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webHits++
		http.Error(w, "web token must not be used while AK/SK succeeds", http.StatusUnauthorized)
	}))
	defer fakeWeb.Close()

	prevAKSKBase, prevWebHost := vsphoneAKSKBase, vsphoneWebHost
	vsphoneAKSKBase, vsphoneWebHost = fakeVS.URL, fakeWeb.URL
	t.Cleanup(func() { vsphoneAKSKBase, vsphoneWebHost = prevAKSKBase, prevWebHost })

	_ = f.pg.SetSetting(settingMobileVSPhoneAccessKey, ak)
	_ = f.pg.SetSetting(settingMobileVSPhoneSecretKey, sk)
	_ = f.pg.SetSetting(settingMobileVSPhoneToken, "EXPIRED_WEB_TOKEN")
	_ = f.pg.SetSetting(settingMobileVSPhoneUserID, "59334283")

	mux := http.NewServeMux()
	s.registerMobileCloudRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/vsphone/list", strings.NewReader(`{}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		OK    bool             `json:"ok"`
		Count int              `json:"count"`
		Pads  []map[string]any `json:"pads"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !out.OK || out.Count != 1 || len(out.Pads) != 1 {
		t.Fatalf("list payload=%s err=%v", rec.Body.String(), err)
	}
	if out.Pads[0]["pad_code"] != "ACP2509293QD0WT2" || out.Pads[0]["android_version"] != "17" {
		t.Fatalf("pad mapping=%+v", out.Pads[0])
	}
	if gotAK != ak || gotPath != "/vsphone/api/padApi/infos" || gotBody != `{"page":1,"rows":100}` {
		t.Fatalf("AK/SK request headers/body mismatch ak=%q path=%q body=%q", gotAK, gotPath, gotBody)
	}
	if webHits != 0 {
		t.Fatalf("web-token endpoint was called %d times despite AK/SK success", webHits)
	}
	for _, secret := range []string{ak, sk, "EXPIRED_WEB_TOKEN"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("list response leaked credential %q: %s", secret, rec.Body.String())
		}
	}
}

func TestVSPhoneListFallsBackToWebTokenWhenAKSKExpiresOrFails(t *testing.T) {
	f := newAPIFixture(t)
	deleteMobileAuthSettings(t, f)
	t.Cleanup(func() { deleteMobileAuthSettings(t, f) })
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}

	fakeAKSK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 2017, "msg": "Login expired, please log in again"})
	}))
	defer fakeAKSK.Close()
	var webToken string
	fakeWeb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webToken = r.Header.Get("Token")
		if r.URL.Path != "/vsphone/api/userEquipment/list" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 200, "msg": "success",
			"data": []any{map[string]any{"userPads": []map[string]any{{
				"padCode": "ACP2509293QD0WT2", "configName": "VIP", "androidVersion": "13",
				"armCountryMsg": "Hong Kong", "countryCode": "HK", "status": 10,
			}}}},
		})
	}))
	defer fakeWeb.Close()
	prevAKSKBase, prevWebHost := vsphoneAKSKBase, vsphoneWebHost
	vsphoneAKSKBase, vsphoneWebHost = fakeAKSK.URL, fakeWeb.URL
	t.Cleanup(func() { vsphoneAKSKBase, vsphoneWebHost = prevAKSKBase, prevWebHost })

	_ = f.pg.SetSetting(settingMobileVSPhoneAccessKey, "AK_TEST")
	_ = f.pg.SetSetting(settingMobileVSPhoneSecretKey, "SK_TEST")
	_ = f.pg.SetSetting(settingMobileVSPhoneToken, "WEB_FALLBACK_TOKEN")
	_ = f.pg.SetSetting(settingMobileVSPhoneUserID, "59334283")

	mux := http.NewServeMux()
	s.registerMobileCloudRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/vsphone/list", strings.NewReader(`{}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ACP2509293QD0WT2") {
		t.Fatalf("fallback list status=%d body=%s", rec.Code, rec.Body.String())
	}
	if webToken != "WEB_FALLBACK_TOKEN" {
		t.Fatalf("web fallback Token header=%q", webToken)
	}
	if strings.Contains(rec.Body.String(), "WEB_FALLBACK_TOKEN") {
		t.Fatalf("fallback list echoed web token: %s", rec.Body.String())
	}
}

func TestVSPhoneRefreshPrefersAKSKAndRegistersFreshCredentials(t *testing.T) {
	f := newAPIFixture(t)
	deleteMobileAuthSettings(t, f)
	t.Cleanup(func() { deleteMobileAuthSettings(t, f) })
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}

	var adbTokenHeader, adbBody, openBody string
	var vsPaths []string
	fakeVS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		adbTokenHeader = r.Header.Get("Token")
		raw, _ := io.ReadAll(r.Body)
		vsPaths = append(vsPaths, r.URL.Path)
		switch r.URL.Path {
		case "/vsphone/api/padApi/openOnlineAdb":
			openBody = string(raw)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 200, "msg": "success",
				"data": []map[string]any{{"padCode": "ACP2509293QD0WT2", "taskResult": "success", "taskStatus": 3}},
			})
			return
		case "/vsphone/api/padApi/adb":
			adbBody = string(raw)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 200, "msg": "success",
				"data": map[string]any{
					"command":    "ssh s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
					"key":        "FRESH_SSH_KEY==",
					"expireTime": "2026-12-29 15:00:00",
				},
			})
			return
		default:
			http.NotFound(w, r)
			return
		}
	}))
	defer fakeVS.Close()
	prevBase, prevSleep := vsphoneAKSKBase, vsphoneAKSKRetrySleep
	vsphoneAKSKBase = fakeVS.URL
	vsphoneAKSKRetrySleep = 0
	t.Cleanup(func() { vsphoneAKSKBase, vsphoneAKSKRetrySleep = prevBase, prevSleep })

	var regPayload map[string]any
	fakeAgent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cloud/register" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&regPayload)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "device": map[string]any{"id": "ACP2509293QD0WT2"}})
	}))
	defer fakeAgent.Close()
	_ = f.pg.SetSetting(settingMobileDeviceAgentURL, fakeAgent.URL)
	_ = f.pg.SetSetting(settingMobileVSPhoneAccessKey, "AK_TEST")
	_ = f.pg.SetSetting(settingMobileVSPhoneSecretKey, "SK_TEST")
	_ = f.pg.SetSetting(settingMobileVSPhoneToken, "EXPIRED_WEB_TOKEN")

	mux := http.NewServeMux()
	s.registerMobileCloudRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/vsphone/refresh",
		strings.NewReader(`{"pad_code":"ACP2509293QD0WT2","connect":true}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh status=%d body=%s", rec.Code, rec.Body.String())
	}
	if adbTokenHeader != "" {
		t.Fatalf("AK/SK refresh unexpectedly sent web Token header")
	}
	if len(vsPaths) < 2 || vsPaths[0] != "/vsphone/api/padApi/openOnlineAdb" || vsPaths[1] != "/vsphone/api/padApi/adb" {
		t.Fatalf("AK/SK refresh paths=%v, want openOnlineAdb before adb", vsPaths)
	}
	if openBody != `{"openStatus":1,"padCodes":["ACP2509293QD0WT2"]}` {
		t.Fatalf("AK/SK openOnlineAdb body=%q", openBody)
	}
	if adbBody != `{"enable":true,"expireMinutes":10080,"padCode":"ACP2509293QD0WT2"}` {
		t.Fatalf("AK/SK padAdb body=%q", adbBody)
	}
	if regPayload["ssh_command"] != "ssh s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf" ||
		regPayload["ssh_key"] != "FRESH_SSH_KEY==" || regPayload["expire_at"] != "2026-12-29 15:00:00" {
		t.Fatalf("register payload=%+v", regPayload)
	}
	for _, secret := range []string{"FRESH_SSH_KEY==", "AK_TEST", "SK_TEST", "EXPIRED_WEB_TOKEN"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("refresh response leaked secret %q: %s", secret, rec.Body.String())
		}
	}
}

func TestVSPhoneRefreshFallsBackToWebTokenWhenAKSKFails(t *testing.T) {
	f := newAPIFixture(t)
	deleteMobileAuthSettings(t, f)
	t.Cleanup(func() { deleteMobileAuthSettings(t, f) })
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}

	fakeAKSK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 2017, "msg": "Login expired, please log in again"})
	}))
	defer fakeAKSK.Close()
	var webToken string
	fakeWeb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webToken = r.Header.Get("Token")
		if r.URL.Path != "/vsphone/api/userEquipment/padAdb" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 200, "msg": "success",
			"data": map[string]any{
				"command":    "ssh s@129.227.134.130 -p 1824 -L 63832:localhost:1 -Nf",
				"key":        "WEB_FALLBACK_KEY==",
				"expireTime": "2026-12-29 17:00:00",
			},
		})
	}))
	defer fakeWeb.Close()
	prevAKSKBase, prevWebHost := vsphoneAKSKBase, vsphoneWebHost
	vsphoneAKSKBase, vsphoneWebHost = fakeAKSK.URL, fakeWeb.URL
	t.Cleanup(func() { vsphoneAKSKBase, vsphoneWebHost = prevAKSKBase, prevWebHost })

	var regPayload map[string]any
	fakeAgent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cloud/register" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&regPayload)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer fakeAgent.Close()
	_ = f.pg.SetSetting(settingMobileDeviceAgentURL, fakeAgent.URL)
	_ = f.pg.SetSetting(settingMobileVSPhoneAccessKey, "AK_FAIL_TEST")
	_ = f.pg.SetSetting(settingMobileVSPhoneSecretKey, "SK_FAIL_TEST")
	_ = f.pg.SetSetting(settingMobileVSPhoneToken, "WEB_TOKEN_TEST")

	mux := http.NewServeMux()
	s.registerMobileCloudRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/vsphone/refresh",
		strings.NewReader(`{"pad_code":"ACP2509293QD0WT2","connect":false}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("fallback refresh status=%d body=%s", rec.Code, rec.Body.String())
	}
	if webToken != "WEB_TOKEN_TEST" || regPayload["ssh_key"] != "WEB_FALLBACK_KEY==" {
		t.Fatalf("fallback webToken=%q register=%+v", webToken, regPayload)
	}
	for _, secret := range []string{"WEB_TOKEN_TEST", "WEB_FALLBACK_KEY=="} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("refresh response leaked %q", secret)
		}
	}
}

func TestVSPhoneRefreshStalePadDoesNotFallbackToExpiredWebToken(t *testing.T) {
	f := newAPIFixture(t)
	deleteMobileAuthSettings(t, f)
	t.Cleanup(func() { deleteMobileAuthSettings(t, f) })
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}

	fakeAKSK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 2020, "msg": "Instance not found"})
	}))
	defer fakeAKSK.Close()
	webCalls := 0
	fakeWeb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webCalls++
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 2017, "msg": "Login expired, please log in again"})
	}))
	defer fakeWeb.Close()
	prevAKSKBase, prevWebHost, prevSleep := vsphoneAKSKBase, vsphoneWebHost, vsphoneAKSKRetrySleep
	vsphoneAKSKBase, vsphoneWebHost, vsphoneAKSKRetrySleep = fakeAKSK.URL, fakeWeb.URL, 0
	t.Cleanup(func() {
		vsphoneAKSKBase, vsphoneWebHost, vsphoneAKSKRetrySleep = prevAKSKBase, prevWebHost, prevSleep
	})
	_ = f.pg.SetSetting(settingMobileDeviceAgentURL, fakeAKSK.URL)
	_ = f.pg.SetSetting(settingMobileVSPhoneAccessKey, "AK_TEST")
	_ = f.pg.SetSetting(settingMobileVSPhoneSecretKey, "SK_TEST")
	_ = f.pg.SetSetting(settingMobileVSPhoneToken, "EXPIRED_WEB_TOKEN")

	mux := http.NewServeMux()
	s.registerMobileCloudRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/vsphone/refresh",
		strings.NewReader(`{"pad_code":"STALE_PAD","connect":false}`)))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("stale pad refresh status=%d body=%s, want 502", rec.Code, rec.Body.String())
	}
	if webCalls != 0 {
		t.Fatalf("stale pad refresh called expired web token %d times", webCalls)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Instance not found") || strings.Contains(body, "Login expired") {
		t.Fatalf("stale pad refresh body = %s, want clean Instance not found without Login expired", body)
	}
}

func TestMobileVSPhoneSyncForwardsAKSKWithoutTokenOrLeak(t *testing.T) {
	f := newAPIFixture(t)
	deleteMobileAuthSettings(t, f)
	t.Cleanup(func() { deleteMobileAuthSettings(t, f) })
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}

	var got map[string]any
	fakeAgent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cloud/vsphone/sync" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "synced_count": 22, "total_cloud_devices": 22})
	}))
	defer fakeAgent.Close()
	_ = f.pg.SetSetting(settingMobileDeviceAgentURL, fakeAgent.URL)
	_ = f.pg.SetSetting(settingMobileVSPhoneAccessKey, "AK_SYNC_TEST")
	_ = f.pg.SetSetting(settingMobileVSPhoneSecretKey, "SK_SYNC_TEST")
	_ = f.pg.SetSetting(settingMobileVSPhoneUserID, "59334283")

	mux := http.NewServeMux()
	s.registerMobileCloudRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/vsphone/sync", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("sync status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got["access_key"] != "AK_SYNC_TEST" || got["secret_key"] != "SK_SYNC_TEST" || got["user_id"] != "59334283" {
		t.Fatalf("sync forwarded fields=%+v", got)
	}
	for _, secret := range []string{"AK_SYNC_TEST", "SK_SYNC_TEST"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("sync response leaked %q: %s", secret, rec.Body.String())
		}
	}
}

func TestMobileDevicesStatusReportsPartialAKSKAndAuthFlags(t *testing.T) {
	f := newAPIFixture(t)
	deleteMobileAuthSettings(t, f)
	t.Cleanup(func() { deleteMobileAuthSettings(t, f) })
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}
	_ = f.pg.SetSetting(settingMobileVSPhoneAccessKey, "AK_ONLY_SECRET")
	_ = f.pg.SetSetting(settingMobileVSPhoneToken, "WEB_TOKEN_SECRET")
	_ = f.pg.SetSetting(settingMobileVSPhoneUserID, "59334283")

	mux := http.NewServeMux()
	s.registerMobileCloudRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/mobile/devices", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("devices status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["vsphone_access_key_set"] != true || out["vsphone_secret_key_set"] != false || out["vsphone_openapi_configured"] != false {
		t.Fatalf("partial AK/SK status=%v", out)
	}
	if out["vsphone_token_set"] != true || out["vsphone_web_token_configured"] != true {
		t.Fatalf("token status=%v", out)
	}
	if strings.Contains(rec.Body.String(), "AK_ONLY_SECRET") || strings.Contains(rec.Body.String(), "WEB_TOKEN_SECRET") {
		t.Fatalf("devices status echoed credential: %s", rec.Body.String())
	}
}

func TestMobileDoctorGateRequiresUsableCloudAuth(t *testing.T) {
	f := newAPIFixture(t)
	deleteMobileAuthSettings(t, f)
	t.Cleanup(func() { deleteMobileAuthSettings(t, f) })
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}

	ready := false
	fakeAgent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		cloud := []map[string]any{
			{"id": "ACP1", "serial": "", "connected": false, "key_set": true},
			{"id": "ACP2", "serial": "", "connected": false, "key_set": true},
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "service": "obsidra-device-agent",
			"cloud_count": 2, "cloud_connected_count": 0, "ssh_available": true,
			"cloud_devices":        cloud,
			"vsphone_auto_refresh": ready, "vsphone_pad_adb_ready": ready,
			"vsphone_pad_adb_auth":    map[bool]string{true: "aksk", false: "web_token"}[ready],
			"vsphone_aksk_configured": ready, "vsphone_web_token_configured": !ready,
			"vsphone_login_expired": !ready,
			"vsphone_auth_error":    map[bool]string{true: "", false: "vsphone padAdb failed: Login expired, please log in again"}[ready],
		})
	}))
	defer fakeAgent.Close()
	_ = f.pg.SetSetting(settingMobileDeviceAgentURL, fakeAgent.URL)
	_ = f.pg.SetSetting(settingMobileDeviceAgentToken, "devtoken")
	_ = f.pg.SetSetting(settingMobileDevicePreference, "cloud")

	mux := http.NewServeMux()
	s.registerMobileCloudRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/mobile/devices", nil))
	var status map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["recommended_runtime"] == "cloud_real_android_mitm_and_frida" {
		t.Fatalf("expired/unusable auth must not recommend cloud runtime: %+v", status)
	}
	blocking, _ := status["blocking_issues"].([]any)
	joined := fmt.Sprint(blocking)
	if !strings.Contains(joined, "cloud provisioning auth is not ready") || !strings.Contains(joined, "Login expired") {
		t.Fatalf("blocking lacks actionable VSPhone auth reason: %v", blocking)
	}
	host, _ := status["host_device_agent"].(map[string]any)
	if host["vsphone_pad_adb_auth"] != "web_token" || host["vsphone_login_expired"] != true {
		t.Fatalf("host_device_agent did not surface auth fields: %+v", host)
	}

	// With durable AK/SK auth ready, cloud provisioning is recommended again
	// even before any pad has been connected.
	ready = true
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/mobile/devices", nil))
	var status2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &status2); err != nil {
		t.Fatal(err)
	}
	if status2["recommended_runtime"] != "cloud_real_android_mitm_and_frida" {
		t.Fatalf("AK/SK-ready cloud auth should recommend cloud runtime: %+v", status2)
	}
}
