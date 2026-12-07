package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEnsureMobileDeviceCloudRealDevice(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}

	var gotReq mobileDeviceRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ensure" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":           true,
			"serial":       "localhost:63831",
			"package":      "com.paylite.uat",
			"device_type":  "cloud_real",
			"device_id":    "vsphone-hk1",
			"proxy_mode":   "adb_reverse",
			"device_proxy": "127.0.0.1:8788",
			"meta": map[string]any{
				"manufacturer":    "OnePlus",
				"model":           "PKR110",
				"android_version": "16",
				"abi":             "arm64-v8a",
				"rooted":          false,
			},
		})
	}))
	defer srv.Close()

	if err := f.pg.SetSetting(settingMobileDeviceAgentURL, srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := f.pg.SetSetting(settingMobileDeviceAgentToken, "devsecret"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2,$3)`,
			settingMobileDeviceAgentURL, settingMobileDeviceAgentToken, settingMobileDevicePreference)
	})

	dev, err := s.ensureMobileDeviceWithCapability(context.Background(), "com.paylite.uat", "2533", mobileEnsureOptions{
		Prefer:         "cloud",
		DeviceID:       "vsphone-hk1",
		AndroidVersion: ">=12",
		Region:         "HK",
	})
	if err != nil {
		t.Fatal(err)
	}
	// 4027060 routes the region through normalizeCloudRegion, which maps the
	// ISO-2 alias "HK" to the canonical fleet region name "Hong Kong"; the wire
	// request carries the canonical name.
	if gotReq.TaskID != "2533" || gotReq.Prefer != "cloud" || gotReq.DeviceID != "vsphone-hk1" || gotReq.AndroidVersion != ">=12" || gotReq.Region != "Hong Kong" {
		t.Fatalf("unexpected request sent to device_agent: %+v", gotReq)
	}
	if dev.Serial != "localhost:63831" || dev.DeviceType != "cloud_real" || dev.ProxyMode != "adb_reverse" || dev.DeviceProxy != "127.0.0.1:8788" {
		t.Fatalf("unexpected provisioned device: %+v", dev)
	}
	msg := formatProvisionedDeviceMessage(dev, dev.Package)
	if !strings.Contains(msg, "adb reverse tcp:8788") || !strings.Contains(msg, "127.0.0.1:8788") || !strings.Contains(msg, "OnePlus PKR110") {
		t.Fatalf("cloud provisioned message missing expected reverse-proxy/hardware guidance:\n%s", msg)
	}
}

func TestMobileDoctorReportsCloudRealRuntime(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":                    true,
			"service":               "obsidra-device-agent",
			"cloud_count":           1,
			"cloud_connected_count": 1,
			"ssh_available":         true,
			"cloud_devices": []map[string]any{
				{"id": "vs-1", "serial": "localhost:63831", "connected": true, "key_set": true},
			},
		})
	}))
	defer srv.Close()

	if err := f.pg.SetSetting(settingMobileDeviceAgentURL, srv.URL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingMobileDeviceAgentURL, settingMobileDevicePreference)
	})

	status := s.checkMobileDoctor(context.Background())
	if got, _ := status["recommended_runtime"].(string); got != "cloud_real_android_mitm_and_frida" {
		t.Fatalf("recommended_runtime = %q, want cloud_real_android_mitm_and_frida (full=%+v)", got, status)
	}
	agentInfo, _ := status["host_device_agent"].(map[string]any)
	if cc, _ := agentInfo["cloud_count"].(int); cc != 1 {
		t.Fatalf("expected cloud_count=1, got %+v", agentInfo)
	}

	// Switching preference to local must not recommend cloud runtime
	_ = f.pg.SetSetting(settingMobileDevicePreference, "local")
	statusLocal := s.checkMobileDoctor(context.Background())
	if got, _ := statusLocal["recommended_runtime"].(string); got == "cloud_real_android_mitm_and_frida" {
		t.Fatalf("preference=local should not recommend cloud runtime, got %q", got)
	}
}

func TestMobileCloudAPISettingsRegisterAndRelease(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}

	var seenPaths []string
	var seenTok string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPaths = append(seenPaths, r.URL.Path)
		seenTok = r.Header.Get("X-Obsidra-Device-Token")
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "cloud_devices": []any{}, "cloud_count": 0, "ssh_available": true})
		case "/cloud/register":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "device": map[string]any{"id": "vs-1", "serial": "localhost:63831", "key_set": true}})
		case "/release":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "released": "localhost:63831", "device_type": "cloud_real", "tunnel_closed": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2,$3,$4,$5)`,
			settingMobileDeviceAgentURL, settingMobileDeviceAgentToken, settingMobileDevicePreference,
			settingMobileVSPhoneToken, settingMobileVSPhoneUserID)
	})

	mux := http.NewServeMux()
	s.registerMobileCloudRoutes(mux)

	// 1. PUT /api/mobile/settings
	secretTok := "SECRET_VSPHONE_TOKEN_NEVER_ECHO"
	putBody, _ := json.Marshal(map[string]any{
		"device_preference":  "cloud",
		"device_agent_url":   srv.URL,
		"device_agent_token": "tok123",
		"vsphone_token":      secretTok,
		"vsphone_user_id":    "59334283",
	})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/mobile/settings", bytes.NewReader(putBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/mobile/settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secretTok) {
		t.Fatalf("vsphone_token leaked in GET/PUT response: %s", rec.Body.String())
	}
	var statusResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &statusResp)
	if set, _ := statusResp["vsphone_token_set"].(bool); !set {
		t.Fatalf("expected vsphone_token_set=true, got %+v", statusResp)
	}
	if pref, _ := statusResp["device_preference"].(string); pref != "cloud" {
		t.Fatalf("expected device_preference=cloud, got %+v", statusResp)
	}

	// 2. POST /api/mobile/cloud/register
	regBody, _ := json.Marshal(map[string]any{
		"id":          "vs-1",
		"ssh_command": "ssh s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
		"ssh_key":     "FAKE_KEY",
	})
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/register", bytes.NewReader(regBody)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("POST /api/mobile/cloud/register status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	if seenTok != "tok123" {
		t.Fatalf("device agent token = %q, want tok123", seenTok)
	}

	// 3. mobile_shutdown_device returns non-destructive cloud message
	tool := s.toolMobileShutdownDevice()
	res, err := tool.Call(context.Background(), json.RawMessage(`{"task_id":"2533","serial":"localhost:63831"}`), nil)
	if err != nil {
		t.Fatalf("shutdown tool call err: %v", err)
	}
	if !strings.Contains(res.Flatten(), "SSH tunnel closed and pad remains registered") {
		t.Fatalf("unexpected cloud shutdown tool output: %s", res.Flatten())
	}
}

func TestFormatProvisionedDeviceIncludesBootstrapCAFridaAndSIM(t *testing.T) {
	dev := &provisionedMobileDevice{
		Serial:      "localhost:63831",
		Package:     "com.paylite.uat",
		DeviceType:  "cloud_real",
		DeviceID:    "ATP5CJ511QD2Q1KJ",
		ProxyMode:   "adb_reverse",
		DeviceProxy: "127.0.0.1:8788",
		Meta: map[string]any{
			"manufacturer":    "OnePlus",
			"model":           "PKR110",
			"android_version": "16",
			"abi":             "arm64-v8a",
			"region":          "Hong Kong",
			"phone_number":    "+85245710003",
			"rooted":          true,
		},
		Bootstrap: &mobileBootstrapResult{
			Rooted:        true,
			CAInstalled:   true,
			CAHash:        "037aaf60",
			CAStore:       "/apex/com.android.conscrypt/cacerts",
			FridaRunning:  true,
			FridaPort:     27042,
			FridaEndpoint: "host.docker.internal:27042",
		},
	}
	msg := formatProvisionedDeviceMessage(dev, dev.Package)
	for _, want := range []string{
		"OnePlus PKR110",
		"SIM +85245710003",
		"rooted=true",
		"037aaf60.0 in /apex/com.android.conscrypt/cacerts",
		"frida -H host.docker.internal:27042",
		"127.0.0.1:8788",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("provisioned message missing %q:\n%s", want, msg)
		}
	}
}

func TestMobileVSPhoneSyncRouteForwardsTokenWithoutLeaking(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}

	var gotSyncToken, gotSyncUID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cloud/vsphone/sync" {
			http.NotFound(w, r)
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotSyncToken, _ = req["token"].(string)
		gotSyncUID, _ = req["user_id"].(string)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "synced_count": 19, "total_cloud_devices": 19})
	}))
	defer srv.Close()

	_ = f.pg.SetSetting(settingMobileDeviceAgentURL, srv.URL)
	_ = f.pg.SetSetting(settingMobileVSPhoneToken, "SECRET_SYNC_TOK")
	_ = f.pg.SetSetting(settingMobileVSPhoneUserID, "59334283")
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2,$3)`,
			settingMobileDeviceAgentURL, settingMobileVSPhoneToken, settingMobileVSPhoneUserID)
	})

	mux := http.NewServeMux()
	s.registerMobileCloudRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/vsphone/sync", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/mobile/cloud/vsphone/sync status=%d body=%s", rec.Code, rec.Body.String())
	}
	if gotSyncToken != "SECRET_SYNC_TOK" || gotSyncUID != "59334283" {
		t.Fatalf("forwarded sync credentials mismatch: tok=%q uid=%q", gotSyncToken, gotSyncUID)
	}
	if strings.Contains(rec.Body.String(), "SECRET_SYNC_TOK") {
		t.Fatalf("sync response leaked token: %s", rec.Body.String())
	}
}

func TestMobileCloudBootstrapRejectsInvalidSerial(t *testing.T) {
	s := &Server{}
	for _, bad := range []string{
		"-flag",
		"--help",
		"127.0.0.1:5555;id",
		"serial with space",
		"$(whoami)",
	} {
		body, _ := json.Marshal(map[string]any{"serial": bad})
		req := httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/bootstrap", strings.NewReader(string(body)))
		rec := httptest.NewRecorder()
		s.mobileCloudBootstrap(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("serial %q returned HTTP %d (body=%s), want 400", bad, rec.Code, rec.Body.String())
		}
	}
}

func TestMobileCloudBootstrapReportsAccurateOK(t *testing.T) {
	prevVerify := mobileBootstrapVerifySerial
	prevRun := mobileBootstrapRun
	t.Cleanup(func() {
		mobileBootstrapVerifySerial = prevVerify
		mobileBootstrapRun = prevRun
	})

	mobileBootstrapVerifySerial = func(_ context.Context, serial string) (string, error) {
		return strings.TrimSpace(serial), nil
	}

	s := &Server{}

	// Case 1: requested both CA & Frida, bootstrap fails (not rooted) -> ok must be false
	mobileBootstrapRun = func(*Server, context.Context, string, string, bool, bool, int) *mobileBootstrapResult {
		return &mobileBootstrapResult{
			Rooted: false,
			Notes:  []string{"device adbd is non-root"},
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/bootstrap", strings.NewReader(`{"serial":"localhost:5555"}`))
	rec := httptest.NewRecorder()
	s.mobileCloudBootstrap(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d, want 200", rec.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if okVal, _ := out["ok"].(bool); okVal {
		t.Fatalf("failed bootstrap returned ok=true: %s", rec.Body.String())
	}

	// Case 2: requested only CA, CA succeeds -> ok must be true
	mobileBootstrapRun = func(*Server, context.Context, string, string, bool, bool, int) *mobileBootstrapResult {
		return &mobileBootstrapResult{
			Rooted:      true,
			CAInstalled: true,
		}
	}
	req2 := httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/bootstrap", strings.NewReader(`{"serial":"localhost:5555","bootstrap_mitm":true,"bootstrap_frida":false}`))
	rec2 := httptest.NewRecorder()
	s.mobileCloudBootstrap(rec2, req2)
	var out2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &out2); err != nil {
		t.Fatal(err)
	}
	if okVal, _ := out2["ok"].(bool); !okVal {
		t.Fatalf("successful CA-only bootstrap returned ok=false: %s", rec2.Body.String())
	}
}

func TestMobileVSPhoneWebRootAndHideApps(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}

	var gotPath, gotToken, gotUID, gotBody string
	fakeVS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("Token")
		gotUID = r.Header.Get("userId")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		if r.URL.Path == "/vsphone/api/pcVersion/getListInstalledApp" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 200,
				"msg":  "success",
				"data": []map[string]any{
					{"appName": "Plasma One", "packageName": "to.plasma.one.application"},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "msg": "success", "data": map[string]any{"taskId": 999}})
	}))
	defer fakeVS.Close()

	prevHost := vsphoneWebHost
	vsphoneWebHost = fakeVS.URL
	t.Cleanup(func() { vsphoneWebHost = prevHost })

	_ = f.pg.SetSetting(settingMobileVSPhoneToken, "WEB_TOK_123")
	_ = f.pg.SetSetting(settingMobileVSPhoneUserID, "59334283")
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingMobileVSPhoneToken, settingMobileVSPhoneUserID)
	})

	mux := http.NewServeMux()
	s.registerMobileCloudRoutes(mux)

	// 1. Installed apps list using existing web Token
	appsRec := httptest.NewRecorder()
	mux.ServeHTTP(appsRec, httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/vsphone/installed-apps", strings.NewReader(`{"pad_code":"ACP2509293QD0WT2"}`)))
	if appsRec.Code != http.StatusOK || !strings.Contains(appsRec.Body.String(), "to.plasma.one.application") {
		t.Fatalf("installed-apps status=%d body=%s", appsRec.Code, appsRec.Body.String())
	}
	if gotToken != "WEB_TOK_123" || gotUID != "59334283" {
		t.Fatalf("headers mismatch tok=%q uid=%q", gotToken, gotUID)
	}

	// 2. Per-app Close ROOT via /vsphone/api/pcVersion/getListSwitchRoot
	rootRec := httptest.NewRecorder()
	mux.ServeHTTP(rootRec, httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/vsphone/switch-root", strings.NewReader(
		`{"pad_code":"ACP2509293QD0WT2","root_status":0,"packages":["to.plasma.one.application","com.ripio.android"]}`,
	)))
	if rootRec.Code != http.StatusOK || gotPath != "/vsphone/api/pcVersion/getListSwitchRoot" {
		t.Fatalf("switch-root status=%d path=%q body=%s", rootRec.Code, gotPath, rootRec.Body.String())
	}
	if !strings.Contains(gotBody, `"apkPackageList":["to.plasma.one.application","com.ripio.android"]`) || !strings.Contains(gotBody, `"rootStatus":0`) {
		t.Fatalf("unexpected getListSwitchRoot body: %s", gotBody)
	}

	// 3. Hide / Unhide Apps via /vsphone/api/pcVersion/addHideApp & removeHideApp
	hideRec := httptest.NewRecorder()
	mux.ServeHTTP(hideRec, httptest.NewRequest(http.MethodPost, "/api/mobile/cloud/vsphone/hide-apps", strings.NewReader(
		`{"pad_code":"ACP2509293QD0WT2","packages":["com.evil.hijack"]}`,
	)))
	if hideRec.Code != http.StatusOK || gotPath != "/vsphone/api/pcVersion/addHideApp" {
		t.Fatalf("hide-apps status=%d path=%q body=%s", hideRec.Code, gotPath, hideRec.Body.String())
	}
}
