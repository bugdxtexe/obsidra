package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	vsphoneAPIBase                = "https://api.vsphone.com/vsphone/api"
	settingMobileVSPhoneAccessKey = "mobile_vsphone_access_key"
	settingMobileVSPhoneSecretKey = "mobile_vsphone_secret_key"
)

var vsphoneWebHost = "https://api.vsphone.com"

// registerMobileCloudRoutes mounts the unified mobile & cloud device control plane.
func (s *Server) registerMobileCloudRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/mobile/devices", s.mobileDevicesStatus)
	mux.HandleFunc("PUT /api/mobile/settings", s.mobileSettingsPut)
	mux.HandleFunc("POST /api/mobile/cloud/register", s.mobileCloudRegister)
	mux.HandleFunc("POST /api/mobile/cloud/connect", s.mobileCloudConnect)
	mux.HandleFunc("POST /api/mobile/cloud/disconnect", s.mobileCloudDisconnect)
	mux.HandleFunc("DELETE /api/mobile/cloud/{id}", s.mobileCloudRemove)
	mux.HandleFunc("POST /api/mobile/cloud/bootstrap", s.mobileCloudBootstrap)
	mux.HandleFunc("POST /api/mobile/cloud/lease/release", s.mobileCloudReleaseLeases)
	mux.HandleFunc("POST /api/mobile/cloud/vsphone/list", s.mobileVSPhoneList)
	mux.HandleFunc("POST /api/mobile/cloud/vsphone/sync", s.mobileVSPhoneSync)
	mux.HandleFunc("POST /api/mobile/cloud/vsphone/refresh", s.mobileVSPhoneRefresh)
	mux.HandleFunc("POST /api/mobile/cloud/vsphone/installed-apps", s.mobileVSPhoneInstalledApps)
	mux.HandleFunc("POST /api/mobile/cloud/vsphone/switch-root", s.mobileVSPhoneSwitchRoot)
	mux.HandleFunc("POST /api/mobile/cloud/vsphone/hide-apps", s.mobileVSPhoneHideApps)
	mux.HandleFunc("POST /api/mobile/cloud/vsphone/hide-process", s.mobileVSPhoneHideProcess)
	mux.HandleFunc("POST /api/mobile/cloud/vsphone/restart", s.mobileVSPhoneRestart)
	mux.HandleFunc("POST /api/mobile/cloud/stealth-browse", s.mobileStealthBrowseHandler)
	mux.HandleFunc("POST /api/mobile/cloud/rtc-token", s.mobileCloudRTCToken)
	s.registerMobileStreamRoutes(mux)
}

func (s *Server) vsphoneConfig() (token, userID string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "", ""
	}
	if v, _, _ := s.m.pg.GetSetting(settingMobileVSPhoneToken); strings.TrimSpace(v) != "" {
		token = strings.TrimSpace(v)
	}
	if v, _, _ := s.m.pg.GetSetting(settingMobileVSPhoneUserID); strings.TrimSpace(v) != "" {
		userID = strings.TrimSpace(v)
	}
	return token, userID
}

func (s *Server) vsphoneOpenAPIConfig() (accessKey, secretKey string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "", ""
	}
	if v, _, _ := s.m.pg.GetSetting(settingMobileVSPhoneAccessKey); strings.TrimSpace(v) != "" {
		accessKey = strings.TrimSpace(v)
	}
	if v, _, _ := s.m.pg.GetSetting(settingMobileVSPhoneSecretKey); strings.TrimSpace(v) != "" {
		secretKey = strings.TrimSpace(v)
	}
	return accessKey, secretKey
}

func (s *Server) mobileDevicesStatus(w http.ResponseWriter, r *http.Request) {
	status := s.checkMobileDoctor(r.Context())
	vsTok, vsUID := s.vsphoneConfig()
	status["vsphone_token_set"] = vsTok != ""
	status["vsphone_user_id"] = vsUID
	status["vsphone_openapi_configured"] = vsTok != ""
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) mobileSettingsPut(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var req struct {
		DevicePreference *string `json:"device_preference"`
		DeviceAgentURL   *string `json:"device_agent_url"`
		DeviceAgentToken *string `json:"device_agent_token"`
		VSPhoneToken     *string `json:"vsphone_token"`
		VSPhoneUserID    *string `json:"vsphone_user_id"`
		VSPhoneAccessKey *string `json:"vsphone_access_key"`
		VSPhoneSecretKey *string `json:"vsphone_secret_key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.DevicePreference != nil {
		p := strings.ToLower(strings.TrimSpace(*req.DevicePreference))
		if p != "auto" && p != "cloud" && p != "local" {
			writeErr(w, http.StatusBadRequest, "device_preference must be auto, cloud, or local")
			return
		}
		if err := s.m.pg.SetSetting(settingMobileDevicePreference, p); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.DeviceAgentURL != nil {
		if err := s.m.pg.SetSetting(settingMobileDeviceAgentURL, strings.TrimSpace(*req.DeviceAgentURL)); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.DeviceAgentToken != nil {
		if err := s.m.pg.SetSetting(settingMobileDeviceAgentToken, *req.DeviceAgentToken); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.VSPhoneToken != nil {
		if err := s.m.pg.SetSetting(settingMobileVSPhoneToken, strings.TrimSpace(*req.VSPhoneToken)); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.VSPhoneUserID != nil {
		if err := s.m.pg.SetSetting(settingMobileVSPhoneUserID, strings.TrimSpace(*req.VSPhoneUserID)); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.VSPhoneAccessKey != nil {
		if err := s.m.pg.SetSetting(settingMobileVSPhoneAccessKey, strings.TrimSpace(*req.VSPhoneAccessKey)); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.VSPhoneSecretKey != nil {
		if err := s.m.pg.SetSetting(settingMobileVSPhoneSecretKey, strings.TrimSpace(*req.VSPhoneSecretKey)); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	s.mobileDevicesStatus(w, r)
}

func (s *Server) forwardDeviceAgentJSON(ctx context.Context, method, path string, payload any, timeout time.Duration) (int, map[string]any, error) {
	base, token := s.mobileDeviceAgentConfig()
	if base == "" {
		return 0, nil, fmt.Errorf("no host device agent is configured")
	}
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, method, base+path, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Obsidra-Device-Token", token)
	}
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("host device agent unreachable at %s: %w", base, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return resp.StatusCode, map[string]any{"ok": false, "error": strings.TrimSpace(string(raw))}, nil
	}
	return resp.StatusCode, out, nil
}

func (s *Server) mobileCloudRegister(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	code, out, err := s.forwardDeviceAgentJSON(r.Context(), http.MethodPost, "/cloud/register", body, 45*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, code, out)
}

func (s *Server) mobileCloudConnect(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil {
		body = map[string]any{}
	}
	code, out, err := s.forwardDeviceAgentJSON(r.Context(), http.MethodPost, "/cloud/connect", body, 45*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, code, out)
}

func (s *Server) mobileCloudDisconnect(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil {
		body = map[string]any{}
	}
	if ser, _ := body["serial"].(string); strings.TrimSpace(ser) != "" {
		globalMobileInputPipes.closeSerial(strings.TrimSpace(ser))
	}
	code, out, err := s.forwardDeviceAgentJSON(r.Context(), http.MethodPost, "/cloud/disconnect", body, 30*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, code, out)
}

func (s *Server) mobileCloudRemove(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing cloud device id")
		return
	}
	code, out, err := s.forwardDeviceAgentJSON(r.Context(), http.MethodPost, "/cloud/remove", map[string]any{"id": id}, 30*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, code, out)
}

func (s *Server) mobileVSPhoneList(w http.ResponseWriter, r *http.Request) {
	token, _ := s.vsphoneConfig()
	if token == "" {
		writeErr(w, http.StatusBadRequest, "vsphone_token is not configured (set via PUT /api/mobile/settings)")
		return
	}
	cctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, vsphoneAPIBase+"/userEquipment/list?supplierType=-1&queryAuthorizedEquipments=true", nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	req.Header.Set("Token", token)
	req.Header.Set("clientType", "web")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "vsphone list request failed: "+err.Error())
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var parsed struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data []struct {
			UserPads []struct {
				PadCode        string `json:"padCode"`
				ConfigName     string `json:"configName"`
				AndroidVersion string `json:"androidVersion"`
				ArmCountryMsg  string `json:"armCountryMsg"`
				CountryCode    string `json:"countryCode"`
				Status         int    `json:"status"`
				SignExpiration int64  `json:"signExpirationTimeTamp"`
			} `json:"userPads"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		writeErr(w, http.StatusBadGateway, "unreadable response from vsphone")
		return
	}
	if parsed.Code != 200 {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("vsphone returned code %d: %s", parsed.Code, parsed.Msg))
		return
	}
	var pads []map[string]any
	for _, group := range parsed.Data {
		for _, p := range group.UserPads {
			pads = append(pads, map[string]any{
				"pad_code":        p.PadCode,
				"model":           p.ConfigName,
				"android_version": p.AndroidVersion,
				"region":          p.ArmCountryMsg,
				"country_code":    p.CountryCode,
				"status":          p.Status,
				"expire_time_ms":  p.SignExpiration,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": len(pads), "pads": pads})
}

var (
	mobileBootstrapVerifySerial = verifyActiveADBSerial
	mobileBootstrapRun          = func(s *Server, ctx context.Context, serial, abi string, wantCA, wantFrida bool, revPort int) *mobileBootstrapResult {
		return s.bootstrapMobileMITMAndFrida(ctx, serial, abi, wantCA, wantFrida, revPort)
	}
)

func mobileBootstrapSucceeded(res *mobileBootstrapResult, wantCA, wantFrida bool) bool {
	if res == nil {
		return false
	}
	if wantCA && !res.CAInstalled {
		return false
	}
	if wantFrida && !res.FridaRunning {
		return false
	}
	return true
}

func (s *Server) mobileCloudBootstrap(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Serial         string `json:"serial"`
		ABI            string `json:"abi"`
		BootstrapMITM  *bool  `json:"bootstrap_mitm"`
		BootstrapFrida *bool  `json:"bootstrap_frida"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil || strings.TrimSpace(req.Serial) == "" {
		writeErr(w, http.StatusBadRequest, "serial is required")
		return
	}
	serial, err := mobileBootstrapVerifySerial(r.Context(), req.Serial)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	wantCA := true
	if req.BootstrapMITM != nil {
		wantCA = *req.BootstrapMITM
	}
	wantFrida := true
	if req.BootstrapFrida != nil {
		wantFrida = *req.BootstrapFrida
	}
	abi := strings.TrimSpace(req.ABI)
	if abi == "" {
		abi = "arm64-v8a"
	}
	revPort := 0
	if strings.Contains(serial, ":") && s.m != nil && s.m.TrafficEnabled() {
		revPort = mobileProxyDevicePort
	}
	res := mobileBootstrapRun(s, r.Context(), serial, abi, wantCA, wantFrida, revPort)
	ok := mobileBootstrapSucceeded(res, wantCA, wantFrida)
	writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "serial": serial, "bootstrap": res})
}

func (s *Server) mobileCloudRTCToken(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	code, out, err := s.forwardDeviceAgentJSON(r.Context(), http.MethodPost, "/cloud/rtc-token", body, 30*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if _, uid := s.vsphoneConfig(); uid != "" && out != nil {
		if cur, _ := out["user_id"].(string); cur == "" || cur == "obsidra-operator" {
			out["user_id"] = uid
		}
	}
	writeJSON(w, code, out)
}

func (s *Server) mobileVSPhoneSync(w http.ResponseWriter, r *http.Request) {
	token, userID := s.vsphoneConfig()
	if token == "" {
		writeErr(w, http.StatusBadRequest, "vsphone_token is not configured (set via PUT /api/mobile/settings)")
		return
	}
	code, out, err := s.forwardDeviceAgentJSON(r.Context(), http.MethodPost, "/cloud/vsphone/sync", map[string]any{
		"token":   token,
		"user_id": userID,
	}, 45*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, code, out)
}

func (s *Server) mobileVSPhoneRefresh(w http.ResponseWriter, r *http.Request) {
	token, userID := s.vsphoneConfig()
	if token == "" {
		writeErr(w, http.StatusBadRequest, "vsphone_token is not configured (set via PUT /api/mobile/settings)")
		return
	}
	var req struct {
		PadCode string `json:"pad_code"`
		ID      string `json:"id"`
		Connect bool   `json:"connect"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil || strings.TrimSpace(req.PadCode) == "" {
		writeErr(w, http.StatusBadRequest, "pad_code is required")
		return
	}
	padCode := strings.TrimSpace(req.PadCode)
	// VSPhone requires "enabled": true (without it the backend throws a 500 NPE).
	body, _ := json.Marshal(map[string]any{"padCode": padCode, "enabled": true})
	cctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(cctx, http.MethodPost, vsphoneAPIBase+"/userEquipment/padAdb", bytes.NewReader(body))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	httpReq.Header.Set("Token", token)
	if userID != "" {
		httpReq.Header.Set("userId", userID)
	}
	httpReq.Header.Set("supplierType", "0")
	httpReq.Header.Set("clientType", "web")
	httpReq.Header.Set("requestSource", "wechat-miniapp")
	httpReq.Header.Set("appVersion", "312031434")
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(httpReq)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "vsphone padAdb request failed: "+err.Error())
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var parsed struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			Command    string `json:"command"`
			Key        string `json:"key"`
			ExpireTime string `json:"expireTime"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		writeErr(w, http.StatusBadGateway, "unreadable padAdb response from vsphone")
		return
	}
	if parsed.Code != 200 || strings.TrimSpace(parsed.Data.Command) == "" || strings.TrimSpace(parsed.Data.Key) == "" {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("vsphone padAdb failed (code=%d msg=%q); copy the fresh Local debugging SSH command + key from cloud.vsphone.com and register via POST /api/mobile/cloud/register", parsed.Code, parsed.Msg))
		return
	}
	devID := strings.TrimSpace(req.ID)
	if devID == "" {
		devID = padCode
	}
	regPayload := map[string]any{
		"id":          devID,
		"pad_code":    padCode,
		"label":       padCode,
		"provider":    "vsphone",
		"ssh_command": parsed.Data.Command,
		"ssh_key":     parsed.Data.Key,
		"expire_at":   parsed.Data.ExpireTime,
		"connect":     req.Connect,
	}
	code, out, err := s.forwardDeviceAgentJSON(r.Context(), http.MethodPost, "/cloud/register", regPayload, 45*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, code, out)
}

// --- VSPhone Web Console API (reuses existing mobile_vsphone_token + userId; zero extra keys) ----

func (s *Server) callVSPhoneWebAPI(ctx context.Context, path string, payload any) (map[string]any, error) {
	token, userID := s.vsphoneConfig()
	if token == "" {
		return nil, fmt.Errorf("vsphone_token is not configured")
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, strings.TrimRight(vsphoneWebHost, "/")+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Token", token)
	if userID != "" {
		req.Header.Set("userId", userID)
	}
	req.Header.Set("supplierType", "0")
	req.Header.Set("clientType", "web")
	req.Header.Set("requestSource", "wechat-miniapp")
	req.Header.Set("appVersion", "312031434")
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 25 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("vsphone %s failed: %w", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("vsphone %s returned unreadable body (HTTP %d)", path, resp.StatusCode)
	}
	code, _ := parsed["code"].(float64)
	if resp.StatusCode != http.StatusOK || int(code) != 200 {
		msg, _ := parsed["msg"].(string)
		return nil, fmt.Errorf("vsphone %s rejected (code=%d): %s", path, int(code), msg)
	}
	return parsed, nil
}

func cleanPadCodes(single string, many []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	add(single)
	for _, m := range many {
		add(m)
	}
	return out
}

func (s *Server) mobileVSPhoneInstalledApps(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PadCode string `json:"pad_code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil || strings.TrimSpace(req.PadCode) == "" {
		writeErr(w, http.StatusBadRequest, "pad_code is required")
		return
	}
	padCode := strings.TrimSpace(req.PadCode)
	res, err := s.callVSPhoneWebAPI(r.Context(), "/vsphone/api/pcVersion/getListInstalledApp", map[string]any{
		"padCodeList": []string{padCode},
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	type appEntry struct {
		AppName     string `json:"app_name"`
		PackageName string `json:"package_name"`
	}
	apps := []appEntry{}
	seen := map[string]bool{}
	if dataSlice, ok := res["data"].([]any); ok {
		for _, item := range dataSlice {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			pkg := strings.TrimSpace(fmt.Sprint(m["packageName"]))
			if pkg == "" || pkg == "<nil>" || seen[pkg] {
				continue
			}
			seen[pkg] = true
			name := strings.TrimSpace(fmt.Sprint(m["appName"]))
			if name == "" || name == "<nil>" {
				name = pkg
			}
			apps = append(apps, appEntry{AppName: name, PackageName: pkg})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pad_code": padCode, "apps": apps})
}

func (s *Server) mobileVSPhoneSwitchRoot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PadCode    string   `json:"pad_code"`
		PadCodes   []string `json:"pad_codes"`
		RootStatus int      `json:"root_status"` // 0 = Close ROOT, 1 = Open ROOT
		GlobalRoot bool     `json:"global_root"`
		Packages   []string `json:"packages"`
		Package    string   `json:"package_name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	pads := cleanPadCodes(req.PadCode, req.PadCodes)
	if len(pads) == 0 {
		writeErr(w, http.StatusBadRequest, "pad_code or pad_codes is required")
		return
	}
	if req.RootStatus != 0 && req.RootStatus != 1 {
		writeErr(w, http.StatusBadRequest, "root_status must be 0 (close) or 1 (open)")
		return
	}
	var pkgList []string
	for _, p := range req.Packages {
		if p = strings.TrimSpace(p); p != "" {
			pkgList = append(pkgList, p)
		}
	}
	if p := strings.TrimSpace(req.Package); p != "" {
		pkgList = append(pkgList, p)
	}
	if len(pkgList) == 0 {
		writeErr(w, http.StatusBadRequest, "select at least one installed app")
		return
	}
	res, err := s.callVSPhoneWebAPI(r.Context(), "/vsphone/api/pcVersion/getListSwitchRoot", map[string]any{
		"padCodeList":    pads,
		"apkPackageList": pkgList,
		"rootStatus":     req.RootStatus,
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"pad_codes":   pads,
		"root_status": req.RootStatus,
		"packages":    pkgList,
		"data":        res["data"],
	})
}

func (s *Server) mobileVSPhoneHideApps(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PadCode  string   `json:"pad_code"`
		PadCodes []string `json:"pad_codes"`
		Packages []string `json:"packages"`
		Remove   bool     `json:"remove"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	pads := cleanPadCodes(req.PadCode, req.PadCodes)
	if len(pads) == 0 {
		writeErr(w, http.StatusBadRequest, "pad_code or pad_codes is required")
		return
	}
	var pkgList []string
	for _, p := range req.Packages {
		if p = strings.TrimSpace(p); p != "" {
			pkgList = append(pkgList, p)
		}
	}
	if len(pkgList) == 0 && !req.Remove {
		writeErr(w, http.StatusBadRequest, "select at least one app to hide")
		return
	}
	path := "/vsphone/api/pcVersion/addHideApp"
	if req.Remove {
		path = "/vsphone/api/pcVersion/removeHideApp"
	}
	res, err := s.callVSPhoneWebAPI(r.Context(), path, map[string]any{
		"padCodeList":    pads,
		"apkPackageList": pkgList,
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pad_codes": pads, "hidden_count": len(pkgList), "removed": req.Remove, "data": res["data"]})
}

func (s *Server) mobileVSPhoneHideProcess(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PadCode     string   `json:"pad_code"`
		PadCodes    []string `json:"pad_codes"`
		PackageName string   `json:"package_name"`
		Hide        bool     `json:"hide"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	pads := cleanPadCodes(req.PadCode, req.PadCodes)
	pkg := strings.TrimSpace(req.PackageName)
	if len(pads) == 0 || pkg == "" {
		writeErr(w, http.StatusBadRequest, "pad_code and package_name are required")
		return
	}
	path := "/vsphone/api/pcVersion/addHideApp"
	if !req.Hide {
		path = "/vsphone/api/pcVersion/removeHideApp"
	}
	res, err := s.callVSPhoneWebAPI(r.Context(), path, map[string]any{
		"padCodeList":    pads,
		"apkPackageList": []string{pkg},
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pad_codes": pads, "package_name": pkg, "hide": req.Hide, "data": res["data"]})
}

func (s *Server) mobileVSPhoneRestart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PadCode  string   `json:"pad_code"`
		PadCodes []string `json:"pad_codes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	pads := cleanPadCodes(req.PadCode, req.PadCodes)
	if len(pads) == 0 {
		writeErr(w, http.StatusBadRequest, "pad_code or pad_codes is required")
		return
	}
	res, err := s.callVSPhoneWebAPI(r.Context(), "/vsphone/api/padManage/padReboot", map[string]any{
		"padCodes": pads,
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pad_codes": pads, "data": res["data"]})
}
