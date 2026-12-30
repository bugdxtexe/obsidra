package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	vsphoneAPIBase                = "https://api.vsphone.com/vsphone/api"
	settingMobileVSPhoneAccessKey = "mobile_vsphone_access_key"
	settingMobileVSPhoneSecretKey = "mobile_vsphone_secret_key"
)

var vsphoneWebHost = "https://api.vsphone.com"

// vsphoneAKSKBase is fixed to VSPhone's API origin; tests replace it with a
// loopback fixture. It is never derived from operator/agent input.
var (
	vsphoneAKSKBase       = "https://api.vsphone.com"
	vsphoneAKSKRetrySleep = 2 * time.Second
)

type vsphoneAKSKEnvelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

// callVSPhoneAKSK signs a VSPhone padApi request with the account Access Key /
// Secret Key (the official CLI's compact AK/SK HMAC scheme). This credential
// does not expire like the web session token, so cloud-device provisioning no
// longer depends on the login cookie.
func (s *Server) callVSPhoneAKSK(ctx context.Context, path string, payload any, timeout time.Duration) (json.RawMessage, error) {
	ak, sk := s.vsphoneOpenAPIConfig()
	if strings.TrimSpace(ak) == "" || strings.TrimSpace(sk) == "" {
		return nil, fmt.Errorf("VSPhone access_key/secret_key is not configured")
	}
	if !strings.HasPrefix(path, "/vsphone/api/padApi/") {
		return nil, fmt.Errorf("unsupported VSPhone AK/SK path")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return nil, fmt.Errorf("encode VSPhone request: %w", err)
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sum := sha256.Sum256([]byte(sk + ts + path + string(raw)))
	sign := fmt.Sprintf("%x", sum[:])
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(vsphoneAKSKBase, "/")+path, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Access-Key", ak)
	req.Header.Set("X-Timestamp", ts)
	req.Header.Set("X-Sign", sign)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("VSPhone AK/SK %s unreachable: %w", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, fmt.Errorf("VSPhone AK/SK %s response read: %w", path, err)
	}
	var env vsphoneAKSKEnvelope
	if json.Unmarshal(body, &env) != nil {
		return nil, fmt.Errorf("VSPhone AK/SK %s returned unreadable JSON (HTTP %d)", path, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || env.Code != 200 {
		return nil, fmt.Errorf("VSPhone AK/SK %s failed (HTTP %d, code=%d msg=%s)", path, resp.StatusCode, env.Code, env.Msg)
	}
	return env.Data, nil
}

func decodeVSPhonePadAdb(raw json.RawMessage) (command, key, expireTime string, err error) {
	var data struct {
		Command    string `json:"command"`
		Key        string `json:"key"`
		ExpireTime string `json:"expireTime"`
	}
	if len(raw) > 0 {
		// Some adapters return data as [ {command,key,expireTime} ].
		if len(raw) > 0 && raw[0] == '[' {
			var list []json.RawMessage
			if json.Unmarshal(raw, &list) == nil && len(list) > 0 {
				raw = list[0]
			}
		}
		_ = json.Unmarshal(raw, &data)
	}
	command = strings.TrimSpace(data.Command)
	key = strings.TrimSpace(data.Key)
	expireTime = strings.TrimSpace(data.ExpireTime)
	return
}

func decodeVSPhoneInfosPads(raw json.RawMessage) ([]map[string]any, int, error) {
	var data struct {
		PageData  []map[string]any `json:"pageData"`
		TotalPage int              `json:"totalPage"`
	}
	if len(raw) == 0 {
		return nil, 0, nil
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, 0, err
	}
	return data.PageData, data.TotalPage, nil
}

func validateVSPhoneOpenOnlineAdb(raw json.RawMessage, padCode string) error {
	if len(raw) == 0 {
		return nil
	}
	var entries []struct {
		PadCode    string `json:"padCode"`
		TaskResult string `json:"taskResult"`
		ErrorMsg   string `json:"errorMsg"`
	}
	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return fmt.Errorf("VSPhone openOnlineAdb returned unreadable result for %s", padCode)
		}
	} else {
		var one struct {
			PadCode    string `json:"padCode"`
			TaskResult string `json:"taskResult"`
			ErrorMsg   string `json:"errorMsg"`
		}
		if err := json.Unmarshal(raw, &one); err != nil {
			return fmt.Errorf("VSPhone openOnlineAdb returned unreadable result for %s", padCode)
		}
		entries = append(entries, one)
	}
	for _, entry := range entries {
		if entry.PadCode != "" && entry.PadCode != padCode {
			continue
		}
		result := strings.ToLower(strings.TrimSpace(entry.TaskResult))
		if msg := strings.TrimSpace(entry.ErrorMsg); msg != "" {
			return fmt.Errorf("VSPhone openOnlineAdb failed for %s: %s", padCode, msg)
		}
		if result == "fail" || result == "failed" || result == "error" {
			return fmt.Errorf("VSPhone openOnlineAdb failed for %s: %s", padCode, entry.TaskResult)
		}
	}
	return nil
}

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
	vsAK, vsSK := s.vsphoneOpenAPIConfig()
	status["vsphone_token_set"] = vsTok != ""
	status["vsphone_web_token_configured"] = vsTok != ""
	status["vsphone_user_id"] = vsUID
	status["vsphone_access_key_set"] = vsAK != ""
	status["vsphone_secret_key_set"] = vsSK != ""
	status["vsphone_openapi_configured"] = vsAK != "" && vsSK != ""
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
	if v, ok := out["adb_server_socket"].(string); ok && strings.TrimSpace(v) != "" {
		s.rememberDeviceAgentADBSocket(v)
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
	ak, sk := s.vsphoneOpenAPIConfig()
	token, _ := s.vsphoneConfig()
	akskConfigured := strings.TrimSpace(ak) != "" && strings.TrimSpace(sk) != ""
	var akskErr, tokenErr string
	if akskConfigured {
		pads, err := s.vsphoneListPadsAKSK(r.Context())
		if err == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": len(pads), "pads": pads})
			return
		}
		akskErr = err.Error()
	}
	if strings.TrimSpace(token) != "" {
		pads, err := s.vsphoneListPadsWeb(r.Context(), token)
		if err == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": len(pads), "pads": pads})
			return
		}
		tokenErr = err.Error()
	} else {
		tokenErr = "vsphone_token is not configured"
	}
	if !akskConfigured && strings.TrimSpace(token) == "" {
		writeErr(w, http.StatusBadRequest, "configure VSPhone vsphone_access_key/vsphone_secret_key or vsphone_token via PUT /api/mobile/settings")
		return
	}
	switch {
	case akskErr != "" && tokenErr != "":
		writeErr(w, http.StatusBadGateway, "VSPhone list failed; AK/SK: "+akskErr+"; web token: "+tokenErr)
	case akskErr != "":
		writeErr(w, http.StatusBadGateway, akskErr)
	default:
		writeErr(w, http.StatusBadGateway, tokenErr)
	}
}

func (s *Server) vsphoneListPadsAKSK(ctx context.Context) ([]map[string]any, error) {
	var pads []map[string]any
	page := 1
	const rows = 100
	for page <= 50 {
		raw, err := s.callVSPhoneAKSK(ctx, "/vsphone/api/padApi/infos",
			map[string]any{"page": page, "rows": rows}, 25*time.Second)
		if err != nil {
			return nil, err
		}
		pageData, totalPage, err := decodeVSPhoneInfosPads(raw)
		if err != nil {
			return nil, fmt.Errorf("VSPhone AK/SK infos response unreadable: %w", err)
		}
		if len(pageData) == 0 {
			break
		}
		for _, p := range pageData {
			padCode, _ := p["padCode"].(string)
			if strings.TrimSpace(padCode) == "" {
				continue
			}
			ver, _ := p["androidVersion"].(string)
			if ver == "" {
				ver, _ = p["imageVersion"].(string)
			}
			ver = strings.TrimPrefix(strings.TrimPrefix(ver, "android"), "Android")
			region, _ := p["armCountryMsg"].(string)
			cc, _ := p["countryCode"].(string)
			model, _ := p["configName"].(string)
			pads = append(pads, map[string]any{
				"pad_code":        padCode,
				"model":           model,
				"android_version": ver,
				"region":          region,
				"country_code":    cc,
				"status":          p["padStatus"],
				"expire_time_ms":  p["signExpirationTimeTamp"],
			})
		}
		page++
		if totalPage > 0 && page > totalPage {
			break
		}
		if len(pageData) < rows {
			break
		}
	}
	return pads, nil
}

func (s *Server) vsphoneListPadsWeb(ctx context.Context, token string) ([]map[string]any, error) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	base := strings.TrimRight(vsphoneWebHost, "/") + "/vsphone/api"
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, base+"/userEquipment/list?supplierType=-1&queryAuthorizedEquipments=true", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Token", token)
	req.Header.Set("clientType", "web")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("vsphone list request failed: %w", err)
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
		return nil, fmt.Errorf("unreadable response from vsphone")
	}
	if parsed.Code != 200 {
		return nil, fmt.Errorf("vsphone returned code %d: %s", parsed.Code, parsed.Msg)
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
	return pads, nil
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
	ak, sk := s.vsphoneOpenAPIConfig()
	if strings.TrimSpace(token) == "" && !(strings.TrimSpace(ak) != "" && strings.TrimSpace(sk) != "") {
		writeErr(w, http.StatusBadRequest, "configure VSPhone vsphone_access_key/vsphone_secret_key or vsphone_token via PUT /api/mobile/settings")
		return
	}
	payload := map[string]any{
		"token":      token,
		"user_id":    userID,
		"access_key": ak,
		"secret_key": sk,
	}
	code, out, err := s.forwardDeviceAgentJSON(r.Context(), http.MethodPost, "/cloud/vsphone/sync", payload, 45*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	// Never echo credentials from a sync response, even if an older device-agent
	// were to include them in diagnostics.
	for _, secret := range []string{token, ak, sk} {
		if secret != "" {
			for k, v := range out {
				if text, ok := v.(string); ok && strings.Contains(text, secret) {
					out[k] = strings.ReplaceAll(text, secret, "[redacted]")
				}
			}
		}
	}
	writeJSON(w, code, out)
}

func (s *Server) mobileVSPhoneRefresh(w http.ResponseWriter, r *http.Request) {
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
	ak, sk := s.vsphoneOpenAPIConfig()
	token, userID := s.vsphoneConfig()
	akskConfigured := strings.TrimSpace(ak) != "" && strings.TrimSpace(sk) != ""
	var command, key, expireTime string
	var akskErr, tokenErr string
	allowWebFallback := true
	if akskConfigured {
		var err error
		command, key, expireTime, err = s.vsphonePadAdbAKSK(r.Context(), padCode)
		if err != nil {
			akskErr = err.Error()
			allowWebFallback = vsphoneAKSKFailureAllowsWebFallback(err)
		}
	}
	if command == "" || key == "" {
		if allowWebFallback && strings.TrimSpace(token) != "" {
			var err error
			command, key, expireTime, err = s.vsphonePadAdbWeb(r.Context(), token, userID, padCode)
			if err != nil {
				tokenErr = err.Error()
			}
		} else if allowWebFallback {
			tokenErr = "vsphone_token is not configured"
		}
	}
	if command == "" || key == "" {
		if !akskConfigured && strings.TrimSpace(token) == "" {
			writeErr(w, http.StatusBadRequest, "configure VSPhone vsphone_access_key/vsphone_secret_key or vsphone_token via PUT /api/mobile/settings")
			return
		}
		switch {
		case akskErr != "" && tokenErr != "":
			writeErr(w, http.StatusBadGateway, "VSPhone padAdb failed; AK/SK: "+akskErr+"; web token: "+tokenErr)
		case akskErr != "":
			writeErr(w, http.StatusBadGateway, akskErr)
		default:
			writeErr(w, http.StatusBadGateway, tokenErr)
		}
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
		"ssh_command": command,
		"ssh_key":     key,
		"expire_at":   expireTime,
		"connect":     req.Connect,
	}
	code, out, err := s.forwardDeviceAgentJSON(r.Context(), http.MethodPost, "/cloud/register", regPayload, 45*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, code, out)
}

// vsphoneAKSKFailureAllowsWebFallback reports whether a failed AK/SK padAdb
// attempt should fall back to the legacy web token. Global auth failures may
// benefit from a valid web session, but a pad-specific failure (for example
// 2020 Instance not found for a stale pad) cannot: trying the expired web
// token only appends a misleading 2017 Login expired error.
func vsphoneAKSKFailureAllowsWebFallback(err error) bool {
	if err == nil {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"login expired", "code=2017", "code=2031", "code=401", "code=403",
		"token expired", "token invalid", "invalid key", "invalid signature",
		"signature mismatch", "unauthorized", "please log in again",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

func (s *Server) vsphonePadAdbAKSK(ctx context.Context, padCode string) (command, key, expireTime string, err error) {
	// padApi/adb returns tunnel credentials even when online ADB is still off;
	// the SSH listener accepts connections but the provider drops every
	// forwarded channel, so adb connect reports a failure. Enable online ADB
	// explicitly first, then fetch credentials.
	raw, err := s.callVSPhoneAKSK(ctx, "/vsphone/api/padApi/openOnlineAdb",
		map[string]any{"padCodes": []string{padCode}, "openStatus": 1}, 20*time.Second)
	if err != nil {
		return "", "", "", err
	}
	if err := validateVSPhoneOpenOnlineAdb(raw, padCode); err != nil {
		return "", "", "", err
	}
	if vsphoneAKSKRetrySleep > 0 {
		time.Sleep(vsphoneAKSKRetrySleep)
	}
	raw, err = s.callVSPhoneAKSK(ctx, "/vsphone/api/padApi/adb", map[string]any{
		"padCode": padCode, "enable": true, "expireMinutes": 10080,
	}, 25*time.Second)
	if err != nil {
		return "", "", "", err
	}
	command, key, expireTime, _ = decodeVSPhonePadAdb(raw)
	if command == "" || key == "" {
		if vsphoneAKSKRetrySleep > 0 {
			time.Sleep(vsphoneAKSKRetrySleep)
		}
		raw, err = s.callVSPhoneAKSK(ctx, "/vsphone/api/padApi/adb", map[string]any{
			"padCode": padCode, "enable": true, "expireMinutes": 10080,
		}, 25*time.Second)
		if err == nil {
			command, key, expireTime, _ = decodeVSPhonePadAdb(raw)
		}
	}
	if err != nil {
		return "", "", "", err
	}
	if command == "" || key == "" {
		return "", "", "", fmt.Errorf("VSPhone AK/SK padAdb returned incomplete credentials for %s", padCode)
	}
	return command, key, expireTime, nil
}

func (s *Server) vsphonePadAdbWeb(ctx context.Context, token, userID, padCode string) (command, key, expireTime string, err error) {
	body, _ := json.Marshal(map[string]any{"padCode": padCode, "enabled": true})
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	base := strings.TrimRight(vsphoneWebHost, "/") + "/vsphone/api"
	httpReq, err := http.NewRequestWithContext(cctx, http.MethodPost, base+"/userEquipment/padAdb", bytes.NewReader(body))
	if err != nil {
		return "", "", "", err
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
		return "", "", "", fmt.Errorf("vsphone padAdb request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var parsed struct {
		Code int             `json:"code"`
		Msg  string          `json:"msg"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", "", "", fmt.Errorf("unreadable padAdb response from vsphone")
	}
	command, key, expireTime, _ = decodeVSPhonePadAdb(parsed.Data)
	if parsed.Code != 200 || command == "" || key == "" {
		return "", "", "", fmt.Errorf("vsphone padAdb failed (code=%d msg=%q)", parsed.Code, parsed.Msg)
	}
	return command, key, expireTime, nil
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
		if int(code) == 2017 || strings.Contains(strings.ToLower(msg), "login expired") {
			return nil, fmt.Errorf("VSPhone web login expired; this console-only control needs a refreshed web token (device provisioning uses AK/SK): %s", msg)
		}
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
