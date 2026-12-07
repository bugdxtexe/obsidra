package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidra/netguard"
)

// TestEnsureMobileDevicePackage: the platform asks the host agent for a device for a package
// name (no operator action), with the configured token.
func TestEnsureMobileDevicePackage(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}
	var gotToken, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ensure" {
			http.NotFound(w, r)
			return
		}
		gotToken = r.Header.Get("X-Obsidra-Device-Token")
		var req mobileDeviceRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotBody = req.Package
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "serial": "emulator-5554", "package": "com.example.pay"})
	}))
	defer srv.Close()
	if err := f.pg.SetSetting(settingMobileDeviceAgentURL, srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := f.pg.SetSetting(settingMobileDeviceAgentToken, "secret"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingMobileDeviceAgentURL, settingMobileDeviceAgentToken)
	})

	dev, err := s.ensureMobileDevice(context.Background(), "com.example.pay", "9001")
	if err != nil {
		t.Fatal(err)
	}
	if dev == nil || dev.Serial != "emulator-5554" || dev.Package != "com.example.pay" {
		t.Fatalf("device = %+v", dev)
	}
	if gotToken != "secret" || gotBody != "com.example.pay" {
		t.Fatalf("agent saw token=%q package=%q", gotToken, gotBody)
	}
}

// TestEnsureMobileDeviceDownloadsAPK: an APK URL in the description is downloaded into the
// shared data dir and handed to the agent as a data-root-relative path.
func TestEnsureMobileDeviceDownloadsAPK(t *testing.T) {
	f := newAPIFixture(t)
	dir := t.TempDir()
	s := &Server{m: &Manager{pg: f.pg, dir: dir}}
	apkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("PK-fake-apk"))
	}))
	defer apkSrv.Close()
	prevCheck := mobileProvisionCheckURL
	mobileProvisionCheckURL = func(raw string) error {
		if strings.HasPrefix(raw, apkSrv.URL) {
			return nil
		}
		return netguard.CheckURL(raw)
	}
	t.Cleanup(func() { mobileProvisionCheckURL = prevCheck })
	var gotAPK string
	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req mobileDeviceRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotAPK = req.APK
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "serial": "emulator-5556"})
	}))
	defer agentSrv.Close()
	if err := f.pg.SetSetting(settingMobileDeviceAgentURL, agentSrv.URL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingMobileDeviceAgentURL) })

	dev, err := s.ensureMobileDevice(context.Background(), apkSrv.URL+"/app.apk", "9002")
	if err != nil {
		t.Fatal(err)
	}
	if dev == nil || dev.Serial != "emulator-5556" {
		t.Fatalf("device = %+v", dev)
	}
	if gotAPK != "mobile/task-9002.apk" {
		t.Fatalf("agent got apk path %q", gotAPK)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "mobile", "task-9002.apk"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "PK-fake-apk" {
		t.Fatalf("downloaded apk = %q", raw)
	}
}

// TestEnsureMobileDeviceUnconfigured: without a host agent the platform keeps the old
// behaviour (use whatever device is reachable) instead of failing dispatch.
func TestEnsureMobileDeviceUnconfigured(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingMobileDeviceAgentURL)
	dev, err := s.ensureMobileDevice(context.Background(), "com.example.pay", "9003")
	if err != nil || dev != nil {
		t.Fatalf("dev=%v err=%v", dev, err)
	}
}

func TestDownloadProvisionalAPKBlocksSSRF(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}}
	for _, raw := range []string{
		"http://127.0.0.1:8787/app.apk",
		"http://169.254.169.254/latest/meta-data/app.apk",
		"http://localhost/app.apk",
	} {
		if _, err := s.downloadProvisionalAPK(context.Background(), raw, "task-1"); err == nil {
			t.Fatalf("downloadProvisionalAPK(%q) succeeded, want SSRF refusal", raw)
		}
	}
}

func TestDownloadProvisionalAPKBlocksRedirectSSRFAndTooManyRedirects(t *testing.T) {
	// Redirect to internal metadata IP must be rejected before following.
	var metaHit bool
	metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		metaHit = true
		_, _ = w.Write([]byte("secret"))
	}))
	defer metaSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/to-internal.apk" {
			http.Redirect(w, r, metaSrv.URL+"/secret.apk", http.StatusFound)
			return
		}
		// Infinite redirect loop to test max-5 cap
		http.Redirect(w, r, "/loop.apk", http.StatusFound)
	}))
	defer redirSrv.Close()

	prevCheck := mobileProvisionCheckURL
	t.Cleanup(func() { mobileProvisionCheckURL = prevCheck })
	mobileProvisionCheckURL = func(raw string) error {
		if strings.HasPrefix(raw, redirSrv.URL+"/") {
			return nil
		}
		return netguard.CheckURL(raw)
	}

	s := &Server{m: &Manager{dir: t.TempDir()}}
	if _, err := s.downloadProvisionalAPK(context.Background(), redirSrv.URL+"/to-internal.apk", "t1"); err == nil {
		t.Fatal("redirect to internal address must be refused")
	}
	if metaHit {
		t.Fatal("redirect target was contacted despite CheckRedirect guard")
	}
	if _, err := s.downloadProvisionalAPK(context.Background(), redirSrv.URL+"/loop.apk", "t2"); err == nil {
		t.Fatal("redirect loop exceeding max 5 hops must be refused")
	}
}

func TestEnsureMobileArtifactURLValidationUsesPathNotQuery(t *testing.T) {
	if !isAllowedMobileArtifactURL("https://cdn.example.com/builds/app.apk?token=abc") {
		t.Fatal("valid .apk URL with query string should be accepted")
	}
	if !isAllowedMobileArtifactURL("https://cdn.example.com/builds/app.xapk?v=2") {
		t.Fatal("valid .xapk URL with query string should be accepted")
	}
	if !isAllowedMobileArtifactURL("https://cdn.example.com/builds/app.apks?v=2") {
		t.Fatal("valid .apks URL with query string should be accepted")
	}
	if isAllowedMobileArtifactURL("https://cdn.example.com/evil?fake=app.apk") {
		t.Fatal("query string ending in .apk must NOT bypass path suffix check")
	}
	if isAllowedMobileArtifactURL("ftp://cdn.example.com/app.apk") {
		t.Fatal("non-http(s) URL must be rejected")
	}
}

func TestConfineMobileArtifactPathBlocksTraversalAndSymlinkEscape(t *testing.T) {
	dataDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideAPK := filepath.Join(outsideDir, "outside.apk")
	if err := os.WriteFile(outsideAPK, []byte("apk"), 0o644); err != nil {
		t.Fatal(err)
	}
	insideDir := filepath.Join(dataDir, "mobile")
	if err := os.MkdirAll(insideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	insideAPK := filepath.Join(insideDir, "inside.apk")
	if err := os.WriteFile(insideAPK, []byte("apk"), 0o644); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(insideDir, "escape.apk")
	if err := os.Symlink(outsideAPK, escapeLink); err != nil {
		t.Fatal(err)
	}

	// Valid relative and absolute paths inside dataDir
	abs, rel, err := confineMobileArtifactPath(dataDir, "mobile/inside.apk")
	if err != nil || abs != insideAPK || rel != "mobile/inside.apk" {
		t.Fatalf("valid relative path: abs=%q rel=%q err=%v", abs, rel, err)
	}
	abs2, rel2, err := confineMobileArtifactPath(dataDir, insideAPK)
	if err != nil || abs2 != insideAPK || rel2 != "mobile/inside.apk" {
		t.Fatalf("valid absolute path: abs=%q rel=%q err=%v", abs2, rel2, err)
	}

	// Traversal, outside absolute, and symlink escape must all be rejected
	for _, bad := range []string{
		"../../etc/evil.apk",
		outsideAPK,
		"mobile/escape.apk",
		escapeLink,
	} {
		if _, _, err := confineMobileArtifactPath(dataDir, bad); err == nil {
			t.Fatalf("path %q escaped dataDir without error", bad)
		}
	}
}

func TestEnsureMobileDeviceFallsBackWhenRequestedRegionUnavailable(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}
	var seenRegions []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req mobileDeviceRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		seenRegions = append(seenRegions, req.Region)
		// 4027060 normalizes the requested region before the wire call, so the
		// stub must refuse the canonical name ("US" becomes "United States").
		if req.Region == "United States" {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":    false,
				"error": "no available cloud device matching android_version='' region='US'",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"serial":      "localhost:51796",
			"device_type": "cloud_real",
			"device_id":   "HK-PAD-1",
			"package":     req.Package,
		})
	}))
	defer srv.Close()
	if err := f.pg.SetSetting(settingMobileDeviceAgentURL, srv.URL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingMobileDeviceAgentURL) })

	dev, err := s.ensureMobileDeviceWithCapability(context.Background(), "to.plasma.one.application", "2", mobileEnsureOptions{
		Prefer: "cloud",
		Region: "US",
	})
	if err != nil {
		t.Fatalf("expected region fallback to succeed, got err=%v", err)
	}
	if dev.Serial != "localhost:51796" || !strings.Contains(dev.CloudFallbackReason, `region "United States"`) {
		t.Fatalf("unexpected dev: %+v", dev)
	}
	if len(seenRegions) != 2 || seenRegions[0] != "United States" || seenRegions[1] != "" {
		t.Fatalf("expected [United States, \"\"], got %v", seenRegions)
	}
}

func TestEnsureMobileDeviceAllowsBareDeviceIDReconnect(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}
	var got mobileDeviceRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"serial":      "localhost:51796",
			"device_type": "cloud_real",
			"device_id":   "ATP5CJ511QD2Q1KJ",
		})
	}))
	defer srv.Close()
	if err := f.pg.SetSetting(settingMobileDeviceAgentURL, srv.URL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingMobileDeviceAgentURL) })

	dev, err := s.ensureMobileDeviceWithCapability(context.Background(), "", "3", mobileEnsureOptions{
		DeviceID: "ATP5CJ511QD2Q1KJ",
	})
	if err != nil {
		t.Fatalf("bare device_id reconnect failed: %v", err)
	}
	if dev.Serial != "localhost:51796" || got.DeviceID != "ATP5CJ511QD2Q1KJ" || got.APK != "" || got.Package != "" {
		t.Fatalf("unexpected reconnect: dev=%+v req=%+v", dev, got)
	}
}
