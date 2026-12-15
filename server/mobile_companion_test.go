package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeADB records every adb invocation and delegates to a test handler.
type fakeADB struct {
	mu      sync.Mutex
	calls   [][]string
	handler func(ctx context.Context, serial string, timeout time.Duration, args []string) ([]byte, error)
}

func (f *fakeADB) Run(ctx context.Context, serial string, timeout time.Duration, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string(nil), args...))
	h := f.handler
	f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h == nil {
		return nil, fmt.Errorf("unexpected adb call: %v", args)
	}
	return h(ctx, serial, timeout, args)
}

func (f *fakeADB) Calls() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]string, len(f.calls))
	for i := range f.calls {
		out[i] = append([]string(nil), f.calls[i]...)
	}
	return out
}

func (f *fakeADB) CallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

const fakeCompanionAPKPath = "/data/app/~~abc123/com.baiz.capture-xyz/base.apk"

// companionFake emulates pm path / push / pm install / sha256sum / rm.
type companionFake struct {
	mu              sync.Mutex
	installed       bool
	installPath     string
	installHash     string
	installFailText string
	deprecatedOnce  bool
	installAttempts int
	pushCount       int
	removeCount     int
	throwOnInstall  bool
	installHashSet  string // sha256 recorded when a simulated install succeeds
}

func newCompanionFake(t *testing.T) *companionFake {
	t.Helper()
	artifact, err := embeddedMobileCompanion()
	if err != nil {
		t.Fatalf("embedded companion invalid: %v", err)
	}
	return &companionFake{installPath: fakeCompanionAPKPath, installHash: artifact.SHA256}
}

// handle returns (out, handled, err).
func (c *companionFake) handle(args []string) ([]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(args) == 4 && args[0] == "shell" && args[1] == "pm" && args[2] == "path" && args[3] == MobileCompanionPackage {
		if !c.installed {
			return nil, true, nil
		}
		return []byte("package:" + c.installPath + "\n"), true, nil
	}
	if len(args) == 3 && args[0] == "shell" && args[1] == "sha256sum" {
		if !c.installed || args[2] != c.installPath {
			return nil, true, errors.New("No such file or directory")
		}
		return []byte(c.installHash + "  " + c.installPath + "\n"), true, nil
	}
	if len(args) == 3 && args[0] == "push" {
		c.pushCount++
		if _, err := os.Stat(args[1]); err != nil {
			return nil, true, fmt.Errorf("push source missing: %v", err)
		}
		return []byte("1 file pushed. 0 files skipped.\n"), true, nil
	}
	if len(args) >= 3 && args[0] == "shell" && args[1] == "pm" && args[2] == "install" {
		c.installAttempts++
		if c.throwOnInstall {
			return nil, true, errors.New("adb transport dropped")
		}
		if c.installFailText != "" {
			return []byte(c.installFailText + "\n"), true, nil
		}
		bypass := false
		for _, a := range args {
			if a == "--bypass-low-target-sdk-block" {
				bypass = true
			}
		}
		if c.deprecatedOnce && c.installAttempts == 1 && !bypass {
			return []byte("Failure [DEPRECATED_SDK_VERSION: client rejected]\n"), true, nil
		}
		c.installed = true
		c.installPath = fakeCompanionAPKPath
		c.installHash = c.installHashSet
		return []byte("Success\n"), true, nil
	}
	if len(args) >= 2 && args[0] == "shell" && args[1] == "rm" {
		c.removeCount++
		return nil, true, nil
	}
	return nil, false, nil
}

func setFakeADB(t *testing.T, adb mobileADB) {
	t.Helper()
	old := defaultMobileADB
	defaultMobileADB = adb
	t.Cleanup(func() { defaultMobileADB = old })
}

func TestMobileCompanionEmbeddedBundle(t *testing.T) {
	artifact, err := MobileCompanionBundle()
	if err != nil {
		t.Fatalf("MobileCompanionBundle: %v", err)
	}
	if artifact.Package != "com.baiz.capture" {
		t.Fatalf("package = %q", artifact.Package)
	}
	if artifact.Version != 8 {
		t.Fatalf("version = %d", artifact.Version)
	}
	if artifact.Protocol != 2 {
		t.Fatalf("protocol = %d", artifact.Protocol)
	}
	const wantSHA = "d7dec071be3d64f4404c18dbc03dab2842241d51937a81c633d38ac10e31fc27"
	if artifact.SHA256 != wantSHA {
		t.Fatalf("sha256 = %s, want %s", artifact.SHA256, wantSHA)
	}
	if artifact.Bytes != 643792 {
		t.Fatalf("bytes = %d, want 643792", artifact.Bytes)
	}
	caps := strings.Join(artifact.Capabilities, ",")
	if !strings.Contains(caps, "capture") || !strings.Contains(caps, "ui") {
		t.Fatalf("capabilities = %v", artifact.Capabilities)
	}
	// The embedded bytes must match the vendored upstream APK on disk.
	disk, err := os.ReadFile(filepath.Join("mobilecompanion", "baiz-device.apk"))
	if err != nil {
		t.Fatalf("read vendored APK: %v", err)
	}
	sum := sha256.Sum256(disk)
	if hex.EncodeToString(sum[:]) != wantSHA {
		t.Fatalf("vendored APK sha256 = %x, want %s", sum, wantSHA)
	}
}

func TestMobileCompanionVendoredSourceMatchesBundle(t *testing.T) {
	// AGPL compliance companion check: the vendored source tree + launcher icon
	// must reproduce bundle.json's source_sha256 with build.py's algorithm.
	manifestRaw, err := os.ReadFile(filepath.Join("mobilecompanion", "bundle.json"))
	if err != nil {
		t.Fatalf("read bundle.json: %v", err)
	}
	var manifest struct {
		SourceSHA256 string `json:"source_sha256"`
		Source       string `json:"source"`
	}
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatalf("parse bundle.json: %v", err)
	}
	if manifest.Source != "android-capture/" {
		t.Fatalf("bundle source = %q", manifest.Source)
	}
	root := filepath.Join("mobilecompanion", "source")
	iconRel := "web/public/brand/baize-cinnabar-c-v1.png"
	type fileEntry struct {
		rel  string
		data []byte
	}
	var entries []fileEntry
	appDir := filepath.Join(root, "android-capture")
	err = filepath.WalkDir(appDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == "__pycache__" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".pyc") {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		entries = append(entries, fileEntry{rel: filepath.ToSlash(rel), data: data})
		return nil
	})
	if err != nil {
		t.Fatalf("walk vendored source: %v", err)
	}
	iconPath := filepath.Join(root, filepath.FromSlash(iconRel))
	icon, err := os.ReadFile(iconPath)
	if err != nil {
		t.Fatalf("read vendored icon: %v", err)
	}
	digest := sha256.New()
	for _, e := range entries {
		digest.Write([]byte(e.rel))
		digest.Write([]byte{0})
		digest.Write(e.data)
	}
	digest.Write([]byte(iconRel))
	digest.Write([]byte{0})
	digest.Write(icon)
	got := hex.EncodeToString(digest.Sum(nil))
	if got != manifest.SourceSHA256 {
		t.Fatalf("vendored source digest = %s, bundle source_sha256 = %s", got, manifest.SourceSHA256)
	}

	// The source tree must carry the AGPL license and upstream third-party notice.
	for _, name := range []string{"LICENSE", "THIRD_PARTY.md", "NOTICE", "SOURCE.md"} {
		info, statErr := os.Stat(filepath.Join("mobilecompanion", name))
		if statErr != nil || info.IsDir() || info.Size() == 0 {
			t.Fatalf("missing or empty mobilecompanion/%s: %v", name, statErr)
		}
	}
}

func TestMobileCompanionFromBytesRejectsInvalidBundles(t *testing.T) {
	artifact, err := embeddedMobileCompanion()
	if err != nil {
		t.Fatalf("embedded: %v", err)
	}
	// Malformed manifest JSON.
	if _, err := mobileCompanionFromBytes(mobileCompanionAPK, []byte("{")); err == nil {
		t.Fatal("malformed manifest accepted")
	}
	// Tampered sha256.
	var m map[string]any
	if err := json.Unmarshal(mobileCompanionManifest, &m); err != nil {
		t.Fatal(err)
	}
	m["sha256"] = strings.Repeat("0", 64)
	raw, _ := json.Marshal(m)
	if _, err := mobileCompanionFromBytes(mobileCompanionAPK, raw); err == nil || !strings.Contains(err.Error(), "摘要校验失败") {
		t.Fatalf("tampered sha256 accepted or wrong error: %v", err)
	}
	// Wrong package.
	m["sha256"] = artifact.SHA256
	m["package"] = "com.evil.capture"
	raw, _ = json.Marshal(m)
	if _, err := mobileCompanionFromBytes(mobileCompanionAPK, raw); err == nil {
		t.Fatal("wrong package accepted")
	}
	// Missing capability declaration in the manifest.
	m["package"] = MobileCompanionPackage
	m["capabilities"] = []string{"capture"}
	raw, _ = json.Marshal(m)
	if _, err := mobileCompanionFromBytes(mobileCompanionAPK, raw); err == nil {
		t.Fatal("manifest missing ui capability accepted")
	}
	// Manifest claims a protocol other than 2.
	m["capabilities"] = []string{"capture", "ui"}
	m["protocol"] = 3
	raw, _ = json.Marshal(m)
	if _, err := mobileCompanionFromBytes(mobileCompanionAPK, raw); err == nil {
		t.Fatal("wrong protocol accepted")
	}
	// APK bytes that are not a ZIP, even with a matching manifest digest.
	bad := []byte("this is not an apk")
	sum := sha256.Sum256(bad)
	m["protocol"] = 2
	m["sha256"] = hex.EncodeToString(sum[:])
	m["bytes"] = len(bad)
	raw, _ = json.Marshal(m)
	if _, err := mobileCompanionFromBytes(bad, raw); err == nil {
		t.Fatal("non-ZIP APK accepted")
	}
}

func buildTestCompanionZip(t *testing.T, asset string, includeManifest bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if includeManifest {
		w, err := zw.Create("AndroidManifest.xml")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("manifest"))
	}
	w, err := zw.Create("assets/baiz-companion.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(asset))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestMobileCompanionAPKCapabilityMarkerIsChecked(t *testing.T) {
	// A ZIP whose asset marker lacks "ui" must be rejected even when its
	// sha256/package/capabilities manifest claims ui.
	apk := buildTestCompanionZip(t, `{"protocol":2,"capabilities":["capture"]}`, true)
	sum := sha256.Sum256(apk)
	m := map[string]any{
		"package": MobileCompanionPackage, "version": 8, "sha256": hex.EncodeToString(sum[:]),
		"bytes": len(apk), "protocol": 2, "capabilities": []string{"capture", "ui"},
	}
	raw, _ := json.Marshal(m)
	if _, err := mobileCompanionFromBytes(apk, raw); err == nil || !strings.Contains(err.Error(), "能力") {
		t.Fatalf("APK missing asset ui capability accepted: %v", err)
	}
	// Missing AndroidManifest.xml is also rejected.
	apk = buildTestCompanionZip(t, `{"protocol":2,"capabilities":["capture","ui"]}`, false)
	sum = sha256.Sum256(apk)
	m["sha256"] = hex.EncodeToString(sum[:])
	m["bytes"] = len(apk)
	raw, _ = json.Marshal(m)
	if _, err := mobileCompanionFromBytes(apk, raw); err == nil {
		t.Fatal("APK without manifest accepted")
	}
	// A complete synthetic ZIP passes.
	apk = buildTestCompanionZip(t, `{"protocol":2,"capabilities":["capture","ui"]}`, true)
	sum = sha256.Sum256(apk)
	m["sha256"] = hex.EncodeToString(sum[:])
	m["bytes"] = len(apk)
	raw, _ = json.Marshal(m)
	if _, err := mobileCompanionFromBytes(apk, raw); err != nil {
		t.Fatalf("complete synthetic companion rejected: %v", err)
	}
}

func TestMobileCompanionResolveMaterializesAndReuses(t *testing.T) {
	root := t.TempDir()
	artifact, err := ResolveMobileCompanion(root)
	if err != nil {
		t.Fatalf("ResolveMobileCompanion: %v", err)
	}
	wantPath := filepath.Join(root, "mobile", "device-helper", artifact.SHA256, "baiz-device.apk")
	if artifact.Path != wantPath {
		t.Fatalf("path = %q, want %q", artifact.Path, wantPath)
	}
	info, err := os.Stat(artifact.Path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 643792 {
		t.Fatalf("materialized size = %d", info.Size())
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("materialized mode = %o, want 600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(artifact.Path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != artifact.SHA256 {
		t.Fatalf("materialized digest mismatch")
	}
	// Second call reuses the cache file (same bytes, same path).
	second, err := ResolveMobileCompanion(root)
	if err != nil || second.Path != artifact.Path {
		t.Fatalf("second resolve = %q, %v", second.Path, err)
	}
	// A corrupted cache entry is replaced atomically with the embedded copy.
	if err := os.WriteFile(artifact.Path, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	third, err := ResolveMobileCompanion(root)
	if err != nil {
		t.Fatalf("repair resolve: %v", err)
	}
	repaired, _ := os.ReadFile(third.Path)
	rsum := sha256.Sum256(repaired)
	if hex.EncodeToString(rsum[:]) != artifact.SHA256 {
		t.Fatal("corrupted cache entry was not repaired")
	}
}

func TestMobileCompanionEnsureInstallsVerifiesAndNeverWipes(t *testing.T) {
	artifact, err := ResolveMobileCompanion(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cf := newCompanionFake(t)
	cf.installHashSet = artifact.SHA256
	adb := &fakeADB{handler: func(_ context.Context, _ string, _ time.Duration, args []string) ([]byte, error) {
		out, handled, err := cf.handle(args)
		if !handled {
			return nil, fmt.Errorf("unexpected adb call: %v", args)
		}
		return out, err
	}}
	remote, err := ensureMobileCompanionWith(context.Background(), adb, artifact, "emulator-5554")
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if remote != fakeCompanionAPKPath {
		t.Fatalf("remote = %q", remote)
	}
	if !cf.installed || cf.installHash != artifact.SHA256 {
		t.Fatalf("fake not in expected installed state: installed=%v hash=%s", cf.installed, cf.installHash)
	}
	if cf.installAttempts != 1 || cf.pushCount != 1 {
		t.Fatalf("installAttempts=%d pushCount=%d", cf.installAttempts, cf.pushCount)
	}
	if cf.removeCount == 0 {
		t.Fatal("staging APK was not cleaned up")
	}
	// Assert the expected install argv and that nothing destructive was run.
	installs := 0
	for _, args := range adb.Calls() {
		joined := strings.Join(args, " ")
		for _, banned := range []string{"uninstall", "force-stop", "pm clear", "pm uninstall"} {
			if strings.Contains(joined, banned) {
				t.Fatalf("destructive adb command during ensure: %q", joined)
			}
		}
		if len(args) >= 3 && args[0] == "shell" && args[1] == "pm" && args[2] == "install" {
			installs++
			if !strings.Contains(joined, "-r -t "+mobileCompanionRemoteStaging) {
				t.Fatalf("unexpected install args: %v", args)
			}
		}
	}
	if installs != 1 {
		t.Fatalf("install invocations = %d, want 1", installs)
	}

	// Once installed with the matching digest, a second ensure only verifies.
	before := adb.CallCount()
	if _, err := ensureMobileCompanionWith(context.Background(), adb, artifact, "emulator-5554"); err != nil {
		t.Fatalf("second ensure: %v", err)
	}
	if cf.pushCount != 1 || cf.installAttempts != 1 {
		t.Fatalf("already-installed companion was reinstalled: push=%d install=%d", cf.pushCount, cf.installAttempts)
	}
	after := adb.Calls()[before:]
	if len(after) != 2 {
		t.Fatalf("already-installed ensure made %d adb calls, want 2 (pm path + sha256sum): %v", len(after), after)
	}
}

func TestMobileCompanionEnsureReinstallsOnHashMismatch(t *testing.T) {
	artifact, err := ResolveMobileCompanion(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cf := newCompanionFake(t)
	cf.installed = true
	cf.installPath = fakeCompanionAPKPath
	cf.installHash = strings.Repeat("a", 64) // stale/different build on device
	cf.installHashSet = artifact.SHA256
	adb := &fakeADB{handler: func(_ context.Context, _ string, _ time.Duration, args []string) ([]byte, error) {
		out, handled, err := cf.handle(args)
		if !handled {
			return nil, fmt.Errorf("unexpected adb call: %v", args)
		}
		return out, err
	}}
	remote, err := ensureMobileCompanionWith(context.Background(), adb, artifact, "emulator-5554")
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if remote != fakeCompanionAPKPath || cf.installAttempts != 1 || cf.pushCount != 1 {
		t.Fatalf("hash mismatch did not reinstall: remote=%q attempts=%d push=%d", remote, cf.installAttempts, cf.pushCount)
	}
	if cf.installHash != artifact.SHA256 {
		t.Fatalf("installed hash = %s", cf.installHash)
	}
}

func TestMobileCompanionEnsureRejectsUpdateIncompatibleWithoutUninstall(t *testing.T) {
	artifact, err := ResolveMobileCompanion(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cf := newCompanionFake(t)
	cf.installHashSet = artifact.SHA256
	cf.installFailText = "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: Package com.baiz.capture signatures do not match previously installed version]"
	adb := &fakeADB{handler: func(_ context.Context, _ string, _ time.Duration, args []string) ([]byte, error) {
		out, handled, err := cf.handle(args)
		if !handled {
			return nil, fmt.Errorf("unexpected adb call: %v", args)
		}
		return out, err
	}}
	_, err = ensureMobileCompanionWith(context.Background(), adb, artifact, "emulator-5554")
	if err == nil || !strings.Contains(err.Error(), "不同签名") || !strings.Contains(err.Error(), "已保留原程序与数据") {
		t.Fatalf("UPDATE_INCOMPATIBLE error = %v", err)
	}
	if cf.installed {
		t.Fatal("UPDATE_INCOMPATIBLE must not mark the companion installed")
	}
	for _, args := range adb.Calls() {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "uninstall") || strings.Contains(joined, "pm clear") || strings.Contains(joined, "force-stop") {
			t.Fatalf("destructive command on UPDATE_INCOMPATIBLE: %q", joined)
		}
	}
}

func TestMobileCompanionEnsureRetriesDeprecatedSDK(t *testing.T) {
	artifact, err := ResolveMobileCompanion(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cf := newCompanionFake(t)
	cf.installHashSet = artifact.SHA256
	cf.deprecatedOnce = true
	adb := &fakeADB{handler: func(_ context.Context, _ string, _ time.Duration, args []string) ([]byte, error) {
		out, handled, err := cf.handle(args)
		if !handled {
			return nil, fmt.Errorf("unexpected adb call: %v", args)
		}
		return out, err
	}}
	if _, err := ensureMobileCompanionWith(context.Background(), adb, artifact, "emulator-5554"); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if cf.installAttempts != 2 {
		t.Fatalf("install attempts = %d, want 2 (initial + bypass retry)", cf.installAttempts)
	}
	bypassSeen := false
	for _, args := range adb.Calls() {
		if strings.Contains(strings.Join(args, " "), "--bypass-low-target-sdk-block") {
			bypassSeen = true
		}
	}
	if !bypassSeen {
		t.Fatal("DEPRECATED_SDK_VERSION retry did not pass --bypass-low-target-sdk-block")
	}
}

func TestMobileCompanionEnsureRejectsInvalidSerialAndInstalledPath(t *testing.T) {
	artifact, err := ResolveMobileCompanion(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	adb := &fakeADB{handler: func(_ context.Context, _ string, _ time.Duration, _ []string) ([]byte, error) {
		t.Fatal("adb called for invalid serial")
		return nil, nil
	}}
	if _, err := ensureMobileCompanionWith(context.Background(), adb, artifact, "bad serial!"); err == nil {
		t.Fatal("invalid serial accepted")
	}
	// pm path must be one package: line under /data/app; traversal / tmp paths rejected.
	for _, out := range []string{
		"package:/data/local/tmp/x.apk\n",
		"package:/data/app/../evil/base.apk\n",
		"package:/data/app/a.apk\npackage:/data/app/b.apk\n",
		"package:\n",
		"",
	} {
		out := out
		adb2 := &fakeADB{handler: func(_ context.Context, _ string, _ time.Duration, _ []string) ([]byte, error) {
			return []byte(out), nil
		}}
		if _, err := ensureMobileCompanionWith(context.Background(), adb2, artifact, "emulator-5554"); err == nil {
			t.Fatalf("malformed pm path %q accepted", out)
		}
	}
}

func TestMobileCompanionEnsureServerAPIAndStatus(t *testing.T) {
	dataDir := t.TempDir()
	s := &Server{m: &Manager{dir: dataDir}}
	cf := newCompanionFake(t)
	artifact, err := embeddedMobileCompanion()
	if err != nil {
		t.Fatal(err)
	}
	cf.installHashSet = artifact.SHA256
	adb := &fakeADB{handler: func(_ context.Context, _ string, _ time.Duration, args []string) ([]byte, error) {
		out, handled, err := cf.handle(args)
		if !handled {
			return nil, fmt.Errorf("unexpected adb call: %v", args)
		}
		return out, err
	}}
	setFakeADB(t, adb)

	got, remote, ok := s.MobileCompanionStatus(context.Background(), "emulator-5554")
	if ok || remote != "" {
		t.Fatalf("status before install = ok:%v remote:%q", ok, remote)
	}
	if got.SHA256 != artifact.SHA256 || got.Path != "" {
		t.Fatalf("status artifact = %+v", got)
	}
	installedArtifact, err := s.EnsureMobileCompanion(context.Background(), "emulator-5554")
	if err != nil {
		t.Fatalf("EnsureMobileCompanion: %v", err)
	}
	if installedArtifact.Path == "" || !strings.HasPrefix(installedArtifact.Path, dataDir) {
		t.Fatalf("artifact path %q not under data dir %q", installedArtifact.Path, dataDir)
	}
	if _, err := os.Stat(installedArtifact.Path); err != nil {
		t.Fatalf("materialized artifact missing: %v", err)
	}
	got, remote, ok = s.MobileCompanionStatus(context.Background(), "emulator-5554")
	if !ok || remote != fakeCompanionAPKPath || got.SHA256 != artifact.SHA256 {
		t.Fatalf("status after install = ok:%v remote:%q sha:%s", ok, remote, got.SHA256)
	}
	// Status is read-only: an installed matching companion makes exactly two calls.
	before := adb.CallCount()
	if _, _, ok := s.MobileCompanionStatus(context.Background(), "emulator-5554"); !ok {
		t.Fatal("status should report installed")
	}
	if delta := adb.CallCount() - before; delta != 2 {
		t.Fatalf("status made %d adb calls, want 2", delta)
	}
}
