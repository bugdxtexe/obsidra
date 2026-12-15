package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// The embedded Android companion is the unmodified prebuilt Baiz device helper
// (AGPL-3.0; see server/mobilecompanion/NOTICE and SOURCE.md). It carries both
// the per-app VPN capture service and the one-shot UiRunner used by
// server/mobile_ui.go. All source needed to rebuild it lives under
// server/mobilecompanion/source/.
//
// The companion package keeps its upstream name so this pass ships the
// upstream APK byte-for-byte; a later rebrand/rebuild must rename the package
// here and everywhere the class/action names below are referenced.
const (
	// MobileCompanionPackage is the Android package name of the companion APK.
	MobileCompanionPackage = "com.baiz.capture"
	// MobileCompanionClassUiRunner is the app_process entry point for UI automation.
	MobileCompanionClassUiRunner = "com.baiz.capture.UiRunner"

	mobileCompanionProtocol      = 2
	mobileCompanionMaxAPKBytes   = 32 << 20
	mobileCompanionRemoteStaging = "/data/local/tmp/obsidra_companion.apk"
	mobileCompanionCacheDir      = "mobile/device-helper"
	mobileADBMaxOutputBytes      = 16 << 20
)

//go:embed mobilecompanion/baiz-device.apk
var mobileCompanionAPK []byte

//go:embed mobilecompanion/bundle.json
var mobileCompanionManifest []byte

// MobileCompanionArtifact describes the embedded device companion. Path is set
// only by ResolveMobileCompanion (the materialized host cache copy).
type MobileCompanionArtifact struct {
	Path         string   `json:"-"`
	Package      string   `json:"package"`
	Version      int      `json:"version"`
	SHA256       string   `json:"sha256"`
	Bytes        int64    `json:"bytes,omitempty"`
	Protocol     int      `json:"protocol"`
	Capabilities []string `json:"capabilities"`
}

// mobileADB is the narrow adb surface used by the companion and UiRunner
// layers. Tests substitute a fake implementation; production uses realMobileADB.
type mobileADB interface {
	Run(ctx context.Context, serial string, timeout time.Duration, args ...string) ([]byte, error)
}

type realMobileADB struct{}

// defaultMobileADB is swapped by tests in this package only.
var defaultMobileADB mobileADB = realMobileADB{}

func (realMobileADB) Run(ctx context.Context, serial string, timeout time.Duration, args ...string) ([]byte, error) {
	if !mobileADBSerialRe.MatchString(serial) {
		return nil, fmt.Errorf("invalid adb serial %q", serial)
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	full := append([]string{"-s", serial}, args...)
	cmd := exec.CommandContext(ctx, "adb", full...)
	cmd.Env = append(os.Environ(), "ADB_SERVER_SOCKET=tcp:"+parseADBServerAddr())
	var out limitedBuffer
	out.limit = mobileADBMaxOutputBytes
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	raw := out.Bytes()
	if ctx.Err() != nil {
		return raw, fmt.Errorf("adb 命令被取消: %w", ctx.Err())
	}
	if out.Truncated() {
		return raw, fmt.Errorf("adb 输出超过上限")
	}
	if err != nil {
		diag := strings.TrimSpace(string(raw))
		if len(diag) > 600 {
			diag = diag[len(diag)-600:]
		}
		return raw, fmt.Errorf("adb %s 失败: %v: %s", mobileADBCommandLabel(args), err, diag)
	}
	return raw, nil
}

// mobileADBCommandLabel returns a short, non-secret label for error messages.
// UiRunner command arguments include the base64 request; never echo it whole.
func mobileADBCommandLabel(args []string) string {
	parts := make([]string, 0, 4)
	for _, a := range args {
		if len(a) > 64 {
			a = a[:64] + "…"
		}
		parts = append(parts, a)
		if len(parts) == 4 {
			break
		}
	}
	return strings.Join(parts, " ")
}

// mobileDeviceDataRoot resolves the host data dir for companion caches and UI
// evidence. Production uses the configured Manager data dir; tests may call
// internals with an explicit dir, or set OBSIDRA_MOBILE_DATA_DIR.
func (s *Server) mobileDeviceDataRoot() string {
	if s != nil && s.m != nil {
		if dir := strings.TrimSpace(s.m.DataDir()); dir != "" {
			return dir
		}
	}
	if dir := strings.TrimSpace(os.Getenv("OBSIDRA_MOBILE_DATA_DIR")); dir != "" {
		return dir
	}
	return filepath.Join(os.TempDir(), "obsidra-mobile")
}

// embeddedMobileCompanion validates the build-time embedded bytes against the
// embedded manifest and the APK's own assets/baiz-companion.json capability
// marker. Nothing is written to disk.
func embeddedMobileCompanion() (MobileCompanionArtifact, error) {
	return mobileCompanionFromBytes(mobileCompanionAPK, mobileCompanionManifest)
}

func mobileCompanionFromBytes(apk, manifest []byte) (MobileCompanionArtifact, error) {
	var artifact MobileCompanionArtifact
	var m struct {
		Package      string   `json:"package"`
		Version      int      `json:"version"`
		SHA256       string   `json:"sha256"`
		Bytes        int64    `json:"bytes"`
		Protocol     int      `json:"protocol"`
		Capabilities []string `json:"capabilities"`
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		return artifact, fmt.Errorf("设备助手清单损坏: %w", err)
	}
	if len(apk) == 0 || len(apk) > mobileCompanionMaxAPKBytes {
		return artifact, fmt.Errorf("设备助手 APK 大小无效（%d 字节）", len(apk))
	}
	sum := sha256.Sum256(apk)
	digest := hex.EncodeToString(sum[:])
	if !isHexSHA256(m.SHA256) || !strings.EqualFold(m.SHA256, digest) {
		return artifact, errors.New("内置设备助手摘要校验失败，请更新 Obsidra")
	}
	if m.Package != MobileCompanionPackage || m.Version <= 0 || m.Protocol != mobileCompanionProtocol {
		return artifact, errors.New("内置设备助手清单与协议不匹配")
	}
	if m.Bytes > 0 && m.Bytes != int64(len(apk)) {
		return artifact, errors.New("内置设备助手大小与清单不一致")
	}
	hasCapture, hasUI := false, false
	for _, c := range m.Capabilities {
		hasCapture = hasCapture || c == "capture"
		hasUI = hasUI || c == "ui"
	}
	if !hasCapture || !hasUI {
		return artifact, errors.New("内置设备助手必须同时包含流量采集和界面控制")
	}
	if err := validateCompanionAPKAssets(apk); err != nil {
		return artifact, err
	}
	return MobileCompanionArtifact{
		Package:      m.Package,
		Version:      m.Version,
		SHA256:       digest,
		Bytes:        int64(len(apk)),
		Protocol:     m.Protocol,
		Capabilities: m.Capabilities,
	}, nil
}

// validateCompanionAPKAssets independently checks the APK's own capability
// marker so a manifest edit alone cannot smuggle an unrelated binary.
func validateCompanionAPKAssets(apk []byte) error {
	zr, err := zip.NewReader(bytes.NewReader(apk), int64(len(apk)))
	if err != nil {
		return fmt.Errorf("设备助手 APK 不是有效 ZIP: %w", err)
	}
	hasManifest, hasAsset := false, false
	for _, f := range zr.File {
		switch f.Name {
		case "AndroidManifest.xml":
			hasManifest = true
		case "assets/baiz-companion.json":
			hasAsset = true
			rc, oerr := f.Open()
			if oerr != nil {
				return fmt.Errorf("读取设备助手能力清单失败: %w", oerr)
			}
			raw, rerr := io.ReadAll(io.LimitReader(rc, 4096))
			rc.Close()
			if rerr != nil {
				return fmt.Errorf("读取设备助手能力清单失败: %w", rerr)
			}
			var asset struct {
				Protocol     int      `json:"protocol"`
				Capabilities []string `json:"capabilities"`
			}
			if jerr := json.Unmarshal(raw, &asset); jerr != nil {
				return fmt.Errorf("设备助手能力清单无效: %w", jerr)
			}
			if asset.Protocol != mobileCompanionProtocol {
				return fmt.Errorf("设备助手 APK 协议为 %d，期望 %d", asset.Protocol, mobileCompanionProtocol)
			}
			capCapture, capUI := false, false
			for _, c := range asset.Capabilities {
				capCapture = capCapture || c == "capture"
				capUI = capUI || c == "ui"
			}
			if !capCapture || !capUI {
				return errors.New("设备助手 APK 缺少 capture/ui 能力")
			}
		}
	}
	if !hasManifest || !hasAsset {
		return errors.New("设备助手 APK 缺少必要组件（manifest 或能力清单）")
	}
	return nil
}

// MobileCompanionBundle returns the embedded companion metadata after
// validating the embedded bytes. It never writes to disk.
func MobileCompanionBundle() (MobileCompanionArtifact, error) {
	return embeddedMobileCompanion()
}

// ResolveMobileCompanion materializes the embedded APK into an immutable
// host-cache path under root (0600 file, 0700 dir) and returns its path and
// verified digest. An existing cache entry is reused only when its sha256
// still matches.
func ResolveMobileCompanion(root string) (MobileCompanionArtifact, error) {
	artifact, err := embeddedMobileCompanion()
	if err != nil {
		return artifact, err
	}
	root = strings.TrimSpace(root)
	if root == "" {
		return artifact, errors.New("缺少设备助手缓存目录")
	}
	dir := filepath.Join(root, filepath.FromSlash(mobileCompanionCacheDir), artifact.SHA256)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return artifact, err
	}
	path := filepath.Join(dir, "baiz-device.apk")
	if raw, rerr := os.ReadFile(path); rerr == nil {
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) == artifact.SHA256 {
			artifact.Path = path
			return artifact, nil
		}
	}
	f, err := os.CreateTemp(dir, ".apk-*")
	if err != nil {
		return artifact, err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(mobileCompanionAPK); err != nil {
		f.Close()
		return artifact, err
	}
	if err = f.Chmod(0o600); err != nil {
		f.Close()
		return artifact, err
	}
	if err = f.Close(); err != nil {
		return artifact, err
	}
	if err = os.Rename(tmp, path); err != nil {
		return artifact, err
	}
	artifact.Path = path
	return artifact, nil
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// mobileCompanionAPKPathPattern mirrors the upstream APK path validation: the
// installed base APK must live under /data/app and never contain traversal.
var mobileCompanionAPKPathPattern = regexp.MustCompile(`^/data/app/[A-Za-z0-9_./=+~@-]+\.apk$`)

// companionInstalledPathWith returns the installed base APK path from `pm path`.
func companionInstalledPathWith(ctx context.Context, adb mobileADB, serial string) (string, error) {
	out, err := adb.Run(ctx, serial, 20*time.Second, "shell", "pm", "path", MobileCompanionPackage)
	if err != nil {
		return "", fmt.Errorf("读取设备助手安装路径失败: %w", err)
	}
	lines := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "package:") {
		return "", fmt.Errorf("设备助手尚未安装")
	}
	path := strings.TrimPrefix(lines[0], "package:")
	if !mobileCompanionAPKPathPattern.MatchString(path) || strings.Contains(path, "..") {
		return "", fmt.Errorf("设备助手安装路径无效")
	}
	return path, nil
}

// companionHashMatchesWith compares the on-device APK sha256 with digest.
func companionHashMatchesWith(ctx context.Context, adb mobileADB, serial, remotePath, digest string) (bool, error) {
	if !isHexSHA256(digest) {
		return false, fmt.Errorf("设备助手摘要无效")
	}
	out, err := adb.Run(ctx, serial, 20*time.Second, "shell", "sha256sum", remotePath)
	if err != nil {
		return false, fmt.Errorf("核对设备助手摘要失败: %w", err)
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 || !isHexSHA256(fields[0]) {
		return false, fmt.Errorf("设备助手摘要输出无效")
	}
	return strings.EqualFold(fields[0], digest), nil
}

// ensureMobileCompanionWith makes the device run exactly artifact's APK. It
// installs with `-r` only (never uninstalls or clears app data) and verifies
// the installed path and sha256 afterwards. UPDATE_INCOMPATIBLE is reported,
// not resolved by wiping the existing app.
func ensureMobileCompanionWith(ctx context.Context, adb mobileADB, artifact MobileCompanionArtifact, serial string) (string, error) {
	if !mobileADBSerialRe.MatchString(serial) {
		return "", fmt.Errorf("invalid adb serial %q", serial)
	}
	if artifact.Path == "" || !isHexSHA256(artifact.SHA256) {
		return "", errors.New("设备助手构件未就绪")
	}
	if remote, err := companionInstalledPathWith(ctx, adb, serial); err == nil {
		if ok, herr := companionHashMatchesWith(ctx, adb, serial, remote, artifact.SHA256); herr == nil && ok {
			return remote, nil
		}
	}

	if _, err := adb.Run(ctx, serial, 2*time.Minute, "push", artifact.Path, mobileCompanionRemoteStaging); err != nil {
		return "", fmt.Errorf("推送设备助手失败: %w", err)
	}
	cleanupRemote := func() {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = adb.Run(cctx, serial, 10*time.Second, "shell", "rm", "-f", mobileCompanionRemoteStaging)
	}
	defer cleanupRemote()

	out, installErr := adb.Run(ctx, serial, 2*time.Minute, "shell", "pm", "install", "-r", "-t", mobileCompanionRemoteStaging)
	if installErr != nil || !strings.Contains(string(out), "Success") {
		if strings.Contains(string(out), "UPDATE_INCOMPATIBLE") {
			return "", errors.New("设备已有不同签名的设备助手，已保留原程序与数据；请使用相同签名的统一助手或专用测试设备")
		}
		if strings.Contains(string(out), "DEPRECATED_SDK_VERSION") {
			out, installErr = adb.Run(ctx, serial, 2*time.Minute, "shell", "pm", "install", "-r", "-t", "--bypass-low-target-sdk-block", mobileCompanionRemoteStaging)
		}
		if installErr != nil || !strings.Contains(string(out), "Success") {
			detail := strings.TrimSpace(string(out))
			if len(detail) > 400 {
				detail = detail[:400] + "…"
			}
			return "", fmt.Errorf("安装统一设备助手失败: %s", detail)
		}
	}

	remote, err := companionInstalledPathWith(ctx, adb, serial)
	if err != nil {
		return "", fmt.Errorf("安装后未找到设备助手: %w", err)
	}
	ok, err := companionHashMatchesWith(ctx, adb, serial, remote, artifact.SHA256)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("设备助手安装后摘要不一致，未标记就绪")
	}
	return remote, nil
}

// EnsureMobileCompanion materializes and installs the embedded companion APK on
// serial when it is missing or its installed sha256 differs. It returns the
// embedded artifact (Path set to the host cache copy). It is safe to call
// before every UI tool call: an already-installed matching APK costs two short
// adb commands and no install.
func (s *Server) EnsureMobileCompanion(ctx context.Context, serial string) (MobileCompanionArtifact, error) {
	artifact, err := ResolveMobileCompanion(s.mobileDeviceDataRoot())
	if err != nil {
		return artifact, err
	}
	if _, err = ensureMobileCompanionWith(ctx, defaultMobileADB, artifact, serial); err != nil {
		return artifact, err
	}
	return artifact, nil
}

// MobileCompanionStatus is a read-only check used by health/doctor wiring: it
// reports whether serial has the embedded companion installed with a matching
// sha256. It never installs or modifies the device.
func (s *Server) MobileCompanionStatus(ctx context.Context, serial string) (MobileCompanionArtifact, string, bool) {
	artifact, err := embeddedMobileCompanion()
	if err != nil {
		return artifact, "", false
	}
	if !mobileADBSerialRe.MatchString(serial) {
		return artifact, "", false
	}
	remote, err := companionInstalledPathWith(ctx, defaultMobileADB, serial)
	if err != nil {
		return artifact, "", false
	}
	ok, err := companionHashMatchesWith(ctx, defaultMobileADB, serial, remote, artifact.SHA256)
	if err != nil || !ok {
		return artifact, remote, false
	}
	return artifact, remote, true
}
