package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"obsidra/netguard"
	"obsidra/requestpolicy"
)

var mobileProvisionCheckURL = netguard.CheckURL

const (
	settingMobileDeviceAgentURL   = "mobile_device_agent_url"
	settingMobileDeviceAgentToken = "mobile_device_agent_token"
	settingMobileDevicePreference = "mobile_device_preference"
	settingMobileVSPhoneToken     = "mobile_vsphone_token"
	settingMobileVSPhoneUserID    = "mobile_vsphone_user_id"
	// settingMobileADBServerSocket remembers the adb server endpoint the
	// device-agent advertised so a restart keeps targeting it.
	settingMobileADBServerSocket = "mobile_adb_server_socket"
	mobileProvisionTimeout       = 7 * time.Minute
)

// provisionedMobileDevice is what the host device agent returns: a ready, booted adb
// serial (with the artifact installed when one was given) plus runtime/proxy/MITM metadata.
type provisionedMobileDevice struct {
	Serial              string
	Package             string
	DeviceType          string
	DeviceID            string
	ProxyMode           string
	DeviceProxy         string
	Meta                map[string]any
	CloudFallbackReason string
	Bootstrap           *mobileBootstrapResult
}

type mobileDeviceRequest struct {
	APK       string `json:"apk,omitempty"`
	Package   string `json:"package,omitempty"`
	AVD       string `json:"avd,omitempty"`
	Proxy     string `json:"proxy,omitempty"`
	ProxyPort int    `json:"proxy_port,omitempty"`
	// ProxyReversePort is the host TCP port adb reverse forwards to. The
	// device-side proxy port stays ProxyPort (8788); the host published port is
	// usually 9088, not 8788 (see mobile_capture.go).
	ProxyReversePort int    `json:"proxy_reverse_port,omitempty"`
	Prefer           string `json:"prefer,omitempty"`
	DeviceID         string `json:"device_id,omitempty"`
	AndroidVersion   string `json:"android_version,omitempty"`
	Region           string `json:"region,omitempty"`
	TaskID           string `json:"task_id,omitempty"`
}

type mobileEnsureOptions struct {
	Prefer         string
	DeviceID       string
	AndroidVersion string
	Region         string
	BootstrapMITM  bool
	BootstrapFrida bool
}

type mobileDeviceResponse struct {
	OK                  bool           `json:"ok"`
	Serial              string         `json:"serial"`
	Package             string         `json:"package"`
	DeviceType          string         `json:"device_type,omitempty"`
	DeviceID            string         `json:"device_id,omitempty"`
	ProxyMode           string         `json:"proxy_mode,omitempty"`
	DeviceProxy         string         `json:"device_proxy,omitempty"`
	Meta                map[string]any `json:"meta,omitempty"`
	CloudFallbackReason string         `json:"cloud_fallback_reason,omitempty"`
	Error               string         `json:"error"`
	// ADBServerSocket is the adb server endpoint the device-agent itself uses
	// for the serial it just handed out (it owns the cloud-device tunnels).
	ADBServerSocket string `json:"adb_server_socket,omitempty"`
}

// mobileDevicePreference returns "auto", "cloud", or "local" (default "auto").
func (s *Server) mobileDevicePreference() string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "auto"
	}
	v, _, _ := s.m.pg.GetSetting(settingMobileDevicePreference)
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "cloud", "local", "auto":
		return strings.ToLower(strings.TrimSpace(v))
	default:
		return "auto"
	}
}

// mobileDeviceAgentConfig returns the configured host device agent (empty = not configured,
// in which case dispatch behaves as before: use whatever device is already reachable).
func (s *Server) mobileDeviceAgentConfig() (base, token string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "", ""
	}
	if v, _, _ := s.m.pg.GetSetting(settingMobileDeviceAgentURL); strings.TrimSpace(v) != "" {
		base = strings.TrimRight(strings.TrimSpace(v), "/")
	}
	if v, _, _ := s.m.pg.GetSetting(settingMobileDeviceAgentToken); v != "" {
		token = v
	}
	return base, token
}

// ensureMobileDevice asks the host device agent to provision/reuse a cloud real device
// or local emulator and install the artifact the description named. It returns (nil, nil)
// when no device agent is configured.
func (s *Server) ensureMobileDevice(ctx context.Context, appRef, taskID string) (*provisionedMobileDevice, error) {
	return s.ensureMobileDeviceWithCapability(ctx, appRef, taskID, mobileEnsureOptions{})
}

func (s *Server) ensureMobileDeviceWithCapability(ctx context.Context, appRef, taskID string, opts mobileEnsureOptions) (*provisionedMobileDevice, error) {
	base, token := s.mobileDeviceAgentConfig()
	if base == "" {
		return nil, nil
	}
	ref := strings.TrimSpace(appRef)
	pref := strings.ToLower(strings.TrimSpace(opts.Prefer))
	if pref == "" {
		pref = s.mobileDevicePreference()
	}
	if ref == "" && strings.TrimSpace(opts.DeviceID) == "" && pref != "cloud" {
		return nil, fmt.Errorf("no mobile target to provision")
	}
	req := mobileDeviceRequest{
		TaskID:         strings.TrimSpace(taskID),
		Prefer:         pref,
		DeviceID:       strings.TrimSpace(opts.DeviceID),
		AndroidVersion: strings.TrimSpace(opts.AndroidVersion),
		Region:         normalizeCloudRegion(opts.Region),
	}
	var localArtifact string
	lower := strings.ToLower(ref)
	switch {
	case ref == "":
		// Bare device connect (no APK/package install requested).
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		if !isAllowedMobileArtifactURL(ref) {
			return nil, fmt.Errorf("only .apk/.xapk/.apks URLs can be provisioned automatically, got %q", ref)
		}
		if err := mobileProvisionCheckURL(ref); err != nil {
			return nil, fmt.Errorf("refusing mobile artifact URL %q: %w", ref, err)
		}
		rel, err := s.downloadProvisionalAPK(ctx, ref, taskID)
		if err != nil {
			return nil, fmt.Errorf("downloading the APK for provisioning: %w", err)
		}
		req.APK = rel
		if s.m != nil && s.m.DataDir() != "" {
			localArtifact = filepath.Join(s.m.DataDir(), filepath.FromSlash(rel))
		}
	case strings.HasSuffix(lower, ".apk") || strings.HasSuffix(lower, ".xapk") || strings.HasSuffix(lower, ".apks"):
		dataDir := ""
		if s.m != nil {
			dataDir = s.m.DataDir()
		}
		absPath, relPath, cerr := confineMobileArtifactPath(dataDir, ref)
		if cerr != nil {
			return nil, cerr
		}
		req.APK = relPath
		localArtifact = absPath
	default:
		req.Package = ref
	}
	// Wire the device's HTTP proxy to Obsidra's recording proxy when capture is enabled:
	// device_agent automatically translates proxy_port=8788 to
	// `adb reverse tcp:8788 tcp:<proxy_reverse_port>` + `127.0.0.1:8788` on cloud
	// devices, and `10.0.2.2:8788` on local emulators. The reverse target is the
	// host port published for the container recorder (9088 in compose), not 8788.
	if s.m != nil && s.m.TrafficEnabled() {
		req.Proxy = "10.0.2.2:8788"
		req.ProxyPort = mobileProxyDevicePort
		req.ProxyReversePort = mobileRecorderHostPort()
	}

	out, statusCode, raw, err := callDeviceAgentEnsure(ctx, base, token, req)
	if err != nil {
		return nil, err
	}
	if out.ADBServerSocket != "" {
		s.rememberDeviceAgentADBSocket(out.ADBServerSocket)
	}
	// Region fallback: when a worker guesses a region (e.g. region="US") that has
	// no synced cloud devices in the fleet (e.g. fleet is HK/KR/VN/UK), retry once
	// with region="" so mobile testing proceeds instead of hard-failing HTTP 500.
	regionFallbackNote := ""
	if (statusCode != http.StatusOK || !out.OK || strings.TrimSpace(out.Serial) == "") &&
		req.Region != "" && req.DeviceID == "" &&
		strings.Contains(strings.ToLower(out.Error+string(raw)), "no available cloud device matching") {
		requestedRegion := req.Region
		retryReq := req
		retryReq.Region = ""
		if retryOut, retryCode, retryRaw, retryErr := callDeviceAgentEnsure(ctx, base, token, retryReq); retryErr == nil &&
			retryCode == http.StatusOK && retryOut.OK && strings.TrimSpace(retryOut.Serial) != "" {
			out, statusCode, raw = retryOut, retryCode, retryRaw
			regionFallbackNote = fmt.Sprintf("requested region %q had no available cloud devices; provisioned available fleet device instead", requestedRegion)
		}
	}
	// Portable fallback: when the host device_agent uses a different --data-root
	// (e.g. outside macOS Desktop TCC), boot/connect the device via /ensure without req.APK
	// and install the container-local .apk/.xapk/.apks directly over ADB_SERVER_SOCKET.
	if (statusCode != http.StatusOK || !out.OK || strings.TrimSpace(out.Serial) == "") &&
		req.APK != "" && localArtifact != "" &&
		strings.Contains(strings.ToLower(out.Error+string(raw)), "not found under data root") {
		bootReq := req
		bootReq.APK = ""
		out, statusCode, raw, err = callDeviceAgentEnsure(ctx, base, token, bootReq)
		if err != nil {
			return nil, err
		}
		if statusCode == http.StatusOK && out.OK && strings.TrimSpace(out.Serial) != "" {
			if ierr := installMobileArtifactViaADB(ctx, out.Serial, localArtifact); ierr != nil {
				return nil, fmt.Errorf("container adb install failed on %s: %w", out.Serial, ierr)
			}
			dev := mobileDeviceFromResp(out)
			s.maybeRunMobileBootstrap(ctx, dev, opts)
			return dev, nil
		}
	}
	if statusCode != http.StatusOK || !out.OK || strings.TrimSpace(out.Serial) == "" {
		msg := strings.TrimSpace(out.Error)
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		return nil, fmt.Errorf("device agent refused provisioning (HTTP %d): %s", statusCode, msg)
	}
	dev := mobileDeviceFromResp(out)
	if regionFallbackNote != "" && dev.CloudFallbackReason == "" {
		dev.CloudFallbackReason = regionFallbackNote
	}
	s.maybeRunMobileBootstrap(ctx, dev, opts)
	return dev, nil
}

func (s *Server) maybeRunMobileBootstrap(ctx context.Context, dev *provisionedMobileDevice, opts mobileEnsureOptions) {
	if dev == nil || dev.Serial == "" || (!opts.BootstrapMITM && !opts.BootstrapFrida) {
		return
	}
	abi, _ := dev.Meta["abi"].(string)
	revPort := 0
	if dev.ProxyMode == "adb_reverse" || (dev.DeviceType == "cloud_real" && s.m != nil && s.m.TrafficEnabled()) {
		revPort = mobileProxyDevicePort
	}
	dev.Bootstrap = s.bootstrapMobileMITMAndFrida(ctx, dev.Serial, abi, opts.BootstrapMITM, opts.BootstrapFrida, revPort)
	if dev.Bootstrap != nil && dev.Bootstrap.Rooted {
		if dev.Meta == nil {
			dev.Meta = map[string]any{}
		}
		dev.Meta["rooted"] = true
	}
}

func mobileDeviceFromResp(out mobileDeviceResponse) *provisionedMobileDevice {
	return &provisionedMobileDevice{
		Serial:              out.Serial,
		Package:             out.Package,
		DeviceType:          out.DeviceType,
		DeviceID:            out.DeviceID,
		ProxyMode:           out.ProxyMode,
		DeviceProxy:         out.DeviceProxy,
		Meta:                out.Meta,
		CloudFallbackReason: out.CloudFallbackReason,
	}
}

func callDeviceAgentEnsure(ctx context.Context, base, token string, req mobileDeviceRequest) (mobileDeviceResponse, int, []byte, error) {
	body, _ := json.Marshal(req)
	pctx, cancel := context.WithTimeout(ctx, mobileProvisionTimeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(pctx, http.MethodPost, base+"/ensure", bytes.NewReader(body))
	if err != nil {
		return mobileDeviceResponse{}, 0, nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if token != "" {
		httpReq.Header.Set("X-Obsidra-Device-Token", token)
	}
	client := &http.Client{Timeout: mobileProvisionTimeout}
	resp, err := client.Do(httpReq)
	if err != nil {
		return mobileDeviceResponse{}, 0, nil, fmt.Errorf("host device agent unreachable at %s: %w", base, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out mobileDeviceResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return mobileDeviceResponse{}, resp.StatusCode, raw, fmt.Errorf("device agent returned unreadable response (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	// The device-agent owns the adb server that holds the device serials; adopt
	// the endpoint it advertises before any adb command runs against the serial.
	noteDeviceAgentADBServerSocket(out.ADBServerSocket)
	return out, resp.StatusCode, raw, nil
}

// installMobileArtifactViaADB installs a single .apk or split .xapk/.apks bundle
// directly from inside the container over ADB_SERVER_SOCKET.
func installMobileArtifactViaADB(ctx context.Context, serial, artifactPath string) error {
	adbBin, err := exec.LookPath("adb")
	if err != nil {
		return fmt.Errorf("adb binary not found: %w", err)
	}
	low := strings.ToLower(artifactPath)
	if strings.HasSuffix(low, ".xapk") || strings.HasSuffix(low, ".apks") {
		tmpDir, err := os.MkdirTemp("", "obsidra-adb-splits-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmpDir)
		zr, err := zip.OpenReader(artifactPath)
		if err != nil {
			return fmt.Errorf("open split bundle: %w", err)
		}
		var splits []string
		for _, f := range zr.File {
			if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(f.Name), ".apk") {
				continue
			}
			base := filepath.Base(f.Name)
			if base == "" || base == "." || base == ".." {
				continue
			}
			dst := filepath.Join(tmpDir, base)
			rc, oerr := f.Open()
			if oerr != nil {
				continue
			}
			outF, cerr := os.Create(dst)
			if cerr != nil {
				rc.Close()
				continue
			}
			_, _ = io.Copy(outF, io.LimitReader(rc, 512<<20))
			_ = outF.Close()
			_ = rc.Close()
			splits = append(splits, dst)
		}
		_ = zr.Close()
		if len(splits) == 0 {
			return fmt.Errorf("no .apk entries inside %s", artifactPath)
		}
		sort.Slice(splits, func(i, j int) bool {
			bi := strings.EqualFold(filepath.Base(splits[i]), "base.apk")
			bj := strings.EqualFold(filepath.Base(splits[j]), "base.apk")
			if bi != bj {
				return bi
			}
			return splits[i] < splits[j]
		})
		args := append([]string{"-s", serial, "install-multiple", "-r", "-t"}, splits...)
		ic, cancel := context.WithTimeout(ctx, 4*time.Minute)
		defer cancel()
		out, ierr := exec.CommandContext(ic, adbBin, args...).CombinedOutput()
		if ierr != nil && strings.Contains(string(out), "DEPRECATED_SDK_VERSION") {
			args = append([]string{"-s", serial, "install-multiple", "-r", "-t", "--bypass-low-target-sdk-block"}, splits...)
			out, ierr = exec.CommandContext(ic, adbBin, args...).CombinedOutput()
		}
		if ierr != nil || !strings.Contains(string(out), "Success") {
			return fmt.Errorf("adb install-multiple failed: %s", strings.TrimSpace(string(out)))
		}
		return nil
	}
	ic, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	// Remote SSH->ADB tunnels drop streamed installs on 100MB+ APKs; push + pm install is reliable.
	if strings.Contains(serial, ":") {
		if err := installAPKViaPushAndPM(ic, adbBin, serial, artifactPath); err == nil {
			return nil
		}
	}
	out, ierr := exec.CommandContext(ic, adbBin, "-s", serial, "install", "--no-streaming", "-r", "-t", artifactPath).CombinedOutput()
	if ierr != nil && strings.Contains(string(out), "DEPRECATED_SDK_VERSION") {
		out, ierr = exec.CommandContext(ic, adbBin, "-s", serial, "install", "--no-streaming", "-r", "-t", "--bypass-low-target-sdk-block", artifactPath).CombinedOutput()
	}
	if ierr != nil || !strings.Contains(string(out), "Success") {
		// Final fallback: push + pm install
		if perr := installAPKViaPushAndPM(ic, adbBin, serial, artifactPath); perr == nil {
			return nil
		}
		return fmt.Errorf("adb install failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func installAPKViaPushAndPM(ctx context.Context, adbBin, serial, artifactPath string) error {
	remote := "/data/local/tmp/obsidra_install.apk"
	if out, err := exec.CommandContext(ctx, adbBin, "-s", serial, "push", artifactPath, remote).CombinedOutput(); err != nil {
		return fmt.Errorf("adb push failed: %s", strings.TrimSpace(string(out)))
	}
	defer func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		_, _ = exec.CommandContext(cleanCtx, adbBin, "-s", serial, "shell", "rm", "-f", remote).CombinedOutput()
	}()
	out, err := exec.CommandContext(ctx, adbBin, "-s", serial, "shell", "pm", "install", "-r", "-t", remote).CombinedOutput()
	if err != nil && strings.Contains(string(out), "DEPRECATED_SDK_VERSION") {
		out, err = exec.CommandContext(ctx, adbBin, "-s", serial, "shell", "pm", "install", "-r", "-t", "--bypass-low-target-sdk-block", remote).CombinedOutput()
	}
	if err != nil || !strings.Contains(string(out), "Success") {
		return fmt.Errorf("pm install failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// isAllowedMobileArtifactURL checks that raw is an http(s) URL whose path (not
// query string) ends in .apk, .xapk, or .apks.
func isAllowedMobileArtifactURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	p := strings.TrimSuffix(strings.ToLower(u.Path), "/")
	return strings.HasSuffix(p, ".apk") || strings.HasSuffix(p, ".xapk") || strings.HasSuffix(p, ".apks")
}

// confineMobileArtifactPath resolves ref under dataDir and rejects lexical
// traversal, paths outside dataDir, and symlinks pointing outside dataDir.
func confineMobileArtifactPath(dataDir, ref string) (string, string, error) {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return "", "", fmt.Errorf("no platform data directory configured")
	}
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", "", fmt.Errorf("empty mobile artifact path")
	}
	absRoot, err := filepath.Abs(filepath.Clean(dataDir))
	if err != nil {
		return "", "", fmt.Errorf("resolve data root: %w", err)
	}
	var candidate string
	if filepath.IsAbs(ref) {
		candidate = filepath.Clean(ref)
	} else {
		candidate = filepath.Clean(filepath.Join(absRoot, ref))
	}
	absFull, err := filepath.Abs(candidate)
	if err != nil {
		return "", "", fmt.Errorf("resolve mobile artifact path: %w", err)
	}
	if absFull != absRoot && !strings.HasPrefix(absFull, absRoot+string(filepath.Separator)) {
		return "", "", fmt.Errorf("mobile artifact path %q must stay inside Obsidra's data directory", ref)
	}
	if !withinRealRoot(absRoot, absFull) {
		return "", "", fmt.Errorf("mobile artifact path %q escapes Obsidra's data directory via symlink", ref)
	}
	rel, err := filepath.Rel(absRoot, absFull)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("mobile artifact path %q must stay inside Obsidra's data directory", ref)
	}
	return absFull, filepath.ToSlash(rel), nil
}

// downloadProvisionalAPK fetches an APK URL into the shared data dir so the host-side
// device agent can install it. The returned path is relative to the data root.
func (s *Server) downloadProvisionalAPK(ctx context.Context, rawURL, taskID string) (string, error) {
	if err := mobileProvisionCheckURL(rawURL); err != nil {
		return "", fmt.Errorf("refusing download URL: %w", err)
	}
	data := s.m.DataDir()
	if data == "" {
		return "", fmt.Errorf("no platform data directory configured")
	}
	dir := filepath.Join(data, "mobile")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	name := "task-" + sanitizeTaskFileID(taskID) + ".apk"
	dest := filepath.Join(dir, name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", requestpolicy.ResolveAssessmentUserAgent(""))
	client := &http.Client{
		Timeout: 3 * time.Minute,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects (max 5)")
			}
			return mobileProvisionCheckURL(r.URL.String())
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	f, err := os.Create(dest)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, io.LimitReader(resp.Body, 512<<20)); err != nil {
		f.Close()
		os.Remove(dest)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(dest)
		return "", err
	}
	return filepath.ToSlash(filepath.Join("mobile", name)), nil
}

// dataRelativePath maps a container path under the data dir to the host-relative path the
// device agent understands; anything else is passed through unchanged.
func (s *Server) dataRelativePath(p string) string {
	data := s.m.DataDir()
	if data == "" {
		return p
	}
	if abs, err := filepath.Abs(p); err == nil {
		if dabs, derr := filepath.Abs(data); derr == nil {
			if rel, rerr := filepath.Rel(dabs, abs); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return filepath.ToSlash(rel)
			}
		}
	}
	return p
}

func sanitizeTaskFileID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}
