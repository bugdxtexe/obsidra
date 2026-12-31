package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/runctx"
)

// Device lifecycle tools. The operator does not open or close emulators or SSH tunnels,
// and the platform does not decide the device's lifetime for an agent: the workers do.
// mobile_ensure_device provisions/reuses a cloud real device or local emulator on demand;
// mobile_shutdown_device cleanly releases it (closing cloud SSH tunnels without destroying
// the remote VM, or stopping a local emulator).
const settingMobileDeviceShutdownPath = "/release"

func (s *Server) toolMobileEnsureDevice() actool.CoreTool {
	return wrTool("mobile_ensure_device",
		"Get a ready Android device without any operator action: the platform connects a real ARM64 cloud device from the synced fleet (self-healing SSH->ADB tunnel with automatic 24h refresh, adb reverse proxy, Android 10-17 system CA install, and Frida server bootstrap) or falls back to a local emulator when prefer=local, installs the artifact named in the task description, and returns the exact adb serial, proxy, CA, and Frida details.",
		objSchema(map[string]any{
			"task_id":         strParam("optional: current task id (auto-filled from the active task context when omitted)"),
			"app":             strParam("optional: package name or APK/IPA path or URL; omit to use the mobile target named in this task's description"),
			"prefer":          strParam("optional: cloud (default when configured), auto, or local"),
			"device_id":       strParam("optional: explicit registered cloud pad_code / device id to attach"),
			"android_version": strParam("optional: preferred Android version or range from the fleet (e.g. 12, >=13, <=15, 13+, 12-15)"),
			"region":          strParam("optional: preferred region/country from the fleet (e.g. HK, VN, KR, GB)"),
			"bootstrap_mitm":  map[string]any{"type": "boolean", "description": "optional (default false): root + install Obsidra's CA into the Android SYSTEM trust store. Needed only for HTTPS inspection of apps that do not trust user CAs (targetSdk >= 24). Rooting trips root/tamper detection in hardened apps, so request it deliberately; proxy-only capture already covers cleartext APIs."},
			"bootstrap_frida": map[string]any{"type": "boolean", "description": "optional (default false): install a version-matched, hash-verified frida-server under a private per-device dir on a random device port, forward it to host.docker.internal:<port>, and report version/sha256/dir. Requires root and leaves detectable artifacts; enable only for instrumentation/pinning work."},
			"vpn_capture":     map[string]any{"type": "boolean", "description": "optional (default false): after provisioning, start per-app VPN capture for the target package through the embedded companion (captures apps that ignore http_proxy). Requires traffic capture on; use bootstrap_mitm=true for HTTPS plaintext. Equivalent to calling mobile_vpn action=start."},
			"vpn_mode":        map[string]any{"type": "string", "enum": []string{"auto", "mitm", "opaque"}, "description": "optional TLS mode for vpn_capture (default auto: MITM if system CA is installed, else opaque tunnel)"},
			"vpn_network":     map[string]any{"type": "boolean", "description": "optional DNS passthrough for vpn_capture (default true): allows UDP/53 to the active DNS resolver; false blocks all UDP/DNS"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID         string `json:"task_id"`
				App            string `json:"app"`
				Prefer         string `json:"prefer"`
				DeviceID       string `json:"device_id"`
				AndroidVersion string `json:"android_version"`
				Region         string `json:"region"`
				BootstrapMITM  *bool  `json:"bootstrap_mitm"`
				BootstrapFrida *bool  `json:"bootstrap_frida"`
				VPNCapture     *bool  `json:"vpn_capture"`
				VPNMode        string `json:"vpn_mode"`
				VPNNetwork     *bool  `json:"vpn_network"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			taskID := strings.TrimSpace(a.TaskID)
			runTask := runctx.From(ctx).TaskID
			if runTask > 0 {
				expected := strconv.FormatInt(runTask, 10)
				if taskID != "" && taskID != expected {
					return actool.Errorf(fmt.Sprintf("task_id %q does not match the current task context %s", taskID, expected)), nil
				}
				taskID = expected
			}
			if taskID == "" {
				return actool.Errorf("task_id is required when called outside a task context"), nil
			}
			app := strings.TrimSpace(a.App)
			if app == "" {
				t, ok := s.m.Task(taskID)
				if !ok {
					return actool.Errorf("task not found: " + taskID), nil
				}
				app = mobileTargetFromText(t.Description + "\n" + t.goalText())
			}
			// Allow connecting a device without an app argument when the caller explicitly
			// targets a device_id or cloud pool (e.g. reconnecting a cloud pad mid-session).
			if app == "" && strings.TrimSpace(a.DeviceID) == "" && strings.ToLower(strings.TrimSpace(a.Prefer)) != "cloud" {
				return actool.Errorf("no mobile target in this task; pass app=<package or APK path/URL> or device_id=<pad_id>"), nil
			}
			if tid, perr := strconv.ParseInt(taskID, 10, 64); perr == nil && tid > 0 {
				if excluded, reason := s.taskPackageExcluded(tid, app); excluded {
					return actool.Errorf(fmt.Sprintf("app %s is explicitly out of scope (%s); do not test or install it", app, reason)), nil
				}
			}
			// Root-based bootstrap (system CA + frida-server) is a deliberate escalation, NOT the
			// default: rooting the device or leaving root-owned artifacts in /data/local/tmp trips
			// root/tamper detection in hardened apps (live proof: Pay-Lite closes with "Root access
			// detected" the moment adb root runs, while running fine with proxy-only on a clean
			// non-rooted device). Proxy-only capture still covers cleartext APIs.
			wantMITM := false
			if a.BootstrapMITM != nil {
				wantMITM = *a.BootstrapMITM
			}
			wantFrida := false
			if a.BootstrapFrida != nil {
				wantFrida = *a.BootstrapFrida
			}
			dev, err := s.ensureMobileDeviceWithCapability(ctx, app, taskID, mobileEnsureOptions{
				Prefer:         a.Prefer,
				DeviceID:       a.DeviceID,
				AndroidVersion: a.AndroidVersion,
				Region:         a.Region,
				BootstrapMITM:  wantMITM,
				BootstrapFrida: wantFrida,
			})
			if err != nil {
				return actool.Errorf("device provisioning failed: " + err.Error()), nil
			}
			if dev == nil || dev.Serial == "" {
				return actool.Errorf("no host device agent is configured; the platform cannot provision a device right now"), nil
			}
			pkg := dev.Package
			if pkg == "" {
				pkg = app
			}
			msg := formatProvisionedDeviceMessage(dev, pkg)
			if dev.Bootstrap != nil && dev.Bootstrap.FridaRunning {
				if hooks := s.mobileFridaHooksBlock(); hooks["available"] == true {
					if dir, ok := hooks["dir"].(string); ok && dir != "" {
						msg += fmt.Sprintf("\nFrida hook scripts exported at %s (network-observer.js passive; okhttp-unpin.js / trustmanager-unpin.js active); paths + sha256 are in mobile_doctor.frida_hooks.\n", dir)
					}
				}
			}
			if a.VPNCapture != nil && *a.VPNCapture {
				if !regexp.MustCompile("^" + mobileVPNPackageRe + "$").MatchString(pkg) {
					msg += "\nVPN capture requested but the target package is unknown; call mobile_vpn action=start with serial=" + dev.Serial + " and the authorized package."
				} else {
					net := true
					if a.VPNNetwork != nil {
						net = *a.VPNNetwork
					}
					st, verr := s.startMobileVPN(ctx, dev.Serial, pkg, mobileVPNStartOptions{Mode: a.VPNMode, Network: &net, TaskID: taskID})
					if verr != nil {
						msg += "\nVPN capture could not start: " + verr.Error() + " (device remains ready; fix the cause and call mobile_vpn action=start)."
					} else {
						msg += "\n" + formatMobileVPNStartMessage(st)
					}
				}
			}
			return actool.Text(msg), nil
		})
}

func formatProvisionedDeviceMessage(dev *provisionedMobileDevice, pkg string) string {
	var b strings.Builder
	kind := dev.DeviceType
	if kind == "" {
		kind = "local_emulator"
	}
	metaDesc := formatDeviceMetaSummary(dev.Meta)
	if kind == "cloud_real" {
		if dev.DeviceID != "" {
			fmt.Fprintf(&b, "Device ready: %s (cloud real device %s%s, package %s).\n", dev.Serial, dev.DeviceID, metaDesc, pkg)
		} else {
			fmt.Fprintf(&b, "Device ready: %s (cloud real device%s, package %s).\n", dev.Serial, metaDesc, pkg)
		}
		fmt.Fprintf(&b, "Use it via ADB_SERVER_SOCKET (adb -s %s ...) and the mobile_* tools with device=%s.\n", dev.Serial, dev.Serial)
		proxy := dev.DeviceProxy
		if proxy == "" {
			proxy = "127.0.0.1:8788"
		}
		fmt.Fprintf(&b, "Recording proxy for the API behind the app: ALREADY routed via adb reverse tcp:%d -> tcp:%d (host recorder) and device-side http_proxy %s (do NOT use 10.0.2.2 on cloud devices).\n", mobileProxyDevicePort, mobileRecorderHostPort(), proxy)
		appendBootstrapSummary(&b, dev.Bootstrap)
		fmt.Fprintf(&b, "When your mobile work is finished, call mobile_shutdown_device(task_id=..., serial=%s) to clear proxy/reverse/frida, release the lease, and close the SSH tunnel cleanly (the cloud VM is preserved).", dev.Serial)
		return b.String()
	}

	fmt.Fprintf(&b, "Device ready: %s (platform-provisioned %s%s, package %s).\n", dev.Serial, kind, metaDesc, pkg)
	fmt.Fprintf(&b, "Use it via ADB_SERVER_SOCKET (adb -s %s ...) and the mobile_* tools with device=%s.\n", dev.Serial, dev.Serial)
	proxy := dev.DeviceProxy
	if proxy == "" {
		proxy = "10.0.2.2:8788"
	}
	fmt.Fprintf(&b, "Recording proxy for the API behind the app: device-side http_proxy %s; CA /app/data/traffic/_ca/mitmproxy-ca-cert.cer.\n", proxy)
	appendBootstrapSummary(&b, dev.Bootstrap)
	if dev.CloudFallbackReason != "" {
		fmt.Fprintf(&b, "Note: cloud device fallback occurred (%s); running on local device.\n", dev.CloudFallbackReason)
	}
	fmt.Fprintf(&b, "When your mobile work is finished, call mobile_shutdown_device(serial=%s) so the host stops it.", dev.Serial)
	return b.String()
}

func appendBootstrapSummary(b *strings.Builder, bs *mobileBootstrapResult) {
	if bs == nil {
		b.WriteString("CA: /app/data/traffic/_ca/mitmproxy-ca-cert.cer.\n")
		return
	}
	if bs.CAInstalled {
		fmt.Fprintf(b, "System CA: INSTALLED (%s.0 in %s — HTTPS traffic from apps trusts Obsidra's proxy automatically; use Frida only for explicit cert pinning).\n", bs.CAHash, bs.CAStore)
	} else {
		b.WriteString("CA: /app/data/traffic/_ca/mitmproxy-ca-cert.cer (not auto-installed into system store).\n")
	}
	if bs.FridaRunning && bs.FridaEndpoint != "" {
		fmt.Fprintf(b, "Frida server: RUNNING as root — attach from container with `frida -H %s ...` or `frida-ps -H %s`.\n", bs.FridaEndpoint, bs.FridaEndpoint)
		if bs.FridaVersion != "" {
			fmt.Fprintf(b, "Frida lease: version %s, device dir %s, device port %d, sha256 %s (private per-device install; not the shared 27042 server).\n", bs.FridaVersion, bs.FridaDir, bs.FridaDevicePort, bs.FridaSHA256)
		}
	}
	for _, n := range bs.Notes {
		fmt.Fprintf(b, "Bootstrap note: %s.\n", n)
	}
}

func formatDeviceMetaSummary(meta map[string]any) string {
	if len(meta) == 0 {
		return ""
	}
	var parts []string
	mfr, _ := meta["manufacturer"].(string)
	mdl, _ := meta["model"].(string)
	if mfr != "" || mdl != "" {
		parts = append(parts, strings.TrimSpace(mfr+" "+mdl))
	}
	if rel, _ := meta["android_version"].(string); rel != "" {
		parts = append(parts, "Android "+rel)
	}
	if abi, _ := meta["abi"].(string); abi != "" {
		parts = append(parts, abi)
	}
	if reg, _ := meta["region"].(string); reg != "" {
		parts = append(parts, reg)
	}
	if ph, _ := meta["phone_number"].(string); ph != "" {
		parts = append(parts, "SIM "+ph)
	}
	if rooted, ok := meta["rooted"].(bool); ok {
		if rooted {
			parts = append(parts, "rooted=true")
		} else {
			parts = append(parts, "rooted=false")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " [" + strings.Join(parts, ", ") + "]"
}

func (s *Server) toolMobileShutdownDevice() actool.CoreTool {
	return wrTool("mobile_shutdown_device",
		"Release the Android device the platform provisioned for this task. On cloud real devices this clears proxy/reverse rules, stops frida-server, releases the lease, and closes the SSH tunnel without destroying the remote VM. On local emulators it stops the emulator. Use it when mobile work is finished.",
		objSchema(map[string]any{
			"task_id":         strParam("optional: current task id (auto-filled from the active task context when omitted)"),
			"serial":          strParam("adb serial returned by mobile_ensure_device"),
			"cleanup_package": strParam("optional: package name whose app data should be cleared on release"),
			"reason":          strParam("optional: why the device can be released"),
		}, "serial"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID         string `json:"task_id"`
				Serial         string `json:"serial"`
				CleanupPackage string `json:"cleanup_package"`
				Reason         string `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			serial := strings.TrimSpace(a.Serial)
			if serial == "" {
				return actool.Errorf("serial is required"), nil
			}
			taskID := strings.TrimSpace(a.TaskID)
			if runTask := runctx.From(ctx).TaskID; runTask > 0 {
				expected := strconv.FormatInt(runTask, 10)
				if taskID != "" && taskID != expected {
					return actool.Errorf(fmt.Sprintf("task_id %q does not match the current task context %s", taskID, expected)), nil
				}
				taskID = expected
			} else if taskID == "" {
				return actool.Errorf("task context or task_id is required to shut down a device"), nil
			}
			// Stop any companion VPN before releasing the device; the device-agent
			// cleanup also force-stops the companion, but stopping here waits for
			// the token-checked ConfigActivity stop and removes the reverse rule.
			s.stopMobileVPNForSerial(ctx, serial)
			relResp, err := s.releaseMobileDeviceWithDetails(ctx, serial, taskID, strings.TrimSpace(a.CleanupPackage))
			if err != nil {
				return actool.Errorf("releasing the device: " + err.Error()), nil
			}
			if dt, _ := relResp["device_type"].(string); dt == "cloud_real" {
				return actool.Text("Cloud device " + serial + " cleaned (proxy/reverse/frida cleared) and released; SSH tunnel closed and pad remains registered for the next mobile_ensure_device call."), nil
			}
			return actool.Text("Device " + serial + " stopped; the next mobile_ensure_device call will boot or reuse another one."), nil
		})
}

// releaseMobileDevice asks the host device agent to release/shut down a provisioned serial.
func (s *Server) releaseMobileDevice(ctx context.Context, serial string) error {
	_, err := s.releaseMobileDeviceWithDetails(ctx, serial, "", "")
	return err
}

func (s *Server) releaseMobileDeviceWithDetails(ctx context.Context, serial, taskID, cleanupPkg string) (map[string]any, error) {
	base, token := s.mobileDeviceAgentConfig()
	if base == "" {
		return nil, fmt.Errorf("no host device agent configured")
	}
	// Best-effort server-side Frida restore (pidfile kill with /proc exe +
	// sha256 identity checks) while the serial is still reachable; the
	// device agent's /release below remains authoritative for tunnel/lease
	// teardown. Extended device_agent-side Frida cleanup is NOT done here —
	// if the agent keeps its own bookkeeping it must mirror the lease fields
	// in mobileBootstrapResult (dir/owner/sha/device port).
	stopFridaForSerial(ctx, serial)
	payload := map[string]any{
		"serial":       serial,
		"shutdown":     true,
		"close_tunnel": true,
	}
	if taskID != "" {
		payload["task_id"] = taskID
	}
	if cleanupPkg != "" {
		payload["cleanup_package"] = cleanupPkg
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+settingMobileDeviceShutdownPath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Obsidra-Device-Token", token)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("device agent refused release (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out, nil
}
