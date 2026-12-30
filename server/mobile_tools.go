package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	pgdb "obsidra/db"
	"obsidra/intercept"
	"obsidra/jsanalysis"
	"obsidra/mobileanalysis"
	"obsidra/runctx"
)

const (
	mobilePipelineToolName = "mobile_pipeline"
	mobileDoctorToolName   = "mobile_doctor"
)

// toolMobilePipeline runs deterministic multi-framework static analysis over an
// Android (.apk/.xapk/.apks) or iOS (.ipa) archive, auto-promotes in-scope
// mobile API endpoints into canonical_routes, hands embedded RN/Capacitor/Cordova
// JS bundles straight into jsanalysis, and posts a structured summary hint into
// the task's exploration graph.
func (s *Server) toolMobilePipeline() actool.CoreTool {
	return wrTool(mobilePipelineToolName,
		"Run deterministic static security analysis on an Android (.apk, .xapk, .apks) or iOS (.ipa) package stored under the data/task/session directory. Detects framework (Native, Flutter, React Native/Hermes, Xamarin/.NET, Capacitor/Cordova, iOS), decodes manifests/plists/network_security_config/entitlements, audits exported components, deep links, WebViews, weak crypto, and redacted secrets, hands embedded hybrid JS bundles into jsanalysis, and promotes in-scope mobile API endpoints directly into canonical_routes.",
		objSchema(map[string]any{
			"path":        strParam("path to .apk, .xapk, .apks, or .ipa file inside Obsidra's data directory"),
			"task_id":     strParam("optional task id (auto-resolved from worker RunInfo when omitted)"),
			"decoded_dir": strParam("optional directory containing apktool/jadx/IL unpacked files to scan alongside the archive"),
		}, "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path       string `json:"path"`
				TaskID     string `json:"task_id"`
				DecodedDir string `json:"decoded_dir"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Path) == "" {
				return actool.Errorf("mobile_pipeline requires path to an .apk/.xapk/.apks/.ipa file"), nil
			}
			if s == nil || s.m == nil {
				return actool.Errorf("mobile_pipeline storage is unavailable"), nil
			}
			archivePath, err := s.resolveSafeMobilePath(a.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var decodedDir string
			if strings.TrimSpace(a.DecodedDir) != "" {
				if d, derr := s.resolveSafeMobilePath(a.DecodedDir); derr == nil {
					decodedDir = d
				}
			}

			// Opportunistically decode binary AndroidManifest.xml with apktool (skipping
			// slow smali disassembly via -s) into a temp dir so full XML permissions,
			// exported components, deep links, and network_security_config are parsed.
			var tmpDecode string
			var decodedManifest string
			lowExt := strings.ToLower(filepath.Ext(archivePath))
			if decodedDir == "" && lowExt == ".apk" {
				if apktoolBin, lookErr := exec.LookPath("apktool"); lookErr == nil {
					if td, merr := os.MkdirTemp("", "obsidra-apktool-*"); merr == nil {
						tmpDecode = td
						defer os.RemoveAll(tmpDecode)
						dctx, cancel := context.WithTimeout(ctx, 45*time.Second)
						cmd := exec.CommandContext(dctx, apktoolBin, "d", "-s", "-f", "-o", tmpDecode, archivePath)
						_ = cmd.Run()
						cancel()
						cand := filepath.Join(tmpDecode, "AndroidManifest.xml")
						if _, serr := os.Stat(cand); serr == nil {
							decodedManifest = cand
							decodedDir = tmpDecode
						}
					}
				}
			}

			rep, err := mobileanalysis.AnalyzeArchive(archivePath, mobileanalysis.Options{
				DecodedManifestPath: decodedManifest,
				DecodedDir:          decodedDir,
			})
			if err != nil {
				return actool.Errorf(fmt.Sprintf("mobile_pipeline analysis failed: %v", err)), nil
			}

			// Resolve task context (RunInfo first, then explicit task_id arg).
			runInfo := agent.RunInfoFrom(ctx)
			taskID := runInfo.TaskID
			expID := runInfo.ExplorationID
			if taskID <= 0 && strings.TrimSpace(a.TaskID) != "" {
				if parsed, perr := strconv.ParseInt(strings.TrimSpace(a.TaskID), 10, 64); perr == nil && parsed > 0 {
					taskID = parsed
				}
			}
			if taskID > 0 && expID <= 0 && s.m.pg != nil {
				// XC-12: a failed scan leaves expID=0 and silently skips the
				// exploration-hint step below — log with the task id.
				if err := s.m.pg.QueryRowContext(ctx, `SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
					log.Printf("[mobile] task %d: lookup exploration_id: %v", taskID, err)
				}
			}

			// 1. Auto-declare first-party backend hosts extracted from the authorized APK
			// as dependency scope. When the task ALREADY has declared web/company scope
			// (e.g. a HackerOne program), ONLY auto-declare hosts sharing an authorized
			// root domain — never blindly add unrelated third-party SaaS/vendor hosts
			// (like js.stripe.com, api.moonpay.com, filscan.io) into bug-bounty scope!
			declaredHosts := 0
			promotedRoutes := 0
			outOfScopeRoutes := 0
			// DB-11: typed canonical-ingest drops aggregate over this run and
			// log once below, instead of counting silent drops as promotions.
			ingestDrops := ingestDropCounts{}
			var skippedThirdParty []string
			if taskID > 0 && s.m.pg != nil && s.m.Assets() != nil {
				as := s.m.Assets()
				existingSuffixes, hasDeclaredScope := s.taskAuthorizedJSHostSuffixes(taskID)
				for _, host := range rep.CandidateHosts {
					host = strings.TrimSpace(strings.ToLower(host))
					if host == "" {
						continue
					}
					if allowed, aerr := as.TaskAllowsHostAuthorized(taskID, host); aerr == nil && allowed {
						continue
					}
					if hasDeclaredScope && len(existingSuffixes) > 0 && !hostSharesOrgRootWithScope(host, existingSuffixes) {
						skippedThirdParty = append(skippedThirdParty, host)
						continue
					}
					if _, derr := as.AddTaskDependencyScope(taskID, host,
						"backend host extracted by mobile_pipeline from "+filepath.Base(archivePath)); derr == nil {
						declaredHosts++
					}
				}
				if declaredHosts > 0 {
					if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && t != nil {
						applyTaskPolicyRuntime(s.m.pg, as, s.m.traffic, t)
					}
				}
				for _, rawURL := range rep.APIEndpoints {
					u, uerr := url.Parse(rawURL)
					if uerr != nil || u.Hostname() == "" {
						continue
					}
					allowed, aerr := as.TaskAllowsHostAuthorized(taskID, u.Hostname())
					if aerr != nil || !allowed {
						outOfScopeRoutes++
						continue
					}
					var aidPtr *int64
					if aid, uperr := as.UpsertEndpoint(pgdb.UpsertEndpointReq{
						URL: rawURL, Method: "GET", TaskID: taskID,
					}); uperr == nil && aid > 0 {
						id := aid
						aidPtr = &id
					}
					_, reason, ierr := s.m.pg.IngestCanonicalEndpointWithAuthResult(ctx, taskID, aidPtr, rawURL, "GET", "mobile_pipeline", nil, "unknown")
					ingestDrops.record(reason, ierr)
					if ierr == nil && reason == pgdb.IngestDropNone {
						promotedRoutes++
					}
				}
				ingestDrops.logSummary("mobile pipeline")
			}

			// 2. Auto-handoff embedded RN / Capacitor / Cordova JS bundles into jsanalysis.
			jsAnalyzed := 0
			if taskID > 0 && s.m.pg != nil && len(rep.JSBundles) > 0 {
				protDir := s.protectedJSDir(taskID)
				if os.MkdirAll(protDir, 0o700) == nil {
					jsStore := s.m.pg.JavaScript()
					for _, jb := range rep.JSBundles {
						if len(jb.Body) == 0 || jb.SHA256 == "" {
							continue
						}
						dst := filepath.Join(protDir, jb.SHA256+".js")
						if os.WriteFile(dst, jb.Body, 0o600) != nil {
							continue
						}
						tid := taskID
						fileRow, ferr := jsStore.PutFile(pgdb.JSFile{
							TaskID:      &tid,
							URL:         "mobile://" + filepath.Base(archivePath) + "/" + jb.Name,
							ContentType: "application/javascript",
							SHA256:      jb.SHA256,
							Path:        dst,
							Bytes:       int64(len(jb.Body)),
							Status:      200,
							Metadata:    map[string]any{"source": "mobile_pipeline", "archive": filepath.Base(archivePath)},
							CapturedAt:  time.Now().UTC(),
						})
						if ferr != nil {
							continue
						}
						if res, aerr := jsanalysis.Analyze(fileRow, jb.Body, jsanalysis.Options{BaseURL: fileRow.URL}); aerr == nil {
							_, _ = jsStore.PutRecord(res.Analysis)
							jsAnalyzed++
						}
					}
				}
			}

			// 3. Emit a deduplicated high-signal hint into the task's exploration graph.
			if expID > 0 && s.m.pg != nil {
				dedup := fmt.Sprintf("mobile_pipeline|%s", rep.ArchiveSHA256[:16])
				var existing int
				// XC-12: a failed dedup scan reads as "not existing" and can
				// duplicate the hint — log with exploration + dedup key.
				if err := s.m.pg.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' AND payload->>'dedup_key'=$2`, expID, dedup).Scan(&existing); err != nil {
					log.Printf("[mobile] exploration %d: hint dedup check (%s): %v", expID, dedup, err)
				}
				if existing == 0 {
					text := fmt.Sprintf(
						"Mobile static pipeline (%s, %s/%s, pkg=%s v%s): %d static findings, %d secret fingerprints, %d exported components, %d deep links, %d API endpoints (%d promoted to canonical_routes, %d outside current scope), %d hybrid JS bundles handed to jsanalysis. Custom headers: [%s].",
						filepath.Base(archivePath), rep.Platform, rep.Framework, rep.PackageID, rep.VersionName,
						len(rep.Findings), len(rep.Secrets), len(rep.ExportedComponents), len(rep.DeepLinks),
						len(rep.APIEndpoints), promotedRoutes, outOfScopeRoutes, jsAnalyzed,
						strings.Join(rep.CustomHeaders, ", "),
					)
					_, _ = s.m.pg.Exploration(expID).AddNode(pgdb.KindHint, map[string]any{
						"text":      text,
						"dedup_key": dedup,
						"platform":  rep.Platform,
						"framework": rep.Framework,
						"package":   rep.PackageID,
					}, 0, "active", "discovery", nil)
				}
			}

			return jsonResult(map[string]any{
				"report":                    rep,
				"auto_declared_hosts":       declaredHosts,
				"skipped_third_party_hosts": skippedThirdParty,
				"promoted_routes":           promotedRoutes,
				"out_of_scope_routes":       outOfScopeRoutes,
				"js_bundles_analyzed":       jsAnalyzed,
			})
		})
}

// hostSharesOrgRootWithScope reports whether candidate shares a domain suffix or
// primary brand root (e.g. "plasma" across plasma.to / plasma.org / plasma-one.tech)
// with an already-declared task scope suffix.
func hostSharesOrgRootWithScope(candidate string, scopeSuffixes []string) bool {
	c := strings.ToLower(strings.TrimSpace(candidate))
	if c == "" {
		return false
	}
	for _, s := range scopeSuffixes {
		s = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "*."))
		if s == "" {
			continue
		}
		if c == s || strings.HasSuffix(c, "."+s) {
			return true
		}
		// Extract primary label of scope domain (e.g. "plasma" from "plasma.to",
		// "lguplus" from "lguplus.co.kr") and allow sibling TLDs / subdomains of
		// that same brand (>= 5 chars to avoid generic matches). The brand
		// label must be the registrable-domain label followed only by a TLD
		// (or a known two-label ccTLD such as co.uk); a mere substring match
		// let chase.evil.example pass for a chase.com scope.
		baseLabel := strings.Split(s, ".")[0]
		if len(baseLabel) >= 5 {
			labels := strings.Split(c, ".")
			for i, label := range labels {
				if label != baseLabel && !strings.HasPrefix(label, baseLabel+"-") {
					continue
				}
				tail := labels[i+1:]
				if len(tail) == 1 {
					return true
				}
				if len(tail) == 2 && isSecondLevelTLDPrefix(tail[0]) && len(tail[1]) == 2 {
					return true
				}
			}
		}
	}
	return false
}

func isSecondLevelTLDPrefix(label string) bool {
	switch label {
	case "co", "com", "net", "org", "gov", "edu", "ac":
		return true
	}
	return false
}

// toolMobileDoctor performs a 1-call health check across ALL mobile runtimes
// (local ADB + connected devices/emulators, host device_agent :8799 including
// registered cloud real devices, and installed static/dynamic tools: apktool,
// jadx, frida, objection, aapt2) so agents immediately know what is ready without
// wasting turns.
func (s *Server) toolMobileDoctor() actool.CoreTool {
	return roTool(mobileDoctorToolName,
		"Check health of mobile pentest runtimes in one call: ADB server & connected Android devices/emulators, host device_agent (:8799) including registered cloud real devices (SSH->ADB pool), installed static/dynamic tools (apktool, jadx, frida, objection, aapt2, mcp-server-mobile), the recording-proxy reverse target (`capture`: device proxy 127.0.0.1:8788 -> host published port, default 9088, expected vs observed + device-agent relay), the per-app VPN relay (`vpn_capture`: relay/sessions + agent_reported.proxy_relay_vpn), companion/UiRunner availability, and exported Frida hook script paths/sha256 (`frida_hooks`). Returns recommended_runtime so you never waste turns probing dead device endpoints.",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			status := s.checkMobileDoctor(ctx)
			return jsonResult(status)
		})
}

func (s *Server) checkMobileDoctor(ctx context.Context) map[string]any {
	// 1. Static & instrumentation binaries
	bins := map[string]bool{}
	for _, b := range []string{"adb", "apktool", "jadx", "frida", "objection", "aapt2", "aapt", "apksigner", "java", "strings", "mcp-server-mobile"} {
		_, err := exec.LookPath(b)
		bins[b] = err == nil
	}

	// 3. Host device_agent (:8799) health + registered cloud real devices.
	// /health returns 200 both for an authenticated caller (full inventory:
	// cloud_devices/cloud_count) and for an unauthenticated one (minimal body).
	// Distinguishing the two is how a token mismatch stops looking like an empty
	// fleet; previously mobile_doctor recommended local/static and agents gave up.
	devURL, devTok := s.mobileDeviceAgentConfig()
	devAgentReachable := false
	devAgentAuthOK := false
	agentAuthErr := ""
	var agentHealth map[string]any
	if devURL != "" {
		hctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		req, rerr := http.NewRequestWithContext(hctx, http.MethodGet, devURL+"/health", nil)
		if rerr == nil {
			if devTok != "" {
				req.Header.Set("X-Obsidra-Device-Token", devTok)
			}
			if resp, derr := (&http.Client{Timeout: 6 * time.Second}).Do(req); derr == nil && resp != nil {
				if resp.StatusCode == http.StatusOK {
					devAgentReachable = true
					_ = json.NewDecoder(resp.Body).Decode(&agentHealth)
				}
				resp.Body.Close()
			}
		}
		cancel()
	}
	if devAgentReachable {
		_, hasDevices := agentHealth["cloud_devices"]
		_, hasCount := agentHealth["cloud_count"]
		devAgentAuthOK = hasDevices || hasCount
	}
	if devAgentReachable && !devAgentAuthOK {
		if devTok == "" {
			agentAuthErr = "mobile_device_agent_token is not configured: the device agent answers only unauthenticated health, so every device/cloud call will 401"
		} else {
			agentAuthErr = "device-agent rejected the configured token: the --token passed to obsidra-device-agent must equal the plaintext mobile_device_agent_token setting (rotate both together)"
		}
	}

	// Adopt the adb endpoint the device-agent advertises before probing adb: its
	// adb server owns the cloud-device tunnels, while the container's
	// ADB_SERVER_SOCKET default may point at a different adb server.
	if v, ok := agentHealth["adb_server_socket"].(string); ok && strings.TrimSpace(v) != "" {
		s.rememberDeviceAgentADBSocket(v)
	}

	// 2. Local ADB reachability & connected devices (against the adopted endpoint)
	adbSocket := effectiveADBServerSocket()
	adbReachable := false
	var adbDevices []string
	if bins["adb"] {
		actx, cancel := context.WithTimeout(ctx, 4*time.Second)
		out, err := exec.CommandContext(actx, "adb", "devices").CombinedOutput()
		cancel()
		if err == nil && strings.Contains(string(out), "List of devices attached") {
			adbReachable = true
			for _, line := range strings.Split(string(out), "\n")[1:] {
				fields := strings.Fields(line)
				if len(fields) >= 2 && fields[1] == "device" {
					adbDevices = append(adbDevices, fields[0])
				}
			}
		}
	}

	cloudDevices, _ := agentHealth["cloud_devices"].([]any)
	cloudCount := len(cloudDevices)
	cloudConnected := 0
	if v, ok := agentHealth["cloud_connected_count"].(float64); ok {
		cloudConnected = int(v)
	}
	// Task-scoped doctor calls see only devices owned by (or idle for) the
	// calling task: another task's leased serial/owner/IP must not be leaked,
	// and fleet availability is scoped the same way for consistent guidance.
	if tid := runctx.From(ctx).TaskID; tid > 0 {
		want := strconv.FormatInt(tid, 10)
		var scopedConnected int
		adbDevices, cloudDevices, scopedConnected = scopeMobileDoctorInventory(agentHealth, want, adbDevices, cloudDevices)
		cloudCount = len(cloudDevices)
		cloudConnected = scopedConnected
	}
	sshAvailable, _ := agentHealth["ssh_available"].(bool)
	vsAutoRefresh, _ := agentHealth["vsphone_auto_refresh"].(bool)
	vsPadAdbReady, _ := agentHealth["vsphone_pad_adb_ready"].(bool)
	vsLoginExpired, _ := agentHealth["vsphone_login_expired"].(bool)
	vsAuthError, _ := agentHealth["vsphone_auth_error"].(string)

	// 4. Pre-staged frida-server cache check: mobile_frida.go caches binaries at
	// data/mobile/bin/frida/<version>/<arch>/frida-server, while this probe used
	// to glob only data/mobile/bin/frida-server* and always reported none.
	var fridaCached []string
	if s != nil && s.m != nil && s.m.dir != "" {
		for _, pattern := range []string{
			filepath.Join(s.m.dir, "mobile", "bin", "frida-server*"),
			filepath.Join(s.m.dir, "mobile", "bin", "frida", "*", "*", "frida-server*"),
		} {
			if matches, gerr := filepath.Glob(pattern); gerr == nil {
				fridaCached = append(fridaCached, matches...)
			}
		}
	}

	// 5. Recommended runtime selection
	pref := s.mobileDevicePreference()
	recommended := "static_only"
	switch {
	case devAgentReachable && pref != "local" && (cloudConnected > 0 || (cloudCount > 0 && sshAvailable && vsPadAdbReady)):
		recommended = "cloud_real_android_mitm_and_frida"
	case adbReachable && len(adbDevices) > 0:
		recommended = "local_android_mitm_and_frida"
	case devAgentReachable:
		recommended = "local_device_agent_provision_emulator"
	}

	agentSummary := map[string]any{
		"url":                   devURL,
		"reachable":             devAgentReachable,
		"auth_ok":               devAgentAuthOK,
		"cloud_count":           cloudCount,
		"cloud_connected_count": cloudConnected,
		"ssh_available":         sshAvailable,
		"vsphone_auto_refresh":  vsAutoRefresh,
	}
	// Surface the device-agent's own relay/health fields (/health.proxy_relay)
	// instead of dropping them: the capture diagnosis references relay state and
	// agents cannot probe :8799 directly under the platform self-probe guard.
	for _, key := range []string{"proxy_relay", "proxy_relay_vpn", "cloud_online_count"} {
		if v, ok := agentHealth[key]; ok {
			agentSummary[key] = v
		}
	}
	for _, key := range []string{
		"vsphone_pad_adb_auth", "vsphone_pad_adb_ready", "vsphone_aksk_configured",
		"vsphone_web_token_configured", "vsphone_login_expired", "vsphone_auth_error",
	} {
		if v, ok := agentHealth[key]; ok {
			agentSummary[key] = v
		}
	}
	observedCapture := observeMobileCapture(ctx, bins["adb"], adbDevices)
	if agentAuthErr != "" {
		agentSummary["auth_error"] = agentAuthErr
	}
	if cloudDevices != nil {
		agentSummary["cloud_devices"] = cloudDevices
	}
	blocking := []string{}
	if agentAuthErr != "" {
		blocking = append(blocking, agentAuthErr)
	}
	if devAgentReachable && cloudCount > 0 && cloudConnected == 0 && !vsPadAdbReady {
		reason := strings.TrimSpace(vsAuthError)
		if reason == "" {
			if vsLoginExpired {
				reason = "VSPhone web login expired"
			} else {
				reason = "VSPhone pad ADB auth is not ready"
			}
		}
		blocking = append(blocking, "VSPhone cloud provisioning auth is not ready: "+reason+
			"; configure VSPhone access_key/secret_key via PUT /api/mobile/settings (AK/SK does not expire like the web login token)")
	}

	companion := map[string]any{"available": false}
	if art, err := MobileCompanionBundle(); err == nil {
		companion = map[string]any{
			"available": true, "package": art.Package, "version": art.Version, "protocol": art.Protocol,
			"capabilities": art.Capabilities, "sha256": art.SHA256, "bytes": art.Bytes,
			"tools": []string{MobileUIObserveToolName, MobileUIActionToolName, mobileVPNToolName},
			"note":  "UiRunner and mobile_vpn self-install and hash-verify the companion on first use; per-app VPN capture also requires the relay/session lifecycle (mobile_vpn start/stop/status).",
		}
	} else {
		companion["error"] = err.Error()
	}
	reverse := map[string]any{
		"tool":     mobileReverseToolName,
		"actions":  []string{"index", "decompile", "apktool", "manifest", "signatures", "native_strings", "status"},
		"binaries": map[string]bool{"jadx": bins["jadx"], "apktool": bins["apktool"], "java": bins["java"], "aapt": bins["aapt"], "apksigner": bins["apksigner"], "strings": bins["strings"]},
		"note":     "index is JVM-free and returns classes_tsv; decompile defaults to index without a selector, accepts one class (or explicit mode:full), caches under data/mobile/reverse-cache, and runs detached from the tool call deadline.",
	}
	uiRunner := map[string]any{
		"tools":                []string{MobileUIObserveToolName, MobileUIActionToolName},
		"snapshot_ttl_seconds": 60,
		"note":                 "one-shot UiAutomation driver; no AccessibilityService setup; action requires latest snapshot_id and a unique request_id; uncertain outcomes must be re-observed, never replayed.",
	}
	vpnCapture := s.mobileVPNRelayStatus()
	if v, ok := agentHealth["proxy_relay_vpn"]; ok {
		vpnCapture["agent_reported"] = v
	}
	vpnCapture["note"] = "relay running/listen + sessions; per-app VPN capture via mobile_vpn (companion VpnService). agent_reported is device-agent /health.proxy_relay_vpn. A running relay alone is not proof of traffic; start a session with mobile_vpn and check traffic_get/traffic_search."
	return map[string]any{
		"recommended_runtime": recommended,
		"device_preference":   pref,
		"blocking_issues":     blocking,
		"local_adb": map[string]any{
			"socket":    adbSocket,
			"reachable": adbReachable,
			"devices":   adbDevices,
		},
		"host_device_agent":   agentSummary,
		"capture":             mobileCaptureDoctor(agentHealth, observedCapture),
		"companion":           companion,
		"reverse":             reverse,
		"ui_runner":           uiRunner,
		"vpn_capture":         vpnCapture,
		"mobile_mcp_notes":    "In legacy robot mode, click/tap tools require integer x,y coordinates from mobile_list_elements_on_screen (do not pass element ref). On cloud devices proxy is auto-routed via adb reverse to 127.0.0.1:8788 (never use 10.0.2.2), and Frida connects from the container via `frida -H host.docker.internal:<port>`.",
		"frida_server_cached": fridaCached,
		"frida_hooks":         s.mobileFridaHooksBlock(),
		"static_tools":        bins,
	}
}

func (s *Server) resolveSafeMobilePath(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("empty archive path")
	}
	root := filepath.Clean(s.m.dir)
	var full string
	if filepath.IsAbs(raw) {
		full = filepath.Clean(raw)
	} else {
		full = filepath.Clean(filepath.Join(root, raw))
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve data root: %w", err)
	}
	absFull, err := filepath.Abs(full)
	if err != nil {
		return "", fmt.Errorf("resolve archive path: %w", err)
	}
	if absFull != absRoot && !strings.HasPrefix(absFull, absRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("mobile_pipeline path %q must stay inside Obsidra's data directory", raw)
	}
	info, err := os.Stat(absFull)
	if err != nil {
		return "", fmt.Errorf("archive %q not found: %w", raw, err)
	}
	if info.IsDir() && !strings.HasSuffix(strings.ToLower(absFull), ".app") {
		return absFull, nil
	}
	return absFull, nil
}

const phoneVerificationLadder = "Phone-verification ladder: for a task-bound owned Photon number use sms_inbox (read-only: action=accounts, claim, list/wait/get; never sends); for a fresh number rent via grizzly-sms MCP tools (mcp__grizzly-sms__*; load via SearchExtraTools if absent); mobile_sms_read is only for numbers already on a leased Android device; request_operator_otp is the last resort when the code goes to the operator's own phone/authenticator (it blocks until the operator supplies the code)."

const (
	operatorOTPToolName = "request_operator_otp"
	// operatorOTPPendingToolName is the intercept_pending tool_name for OTP
	// requests (the approvals inbox / UI label key off it).
	operatorOTPPendingToolName = "operator_otp"
	mobileSMSReadToolName      = "mobile_sms_read"
)

// Blocking bounds for request_operator_otp. Vars (not consts) so tests can
// short-circuit the 10-minute wait.
var (
	operatorOTPTimeout      = 10 * time.Minute
	operatorOTPPollInterval = 2 * time.Second
)

func validOperatorOTPChannel(channel string) bool {
	switch channel {
	case "sms", "voice", "app", "email":
		return true
	}
	return false
}

// toolRequestOperatorOTP asks the human operator for an OTP code that only
// they can supply (code on their personal SIM/phone/authenticator). It creates
// a pending intercept approval (tool_name "operator_otp") — reusing the
// existing approvals inbox, Telegram buttons and audit chain — then BLOCKS,
// polling the row until the operator decides: "allowed" carries the code in
// the decision note, which this tool returns as plain text for immediate
// entry (codes expire fast).
func (s *Server) toolRequestOperatorOTP() actool.CoreTool {
	return wrTool(operatorOTPToolName,
		"Ask the human operator for an OTP code ONLY when the code can solely come from the operator's personal number/phone/authenticator and no autonomous channel can read it, and BLOCK until they answer (up to 10 minutes). Explicitly NOT for: a task-bound Photon-owned inbox (sms_inbox), grizzly-rented numbers, email inboxes, account registration flows, browser actions, or device-SIM inbox codes (mobile_sms_read) — complete all of those autonomously with no approval involved. "+phoneVerificationLadder+" On success it returns the code as plain text — enter it immediately before it expires. If the operator declines or the wait times out, do not retry the login unprompted.",
		objSchema(map[string]any{
			"channel": strParam("where the code was sent: sms, voice, app, or email"),
			"summary": strParam("where the code is needed, e.g. 'login verification code for the payments app on emulator-5554'"),
		}, "channel", "summary"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Channel string `json:"channel"`
				Summary string `json:"summary"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			channel := strings.ToLower(strings.TrimSpace(a.Channel))
			summary := strings.TrimSpace(a.Summary)
			if !validOperatorOTPChannel(channel) {
				return actool.Errorf(fmt.Sprintf("request_operator_otp requires channel sms|voice|app|email, got %q", a.Channel)), nil
			}
			if summary == "" {
				return actool.Errorf("request_operator_otp requires summary (where the code is needed)"), nil
			}
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("operator OTP storage is unavailable"), nil
			}
			// Attribution mirrors browser EnqueueApproval: run context first,
			// RunInfo task as fallback.
			taskIDStr, agentName := intercept.TaskContextFromContext(ctx)
			runInfo := agent.RunInfoFrom(ctx)
			if taskIDStr == "" && runInfo.TaskID > 0 {
				taskIDStr = strconv.FormatInt(runInfo.TaskID, 10)
			}
			if agentName == "" {
				agentName = "mobile_pentest"
			}
			inputJSON, _ := json.Marshal(map[string]any{"channel": channel, "summary": summary})
			audit := &pgdb.InterceptAudit{
				Correlation:     "unavailable",
				InputDigest:     digestHex(inputJSON),
				CapturedAt:      time.Now().UTC(),
				InitialAction:   "ask",
				InitialReason:   summary,
				ExecutionStatus: "not_started",
				IntentID:        runInfo.IntentID,
			}
			if runInfo.IntentID > 0 {
				audit.SessionKey = "intent:" + strconv.FormatInt(runInfo.IntentID, 10)
			}
			pendingID, err := s.m.pg.CreateInterceptPending(0, intercept.ConvIDFromContext(ctx), taskIDStr, agentName, operatorOTPPendingToolName, inputJSON, summary, audit)
			if err != nil {
				return actool.Errorf("creating operator OTP request: " + err.Error()), nil
			}
			return s.awaitOperatorOTP(ctx, pendingID, channel)
		})
}

// awaitOperatorOTP polls one operator_otp pending row until decided or the
// wait bound expires. Extracted so tests drive it against a fake/short bound.
func (s *Server) awaitOperatorOTP(ctx context.Context, pendingID int64, channel string) (actool.Result, error) {
	deadline := time.Now().Add(operatorOTPTimeout)
	for {
		detail, err := s.m.pg.GetInterceptDetail(pendingID)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("checking operator OTP request %d: %v", pendingID, err)), nil
		}
		if detail != nil {
			switch detail.Status {
			case "allowed":
				code := ""
				if detail.Audit != nil {
					code = strings.TrimSpace(detail.Audit.DecisionReason)
				}
				if code == "" {
					return actool.Errorf(fmt.Sprintf("operator allowed request %d but supplied no code in the decision note; ask again only if a fresh code was sent", pendingID)), nil
				}
				return actool.Text(fmt.Sprintf("%s (channel=%s) — enter it immediately, codes expire quickly.", code, channel)), nil
			case "denied":
				return actool.Errorf(fmt.Sprintf("operator declined OTP request %d; do not retry this login gate unprompted", pendingID)), nil
			}
		}
		if time.Now().After(deadline) {
			return actool.Errorf(fmt.Sprintf("operator did not supply a code within %s (request %d still pending in the approvals inbox); do not retry the login unprompted", operatorOTPTimeout, pendingID)), nil
		}
		select {
		case <-ctx.Done():
			return actool.Errorf(fmt.Sprintf("stopped waiting for operator OTP request %d (%v); the request stays pending in the approvals inbox", pendingID, ctx.Err())), nil
		case <-time.After(operatorOTPPollInterval):
		}
	}
}

type deviceSMSMessage struct {
	Address string `json:"address"`
	Body    string `json:"body"`
	Date    string `json:"date"`
	Type    string `json:"type"`
}

// toolMobileSMSRead reads the device SIM SMS inbox via the host device agent
// (POST /sms/inbox), falling back to a direct adb content query when no device
// agent is configured. For numbers already on the device only.
func (s *Server) toolMobileSMSRead() actool.CoreTool {
	return roTool(mobileSMSReadToolName,
		"Read recent SMS messages from an Android device's inbox (device-SIM numbers already on the device only). "+phoneVerificationLadder+" For a FRESH number, rent one via the grizzly-sms MCP tools instead of reading this inbox; for codes on the operator's own phone/app use request_operator_otp (blocking).",
		objSchema(map[string]any{
			"serial": strParam("optional: adb serial (auto-resolved to the first connected device when omitted)"),
			"limit":  map[string]any{"type": "integer", "description": "optional: max messages to return (default 20, cap 50)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Serial string `json:"serial"`
				Limit  int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 20
			}
			if limit > 50 {
				limit = 50
			}
			serial := strings.TrimSpace(a.Serial)
			if serial == "" {
				serial = firstADBDeviceSerial(ctx)
			}
			if serial == "" {
				return actool.Errorf("mobile_sms_read needs a device serial (none connected and none given)"), nil
			}
			msgs, err := s.fetchDeviceSMSInbox(ctx, serial, limit)
			if err != nil {
				return actool.Errorf("reading device SMS inbox: " + err.Error()), nil
			}
			if len(msgs) == 0 {
				return actool.Text(fmt.Sprintf("No SMS messages in the inbox of %s (limit %d).", serial, limit)), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "%d SMS message(s) from %s (newest first):\n", len(msgs), serial)
			for _, m := range msgs {
				fmt.Fprintf(&b, "- [%s type=%s] from %s: %s\n", m.Date, m.Type, m.Address, m.Body)
			}
			return actool.Text(b.String()), nil
		})
}

func firstADBDeviceSerial(ctx context.Context) string {
	adbBin, err := exec.LookPath("adb")
	if err != nil {
		return ""
	}
	actx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(actx, adbBin, "devices").CombinedOutput()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == "device" {
			return fields[0]
		}
	}
	return ""
}

// fetchDeviceSMSInbox asks the host device agent for the inbox; when no agent
// is configured it runs the same content query directly over adb.
func (s *Server) fetchDeviceSMSInbox(ctx context.Context, serial string, limit int) ([]deviceSMSMessage, error) {
	if base, token := s.mobileDeviceAgentConfig(); base != "" {
		payload, _ := json.Marshal(map[string]any{"serial": serial, "limit": limit})
		reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, base+"/sms/inbox", bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("X-Obsidra-Device-Token", token)
		}
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err != nil {
			return nil, fmt.Errorf("host device agent unreachable at %s: %w", base, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("device agent refused SMS inbox read (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		var out struct {
			Messages []deviceSMSMessage `json:"messages"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("device agent returned unreadable SMS inbox response: %w", err)
		}
		return out.Messages, nil
	}
	adbBin, err := exec.LookPath("adb")
	if err != nil {
		return nil, fmt.Errorf("no host device agent configured and no adb binary available")
	}
	actx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(actx, adbBin, "-s", serial, "shell", "content", "query", "--uri", "content://sms/inbox", "--projection", "address:body:date:type").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("adb content query failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return parseContentQuerySMS(string(out), limit), nil
}

// parseContentQuerySMS parses `content query` rows ("Row: 0 address=…, body=…,
// date=…, type=…"). Body is free text, so field values run until the next
// known key boundary rather than splitting on commas.
func parseContentQuerySMS(out string, limit int) []deviceSMSMessage {
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	var msgs []deviceSMSMessage
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Row:") {
			continue
		}
		fields := map[string]string{}
		keys := []string{"address", "body", "date", "type"}
		type kvSpan struct {
			key      string
			valStart int
			segStart int
		}
		var spans []kvSpan
		for _, k := range keys {
			for from := 0; ; {
				idx := strings.Index(line[from:], k+"=")
				if idx < 0 {
					break
				}
				pos := from + idx
				if pos == 0 || line[pos-1] == ' ' || line[pos-1] == ',' {
					spans = append(spans, kvSpan{key: k, valStart: pos + len(k) + 1, segStart: pos})
					break
				}
				from = pos + len(k) + 1
			}
		}
		// spans are collected per-key, not in line order; sort by position.
		for i := 0; i < len(spans); i++ {
			for j := i + 1; j < len(spans); j++ {
				if spans[j].segStart < spans[i].segStart {
					spans[i], spans[j] = spans[j], spans[i]
				}
			}
		}
		for i, sp := range spans {
			end := len(line)
			if i+1 < len(spans) {
				end = spans[i+1].segStart
			}
			v := strings.TrimSpace(line[sp.valStart:end])
			v = strings.TrimSuffix(v, ",")
			fields[sp.key] = strings.TrimSpace(v)
		}
		msgs = append(msgs, deviceSMSMessage{
			Address: fields["address"], Body: fields["body"], Date: fields["date"], Type: fields["type"],
		})
		if len(msgs) >= limit {
			break
		}
	}
	if msgs == nil {
		msgs = []deviceSMSMessage{}
	}
	return msgs
}

// seedMobileAnalysisTools seeds and binds mobile_pipeline, mobile_doctor, and
// the JS readback tools (for hybrid RN/Capacitor apps) directly to worker and
// mobile_pentest with deferred=false so agents always see them immediately.
func (s *Server) seedMobileAnalysisTools() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	agents := json.RawMessage(`["worker","mobile_pentest"]`)
	for _, tool := range []actool.CoreTool{s.toolMobilePipeline(), s.toolMobileDoctor(), s.toolRequestOperatorOTP(), s.toolMobileSMSRead(), s.toolMobileDeeplinkProbe(), s.toolMobileReverse(), s.ToolMobileUIObserve(), s.ToolMobileUIAction(), s.toolMobileVPN()} {
		schema, _ := json.Marshal(tool.InputSchema())
		if err := pg.SeedTool(tool.Name(), tool.Description(), schema, agents); err != nil {
			continue
		}
		if _, err := pg.Exec(`UPDATE tools SET deferred=false WHERE key=$1 AND system=true`, tool.Name()); err != nil {
			log.Printf("[mobile] tool %s deferred=false update: %v", tool.Name(), err)
		}
	}
	const flag = "mobile_pipeline_tools_v2"
	if v, _, _ := pg.GetSetting(flag); v != "true" {
		bindTools := []string{mobilePipelineToolName, mobileDoctorToolName, operatorOTPToolName, mobileSMSReadToolName, "declare_dependency_scope", jsInventoryToolName, jsReadToolName, jsSearchToolName}
		for _, key := range []string{"worker", mobilePentestAgentKey} {
			if err := pg.AddAgentToToolBinding(key, bindTools); err != nil {
				log.Printf("[mobile] binding mobile_pipeline/doctor tools to %s: %v", key, err)
			}
		}
		_ = pg.SetSetting(flag, "true")
	}
	// Biaz-inspired runtime deep-link probe: one-shot binding for existing DBs
	// (mobile_pipeline_tools_v2 already ran before this tool existed).
	const deeplinkFlag = "mobile_deeplink_probe_tool_v1"
	if v, _, _ := pg.GetSetting(deeplinkFlag); v != "true" {
		for _, key := range []string{"worker", mobilePentestAgentKey} {
			if err := pg.AddAgentToToolBinding(key, []string{mobileDeeplinkProbeToolName}); err != nil {
				log.Printf("[mobile] binding mobile_deeplink_probe to %s: %v", key, err)
			}
		}
		_ = pg.SetSetting(deeplinkFlag, "true")
	}
	// Biaz hosted reverse queue + UiRunner: bind to both mobile-capable agents on
	// databases seeded before these tools existed. New DBs also get them from
	// mobile_pentest_agent_seed_v1's mobilePentestTools list.
	const reverseUIFlag = "mobile_reverse_ui_tools_v1"
	if v, _, _ := pg.GetSetting(reverseUIFlag); v != "true" {
		bindTools := []string{mobileReverseToolName, MobileUIObserveToolName, MobileUIActionToolName}
		for _, key := range []string{"worker", mobilePentestAgentKey} {
			if err := pg.AddAgentToToolBinding(key, bindTools); err != nil {
				log.Printf("[mobile] binding mobile_reverse/UiRunner tools to %s: %v", key, err)
			}
		}
		_ = pg.SetSetting(reverseUIFlag, "true")
	}
	// Per-app VPN capture tool (companion VpnService over the relay). Separate
	// one-shot binding because mobile_reverse_ui_tools_v1 already ran.
	const vpnFlag = "mobile_vpn_tool_v1"
	if v, _, _ := pg.GetSetting(vpnFlag); v != "true" {
		for _, key := range []string{"worker", mobilePentestAgentKey} {
			if err := pg.AddAgentToToolBinding(key, []string{mobileVPNToolName}); err != nil {
				log.Printf("[mobile] binding mobile_vpn to %s: %v", key, err)
			}
		}
		_ = pg.SetSetting(vpnFlag, "true")
	}
}

// seedOperatorOTPTools binds request_operator_otp and mobile_sms_read
// to worker and mobile_pentest on existing databases (their own one-shot flag,
// since mobile_pipeline_tools_v2 already ran there). Tool rows/schemas are
// seeded unconditionally by seedMobileAnalysisTools above.
func (s *Server) seedOperatorOTPTools() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	const flag = "operator_otp_tools_v1"
	if v, _, _ := pg.GetSetting(flag); v == "true" {
		return
	}
	tools := []string{operatorOTPToolName, mobileSMSReadToolName}
	for _, key := range []string{"worker", mobilePentestAgentKey} {
		if err := pg.AddAgentToToolBinding(key, tools); err != nil {
			log.Printf("[handoff] binding %v to %s: %v", tools, key, err)
		}
	}
	_ = pg.SetSetting(flag, "true")
}
