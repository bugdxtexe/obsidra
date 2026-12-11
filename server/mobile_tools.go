package server

import (
	"context"
	"encoding/json"
	"fmt"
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
	"obsidra/jsanalysis"
	"obsidra/mobileanalysis"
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
		// that same brand (>= 5 chars to avoid generic matches).
		baseLabel := strings.Split(s, ".")[0]
		if len(baseLabel) >= 5 && strings.Contains(c, baseLabel) {
			return true
		}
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
		"Check health of mobile pentest runtimes in one call: ADB server & connected Android devices/emulators, host device_agent (:8799) including registered cloud real devices (SSH->ADB pool), and installed static/dynamic tools (apktool, jadx, frida, objection, aapt2, mcp-server-mobile). Returns recommended_runtime so you never waste turns probing dead device endpoints.",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			status := s.checkMobileDoctor(ctx)
			return jsonResult(status)
		})
}

func (s *Server) checkMobileDoctor(ctx context.Context) map[string]any {
	// 1. Static & instrumentation binaries
	bins := map[string]bool{}
	for _, b := range []string{"adb", "apktool", "jadx", "frida", "objection", "aapt2", "apksigner", "mcp-server-mobile"} {
		_, err := exec.LookPath(b)
		bins[b] = err == nil
	}

	// 2. Local ADB reachability & connected devices
	adbSocket := os.Getenv("ADB_SERVER_SOCKET")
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

	// 3. Host device_agent (:8799) health + registered cloud real devices
	devURL, devTok := s.mobileDeviceAgentConfig()
	devAgentReachable := false
	var agentHealth map[string]any
	if devURL != "" {
		hctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, rerr := http.NewRequestWithContext(hctx, http.MethodGet, devURL+"/health", nil)
		if rerr == nil {
			if devTok != "" {
				req.Header.Set("X-Obsidra-Device-Token", devTok)
			}
			if resp, derr := (&http.Client{Timeout: 3 * time.Second}).Do(req); derr == nil && resp != nil {
				if resp.StatusCode == http.StatusOK {
					devAgentReachable = true
					_ = json.NewDecoder(resp.Body).Decode(&agentHealth)
				}
				resp.Body.Close()
			}
		}
		cancel()
	}

	cloudDevices, _ := agentHealth["cloud_devices"].([]any)
	cloudCount := len(cloudDevices)
	cloudConnected := 0
	if v, ok := agentHealth["cloud_connected_count"].(float64); ok {
		cloudConnected = int(v)
	}
	sshAvailable, _ := agentHealth["ssh_available"].(bool)
	vsAutoRefresh, _ := agentHealth["vsphone_auto_refresh"].(bool)

	// 4. Pre-staged frida-server cache check under data/mobile/bin
	var fridaCached []string
	if s != nil && s.m != nil && s.m.dir != "" {
		if matches, gerr := filepath.Glob(filepath.Join(s.m.dir, "mobile", "bin", "frida-server*")); gerr == nil {
			for _, m := range matches {
				fridaCached = append(fridaCached, m)
			}
		}
	}

	// 5. Recommended runtime selection
	pref := s.mobileDevicePreference()
	recommended := "static_only"
	switch {
	case devAgentReachable && pref != "local" && (cloudConnected > 0 || (cloudCount > 0 && sshAvailable)):
		recommended = "cloud_real_android_mitm_and_frida"
	case adbReachable && len(adbDevices) > 0:
		recommended = "local_android_mitm_and_frida"
	case devAgentReachable:
		recommended = "local_device_agent_provision_emulator"
	}

	agentSummary := map[string]any{
		"url":                   devURL,
		"reachable":             devAgentReachable,
		"cloud_count":           cloudCount,
		"cloud_connected_count": cloudConnected,
		"ssh_available":         sshAvailable,
		"vsphone_auto_refresh":  vsAutoRefresh,
	}
	if cloudDevices != nil {
		agentSummary["cloud_devices"] = cloudDevices
	}

	return map[string]any{
		"recommended_runtime": recommended,
		"device_preference":   pref,
		"local_adb": map[string]any{
			"socket":    adbSocket,
			"reachable": adbReachable,
			"devices":   adbDevices,
		},
		"host_device_agent":   agentSummary,
		"mobile_mcp_notes":    "In legacy robot mode, click/tap tools require integer x,y coordinates from mobile_list_elements_on_screen (do not pass element ref). On cloud devices proxy is auto-routed via adb reverse to 127.0.0.1:8788 (never use 10.0.2.2), and Frida connects from the container via `frida -H host.docker.internal:<port>`.",
		"frida_server_cached": fridaCached,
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

// seedMobileAnalysisTools seeds and binds mobile_pipeline, mobile_doctor, and
// the JS readback tools (for hybrid RN/Capacitor apps) directly to worker and
// mobile_pentest with deferred=false so agents always see them immediately.
func (s *Server) seedMobileAnalysisTools() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	agents := json.RawMessage(`["worker","mobile_pentest"]`)
	for _, tool := range []actool.CoreTool{s.toolMobilePipeline(), s.toolMobileDoctor()} {
		schema, _ := json.Marshal(tool.InputSchema())
		if err := pg.SeedTool(tool.Name(), tool.Description(), schema, agents); err != nil {
			continue
		}
		if _, err := pg.Exec(`UPDATE tools SET deferred=false WHERE key=$1 AND system=true`, tool.Name()); err != nil {
			log.Printf("[mobile] tool %s deferred=false update: %v", tool.Name(), err)
		}
	}
	const flag = "mobile_pipeline_tools_v2"
	if v, _, _ := pg.GetSetting(flag); v == "true" {
		return
	}
	bindTools := []string{mobilePipelineToolName, mobileDoctorToolName, "declare_dependency_scope", jsInventoryToolName, jsReadToolName, jsSearchToolName}
	for _, key := range []string{"worker", mobilePentestAgentKey} {
		if err := pg.AddAgentToToolBinding(key, bindTools); err != nil {
			log.Printf("[mobile] binding mobile_pipeline/doctor tools to %s: %v", key, err)
		}
	}
	_ = pg.SetSetting(flag, "true")
}
