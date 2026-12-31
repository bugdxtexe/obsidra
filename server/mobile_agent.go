package server

import (
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/db"
)

// mobilePentestAgentKey is the custom agent that owns the mobile lane. It is woken by
// request_mobile_pentest and runs in a conversation with the task context attached.
const mobilePentestAgentKey = "mobile_pentest"

// mobilePentestHandoffMessage is the trigger body the scheduler prepends to the tool
// call's input/output and the task header when request_mobile_pentest fires.
const mobilePentestHandoffMessage = `A mobile application assessment was handed to you by request_mobile_pentest.

The tool block above names the app/artifact and the objective; the task header names
the task. Load the android-pentesting skill first and follow its procedure.

Do this now:
1. Confirm the app and accounts are inside this task's authorized scope; if the handoff
   names anything out of scope, stop and say why.
2. Resolve the artifact and the device (mobile_list_available_devices; pass the device
   id explicitly on every device tool). Call mobile_doctor for the capture block
   ('expected' config vs live 'observed' adb reverse/http_proxy and
   'agent_reported.proxy_relay') and the exported Frida hook paths (frida_hooks);
   'expected' alone is configuration, not verification. Request
   bootstrap_frida=true when you need instrumentation.
3. Static pass, then runtime confirmation of the objective on the device (frida/objection
   only where the skill calls for it): use mobile_deeplink_probe for a statically found
   route and the exported hook scripts under /app/data/mobile/frida-scripts/ for pinning
   or observation; verify capture wiring via mobile_doctor.capture: check
   'observed.devices[<serial>].reverse_ok'/'http_proxy_ok' and
   'agent_reported.proxy_relay.running' (the cloud reverse target is the
   device-agent relay at recorder_host_port, default 9088, forwarding to the
   host-published recorder on the relay's upstream/device-agent gateway — the
   bridge IP is not hardcoded and may be overridden with
   OBSIDRA_MOBILE_PROXY_UPSTREAM). Static-only is not confirmed.
   Prefer mobile_reverse for the static pass (index → targeted decompile, cached; apktool/
   manifest/signatures/native_strings) instead of ad-hoc jadx. For UI steps use
   mobile_ui_observe/mobile_ui_action when mobile MCP/uiautomator is unreliable; an
   uncertain UI outcome is re-observed, never replayed. Every action except
   launch/open_url needs the latest snapshot_id; observe returns node rows whose 'id'
   you pass as 'node_id'; the driver does not snapshot-fingerprint-gate back/enter, so
   re-observe if the screen may have changed. Apps ignoring http_proxy are not
   covered by the proxy: use mobile_vpn action=start with serial + package after
   bootstrap_mitm=true for HTTPS (or mobile_ensure_device(..., vpn_capture=true)).
   If state=awaiting_consent approve the system VPN dialog (mobile_ui_observe/action
   or device UI) and poll mobile_vpn action=status until ready. Plain HTTP is recorded;
   TLS is MITM only when the system CA is installed and mode allows it, otherwise
   opaque (not decrypted). The companion blocks QUIC/non-DNS UDP and IPv6 — an empty
   traffic list is not proof of no API call; never claim traffic you did not record.
   Do not target com.android.shell on cloud devices: adbd shares shell's UID, so the
   VPN can cut the ADB/VSPhone tunnel and reverse rule; target the app package. WebView/
   Chrome pages may network under other UIDs and bypass per-app VPN — verify capture.
   Stop with mobile_vpn action=stop or mobile_shutdown_device.
4. For every confirmed issue, file a complete brief with
   add_task_hint(task_id=<the task header's id>, hint=<brief>) — vulnclass,
   severity, one-line name, real evidence and the exact reproduction. A hint is
   a brief, not a finding: it does not trigger triage by itself; the task's
   planner/agent must register it via report_finding, and only then does the
   triager review it. Do not call report_finding here: platform conversations
   have no task context, so it refuses. Check list_task_findings whether the
   finding appeared; if it is still only a hint, say so. Mark unconfirmed
   candidates honestly.
5. Restore the device (proxy, frida-server, test builds) and finish with a short summary
   separating confirmed-on-device from static-only.

Never claim a runtime result you did not observe; if no device is available, say so and
do the static pass only.`

// mobilePentestTools are the table-bound tools the agent can use. MCP tools (mobile_*)
// are not table rows; they arrive through the agent's MCP visibility + the skill's
// mcps frontmatter.
var mobilePentestTools = []string{
	"Bash", "WebFetch", "report_finding", "add_task_hint", "declare_dependency_scope", "obsidra_test_account",
	"update_finding_report", "get_finding_traffic", "bind_finding_traffic",
	"traffic_search", "traffic_get",
	"list_findings", "list_assets",
	"list_task_findings", "get_task_graph", "get_task_node_detail",
	"mobile_deeplink_probe",
	"mobile_reverse", "mobile_ui_observe", "mobile_ui_action",
	"mobile_vpn",
	"request_operator_otp", "mobile_sms_read",
	"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
}

// mobilePentestSkills is the mobile skill lane enabled for the agent: the procedure it
// must follow plus the class skills its phases reference.
var mobilePentestSkills = []string{
	"android-pentesting",
	"mobile-app-reversing",
	"android-dast-sast",
	"mobile-runtime-instrumentation",
	"mobile-api",
	"recon-mobile-apps",
	"ios-testing",
}

// upgradeMobilePentestAPI adds the API-behind-the-app lane to an already-seeded agent:
// the test-account tool (two-account authz proof) and the prompt phase that routes the
// device through the platform recorder, installs its CA, and tests the endpoints behind
// the UI directly. Runs before the seed flag so existing databases receive it.
func (s *Server) upgradeMobilePentestAPI() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "mobile_pentest_api_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	pg := s.m.pg
	if err := pg.AddAgentToToolBinding(mobilePentestAgentKey, []string{"obsidra_test_account"}); err != nil {
		log.Printf("[mobile] binding obsidra_test_account to the mobile-pentest agent: %v", err)
	}
	if a, err := pg.GetAgentByKey(mobilePentestAgentKey); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil &&
			strings.Contains(cur, "File every confirmed issue with") &&
			!strings.Contains(cur, "API behind the app") {
			if _, err := pg.SavePrompt(a.ID, agent.MobilePentestDefaultPrompt, "mobile lane: API behind the app (recorder proxy + CA + two-account authz)", "system"); err != nil {
				log.Printf("[mobile] upgrading the mobile-pentest prompt for API testing: %v", err)
				return
			}
			log.Printf("[mobile] upgraded the mobile-pentest prompt with the API-behind-the-app phase")
		}
	}
	_ = pg.SetSetting(flag, "true")
}

// upgradeMobilePentestHandoff teaches an already-seeded mobile agent the one thing the
// live run proved it lacked: platform conversations have no task context, so report_finding
// refuses and the agent must hand the finding to the task through add_task_hint (which is
// now bound). It also rewrites only the untouched default prompt, never an operator edit.
func (s *Server) upgradeMobilePentestHandoff() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "mobile_pentest_handoff_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	pg := s.m.pg
	if err := pg.AddAgentToToolBinding(mobilePentestAgentKey, []string{"add_task_hint"}); err != nil {
		log.Printf("[mobile] binding add_task_hint to the mobile-pentest agent: %v", err)
	}
	if a, err := pg.GetAgentByKey(mobilePentestAgentKey); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil &&
			strings.Contains(cur, "call **report_finding** for every confirmed issue") &&
			!strings.Contains(cur, "add_task_hint") {
			if _, err := pg.SavePrompt(a.ID, agent.MobilePentestDefaultPrompt, "mobile lane: hand findings to the task with add_task_hint (platform conversations have no task context)", "system"); err != nil {
				log.Printf("[mobile] upgrading the mobile-pentest prompt: %v", err)
				return
			}
			log.Printf("[mobile] upgraded the mobile-pentest prompt to hand findings to the task via add_task_hint")
		}
	}
	_ = pg.SetSetting(flag, "true")
}

// upgradeMobilePentestHintBrief corrects the earlier mobile prompt that told the
// agent to bind captured exchanges before a finding existed and claimed the task
// agent's hint was reviewed by the triager automatically. A hint is a brief, not
// a finding: the task's planner/agent must register it via report_finding before
// triage sees it. Rewrites only an untouched default prompt, never an operator edit.
func (s *Server) upgradeMobilePentestHintBrief() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "mobile_pentest_hint_semantics_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	pg := s.m.pg
	if a, err := pg.GetAgentByKey(mobilePentestAgentKey); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil &&
			strings.Contains(cur, "Bind the captured exchanges to confirmed findings") &&
			!strings.Contains(cur, "A hint is a brief, not a finding") {
			if _, err := pg.SavePrompt(a.ID, agent.MobilePentestDefaultPrompt, "mobile lane: a hint is a brief, not a finding (register via report_finding before triage)", "system"); err != nil {
				log.Printf("[mobile] upgrading the mobile-pentest hint/registration wording: %v", err)
				return
			}
			log.Printf("[mobile] upgraded the mobile-pentest prompt: a hint is a brief, not a finding")
		}
	}
	_ = pg.SetSetting(flag, "true")
}

// The description is the operator's input contract: naming a package or an APK/IPA is
// enough to start the mobile lane. These patterns intentionally require evidence of a
// mobile artifact (an .apk/.ipa reference, an explicit package/app-id label, or a
// reverse-DNS token next to mobile context) so a normal web target never matches.
var (
	mobileArtifactRe        = regexp.MustCompile(`(?i)(?:https?://[^\s"'<>()]+|(?:\.{0,2}/)?[A-Za-z0-9_.\-/]+)\.(?:apk|ipa)\b`)
	mobilePackageLabelRe    = regexp.MustCompile(`(?i)\b(?:package(?:\s*name)?|app(?:\s*id|\s*package)?)\s*[:=]\s*([a-z][a-z0-9_]*\.[a-z0-9_][a-z0-9_.]*)`)
	mobileGooglePlayScopeRe = regexp.MustCompile(`(?mi)^\s*([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)\s*\[\s*GOOGLE_PLAY_APP_ID\b`)
	mobileAppleStoreScopeRe = regexp.MustCompile(`(?mi)^\s*(\d{6,12})\s*\[\s*APPLE_STORE_APP_ID\b`)
	mobileBarePackageRe     = regexp.MustCompile(`\b[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,}\b`)
)

var mobileContextTerms = []string{"android", "apk", "ipa", "mobile", "emulator", "play store", "app store", "package name"}

// mobileTargetsFromText returns every mobile artifact/package the description
// names, in precedence order: concrete APK/IPA references, explicitly labelled
// packages, explicit GOOGLE_PLAY_APP_ID / APPLE_STORE_APP_ID scope entries, then
// reverse-DNS packages only when the text also speaks about mobile.
func mobileTargetsFromText(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		cand := strings.TrimRight(strings.TrimSpace(raw), ".,;:\"'()[]")
		if cand == "" {
			return
		}
		key := strings.ToLower(cand)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, cand)
	}
	for _, m := range mobileArtifactRe.FindAllString(text, -1) {
		add(m)
	}
	for _, m := range mobilePackageLabelRe.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			add(m[1])
		}
	}
	for _, m := range mobileGooglePlayScopeRe.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			add(m[1])
		}
	}
	for _, m := range mobileAppleStoreScopeRe.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			add("https://apps.apple.com/app/id" + m[1])
		}
	}
	low := strings.ToLower(text)
	ctx := false
	for _, term := range mobileContextTerms {
		if strings.Contains(low, term) {
			ctx = true
			break
		}
	}
	if !ctx {
		return out
	}
	for _, loc := range mobileBarePackageRe.FindAllStringIndex(text, -1) {
		cand := text[loc[0]:loc[1]]
		if looksLikeNetworkHost(cand) {
			continue
		}
		// Reject URL hosts, email domains, and wildcard domains ("://", "@", "*.").
		if loc[0] >= 3 && text[loc[0]-3:loc[0]] == "://" {
			continue
		}
		if loc[0] >= 2 && text[loc[0]-2:loc[0]] == "*." {
			continue
		}
		if loc[0] >= 1 && text[loc[0]-1] == '@' {
			continue
		}
		// Android/iOS package identifiers cannot contain "-", and a candidate that is
		// immediately followed by one is a hostname prefix (patientgpt.pennmedicine.k
		// from patientgpt.pennmedicine.k-test.connect-visit.com), not a package.
		if strings.Contains(cand, "-") || (loc[1] < len(text) && text[loc[1]] == '-') {
			continue
		}
		add(cand)
	}
	return out
}

// mobileTargetFromText returns the primary mobile target, preserving the
// single-target contract used by device tools and older callers.
func mobileTargetFromText(text string) string {
	targets := mobileTargetsFromText(text)
	if len(targets) == 0 {
		return ""
	}
	return targets[0]
}

// looksLikeNetworkHost filters ordinary domains (gTLDs + 2-letter ccTLDs such as
// .co.kr, .co.uk, .jp, .to) out of the bare-package fallback.
func looksLikeNetworkHost(s string) bool {
	i := strings.LastIndex(s, ".")
	if i < 0 {
		return false
	}
	tld := strings.ToLower(s[i+1:])
	// Any 2-letter alphabetic suffix (e.g. .kr, .jp, .uk, .to, .de, .io, .co, .ai, .me)
	// is a country-code or short web TLD, not an Android/iOS reverse-DNS package suffix.
	if len(tld) == 2 && tld[0] >= 'a' && tld[0] <= 'z' && tld[1] >= 'a' && tld[1] <= 'z' {
		return true
	}
	switch tld {
	case "com", "org", "net", "edu", "gov", "info", "biz", "dev", "app", "cloud",
		"tech", "xyz", "site", "online", "store", "inc", "shop", "bank", "finance",
		"health", "digital", "network", "systems", "services", "solutions", "global",
		"pro", "top", "link", "live", "page", "zone", "run", "tools", "local", "internal":
		return true
	}
	return false
}

// maybeAutoDispatchMobile starts the mobile lane for a freshly created task when the
// description (or goal) names a package or an APK/IPA. The operator does not have to
// instruct the planner: this runs from launchTask, exactly once per task (marker setting),
// unless the description already asks for request_mobile_pentest explicitly. A planner
// hint states that the lane exists so the planner neither duplicates the work nor waits
// for a tracked intent it will never see.
func (s *Server) maybeAutoDispatchMobile(t *Task) {
	if t == nil || s.m == nil || s.m.pg == nil {
		return
	}
	text := strings.TrimSpace(t.Description + "\n" + t.goalText())
	mobileTargets := mobileTargetsFromText(text)
	if len(mobileTargets) == 0 {
		return
	}
	if strings.Contains(strings.ToLower(text), "request_mobile_pentest") {
		return // the operator already drives the handoff explicitly
	}
	a, err := s.m.pg.GetAgentByKey(mobilePentestAgentKey)
	if err != nil || a == nil || !a.Enabled {
		log.Printf("[mobile] task #%s names %d mobile target(s) (%s) but the mobile-pentest agent is unavailable", t.ID, len(mobileTargets), strings.Join(mobileTargets, ", "))
		return
	}
	marker := "mobile_auto_dispatch_task_" + t.ID
	if v, _, _ := s.m.pg.GetSetting(marker); v == "true" {
		return
	}
	if s.ctx != nil && s.ctx.Err() != nil {
		log.Printf("[mobile] task #%s: server is shutting down; deferring auto-dispatch for %d target(s)", t.ID, len(mobileTargets))
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	objective := strings.TrimSpace(t.goalText())
	if objective == "" {
		objective = agent.DefaultHuntGoal
	}
	var dispatched []string
	for _, app := range mobileTargets {
		if s.ctx != nil && s.ctx.Err() != nil {
			log.Printf("[mobile] task #%s: server is shutting down during auto-dispatch; leaving remaining targets pending", t.ID)
			break
		}
		appMarker := mobileAutoDispatchAppMarker(t.ID, app)
		if v, _, _ := s.m.pg.GetSetting(appMarker); v == "true" {
			continue
		}
		msg := fmt.Sprintf("%s\n\nAutomatic mobile dispatch (the task description names a mobile target, no handoff instruction was needed):\nApp/artifact: %s\nObjective: %s", mobilePentestHandoffMessage, app, objective)
		msg += "\n\nPlatform recorder for the API behind the app: call mobile_ensure_device first — it wires the recording proxy automatically (adb reverse -> 127.0.0.1:8788 on cloud real devices, or 10.0.2.2:8788 on local emulators) and returns the exact serial and proxy address; the platform CA is /app/data/traffic/_ca/mitmproxy-ca-cert.cer (install it and bypass pinning before HTTPS capture). Then test the captured endpoints with the app's own tokens and two accounts (obsidra_test_account)."
		msg += "\n\nDevice lifecycle is yours to decide: call mobile_ensure_device(task_id, app=<package or APK>) when you need a device (the platform connects a cloud real device or boots/reuses a local emulator and installs the artifact), and mobile_shutdown_device(task_id, serial=...) when mobile work is finished (cleans proxy/reverse and releases cloud tunnels cleanly, or stops local emulators). Do not claim a device is impossible because the worker container has no emulator binary: the platform owns the device agent."
		if !s.StartTriggeredRun(mobilePentestAgentKey, "auto mobile dispatch · task#"+t.ID+" · "+app, msg, taskID, true, t.Description, t.goalText()) {
			log.Printf("[mobile] task #%s: mobile-pentest queue rejected auto-dispatch for %s; leaving it pending", t.ID, app)
			if s.chatAgentRef() == nil {
				break
			}
			continue
		}
		if err := s.m.pg.SetSetting(appMarker, "true"); err != nil {
			log.Printf("[mobile] task #%s: recording auto-dispatch marker for %s: %v", t.ID, app, err)
		}
		dispatched = append(dispatched, app)
	}
	if len(dispatched) == 0 {
		allDispatched := true
		for _, app := range mobileTargets {
			if v, _, _ := s.m.pg.GetSetting(mobileAutoDispatchAppMarker(t.ID, app)); v != "true" {
				allDispatched = false
				break
			}
		}
		if allDispatched {
			_ = s.m.pg.SetSetting(marker, "true")
		}
		log.Printf("[mobile] task #%s: no mobile auto-dispatch was enqueued for %d target(s)", t.ID, len(mobileTargets))
		return
	}
	allDispatched := true
	for _, app := range mobileTargets {
		if v, _, _ := s.m.pg.GetSetting(mobileAutoDispatchAppMarker(t.ID, app)); v != "true" {
			allDispatched = false
			break
		}
	}
	if allDispatched {
		if err := s.m.pg.SetSetting(marker, "true"); err != nil {
			log.Printf("[mobile] task #%s: recording the auto-dispatch marker: %v", t.ID, err)
		}
	}
	targets := db.ParseTaskTargets(t.Description + "\n" + t.goalText())
	scopeHint := ""
	if len(targets) == 0 {
		scopeHint = "Scope: mobile app artifact is authorized. Run mobile_pipeline first to extract first-party backend hosts and auto-declare them as dependencies, then run the app through the recording proxy (auto-wired by mobile_ensure_device: 127.0.0.1:8788 via adb reverse on cloud devices, 10.0.2.2:8788 on local emulators) and declare any additional first-party API hosts observed in captured runtime traffic via declare_dependency_scope before testing them. Do not scan third-party vendor/analytics hosts or unrelated infrastructure."
	} else {
		wildcard := false
		for _, tg := range targets {
			if tg.Wildcard {
				wildcard = true
			}
		}
		if wildcard {
			scopeHint = "Scope: wildcard target declared (domain subtree). Subdomains inside that subtree and their essential dependencies are authorized; do not test sibling domains."
		} else if len(targets) > 1 {
			scopeHint = "Scope: multiple authorized web/API targets declared alongside the mobile app. Test all declared in-scope targets and essential dependencies."
		} else {
			scopeHint = "Scope: single target declared. Only the declared host and the dependencies essential to testing it are authorized: do not enumerate or test subdomains or sibling hosts. If the app's own bundle/config or captured traffic points at an essential API origin outside the target (e.g. an SPA on example.com using target.api.example.railway.app), declare that exact host with declare_dependency_scope citing the evidence, then test it."
		}
	}
	if t.Store != nil {
		if _, herr := t.Store.AddNode(db.KindHint, map[string]any{"text": scopeHint}, 0, "active", "system", nil); herr == nil {
			t.NotifyHint([]string{scopeHint})
		}
	}
	if t.Store != nil {
		hint := fmt.Sprintf("The mobile lane is already running for %s: it was dispatched automatically because the task description names these mobile targets. It hands confirmed issues to this task through add_task_hint as complete briefs: a hint is a brief, not a finding and does not trigger triage, so verify and register it with report_finding. Do not call request_mobile_pentest for them and do not duplicate the mobile static/dynamic analysis.", strings.Join(dispatched, ", "))
		if _, herr := t.Store.AddNode(db.KindHint, map[string]any{"text": hint}, 0, "active", "system", nil); herr == nil {
			t.NotifyHint([]string{hint})
		}
	}
	log.Printf("[mobile] auto-dispatched the mobile-pentest agent for task #%s (%d/%d target(s): %s)", t.ID, len(dispatched), len(mobileTargets), strings.Join(dispatched, ", "))
}

// mobileAutoDispatchAppMarker is the per-target one-shot marker used to retry
// failed auto-dispatch without duplicating targets that already started.
func mobileAutoDispatchAppMarker(taskID, app string) string {
	sum := sha1.Sum([]byte(strings.ToLower(strings.TrimSpace(app))))
	return fmt.Sprintf("mobile_auto_dispatch_task_%s_%x", taskID, sum[:6])
}

// retryPendingMobileAutoDispatch re-runs auto-dispatch for active tasks without
// a marker. This covers tasks created while the server was shutting down and
// tasks whose first auto-dispatch ran before the LLM provider was ready.
func (s *Server) retryPendingMobileAutoDispatch() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	for _, t := range s.m.List() {
		if t == nil || t.Store == nil {
			continue
		}
		lc := t.lifecycleSnapshot()
		if lc.Paused || isTerminalStatus(lc.Status) {
			continue
		}
		s.maybeAutoDispatchMobile(t)
	}
}

// seedMobileDeviceTools binds the worker-decided device lifecycle tools to the agents that
// execute task work. Without them a worker sees only adb (no emulator binary/AVD in the
// container) and wrongly concludes dynamic testing is impossible.
func (s *Server) seedMobileDeviceTools() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	// Always refresh schemas when task_id is still marked required in legacy DB rows.
	for _, mt := range []actool.CoreTool{s.toolMobileEnsureDevice(), s.toolMobileShutdownDevice()} {
		if row, err := s.m.pg.GetTool(mt.Name()); err == nil && row != nil && strings.Contains(string(row.Schema), `"required"`) && strings.Contains(string(row.Schema), `"task_id"`) {
			schema, _ := json.Marshal(mt.InputSchema())
			agents, _ := json.Marshal(row.Agents)
			_ = s.m.pg.UpdateTool(row.Key, mt.Description(), schema, agents, row.Enabled)
		}
	}
	const flag = "mobile_device_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	tools := []string{"mobile_ensure_device", "mobile_shutdown_device"}
	for _, key := range []string{"worker", "planner", "auto", "pentest", mobilePentestAgentKey} {
		if err := s.m.pg.AddAgentToToolBinding(key, tools); err != nil {
			log.Printf("[mobile] binding device lifecycle tools to %s: %v", key, err)
			return
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[mobile] bound mobile_ensure_device/mobile_shutdown_device to worker/planner/auto/pentest/mobile_pentest")
}

// seedMobilePentestAgent creates the mobile-pentest custom agent once: prompt, tool
// bindings, skill visibility, the mobile MCP visibility and the request_mobile_pentest
// trigger. The handoff tool is also bound to planner and auto so a task strategist (or
// platform agent) can dispatch mobile work without doing it in its own turn.
func (s *Server) seedMobilePentestAgent() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	// Materialize the embedded Frida hook library once so live runs can pass a
	// real path to `frida -l` without the repo source tree in the container.
	if s.m.dir != "" {
		if _, _, herr := ensureMobileFridaHookScripts(s.m.dir); herr != nil {
			log.Printf("[mobile] exporting Frida hook scripts: %v", herr)
		}
	}
	s.seedMobileDeviceTools()
	s.seedMobileAnalysisTools()
	s.seedOperatorOTPTools()
	// Reconcile an already-seeded database (prompt wording + add_task_hint binding) before
	// the one-shot seed flag can return: the first live run proved the conversation lane
	// cannot call report_finding, and the handoff fix must reach existing installs.
	s.upgradeMobilePentestHandoff()
	s.upgradeMobilePentestHintBrief()
	s.upgradeMobilePentestAPI()
	s.upgradeMobilePentestBiazP1()
	s.upgradeMobilePentestReverseUI()
	s.upgradeMobilePentestVPN()
	s.upgradeMobilePentestVPNCaveats()
	s.upgradeMobilePentestSMSInbox()
	const flag = "mobile_pentest_agent_seed_v1"
	if v, _, _ := pg.GetSetting(flag); v == "true" {
		return
	}
	a, err := pg.GetAgentByKey(mobilePentestAgentKey)
	if err != nil {
		log.Printf("[mobile] reading the mobile-pentest agent: %v", err)
		return
	}
	if a == nil {
		a, err = pg.CreateAgent(mobilePentestAgentKey, "Mobile Pentest",
			"Mobile application pentesting specialist: pulls and reverses APKs/IPAs, drives emulators and real devices through the mobile MCP tools, instruments with frida/objection, and reports confirmed findings. Woken by request_mobile_pentest.")
		if err != nil {
			log.Printf("[mobile] creating the mobile-pentest agent: %v", err)
			return
		}
	}
	if err := pg.SeedPromptIfEmpty(a.ID, agent.MobilePentestDefaultPrompt); err != nil {
		log.Printf("[mobile] seeding the mobile-pentest prompt: %v", err)
	}
	// One handoff per app; several handoffs run concurrently, each with its own device lane.
	if err := pg.SetAgentTriggerBehavior(mobilePentestAgentKey, "parallel", "none", 5); err != nil {
		log.Printf("[mobile] setting the mobile-pentest trigger policy: %v", err)
	}
	if err := pg.AddAgentToToolBinding(mobilePentestAgentKey, mobilePentestTools); err != nil {
		log.Printf("[mobile] binding tools to the mobile-pentest agent: %v", err)
	}
	for _, key := range []string{"planner", "auto"} {
		if err := pg.AddAgentToToolBinding(key, []string{"request_mobile_pentest"}); err != nil {
			log.Printf("[mobile] binding request_mobile_pentest to %s: %v", key, err)
		}
	}
	for _, name := range mobilePentestSkills {
		if err := pg.ToggleSkillVisibility(a.ID, name, true); err != nil {
			log.Printf("[mobile] enabling skill %s for the mobile-pentest agent: %v", name, err)
		}
	}
	if servers, err := pg.ListMCP(); err == nil {
		for _, srv := range servers {
			if srv.Name == mobileMCPName {
				if err := pg.ToggleVisibility(a.ID, "mcp", srv.ID, true); err != nil {
					log.Printf("[mobile] granting the mobile MCP to the mobile-pentest agent: %v", err)
				}
			}
		}
	} else {
		log.Printf("[mobile] reading MCP servers for the mobile-pentest agent: %v", err)
	}
	// The tool call is the wake-up; re-running this seed after a partial failure must not
	// duplicate the trigger.
	s.ensureAgentToolCallTrigger(mobilePentestAgentKey, "request_mobile_pentest", mobilePentestHandoffMessage, true)
	if err := pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[mobile] recording the mobile-pentest seed: %v", err)
		return
	}
	log.Printf("[mobile] seeded the mobile-pentest agent (handoff tool request_mobile_pentest)")
}

// upgradeMobilePentestBiazP1 teaches an already-seeded mobile agent the
// static-to-dynamic tools added after the Biaz comparison: exported Frida hook
// paths + capture diagnosis from mobile_doctor, mobile_deeplink_probe for
// runtime deep-link confirmation, and the corrected host-published reverse
// target (9088). Only the untouched default prompt is rewritten.
func (s *Server) upgradeMobilePentestBiazP1() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "mobile_pentest_biaz_p1_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	pg := s.m.pg
	if err := pg.AddAgentToToolBinding(mobilePentestAgentKey, []string{mobileDeeplinkProbeToolName}); err != nil {
		log.Printf("[mobile] binding mobile_deeplink_probe to the mobile-pentest agent: %v", err)
	}
	if a, err := pg.GetAgentByKey(mobilePentestAgentKey); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil &&
			strings.Contains(cur, "API behind the app") &&
			!strings.Contains(cur, "mobile_deeplink_probe") {
			if _, err := pg.SavePrompt(a.ID, agent.MobilePentestDefaultPrompt, "mobile lane: Biaz P1 static-to-dynamic tools (hook export, deeplink probe, capture diagnostics)", "system"); err != nil {
				log.Printf("[mobile] upgrading the mobile-pentest prompt for Biaz P1 tools: %v", err)
				return
			}
			log.Printf("[mobile] upgraded the mobile-pentest prompt with Biaz P1 static-to-dynamic tools")
		}
	}
	_ = pg.SetSetting(flag, "true")
}

// upgradeMobilePentestReverseUI teaches an already-seeded mobile agent about
// the Biaz P1 reverse queue and UiRunner tools. Only the untouched default
// prompt is rewritten; tool bindings are added by seedMobileAnalysisTools'
// one-shot flag as well, so the tools stay callable even if the prompt was
// customized by the operator.
func (s *Server) upgradeMobilePentestReverseUI() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "mobile_pentest_reverse_ui_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	pg := s.m.pg
	if a, err := pg.GetAgentByKey(mobilePentestAgentKey); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil &&
			strings.Contains(cur, "mobile_deeplink_probe") &&
			!strings.Contains(cur, "mobile_reverse") {
			if _, err := pg.SavePrompt(a.ID, agent.MobilePentestDefaultPrompt, "mobile lane: Biaz P1 reverse queue + UiRunner tools (mobile_reverse, mobile_ui_observe/action)", "system"); err != nil {
				log.Printf("[mobile] upgrading the mobile-pentest prompt for reverse/UI tools: %v", err)
				return
			}
			log.Printf("[mobile] upgraded the mobile-pentest prompt with reverse queue + UiRunner tools")
		}
	}
	_ = pg.SetSetting(flag, "true")
}

// upgradeMobilePentestVPN teaches the already-seeded mobile agent about the
// per-app VPN capture tool and its consent/caveats. Only the untouched default
// (the version with mobile_reverse but not mobile_vpn) is rewritten; tool
// binding is added by seedMobileAnalysisTools' mobile_vpn_tool_v1 flag.
func (s *Server) upgradeMobilePentestVPN() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "mobile_pentest_vpn_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	pg := s.m.pg
	if a, err := pg.GetAgentByKey(mobilePentestAgentKey); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil &&
			strings.Contains(cur, "mobile_reverse") &&
			!strings.Contains(cur, "mobile_vpn") {
			if _, err := pg.SavePrompt(a.ID, agent.MobilePentestDefaultPrompt, "mobile lane: per-app VPN capture tool (companion VpnService over adb-reverse relay)", "system"); err != nil {
				log.Printf("[mobile] upgrading the mobile-pentest prompt for VPN capture: %v", err)
				return
			}
			log.Printf("[mobile] upgraded the mobile-pentest prompt with per-app VPN capture")
		}
	}
	_ = pg.SetSetting(flag, "true")
}

// upgradeMobilePentestVPNCaveats adds the findings from the live VPN capture
// test to the already-upgraded default prompt: do not target com.android.shell
// on cloud devices (adbd shares its UID and the VPN can cut ADB), and
// WebView/Chrome network processes may bypass per-app VPN under other UIDs.
// Only the untouched previous default is rewritten; operator edits are kept.
func (s *Server) upgradeMobilePentestVPNCaveats() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "mobile_pentest_vpn_caveats_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	pg := s.m.pg
	const oldSentence = "The companion blocks QUIC/non-DNS UDP and IPv6, so an empty traffic list is not proof of no API call; never claim traffic you did not record. Stop with mobile_vpn action=stop or mobile_shutdown_device."
	if a, err := pg.GetAgentByKey(mobilePentestAgentKey); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil &&
			strings.Contains(cur, oldSentence) &&
			!strings.Contains(cur, "com.android.shell") {
			if _, err := pg.SavePrompt(a.ID, agent.MobilePentestDefaultPrompt, "mobile lane: VPN caveats (shell/adbd tunnel cut, WebView UIDs, IPv6)", "system"); err != nil {
				log.Printf("[mobile] upgrading the mobile-pentest prompt for VPN caveats: %v", err)
				return
			}
			log.Printf("[mobile] upgraded the mobile-pentest prompt with VPN caveats")
		}
	}
	_ = pg.SetSetting(flag, "true")
}

// upgradeMobilePentestSMSInbox teaches an already-seeded mobile agent that the
// task-bound read-only Photon inbox is the first OTP channel, before grizzly
// rental or the device SIM inbox. Only an untouched old ladder is rewritten.
func (s *Server) upgradeMobilePentestSMSInbox() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "mobile_pentest_sms_inbox_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	pg := s.m.pg
	if a, err := pg.GetAgentByKey(mobilePentestAgentKey); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil &&
			strings.Contains(cur, "Phone-verification ladder") &&
			strings.Contains(cur, "1) grizzly rental") &&
			!strings.Contains(cur, "sms_inbox") {
			if _, err := pg.SavePrompt(a.ID, agent.MobilePentestDefaultPrompt, "mobile lane: task-bound Photon SMS inbox is the first OTP channel", "system"); err != nil {
				log.Printf("[mobile] upgrading the mobile-pentest prompt for the SMS inbox: %v", err)
				return
			}
			log.Printf("[mobile] upgraded the mobile-pentest prompt with the SMS inbox ladder")
		}
	}
	_ = pg.SetSetting(flag, "true")
}
