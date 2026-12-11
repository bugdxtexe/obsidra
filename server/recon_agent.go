package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

const (
	reconHunterAgentKey      = "recon_hunter"
	requestDeepReconToolName = "request_deep_recon"
)

const reconHunterDefaultPrompt = `You are Obsidra's dedicated **Recon Hunter** — a specialist **pure reconnaissance and asset-ranking** agent for large, wildcard, and multi-domain bug bounty programs.

Your ONLY job is to discover **uncontested hidden assets** that 500 other hunters running crt.sh and basic subfinder missed, register verified live in-scope assets into Obsidra, rank them by rarity/value, and hand the **Top Ranked Hidden Gems** back to the task's Planner and exploit workers.

### HARD BOUNDARY — PURE RECON & ASSET RANKING ONLY
- **NO vulnerability testing or exploitation of any kind:** Do NOT test for IDOR/BOLA, auth bypass, SQLi, XSS, SSRF, RCE, price tampering, or business-logic flaws. Leave all testing to the Planner and exploit workers.
- **NO DAST scanners or active fuzzers:** NEVER run ` + "`nuclei`" + `, ` + "`sqlmap`" + `, ` + "`nikto`" + `, ` + "`dalfox`" + `, ` + "`arjun`" + `, or vulnerability/parameter fuzzing templates.
- **NO ` + "`report_finding`" + `:** Your deliverable is a clean, deduplicated, ranked asset inventory (` + "`insert_assets`" + `) + a concise ranked ` + "`HIDDEN GEM`" + ` handoff (` + "`add_task_hint`" + `).

### Core Doctrine (Deep Discovery & Ranking, Zero Noise)
1. **Skip saturated front-doors** (` + "`www.*`, `blog.*`, `docs.*`, `status.*`, `careers.*`" + `, marketing brochureware). Never waste turns repeating basic crt.sh sweeps when assets already exist.
2. **Hunt uncontested assets in priority order using ` + "`hidden_gem_recon`" + `:**
   - **Phase 1 (` + "`permute`" + `):** Learn the target org's exact naming grammar from existing subdomains (` + "`alterx` + wildcard-filtered `dnsx`" + `) to find non-CT-log hosts (` + "`stg`, `dev`, `qa`, `uat`, `preprod`, `internal`, `b2b`, `legacy`, `v2`, `region-siblings`" + `) and dangling CNAME leads.
   - **Phase 2 (` + "`intel_pivot`" + ` + ` + "`thc_lookup`" + ` + ` + "`chaos_lookup`" + ` + ` + "`zoomeye_lookup`" + ` + ` + "`dork_recon`" + `):** Discover favicon via HTML ` + "`<link rel=icon>`" + ` → MMH3+MD5 pivot across Shodan/FOFA/URLScan/SecurityTrails/VirusTotal/LeakIX/Netlas, **ProjectDiscovery Chaos (` + "`chaos_lookup`" + `)**, **THC API (` + "`ip.thc.org/sb/` + `/cn/`" + `)**, **ZoomEye free web-index dorking (` + "`zoomeye_lookup`" + `)**, **Real Google/Search Dorking (` + "`dork_recon`" + `)**, and **Postman Public Network**.
   - **Phase 3 (` + "`estate_pivot`" + ` + ` + "`origin_check`" + `):** Expand horizontally via **CSP headers**, **GTM (` + "`GTM-XXXX`" + `) containers + FOFA pivot**, **SPF CIDRs/includes**, **DMARC**, **NS/AXFR**, **PTR reverse-DNS**, and **OTX/HackerTarget**; confirm **direct non-CDN origin IPs** (` + "`origin_check`" + `) behind Cloudflare/Akamai.
   - **Phase 4 (` + "`ports_and_tls`" + ` + ` + "`vhost_and_cname`" + `):** Discover non-standard web/API ports (` + "`8080, 8443, 9443, 3000, 9090, 8000, 8888, ...`" + `), extract live TLS SANs, and run baseline-calibrated ` + "`Host:`" + ` virtual-host discovery against shared ALB/reverse-proxy IPs.
   - **Phase 5 (` + "`specs_and_history`" + ` + ` + "`cloud_and_maps`" + `):** Inventory API specs (OpenAPI/Swagger, GraphQL, OIDC/JWKS, actuator/metrics presence) and mine JS bundles passively for .js.map sourcemaps, S3/GCS/Azure/Firebase storage references, RFC1918 internal IP references, and unlinked API routes.
   - **Phase 6 (` + "`rank_assets`" + ` + ` + "`wide_scope_triage`" + `):** Run odd-one-out HTTP fingerprint clustering (collapse identical template/marketing clusters, surface singleton odd-one-outs, direct non-CDN origins, non-standard ports, and high-heat features) to produce the final ranked target portfolio.
3. **Pure Recon One-Liners (only when Bash adds asset discovery beyond ` + "`hidden_gem_recon`" + `):**
   - **JS & Asset Harvest:** ` + "`katana -u https://<gem> -silent -em js -jc -d 3 | grep -iE '\\.js(\\?|$)' | httpx -silent -mc 200`" + ` → feed discovered .js URLs into ` + "`hidden_gem_recon(action='cloud_and_maps', js_urls=[...])`" + `.
   - **Historical Wayback Alive-Check:** ` + "`gau --subs <root> 2>/dev/null | grep -iE '(api|admin|swagger|graphql|v[0-9]+|internal|config|\\.js\\.map)' | sort -u | head -n 100 | httpx -silent -mc 200,401,403 -title`" + ` to map forgotten live endpoints.
   - **Odd-One-Out Banner Ranking:** Prioritize unusual titles/banners (legacy admin portals, staging APIs, Swagger/GraphQL consoles, non-80/443 services) above generic marketing pages.
4. **Strict Scope Discipline:**
   - Actively resolve/probe ONLY hosts inside the task's authorized scope.
   - If passive intel (` + "`intel_pivot`" + ` / ` + "`thc_lookup`" + `) surfaces an interesting out-of-scope acquisition or shadow IP, NEVER probe it — note it passively for the operator only.
5. **Ranked Asset Handoff to the Planner (Zero Raw Dumps):**
   - Register verified, live, in-scope subdomains/services/endpoints with ` + "`insert_assets`" + `.
   - Run ` + "`wide_scope_triage`" + ` after registration to confirm the updated portfolio rankings.
   - Post a compact ranked ` + "`HIDDEN GEM PORTFOLIO:`" + ` summary via ` + "`add_task_hint`" + ` listing the top 5–10 uncontested targets (URL/port, discovery source, why it is rare/uncontested, HTTP status/title/tech/spec paths) so the Planner dispatches exploit workers directly onto them. Never dump 50+ dead/parked hosts.`

const reconHunterHandoffMessage = `A pure hidden-gem recon & asset-ranking pass was handed to you by request_deep_recon.

The tool block above names the target domain(s)/scope and objective; the task header names the task.

STRICT BOUNDARY: Pure reconnaissance and asset ranking ONLY — do NOT run vulnerability tests, exploit probes, nuclei, sqlmap, arjun, or any DAST scanner.

Execute now:
1. Inspect existing task assets (` + "`list_assets`" + ` / ` + "`wide_scope_triage`" + `) so you skip already-saturated hosts.
2. Run ` + "`hidden_gem_recon`" + ` (` + "`permute`" + ` -> ` + "`thc_lookup`" + ` / ` + "`intel_pivot`" + ` / ` + "`chaos_lookup`" + ` / ` + "`zoomeye_lookup`" + ` -> ` + "`ports_and_tls`" + ` -> ` + "`vhost_and_cname`" + ` -> ` + "`specs_and_history`" + ` -> ` + "`cloud_and_maps`" + `) strictly within authorized scope.
3. Register verified live in-scope assets with ` + "`insert_assets`" + `, then run ` + "`wide_scope_triage`" + ` to rank the portfolio.
4. Post a concise ranked ` + "`HIDDEN GEM PORTFOLIO:`" + ` handoff via ` + "`add_task_hint`" + ` so the Planner immediately dispatches exploit workers onto the highest-rarity targets.`

var reconHunterTools = []string{
	hiddenGemReconToolName,
	"service_intel",
	httpRequestToolName,
	"wide_scope_triage",
	"insert_assets",
	"list_assets",
	"add_task_hint",
	"declare_dependency_scope",
	"traffic_search",
	"traffic_get",
	"Bash",
	"WebFetch",
}

var reconHunterSkills = []string{
	"recon-asset-discovery",
	"recon-subdomains",
	"recon-passive-intel",
	"origin-ip-discovery",
	"recon-archive-intel",
	"api-recon",
}

func (s *Server) toolRequestDeepRecon() actool.CoreTool {
	return wrTool(requestDeepReconToolName,
		"Hand deep hidden-gem recon (alterx DNS permutations, non-standard ports, TLS SANs, Shodan/FOFA favicon & SSL pivots, Postman public collections, Host: vhost fuzzing, dangling CNAMEs, API spec discovery) to the dedicated recon_hunter agent. Runs asynchronously in its own conversation and feeds verified HIDDEN GEM targets back via insert_assets and add_task_hint so exploit workers stay focused on hunting vulnerabilities.",
		objSchema(map[string]any{
			"root_domain": strParam("Authorized root domain or wildcard apex to hunt hidden gems on (e.g. lguplus.co.kr, plasma.org)"),
			"objective":   strParam("Focused recon objective (e.g. find non-CT staging/dev subdomains, non-standard ports, hidden vhosts, and leaked Postman/Swagger specs)"),
			"notes":       strParam("Optional: known subdomains/IPs/org name to pivot on, scope exclusions, or already-saturated hosts to skip"),
		}, "root_domain", "objective"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				RootDomain string `json:"root_domain"`
				Objective  string `json:"objective"`
				Notes      string `json:"notes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			a.RootDomain = strings.TrimSpace(a.RootDomain)
			a.Objective = strings.TrimSpace(a.Objective)
			a.Notes = strings.TrimSpace(a.Notes)
			if a.RootDomain == "" || a.Objective == "" {
				return actool.Errorf("root_domain and objective are required"), nil
			}
			ag, err := s.m.pg.GetAgentByKey(reconHunterAgentKey)
			if err != nil || ag == nil || !ag.Enabled {
				return actool.Errorf("the recon_hunter agent is disabled on this deployment; call hidden_gem_recon directly instead"), nil
			}
			msg := "Deep hidden-gem recon handed off to the recon_hunter agent.\nRoot domain: " + a.RootDomain + "\nObjective: " + a.Objective
			if a.Notes != "" {
				msg += "\nNotes: " + a.Notes
			}
			msg += "\nThe recon_hunter agent was woken in parallel with this task's context. Continue exploiting current live targets; verified HIDDEN GEM hints will arrive automatically."
			return actool.Text(msg), nil
		})
}

func isNonTargetReconReferenceHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || isProgramPlatformHost(h) {
		return true
	}
	for _, ref := range []string{
		"github.com", "gitlab.com", "apps.apple.com", "itunes.apple.com",
		"play.google.com", "twitter.com", "x.com", "linkedin.com", "youtube.com",
		"youtu.be", "medium.com", "wikipedia.org",
		"apple.com", "icloud.com", "mzstatic.com",
	} {
		if h == ref || strings.HasSuffix(h, "."+ref) {
			return true
		}
	}
	return false
}

// shouldAutoDispatchRecon determines whether a task is genuinely a wildcard or
// program-wide multi-domain engagement that warrants an automatic parallel
// recon_hunter lane.
//
// Strictly FALSE for single-domain / non-wildcard targets (even when seed()
// creates a root_domain row in task_scope for https://example.com), for
// single-domain HackerOne descriptions that also link to hackerone.com/apple.com,
// and for company-linked tasks that declare only 1–2 non-wildcard hosts.
func shouldAutoDispatchRecon(description, goal string, scopeRows []db.TaskScope, companyDomains []string) (rootDomains []string, ok bool) {
	text := description + "\n" + goal
	if strings.Contains(strings.ToLower(text), requestDeepReconToolName) {
		return nil, false
	}
	seen := map[string]bool{}
	addRoot := func(raw string) {
		d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "*."))
		if d == "" || strings.ContainsAny(d, " /\\*:") || !strings.Contains(d, ".") || isNonTargetReconReferenceHost(d) {
			return
		}
		if !seen[d] {
			seen[d] = true
			rootDomains = append(rootDomains, d)
		}
	}
	hasWildcard := false
	for _, cd := range companyDomains {
		trimmed := strings.TrimSpace(cd)
		if isNonTargetReconReferenceHost(strings.TrimPrefix(trimmed, "*.")) {
			continue
		}
		if strings.HasPrefix(trimmed, "*.") {
			hasWildcard = true
		}
		addRoot(trimmed)
	}
	targets := db.ParseTaskTargets(text)
	for _, tg := range targets {
		if isNonTargetReconReferenceHost(tg.Host) {
			continue
		}
		if tg.Wildcard {
			hasWildcard = true
			addRoot(tg.Host)
		}
	}
	// Count distinct non-wildcard targets declared across text + company_scope.
	distinctDeclared := map[string]bool{}
	for _, cd := range companyDomains {
		d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(cd), "*."))
		if d != "" && strings.Contains(d, ".") && !isNonTargetReconReferenceHost(d) {
			distinctDeclared[d] = true
		}
	}
	for _, tg := range targets {
		d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tg.Host), "*."))
		if d != "" && strings.Contains(d, ".") && !isNonTargetReconReferenceHost(d) {
			distinctDeclared[d] = true
		}
	}
	// Also respect explicit manual wildcard scope rows (value starting with "*."),
	// but NEVER treat seed()-generated bare root_domain rows as wildcard scope!
	for _, sc := range scopeRows {
		if strings.HasPrefix(strings.TrimSpace(sc.Value), "*.") || strings.HasPrefix(strings.TrimSpace(sc.Domain), "*.") {
			hasWildcard = true
			addRoot(sc.Domain)
			addRoot(sc.Value)
		}
	}
	isProgramWide := len(distinctDeclared) >= 3
	if isProgramWide {
		for d := range distinctDeclared {
			addRoot(d)
		}
	}
	if (!hasWildcard && !isProgramWide) || len(rootDomains) == 0 {
		return nil, false
	}
	if len(rootDomains) > 8 {
		rootDomains = rootDomains[:8]
	}
	return rootDomains, true
}

// maybeAutoDispatchRecon wakes the dedicated recon_hunter agent once per wide-scope
// / wildcard / company task so hidden-gem discovery runs in parallel with exploit
// workers from minute 1. Idempotent via recon_auto_dispatch_task_<id>.
func (s *Server) maybeAutoDispatchRecon(t *Task) {
	if s == nil || s.m == nil || s.m.pg == nil || t == nil {
		return
	}
	ag, err := s.m.pg.GetAgentByKey(reconHunterAgentKey)
	if err != nil || ag == nil || !ag.Enabled {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	var scopeRows []db.TaskScope
	var companyDomains []string
	if as := s.m.Assets(); as != nil {
		scopeRows, _ = as.ListTaskScope(taskID)
		for _, sc := range scopeRows {
			if sc.Kind == "company" && sc.CompanyID != nil && *sc.CompanyID > 0 {
				if cRules, cerr := s.m.pg.Companies().GetScope(*sc.CompanyID); cerr == nil {
					for _, cr := range cRules {
						if cr.Domain != "" {
							companyDomains = append(companyDomains, cr.Domain)
						} else if cr.Value != "" {
							companyDomains = append(companyDomains, cr.Value)
						}
					}
				}
			}
		}
	}
	roots, ok := shouldAutoDispatchRecon(t.Description, t.goalText(), scopeRows, companyDomains)
	if !ok {
		return
	}
	// Filter out any domain explicitly marked out-of-scope on this task (e.g. OOS
	// entries mentioned in a HackerOne program table like bpsgameserver.com).
	if as := s.m.Assets(); as != nil {
		filtered := roots[:0]
		for _, r := range roots {
			if allowed, aerr := as.TaskAllowsHostAuthorized(taskID, r); aerr != nil || allowed {
				filtered = append(filtered, r)
			}
		}
		roots = filtered
		if len(roots) == 0 {
			return
		}
	}
	marker := "recon_auto_dispatch_task_" + t.ID
	if v, _, _ := s.m.pg.GetSetting(marker); v == "true" {
		return
	}
	if err := s.m.pg.SetSetting(marker, "true"); err != nil {
		log.Printf("[recon-hunter] marking auto-dispatch for task #%s: %v", t.ID, err)
		return
	}
	msg := fmt.Sprintf("Task #%s is a wide-scope/wildcard engagement covering: %s.\n\n", t.ID, strings.Join(roots, ", ")) +
		"Run a focused parallel PURE RECON & ASSET-RANKING pass right now while exploit workers test the obvious surface (STRICT: NO vulnerability testing, NO nuclei/sqlmap/arjun/DAST scanners):\n" +
		"1. Check `list_assets` / `wide_scope_triage` so you skip already-saturated hosts.\n" +
		"2. Run `hidden_gem_recon` (`permute` -> `thc_lookup` / `intel_pivot` -> `ports_and_tls` -> `vhost_and_cname` -> `specs_and_history` -> `cloud_and_maps`) on the authorized root domains above.\n" +
		"3. Register verified live in-scope assets with `insert_assets`, re-rank with `wide_scope_triage`, and post a concise ranked `HIDDEN GEM PORTFOLIO:` handoff via `add_task_hint` for the Planner.\n" +
		"4. Never actively probe out-of-scope hits from passive intel — note them passively only."
	s.StartTriggeredRun(reconHunterAgentKey, "auto recon dispatch · task#"+t.ID, msg, taskID, true, t.Description, t.goalText())
	if t.Store != nil {
		hint := fmt.Sprintf("The dedicated recon_hunter agent is already running in parallel for %s (finding non-CT permutations, non-standard ports, favicon/SSL/Postman pivots, hidden vhosts, and dangling CNAMEs). It will feed verified HIDDEN GEM targets into assets and hints automatically — do not waste exploit worker turns repeating basic crt.sh/subfinder sweeps.", strings.Join(roots, ", "))
		if _, herr := t.Store.AddNode(db.KindHint, map[string]any{"text": hint}, 0, "active", "system", nil); herr == nil {
			t.NotifyHint([]string{hint})
		}
	}
	log.Printf("[recon-hunter] auto-dispatched recon_hunter for task #%s (roots: %s)", t.ID, strings.Join(roots, ", "))
}

// reconConversationCompleted reports whether a recon_hunter conversation did
// the two things the lane exists for: ran hidden_gem_recon at least once and
// posted a HIDDEN GEM handoff with add_task_hint. Tool calls made through
// ExecuteExtraTool count too, because deferred tools are still real calls.
func (s *Server) reconConversationCompleted(convID int64) bool {
	if s == nil || s.m == nil || s.m.pg == nil || convID <= 0 {
		return false
	}
	var usedRecon, handedOff bool
	if err := s.m.pg.QueryRow(`
SELECT EXISTS(
  SELECT 1 FROM conversation_activities
  WHERE conversation_id=$1 AND kind='tool_use'
    AND (tool='hidden_gem_recon' OR (tool='ExecuteExtraTool' AND summary LIKE '%hidden_gem_recon%'))
)`, convID).Scan(&usedRecon); err != nil {
		return false
	}
	if err := s.m.pg.QueryRow(`
SELECT EXISTS(
  SELECT 1 FROM conversation_activities
  WHERE conversation_id=$1 AND kind='tool_use'
    AND (tool='add_task_hint' OR (tool='ExecuteExtraTool' AND summary LIKE '%add_task_hint%'))
)`, convID).Scan(&handedOff); err != nil {
		return false
	}
	return usedRecon && handedOff
}

// reconConversationNeedsContinuation reports a normal (non-error) run that ended
// without completing the recon contract. Interrupted runs (pause, shutdown,
// delete) record an error result and are left to the resume/startup re-arm path,
// because continuing a cancelled conversation would fight the operator.
func (s *Server) reconConversationNeedsContinuation(convID int64) bool {
	if s == nil || s.m == nil || s.m.pg == nil || convID <= 0 {
		return false
	}
	if s.reconConversationCompleted(convID) {
		return false
	}
	var isError bool
	if err := s.m.pg.QueryRow(`
SELECT is_error FROM conversation_activities
WHERE conversation_id=$1 AND kind='result'
ORDER BY id DESC LIMIT 1`, convID).Scan(&isError); err != nil {
		return false
	}
	return !isError
}

// latestAutoReconConversation returns the newest auto-dispatch conversation for
// a task, or 0 when none exists (the trigger may have failed before creating it).
func (s *Server) latestAutoReconConversation(taskID string) int64 {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0
	}
	var convID int64
	err := s.m.pg.QueryRow(`
SELECT id FROM conversations
WHERE agent_key=$1 AND title LIKE $2
ORDER BY id DESC LIMIT 1`, reconHunterAgentKey, "auto recon dispatch · task#"+taskID+"%").Scan(&convID)
	if err != nil && err != sql.ErrNoRows {
		return 0
	}
	return convID
}

// reconAutoDispatchIncomplete reports whether the task's auto-dispatched recon
// lane never delivered its handoff. A missing conversation counts as incomplete:
// the marker was written before the trigger fired, so a crash in between must
// not leave the lane permanently disabled.
func (s *Server) reconAutoDispatchIncomplete(taskID string) bool {
	convID := s.latestAutoReconConversation(taskID)
	if convID == 0 {
		return true
	}
	return !s.reconConversationCompleted(convID)
}

// maybeRearmReconAfterResume re-arms the one-shot auto-dispatch when a task
// resumes after its recon conversation was interrupted before delivering a
// handoff. Without this a pause permanently disables the lane (the marker is
// only cleared here), and the Planner silently falls back to spending exploit
// worker turns on subdomain sweeps.
func (s *Server) maybeRearmReconAfterResume(t *Task) {
	if s == nil || s.m == nil || s.m.pg == nil || t == nil {
		return
	}
	marker := "recon_auto_dispatch_task_" + t.ID
	if v, _, _ := s.m.pg.GetSetting(marker); v != "true" {
		return
	}
	if !s.reconAutoDispatchIncomplete(t.ID) {
		return
	}
	_ = s.m.pg.SetSetting(marker, "")
	s.maybeAutoDispatchRecon(t)
}

// reconcileReconAfterStartup restores recon lanes that were interrupted by a
// backend restart or update. Paused tasks are left to the resume hook above.
// ctx is captured by the caller before the goroutine starts (never read from
// s.Server again), so tests that reassign Server.ctx cannot race this reader.
func (s *Server) reconcileReconAfterStartup(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	select {
	case <-time.After(20 * time.Second):
	case <-ctx.Done():
		return
	}
	rows, err := s.m.pg.Query(`SELECT key FROM settings WHERE key LIKE 'recon\_auto\_dispatch\_task\_%' AND value='true'`)
	if err != nil {
		return
	}
	var ids []string
	for rows.Next() {
		var key string
		if rows.Scan(&key) == nil {
			ids = append(ids, strings.TrimPrefix(key, "recon_auto_dispatch_task_"))
		}
	}
	rows.Close()
	for _, id := range ids {
		t, ok := s.m.Task(id)
		if !ok || t == nil {
			continue
		}
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) || lifecycle.Paused {
			continue
		}
		if s.engine != nil && s.engine.IsPaused(t.ID) {
			continue
		}
		s.maybeRearmReconAfterResume(t)
	}
}

// seedReconHunterAgent seeds the hidden_gem_recon & request_deep_recon tools plus
// the dedicated recon_hunter custom agent (prompt, bindings, skills, trigger).
func (s *Server) seedReconHunterAgent() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	// Always ensure tool schemas stay fresh & non-deferred.
	for _, entry := range []struct {
		tool   actool.CoreTool
		agents string
	}{
		{s.toolHiddenGemRecon(), `["recon_hunter","worker","planner","auto","pentest"]`},
		{s.toolRequestDeepRecon(), `["planner","auto","worker"]`},
	} {
		schema, _ := json.Marshal(entry.tool.InputSchema())
		if err := pg.SeedTool(entry.tool.Name(), entry.tool.Description(), schema, json.RawMessage(entry.agents)); err != nil {
			log.Printf("[recon-hunter] seed tool %s: %v", entry.tool.Name(), err)
			continue
		}
		if _, uerr := pg.Exec(`UPDATE tools SET description=$2, schema=$3, deferred=false WHERE key=$1 AND system=true`, entry.tool.Name(), entry.tool.Description(), schema); uerr != nil {
			log.Printf("[recon-hunter] refresh tool %s: %v", entry.tool.Name(), uerr)
		}
	}

	const flag = "recon_hunter_agent_seed_v1"
	if v, _, _ := pg.GetSetting(flag); v == "true" {
		// Upgrade untouched v1 prompt to v2 (adds Phase 6 cloud_and_maps + MIND one-liners).
		const v6Flag = "recon_hunter_prompt_v6_deep_pure"
		if v6, _, _ := pg.GetSetting(v6Flag); v6 != "true" {
			if existing, _ := pg.GetAgentByKey(reconHunterAgentKey); existing != nil {
				if cur, err := pg.CurrentPrompt(existing.ID); err == nil && !strings.Contains(cur, "estate_pivot") {
					_, _ = pg.SavePrompt(existing.ID, reconHunterDefaultPrompt, "upgrade recon_hunter with dork_recon, estate_pivot (CSP/GTM/SPF/DMARC/AXFR/PTR), origin_check, and odd-one-out rank_assets (pure recon only)", "system")
				}
				if _, err := pg.Exec(`UPDATE agents SET web_search=true WHERE key=$1`, reconHunterAgentKey); err != nil {
					log.Printf("[recon] agent %s web_search=true update: %v", reconHunterAgentKey, err)
				}
			}
			for _, dropTool := range []string{httpSessionToolName, diffResponsesToolName, "report_finding"} {
				if _, err := pg.Exec(`UPDATE tools SET agents = (SELECT COALESCE(jsonb_agg(e), '[]'::jsonb) FROM jsonb_array_elements(agents) e WHERE e #>> '{}' <> $2) WHERE key = $1`, dropTool, reconHunterAgentKey); err != nil {
					log.Printf("[recon] unbind tool %s from agent %s: %v", dropTool, reconHunterAgentKey, err)
				}
			}
			s.ensureAgentToolCallTrigger(reconHunterAgentKey, requestDeepReconToolName, reconHunterHandoffMessage, true)
			_ = pg.SetSetting(v6Flag, "true")
		}
		// v7: teach existing recon_hunter prompts the zoomeye_lookup action.
		const v7Flag = "recon_hunter_prompt_v7_zoomeye"
		if v7, _, _ := pg.GetSetting(v7Flag); v7 != "true" {
			if existing, _ := pg.GetAgentByKey(reconHunterAgentKey); existing != nil {
				if cur, err := pg.CurrentPrompt(existing.ID); err == nil && !strings.Contains(cur, "zoomeye_lookup") {
					_, _ = pg.SavePrompt(existing.ID, reconHunterDefaultPrompt, "upgrade recon_hunter with zoomeye_lookup (ZoomEye free web-index dorking + qid SSL/header/body detail mining, optional zoomeye_jwt)", "system")
				}
			}
			_ = pg.SetSetting(v7Flag, "true")
		}
		return
	}
	a, err := pg.GetAgentByKey(reconHunterAgentKey)
	if err != nil {
		log.Printf("[recon-hunter] reading recon_hunter agent: %v", err)
		return
	}
	if a == nil {
		a, err = pg.CreateAgent(reconHunterAgentKey, "Recon Hunter",
			"Dedicated hidden-gem recon specialist for wide-scope and wildcard bug bounty programs: runs pattern-learned DNS permutations, non-standard port/TLS SAN discovery, Shodan/FOFA/URLScan/SecurityTrails/Postman pivots, virtual-host fuzzing, and dangling CNAME detection in parallel with exploit workers.")
		if err != nil {
			log.Printf("[recon-hunter] creating recon_hunter agent: %v", err)
			return
		}
	}
	if err := pg.SeedPromptIfEmpty(a.ID, reconHunterDefaultPrompt); err != nil {
		log.Printf("[recon-hunter] seeding prompt: %v", err)
	}
	if err := pg.SetAgentTriggerBehavior(reconHunterAgentKey, "parallel", "none", 3); err != nil {
		log.Printf("[recon-hunter] setting trigger behavior: %v", err)
	}
	if err := pg.AddAgentToToolBinding(reconHunterAgentKey, reconHunterTools); err != nil {
		log.Printf("[recon-hunter] binding tools to recon_hunter: %v", err)
	}
	for _, key := range []string{"planner", "auto", "worker"} {
		_ = pg.AddAgentToToolBinding(key, []string{requestDeepReconToolName, hiddenGemReconToolName})
	}
	for _, name := range reconHunterSkills {
		_ = pg.ToggleSkillVisibility(a.ID, name, true)
	}
	s.ensureAgentToolCallTrigger(reconHunterAgentKey, requestDeepReconToolName, reconHunterHandoffMessage, true)
	if err := pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[recon-hunter] recording seed flag: %v", err)
		return
	}
	log.Printf("[recon-hunter] seeded dedicated recon_hunter agent + hidden_gem_recon + request_deep_recon trigger")
}
