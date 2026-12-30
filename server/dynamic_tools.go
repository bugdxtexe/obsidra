package server

import (
	"context"
	"encoding/json"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/db"
)

// dynamicToolDeferralSetting is opt-in: an empty/off value preserves the
// existing always-direct built-in tool list. "specialized" withholds only the
// mobile, Ghidra and scanner-ingest groups when the task/intent has no signal
// for them. Deferred tools stay unlocked and advertised; SearchExtraTools
// loads and promotes their schema on first use.
const dynamicToolDeferralSetting = "dynamic_tool_deferral"

// dynamicDeferredTools is the runtime hook installed in wireAgentAugment.
func dynamicDeferredTools(pg *db.DB, ctx context.Context, agentKey string, tools []actool.CoreTool) []string {
	if pg == nil || agentKey != "worker" || len(tools) == 0 {
		return nil
	}
	mode, _, _ := pg.GetSetting(dynamicToolDeferralSetting)
	if strings.ToLower(strings.TrimSpace(mode)) != "specialized" {
		return nil
	}
	info := agent.RunInfoFrom(ctx)
	if info.TaskID <= 0 {
		return nil
	}
	text := dynamicDeferralTaskText(pg, info.TaskID, info.IntentID)
	return selectDynamicDeferredTools(tools, text, dynamicTaskHasMobileAsset(pg, info.TaskID))
}

// selectDynamicDeferredTools is kept pure for tests and for future per-task
// policy extensions. It never removes a tool from the callable set; it only
// returns names whose schemas should be withheld for this run.
func selectDynamicDeferredTools(tools []actool.CoreTool, text string, hasMobileAsset bool) []string {
	lower := strings.ToLower(text)
	mobileSignal := hasMobileAsset || containsAny(lower, "android", "ios", "iphone", "ipad", "apk", "ipa", "mobile", "frida", "smali", "play store", "app store", "bundle_id", "bundle id")
	ghidraSignal := containsAny(lower, "ghidra", "decompile", "reverse engineer", "binary", "firmware", "native library", "apk", "ipa", "jadx") || mobileSignal
	ingestSignal := containsAny(lower, "ingest", "bbot", "nmap", "ffuf", "nuclei", "sarif", "subfinder", "lockfile", "scanner")
	// android_stealth_browse is not only a mobile-app tool: it is the Tier-2
	// anti-WAF stealth browser (real Android Chrome on a cloud phone) whose
	// description says to use it when headless Chromium/curl hits Cloudflare
	// Turnstile, DataDome, Akamai, etc. Deferring it as "mobile" on a web task
	// that is being challenged hid it from the worker (only the bare name
	// appeared in <available-deferred-tools>), so the agent never loaded it.
	wafSignal := containsAny(lower, "cloudflare", "turnstile", "captcha", "datadome", "akamai", "perimeterx", "kasada", "hcaptcha", "recaptcha", "vercel security", "_vcrcs", "waf", "bot detection", "bot challenge", "security checkpoint", "geo-block", "geo block", "challenge page", "request blocked", "access denied")
	var out []string
	for _, t := range tools {
		name := strings.ToLower(strings.TrimSpace(t.Name()))
		if name == "" {
			continue
		}
		switch {
		case name == "android_stealth_browse":
			if !mobileSignal && !wafSignal {
				out = append(out, t.Name())
			}
		case strings.HasPrefix(name, "mobile_"):
			if !mobileSignal {
				out = append(out, t.Name())
			}
		case strings.HasPrefix(name, "ghidra_"):
			if !ghidraSignal {
				out = append(out, t.Name())
			}
		case strings.HasPrefix(name, "ingest_"):
			if !ingestSignal {
				out = append(out, t.Name())
			}
		}
	}
	return out
}

func dynamicDeferralTaskText(pg *db.DB, taskID, intentID int64) string {
	var name, desc, goal string
	_ = pg.QueryRow(`SELECT COALESCE(name,''), COALESCE(description,''), COALESCE(goal,'') FROM tasks WHERE id=$1`, taskID).Scan(&name, &desc, &goal)
	text := name + "\n" + desc + "\n" + goal
	if intentID > 0 {
		var raw []byte
		if err := pg.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, intentID).Scan(&raw); err == nil {
			var p struct {
				Summary   string `json:"summary"`
				VulnClass string `json:"vuln_class"`
			}
			if json.Unmarshal(raw, &p) == nil {
				text += "\n" + p.Summary + "\n" + p.VulnClass
			}
		}
	}
	return text
}

func dynamicTaskHasMobileAsset(pg *db.DB, taskID int64) bool {
	var has bool
	if err := pg.QueryRow(`SELECT EXISTS(
SELECT 1 FROM assets
WHERE $1 = ANY(task_ids)
  AND (type ILIKE '%app%' OR type ILIKE '%mobile%' OR COALESCE(bundle_id,'') <> '' OR COALESCE(app_name,'') <> '')
)`, taskID).Scan(&has); err != nil {
		return false
	}
	return has
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}
