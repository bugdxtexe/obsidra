package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/account"
	"obsidra/agent"
	"obsidra/runctx"
)

const taskPreflightToolName = "task_preflight"

// toolTaskPreflight gives the planner/worker one deterministic readiness check
// before they spend hours on account-gated, blind, or mobile classes.
func (s *Server) toolTaskPreflight() actool.CoreTool {
	return roTool(taskPreflightToolName,
		"Run deterministic task preflight checks before deep testing: test-account/mail readiness, OOB callback liveness, and mobile runtime readiness when the task description names a mobile target. "+
			"Returns structured blockers with next actions. Call at task start and whenever an account/OOB/mobile blocker is suspected; record blockers as facts instead of treating those classes as tested.",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			taskID := runctx.From(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("task_preflight needs a task context"), nil
			}
			out := s.runTaskPreflight(ctx, taskID)
			return jsonResult(out)
		})
}

func (s *Server) runTaskPreflight(ctx context.Context, taskID int64) map[string]any {
	out := map[string]any{
		"task_id":  taskID,
		"ok":       true,
		"blockers": []map[string]any{},
	}
	blockers := []map[string]any{}
	addBlocker := func(component, blocker, action string) {
		blockers = append(blockers, map[string]any{
			"component": component,
			"blocker":   blocker,
			"action":    action,
		})
	}

	accountOut := s.preflightAccount(taskID)
	out["account"] = accountOut
	for _, b := range accountOut["blockers"].([]string) {
		addBlocker("account", b, "Fix the test-email/alias configuration or avoid authenticated account-dependent classes until resolved")
	}

	oobOut := map[string]any{"ready": false, "configured": false, "verified": false}
	if s != nil && s.oobCollaborator() != nil {
		oob := s.oobCollaborator()
		base := strings.TrimSpace(oob.OOBPublicURL())
		oobOut["configured"] = base != ""
		if base == "" {
			oobOut["blocker"] = "no public callback URL is configured (settings.oob_public_url)"
			addBlocker("oob", oobOut["blocker"].(string), "Set a reachable public OOB callback URL or treat blind classes as unproven")
		} else {
			verified, why := agent.VerifyOOBCollaborator(ctx, oob, taskID)
			oobOut["verified"] = verified
			if verified {
				oobOut["ready"] = true
			} else {
				oobOut["blocker"] = why
				addBlocker("oob", why, "Fix OOB callback delivery; empty oob_hits is not negative evidence")
			}
		}
	} else {
		oobOut["blocker"] = "no OOB collaborator is configured"
		addBlocker("oob", "no OOB collaborator is configured", "Configure OOB collaborator before blind-class testing")
	}
	out["oob"] = oobOut

	mobileOut := s.preflightMobile(ctx, taskID)
	out["mobile"] = mobileOut
	if mobileOut["applicable"] == true {
		if ready, _ := mobileOut["ready"].(bool); !ready {
			for _, b := range mobileOut["blockers"].([]string) {
				addBlocker("mobile", b, "Fix mobile device/TLS capture or keep mobile work static-only and mark runtime unproven")
			}
		}
	}

	out["blockers"] = blockers
	out["ok"] = len(blockers) == 0
	if len(blockers) > 0 {
		out["next_action"] = "Record these blockers as facts, route around the affected classes, and do not claim account/session, OOB, or mobile coverage until they are resolved."
	}
	return out
}

func (s *Server) preflightAccount(taskID int64) map[string]any {
	out := map[string]any{
		"ready":    false,
		"blockers": []string{},
		"identity": "",
		"provider": "",
		"note":     "configuration check only; registration/verification still needs a live account test",
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		out["blockers"] = []string{"account configuration store is unavailable"}
		return out
	}
	identity, err := s.m.pg.TaskAccountIdentity(taskID)
	if err != nil || identity == "" {
		identity = account.IdentityDefault
	}
	family, _ := s.m.pg.TaskAliasFamily(taskID)
	cfg, _, warning := s.m.effectiveAccountConfig()
	out["identity"] = identity
	out["researcher_alias_family"] = family
	out["provider"] = cfg.Provider
	var blockers []string
	if warning != "" {
		blockers = append(blockers, warning)
	}
	if identity == account.IdentityResearcherAlias {
		if family == "" {
			family = account.AliasFamilyHackerOne
			out["researcher_alias_family"] = family
		}
		bases, berr := s.m.researcherAliases()
		if berr != nil {
			blockers = append(blockers, "researcher alias bases could not be read: "+berr.Error())
		} else if strings.TrimSpace(bases[family]) == "" {
			blockers = append(blockers, "researcher alias base for "+family+" is not configured")
		}
		if cfg.Provider != "imap" {
			blockers = append(blockers, "task opted into researcher_alias but test-email provider is "+cfg.Provider+" (must be imap)")
		} else if imapErr := account.ValidateIMAP(cfg); imapErr != nil {
			blockers = append(blockers, "researcher alias mailbox is not configured: "+imapErr.Error())
		}
	} else {
		switch cfg.Provider {
		case "manual":
			blockers = append(blockers, "test-email provider is manual: verification mail cannot be read automatically")
		case "mailtm":
			if strings.TrimSpace(cfg.MailTMBase) == "" {
				blockers = append(blockers, "mail.tm provider base URL is empty")
			}
		case "imap":
			// Default tasks fall back to mailtm when the configured provider is IMAP;
			// that fallback is only usable when its base is present.
			if strings.TrimSpace(cfg.MailTMBase) == "" {
				blockers = append(blockers, "mail.tm fallback base URL is empty for default account identity")
			}
		default:
			blockers = append(blockers, "unsupported test-email provider "+cfg.Provider)
		}
	}
	out["blockers"] = blockers
	out["ready"] = len(blockers) == 0
	return out
}

func (s *Server) preflightMobile(ctx context.Context, taskID int64) map[string]any {
	out := map[string]any{
		"applicable": false,
		"ready":      true,
		"targets":    []string{},
		"blockers":   []string{},
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return out
	}
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil {
		return out
	}
	targets := mobileTargetsFromText(t.Description + "\n" + t.goalText())
	if len(targets) == 0 {
		return out
	}
	out["applicable"] = true
	out["targets"] = targets
	doc := s.checkMobileDoctor(ctx)
	out["recommended_runtime"] = doc["recommended_runtime"]
	out["blocking_issues"] = doc["blocking_issues"]
	if host, ok := doc["host_device_agent"].(map[string]any); ok {
		summary := map[string]any{}
		for _, k := range []string{"reachable", "auth_ok", "cloud_count", "cloud_connected_count", "vsphone_pad_adb_auth", "vsphone_pad_adb_ready", "vsphone_login_expired", "vsphone_auth_error"} {
			if v, exists := host[k]; exists {
				summary[k] = v
			}
		}
		out["host_device_agent"] = summary
	}
	var blockers []string
	if issues, ok := doc["blocking_issues"].([]string); ok {
		blockers = append(blockers, issues...)
	}
	if rt, _ := doc["recommended_runtime"].(string); rt == "" || rt == "static_only" {
		blockers = append(blockers, "mobile runtime is static_only (no reachable device/cloud ADB capture path)")
	}
	out["blockers"] = blockers
	out["ready"] = len(blockers) == 0
	return out
}
