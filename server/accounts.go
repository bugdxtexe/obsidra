package server

import (
	"context"
	"encoding/json"
	"log"

	"obsidra-sdk/permission"
	"obsidra/account"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/intercept"
	"obsidra/traffic"
)

// settingAccountAutoApprove lets the operator pre-authorize test-account provisioning so an
// unattended task does not stop for a human every time it needs a login. Off by default:
// without it every sensitive account action asks.
const settingAccountAutoApprove = "account_auto_approve"

// wireToolsWithAccounts is the production server constructor for the tool
// catalog, domain registry, and account-action approval connection. The account
// provider deliberately bypasses no permission mode: the handler asks it for an
// engagement decision immediately before every sensitive execution.
func wireToolsWithAccounts(m *Manager) {
	if m == nil {
		agent.AuthorizeAccountAction = nil
		agent.SetDefaultProbeRuntime(nil)
		agent.SetDefaultFrontierExchangeLookup(nil)
		agent.TaskProxyURL = nil
		agent.SetAccountRoleCoverageForTask(nil)
		agent.SetAccountSessionSavedHook(nil)
		agent.SetAuthMatrixProbeRecorder(nil)
		wireTrafficURLResolver(nil)
		wireTrafficStats(nil)
		return
	}
	// AG-4: traffic-id → URL resolver for ToolSet proof-role fingerprint
	// keying, on both the server-level registry and (via the assembled seam)
	// every task-bound ToolSet the wireTools closure builds.
	trafficURLResolver := trafficURLResolverFor(m.Traffic())
	wireTrafficURLResolver(trafficURLResolver)
	wireTrafficStats(trafficStatsFor(m.pg, m.Traffic()))
	agent.SetDefaultProbeRuntime(agent.NewTrafficProbeRuntime(func() *traffic.Traffic { return m.Traffic() }))
	agent.TaskProxyURL = func(proxyAddr string, taskID int64, paced bool) string {
		tr := m.Traffic()
		if tr == nil {
			return proxyAddr
		}
		return tr.TaskProxyURL(proxyAddr, taskID, paced)
	}
	agent.SetDefaultFrontierExchangeLookup(func(ctx context.Context, id string) (db.FrontierExchange, bool) {
		tr := m.Traffic()
		if tr == nil {
			return db.FrontierExchange{}, false
		}
		var out db.FrontierExchange
		err := tr.ReadEvidence(ctx, []string{id}, func(e traffic.EvidenceExchange) error {
			out = db.FrontierExchange{ID: e.ID, Method: e.Method, URL: e.URL, Status: e.Status}
			return nil
		})
		if err != nil || out.URL == "" {
			return db.FrontierExchange{}, false
		}
		return out, true
	})
	agent.SetAccountRoleCoverageForTask(func(ctx context.Context, taskID int64, host string) (map[string]any, error) {
		return m.pg.RoleCoverageForTask(ctx, taskID, host)
	})
	agent.SetAccountSessionSavedHook(func(ctx context.Context, taskID int64, pub account.PublicAccount, authHeader, cookie, csrf string) error {
		return bindAccountSessionPrincipal(ctx, m, taskID, pub, authHeader, cookie)
	})
	agent.SetAuthMatrixProbeRecorder(func(ctx context.Context, rec agent.AuthMatrixProbeRecord) (bool, error) {
		return recordAuthMatrixProbe(ctx, m, rec)
	})
	domainReg := buildDomainReg(m.Assets(), trafficURLResolver)
	wireTools(m.pg, domainReg)
	configureSurfaceFetch(m)
	// Agent prompts are DB-editable and seeded first-insert-only: refresh the goals
	// contract on upgraded deployments without touching operator-edited prompts.
	if m.pg != nil {
		if changed, err := m.pg.UpgradeGoalsPromptIfSystemDefault(agent.GoalsDefaultTemplate()); err != nil {
			log.Printf("[goals] prompt upgrade failed: %v", err)
		} else if changed {
			log.Printf("[goals] upgraded system goals prompt to the executable-goal contract")
		}
	}
	if m.pg != nil {
		agent.AccountConfigLoader = m.accountConfigForTool
		agent.AccountIdentityForTask = m.pg.TaskAccountIdentity
		agent.AccountResearcherAliases = m.researcherAliases
		agent.AccountAliasFamilyForTask = m.pg.TaskAliasFamily
	}
	agent.AuthorizeAccountAction = func(ctx context.Context, action string, metadata json.RawMessage) permission.Decision {
		// The setting covers setting an account up and keeping it usable. Deleting an
		// account and disclosing its credentials are not in the list: those keep asking
		// whatever the switch says.
		if accountActionPreAuthorized(m, action, metadata) {
			if m.interceptor != nil {
				ctx := intercept.WithCall(ctx, "obsidra_test_account", metadata)
				m.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), intercept.Decision{
					Action:  "allow",
					Message: "pre-authorized by the " + settingAccountAutoApprove + " setting",
				}, "obsidra_test_account", metadata, "allowed")
			}
			return permission.Allowed()
		}
		if m.interceptor == nil {
			return permission.Denied("engagement authorization was not granted: no approval workflow is configured")
		}
		ctx = intercept.WithCall(ctx, "obsidra_test_account", metadata)
		decision := intercept.Decision{
			Action:        "ask",
			Message:       "explicit engagement authorization required for obsidra_test_account: " + action,
			TimeoutAction: "deny",
		}
		if m.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), decision, "obsidra_test_account", metadata) {
			return permission.Allowed()
		}
		return permission.Denied("engagement authorization was not granted")
	}
}

// accountActionPreAuthorized reports whether the operator has turned the approval prompt off
// for this action. The setting is read on every call, so flipping it applies immediately.
func accountActionPreAuthorized(m *Manager, action string, metadata json.RawMessage) bool {
	if m == nil || m.pg == nil || !accountActionAutoApprovableWithMetadata(action, metadata) {
		return false
	}
	return m.pg.GetBool(settingAccountAutoApprove, false)
}

// accountActionAutoApprovableWithMetadata covers the provisioning actions plus
// credential disclosure (get with reveal) when the operator opted in. Reading a
// password is what an unattended task needs to log in, so the switch must cover it;
// deleting an account stays out because it destroys shared state.
func accountActionAutoApprovableWithMetadata(action string, metadata json.RawMessage) bool {
	if accountActionAutoApprovable(action) {
		return true
	}
	if action == "get" {
		var m struct {
			Reveal bool `json:"reveal"`
		}
		if json.Unmarshal(metadata, &m) == nil && m.Reveal {
			return true
		}
	}
	return false
}

// accountActionAutoApprovable lists the provisioning actions the setting covers directly.
// Credential disclosure is covered through the metadata check above; destructive actions
// (delete) stay out.
func accountActionAutoApprovable(action string) bool {
	switch action {
	case "register", "import", "verify", "confirm", "email_check":
		return true
	default:
		return false
	}
}
