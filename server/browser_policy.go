package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"obsidra/agent"
	"obsidra/browser"
	pgdb "obsidra/db"
	"obsidra/intercept"
	"obsidra/mcphttp"
)

// Set-once global browser policy settings (settings KV keys). They are
// declared once per deployment and are never per-task allow rules: the flow
// host list and the collaborator host may be followed on redirects and are
// observed, but they never widen the asset gate for agent-initiated
// navigation.
const (
	browserSettingFlowHosts        = "browser_flow_hosts"
	browserSettingCollaboratorHost = "browser_collaborator_host"
	// settingBrowserAutoApprove lets the operator pre-authorize sensitive browser
	// actions (browser_fill_form, browser_type, browser_evaluate, storage edits)
	// on an already-held, scope-checked task lease so unattended hunts do not
	// stall waiting for manual Intercept clicks. Off by default.
	settingBrowserAutoApprove = "browser_auto_approve"
)

// parseBrowserHostList parses the settings value for the flow-host list:
// hostnames separated by commas, newlines or spaces, case-folded, root-dot
// trimmed, deduplicated, empty segments dropped. Entries that are not bare
// hostnames (URLs, scheme or port forms) are dropped rather than
// half-matched, so a mis-declared entry fails closed.
func parseBrowserHostList(raw string) []string {
	segments := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	var out []string
	seen := map[string]bool{}
	for _, segment := range segments {
		segment = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(segment), ".")))
		if segment == "" || !validBareHostname(segment) {
			continue
		}
		if seen[segment] {
			continue
		}
		seen[segment] = true
		out = append(out, segment)
	}
	return out
}

// validBareHostname reports whether entry is a plain hostname (or IP
// literal) with no scheme, port, path or userinfo.
func validBareHostname(entry string) bool {
	if strings.ContainsAny(entry, "/:@?#") {
		return false
	}
	if _, _, err := net.SplitHostPort(entry); err == nil {
		return false // a host:port form; the gate matches bare hosts
	}
	if address, err := netip.ParseAddr(entry); err == nil {
		return address.Is4() || address.Is6()
	}
	if len(entry) > 253 || entry == "" {
		return false
	}
	labels := strings.Split(entry, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		// A real LDH label: letters, digits and hyphens, never starting or ending
		// with a hyphen. Without this a wildcard ("*.example.com") or any other
		// punctuation passed as a "bare hostname", was stored as declared config and
		// then could never match - the worst kind of accepted-but-dead setting.
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return false
		}
	}
	return true
}

// kvFlowSettings reads the set-once global flow settings from the settings
// KV store. Both keys are optional: unset means undeclared.
type kvFlowSettings struct{ pg *pgdb.DB }

// FlowSettings implements browser.SettingsReader.
func (r kvFlowSettings) FlowSettings(context.Context) (browser.FlowSettings, error) {
	settings := browser.FlowSettings{}
	if raw, ok, err := r.pg.GetSetting(browserSettingFlowHosts); err != nil {
		return settings, err
	} else if ok {
		settings.FlowHosts = parseBrowserHostList(raw)
	}
	if raw, ok, err := r.pg.GetSetting(browserSettingCollaboratorHost); err != nil {
		return settings, err
	} else if ok {
		settings.CollaboratorHost = firstParsedHost(raw)
	}
	return settings, nil
}

// firstParsedHost extracts the single declared collaborator host; the value
// is one hostname, and anything that does not parse to one is undeclared.
func firstParsedHost(raw string) string {
	parsed := parseBrowserHostList(raw)
	if len(parsed) == 0 {
		return ""
	}
	return parsed[0]
}

// browserAssetScope builds the asset-gate scope check for one task's
// browser navigation: block-first (global union task block rules), then the
// task's own allow rules with the default-allow semantics of the asset gate
// (no allow rules configured does not block every host). Reader failures
// fail closed.
func (m *Manager) browserAssetScope(taskID int64) func(target *url.URL) bool {
	return func(target *url.URL) bool {
		if target == nil {
			return false
		}
		blockRules, err := m.pg.ListAssetInterceptRules()
		if err != nil {
			return false
		}
		var allowRules []pgdb.AssetInterceptRule
		if taskID > 0 {
			taskBlock, taskAllow, err := m.assets.TaskInterceptRulesSplit(taskID)
			if err != nil {
				return false
			}
			blockRules = append(blockRules, taskBlock...)
			allowRules = taskAllow
		}
		host := target.Hostname()
		var domains, ips []string
		if address, err := netip.ParseAddr(host); err == nil {
			ips = []string{address.String()}
		} else {
			domains = []string{host}
		}
		// The URL travels too: a block rule written against a specific endpoint
		// (exact_url/fuzzy_url) must apply to navigation, which it never did while
		// only the host was passed.
		urls := []string{target.String()}
		return pgdb.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls).Allowed
	}
}

// BrowserNavigationGate returns the navigation gate for one task's browser
// lease: agent-initiated navigation is asset-gate enforced, redirects follow
// the global flow rules, subresources proceed as observations and downloads
// need explicit authorization.
func (m *Manager) BrowserNavigationGate(taskID int64) browser.NavigationGate {
	return browser.NewPolicyGate(browser.PolicyGateDeps{
		Scope:    m.browserAssetScope(taskID),
		Settings: kvFlowSettings{pg: m.pg},
	})
}

// setBrowserLeaseStatusOwned moves a lease through SetStatusOwned (DB-17):
// the owner predicate is looked up from the lease row itself because the
// approval-flow closures and browser_session sites only carry the lease ID
// (session sites already verified task ownership, but the owner column is
// the authority the DB checks). A missing lease surfaces the lookup error
// instead of silently matching no row.
func setBrowserLeaseStatusOwned(pg *pgdb.DB, leaseID int64, status, detail string) error {
	var owner string
	if err := pg.QueryRow(`SELECT owner FROM browser_leases WHERE id=$1`, leaseID).Scan(&owner); err != nil {
		return fmt.Errorf("browser lease %d owner lookup: %w", leaseID, err)
	}
	return pg.BrowserLeases().SetStatusOwned(leaseID, owner, status, detail)
}

// browserApprovalFlowDeps wires the approval flow's narrow surfaces over the
// lease store and the real intercept approval queue. The enqueue creates the
// same pending row the approvals page decides; it never blocks a worker.
func browserApprovalFlowDeps(pg *pgdb.DB, key []byte) browser.ApprovalFlowDeps {
	leases := pg.BrowserLeases()
	return browser.ApprovalFlowDeps{
		LoadLease: func(leaseID int64) (browser.LeaseState, error) {
			// Owner-neutral read: the approval flow, not the lease owner, asks.
			var status, awaiting string
			err := pg.QueryRow(`SELECT status, awaiting_operation FROM browser_leases WHERE id=$1`, leaseID).
				Scan(&status, &awaiting)
			if errors.Is(err, sql.ErrNoRows) {
				return browser.LeaseState{}, nil
			}
			if err != nil {
				return browser.LeaseState{}, err
			}
			return browser.LeaseState{Found: true, Status: status, AwaitingOperation: awaiting}, nil
		},
		AwaitApproval: func(leaseID int64, operationID string) error {
			return setBrowserLeaseStatusOwned(pg, leaseID, pgdb.BrowserLeaseStatusAwaitingApproval, operationID)
		},
		ClearApproval: func(leaseID int64, detail string) error {
			return setBrowserLeaseStatusOwned(pg, leaseID, pgdb.BrowserLeaseStatusActive, detail)
		},
		BlockLease: func(leaseID int64, detail string) error {
			return setBrowserLeaseStatusOwned(pg, leaseID, pgdb.BrowserLeaseStatusBlocked, detail)
		},
		ConsumeApproval: leases.ConsumeApproval,
		EnqueueApproval: func(ctx context.Context, operationID, action string, metadata json.RawMessage) (int64, error) {
			// Attribution: the approvals-page row carries the task and the
			// agent that asked, read from the run context (falling back to
			// the metadata the caller's wiring built).
			taskID, agentName := intercept.TaskContextFromContext(ctx)
			if taskID == "" {
				var hint struct {
					TaskID string `json:"task_id"`
				}
				if len(metadata) > 0 {
					_ = json.Unmarshal(metadata, &hint)
				}
				taskID = hint.TaskID
			}
			reason := "sensitive browser action requires approval (operation " + operationID + ")"
			// Seed a minimal audit snapshot so the approval detail view can
			// reconstruct the verdict path (rule-less browser policy ask);
			// execution linkage stays honestly "unavailable" — browser
			// results are not correlated back to this record.
			audit := &pgdb.InterceptAudit{
				Correlation:     "unavailable",
				InputDigest:     digestHex(metadata),
				CapturedAt:      time.Now().UTC(),
				InitialAction:   "ask",
				InitialReason:   reason,
				ExecutionStatus: "not_started",
				ToolUseID:       operationID,
			}
			return pg.CreateInterceptPending(0, intercept.ConvIDFromContext(ctx), taskID, agentName, action, metadata, reason, audit)
		},
		ApprovalStatus: func(pendingID int64) (string, error) {
			detail, err := pg.GetInterceptDetail(pendingID)
			if err != nil {
				return "", err
			}
			if detail == nil {
				return "", errors.New("browser approval record is missing")
			}
			return detail.Status, nil
		},
		AutoApprove: func(action string, metadata json.RawMessage) bool {
			return pg != nil && pg.GetBool(settingBrowserAutoApprove, false)
		},
		// IN-9 audit: every token minted without a human decision is logged.
		AuditAutoApprove: func(action string, leaseID int64, operationID string) {
			log.Printf("[browser] auto-approved action=%s lease=%d operation=%s", action, leaseID, operationID)
		},
		Key: key,
	}
}

func digestHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// wireBrowserPolicy installs the browser action authorization hook (the
// accounts pattern) and the nested-MCP sensitive-call filter. The hook is
// non-blocking: an ask enqueues the real intercept approval and returns
// APPROVAL_REQUIRED with the operation id at once, moving the lease to
// awaiting_approval. The signing key is generated per process and held in
// RAM only, so a restart invalidates every outstanding invocation token —
// which matches the crash-cleared re-ask semantics.
func wireBrowserPolicy(m *Manager) {
	if m == nil || m.pg == nil {
		agent.SetAuthorizeBrowserAction(nil)
		agent.SetBrowserNavigationCheck(nil)
		mcphttp.SetSensitiveCallFilter(nil)
		return
	}
	agent.SetBrowserNavigationCheck(func(ctx context.Context, rawURL string) error {
		ri := agent.RunInfoFrom(ctx)
		if ri.TaskID <= 0 {
			return fmt.Errorf("task context is required to authorize browser navigation")
		}
		u, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return fmt.Errorf("navigation requires a valid http(s) URL")
		}
		decision, derr := m.BrowserNavigationGate(ri.TaskID).Check(ctx, u, browser.KindNavigation)
		if derr != nil {
			return fmt.Errorf("navigation authorization failed: %w", derr)
		}
		if !decision.Allowed {
			return fmt.Errorf("host %s is outside this task's authorized scope (%s)", u.Hostname(), decision.Outcome)
		}
		return nil
	})
	// The nested-MCP filter is installed unconditionally: with no
	// authorizer behind it every sensitive browser tool call fails closed.
	mcphttp.SetSensitiveCallFilter(agent.BrowserSensitiveCallFilter())

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		log.Printf("[browser] approval flow not installed: signing key unavailable: %v", err)
		agent.SetAuthorizeBrowserAction(nil)
		return
	}
	flow, err := browser.NewApprovalFlow(browserApprovalFlowDeps(m.pg, key))
	if err != nil {
		log.Printf("[browser] approval flow not installed: %v", err)
		agent.SetAuthorizeBrowserAction(nil)
		return
	}
	agent.SetAuthorizeBrowserAction(browserActionAuthorizer(m.pg, flow))
	// The one process-wide flow and its signing key are shared with the
	// browser_session tool path: a token minted on any surface (the nested
	// MCP filter or the tool) verifies on every other.
	m.browserApproval = flow
	m.browserApprovalKey = key
}

// browserActionAuthorizer adapts the approval flow to the agent hook: a
// sensitive browser action carries the lease it belongs to in its metadata
// (lease_id); without a lease the flow denies fail-closed, which is the
// correct answer for nested MCP calls that never belonged to a supervised
// lease. Inside a task run the metadata lease must belong to that task
// (validated against the store, never trusted from the caller), so one
// task's agent cannot ask approvals on another task's lease; runs without a
// task context (chat sessions) keep naming a lease explicitly, and the
// human approving sees the tool input either way.
func browserActionAuthorizer(pg *pgdb.DB, flow *browser.ApprovalFlow) agent.BrowserActionAuthorizer {
	lookupTaskOwner := func(leaseID int64) (int64, error) {
		var leaseTask int64
		err := pg.QueryRow(`SELECT task_id FROM browser_leases WHERE id=$1`, leaseID).Scan(&leaseTask)
		return leaseTask, err
	}
	lookupActiveLease := func(taskID, intentID int64) (int64, error) {
		var leaseID int64
		err := pg.QueryRow(`SELECT id FROM browser_leases
WHERE task_id=$1 AND status IN ('active','awaiting_approval','degraded','blocked')
ORDER BY (CASE WHEN $2 > 0 AND intent_id = $2 THEN 0 ELSE 1 END), id DESC
LIMIT 1`, taskID, intentID).Scan(&leaseID)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return leaseID, err
	}
	return browserActionAuthorizerWithLookup(flow, lookupTaskOwner, lookupActiveLease)
}

func browserActionAuthorizerWithLookup(
	flow *browser.ApprovalFlow,
	lookupTaskOwner func(leaseID int64) (int64, error),
	lookupActiveLease func(taskID, intentID int64) (int64, error),
) agent.BrowserActionAuthorizer {
	return func(ctx context.Context, action string, metadata json.RawMessage) browser.ActionDecision {
		var hint struct {
			LeaseID int64 `json:"lease_id"`
		}
		if len(metadata) > 0 {
			_ = json.Unmarshal(metadata, &hint)
		}
		if leaseHint := agent.BrowserLeaseHintFrom(ctx); leaseHint > 0 {
			hint.LeaseID = leaseHint
		}
		ri := agent.RunInfoFrom(ctx)
		if hint.LeaseID > 0 {
			if ri.TaskID > 0 && lookupTaskOwner != nil {
				leaseTask, err := lookupTaskOwner(hint.LeaseID)
				if err != nil || leaseTask != ri.TaskID {
					return browser.ActionDenied("browser lease " + strconv.FormatInt(hint.LeaseID, 10) + " belongs to another task")
				}
			}
		} else if ri.TaskID > 0 && lookupActiveLease != nil {
			// Standard Playwright MCP tools (browser_evaluate, browser_fill_form,
			// browser_type, etc.) do not accept a lease_id argument in their schema.
			// Bind them automatically to the task/intent's active held lease when
			// one exists; fail closed when the task holds no active lease.
			if activeLeaseID, err := lookupActiveLease(ri.TaskID, ri.IntentID); err == nil && activeLeaseID > 0 {
				hint.LeaseID = activeLeaseID
			}
		}
		return flow.Authorize(ctx, hint.LeaseID, action, metadata)
	}
}

// setBrowserFlowHosts stores the global identity/SSO host list. Validation is
// strict on purpose: an entry that is not a bare hostname is rejected instead of
// dropped, because silently discarding a line would leave an operator believing a
// provider is declared while the gate refuses its redirects.
func (s *Server) setBrowserFlowHosts(raw string) error {
	hosts := parseBrowserHostList(raw)
	if declared := countHostEntries(raw); declared != len(hosts) {
		return fmt.Errorf("browser_flow_hosts must be bare hostnames (no scheme, port, path or wildcard); %d of %d entries were not usable", declared-len(hosts), declared)
	}
	return s.m.pg.SetSetting(browserSettingFlowHosts, strings.Join(hosts, ","))
}

// setBrowserCollaboratorHost stores the single OOB collaborator host.
func (s *Server) setBrowserCollaboratorHost(raw string) error {
	hosts := parseBrowserHostList(raw)
	if len(hosts) > 1 {
		return fmt.Errorf("browser_collaborator_host takes one hostname, got %d", len(hosts))
	}
	if len(hosts) == 0 && strings.TrimSpace(raw) != "" {
		return fmt.Errorf("browser_collaborator_host must be a bare hostname (no scheme, port or path)")
	}
	return s.m.pg.SetSetting(browserSettingCollaboratorHost, strings.Join(hosts, ","))
}

// countHostEntries counts the non-empty segments an operator typed, so validation
// can tell "a bad entry" from "no entry".
func countHostEntries(raw string) int {
	count := 0
	for _, segment := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		if strings.TrimSpace(segment) != "" {
			count++
		}
	}
	return count
}
