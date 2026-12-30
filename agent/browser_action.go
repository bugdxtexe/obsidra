package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"obsidra/browser"
	"obsidra/mcphttp"
)

// BrowserActionAuthorizer supplies the engagement decision for one sensitive
// browser action. The action is the raw browser tool name; metadata is the
// tool input the action was invoked with, passed through to the human
// approval request (it is browser tool arguments, sanitized by
// construction). The server installs the real non-blocking approval flow;
// nil is deliberately fail-closed, exactly like the account authorizer.
type BrowserActionAuthorizer func(ctx context.Context, action string, metadata json.RawMessage) browser.ActionDecision

// AuthorizeBrowserAction is installed by the server using its real approval
// workflow. Like the other host hooks it is a package global that tests swap
// per case while agent loops read from request goroutines, so every read
// snapshots under a read lock and every write goes through a setter.
var AuthorizeBrowserAction BrowserActionAuthorizer

var browserActionMu sync.RWMutex

// BrowserNavigationCheck, when installed, authorizes an ordinary nested-MCP
// browser navigation URL against the task's BrowserNavigationGate. It exists
// because browser_navigate/browser_tabs are not sensitive actions and would
// otherwise bypass the scope gate entirely.
var BrowserNavigationCheck func(ctx context.Context, rawURL string) error

type browserLeaseHintKey struct{}

// WithBrowserLeaseHint marks the lease a browser MCP call belongs to. The
// Playwright MCP tools do not accept a lease_id argument in their schema, so
// the server's MCP wrapper puts the resolved lease in the call context before
// the sensitive-action filter runs; the authorizer binds approval to it.
func WithBrowserLeaseHint(ctx context.Context, leaseID int64) context.Context {
	if leaseID <= 0 {
		return ctx
	}
	return context.WithValue(ctx, browserLeaseHintKey{}, leaseID)
}

// BrowserLeaseHintFrom returns the lease hint attached by WithBrowserLeaseHint.
func BrowserLeaseHintFrom(ctx context.Context) int64 {
	if ctx == nil {
		return 0
	}
	id, _ := ctx.Value(browserLeaseHintKey{}).(int64)
	return id
}

// SetAuthorizeBrowserAction installs (or clears) the browser action
// authorizer.
func SetAuthorizeBrowserAction(fn BrowserActionAuthorizer) {
	browserActionMu.Lock()
	AuthorizeBrowserAction = fn
	browserActionMu.Unlock()
}

// CurrentAuthorizeBrowserAction returns the installed authorizer (nil when
// absent).
func CurrentAuthorizeBrowserAction() BrowserActionAuthorizer {
	browserActionMu.RLock()
	defer browserActionMu.RUnlock()
	return AuthorizeBrowserAction
}

func SetBrowserNavigationCheck(fn func(ctx context.Context, rawURL string) error) {
	browserActionMu.Lock()
	BrowserNavigationCheck = fn
	browserActionMu.Unlock()
}

func currentBrowserNavigationCheck() func(ctx context.Context, rawURL string) error {
	browserActionMu.RLock()
	defer browserActionMu.RUnlock()
	return BrowserNavigationCheck
}

// resolveBrowserActionAuthorizer snapshots the hook and falls back to a
// fail-closed denial when nothing is installed, so a sensitive browser
// action can never run on a missing authorizer.
func resolveBrowserActionAuthorizer() BrowserActionAuthorizer {
	if fn := CurrentAuthorizeBrowserAction(); fn != nil {
		return fn
	}
	return func(context.Context, string, json.RawMessage) browser.ActionDecision {
		return browser.ActionDenied("no browser action authorizer is configured")
	}
}

// BrowserSensitiveCallFilter composes the nested-MCP enforcement filter the
// server installs into mcphttp. It is browser-keyed by the verified
// Playwright tool vocabulary: any MCP server serving a sensitive browser
// tool name (browser.SensitiveAction, derived from the pinned
// @playwright/mcp@0.0.83 lists) is a browser surface, so an alias-named
// server cannot sidestep the gate. Ordinary browser tools pass through —
// their landing is covered by the navigation gate — and every sensitive call
// is authorized through the fail-closed hook before it is sent. Enforcement
// happens inside the mcphttp wrap, below the permission pipeline, so it
// holds in every permission mode and for deferred tool calls.
func BrowserSensitiveCallFilter() mcphttp.SensitiveCallFilter {
	return func(ctx context.Context, _ string, tool string, arguments json.RawMessage) mcphttp.SensitiveCallVerdict {
		// mcphttp passes the bare tool name; the stdio wrapper passes the
		// prefixed mcp__<server>__<tool> name. Normalize so both paths match
		// the browser policy vocabulary.
		bare := tool
		if strings.HasPrefix(bare, "mcp__") {
			if parts := strings.SplitN(bare, "__", 3); len(parts) == 3 && parts[2] != "" {
				bare = parts[2]
			}
		}
		// Scope-check URL-bearing ordinary browser tools before they are sent.
		if check := currentBrowserNavigationCheck(); check != nil {
			var args struct {
				URL string `json:"url"`
			}
			_ = json.Unmarshal(arguments, &args)
			rawURL := strings.TrimSpace(args.URL)
			if rawURL != "" {
				if err := check(ctx, rawURL); err != nil {
					return mcphttp.SensitiveCallVerdict{Sensitive: true, Allowed: false, Reason: "browser navigation refused: " + err.Error()}
				}
			} else if bare == "browser_navigate" {
				return mcphttp.SensitiveCallVerdict{Sensitive: true, Allowed: false, Reason: "browser_navigate requires a target url authorized for this task"}
			}
		}
		if !browser.SensitiveAction(bare) {
			return mcphttp.SensitiveCallVerdict{}
		}
		decision := resolveBrowserActionAuthorizer()(ctx, bare, arguments)
		if decision.Allowed {
			return mcphttp.SensitiveCallVerdict{Sensitive: true, Allowed: true}
		}
		reason := fmt.Sprintf("browser tool %s was not authorized: %s", bare, decision.Message)
		if strings.Contains(strings.ToLower(decision.Message), "no lease") ||
			strings.Contains(strings.ToLower(decision.Message), "lease is released") {
			// Task-2540 postmortem: the model that had just called an
			// mcp__browser__* tool read "call browser_session" as
			// "mcp__browser__browser_session", got "unknown tool", and burned
			// ~20 minutes probing Xvfb instead. Name the exact callable form
			// and how to load the deferred host tool's schema.
			reason += ` — open a lease first by calling the deferred host tool browser_session (its exact name has NO mcp__browser__ prefix; "mcp__browser__browser_session" does not exist) with {"action":"open"}; open does NOT navigate — then call {"action":"navigate","lease_id":<returned lease id>,"url":"<target-url>"} to load the page. If browser_session is not in your tool list, run SearchExtraTools {"query":"browser_session"} to load its schema and invoke it via ExecuteExtraTool`
		}
		if decision.Outcome == browser.OutcomeApprovalRequired {
			reason = fmt.Sprintf("APPROVAL_REQUIRED: browser tool %s needs explicit approval (operation %s); the call was not sent",
				bare, decision.OperationID)
		}
		return mcphttp.SensitiveCallVerdict{Sensitive: true, Allowed: false, Reason: strings.TrimSpace(reason)}
	}
}
