package agent

import (
	"context"
	"sync"

	"obsidra/account"
)

// Host-wired package globals: the server installs these at startup and may
// toggle them while agent loops run on other goroutines (the triage toggle
// and traffic-binding policy are live settings). The hooks.go pattern applies:
// every write goes through a setter under globalsMu and every read snapshots
// under the read lock, so a toggle can never interleave with a running loop
// (mid-task flips previously produced mixed finding states, AG-5). The
// exported variables remain the backing store for compatibility with host
// code that assigns them directly at startup; agent-internal reads always go
// through the Current* accessors or the snapshot helpers below.
var globalsMu sync.RWMutex

// --- Triage toggle ---

// SetTriageAgentEnabled installs the triage-agent toggle.
func SetTriageAgentEnabled(enabled bool) {
	globalsMu.Lock()
	TriageAgentEnabled = enabled
	globalsMu.Unlock()
}

// CurrentTriageAgentEnabled returns the triage-agent toggle.
func CurrentTriageAgentEnabled() bool {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return TriageAgentEnabled
}

// --- Traffic-binding policy ---

// SetFindingTrafficBindingEnabled installs the traffic-binding policy.
func SetFindingTrafficBindingEnabled(fn func() bool) {
	globalsMu.Lock()
	FindingTrafficBindingEnabled = fn
	globalsMu.Unlock()
}

// CurrentFindingTrafficBindingEnabled returns the installed policy (nil when absent).
func CurrentFindingTrafficBindingEnabled() func() bool {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return FindingTrafficBindingEnabled
}

// --- Account tool wiring ---

// SetAuthorizeAccountAction installs the account action authorizer.
func SetAuthorizeAccountAction(fn AccountActionAuthorizer) {
	globalsMu.Lock()
	AuthorizeAccountAction = fn
	globalsMu.Unlock()
}

// CurrentAuthorizeAccountAction returns the installed authorizer (nil when absent).
func CurrentAuthorizeAccountAction() AccountActionAuthorizer {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return AuthorizeAccountAction
}

// SetAccountConfigLoader installs the account config loader.
func SetAccountConfigLoader(fn func() (account.Config, error)) {
	globalsMu.Lock()
	AccountConfigLoader = fn
	globalsMu.Unlock()
}

// CurrentAccountConfigLoader returns the installed loader (nil when absent).
func CurrentAccountConfigLoader() func() (account.Config, error) {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return AccountConfigLoader
}

// SetAccountIdentityForTask installs the per-task identity-mode resolver.
func SetAccountIdentityForTask(fn func(taskID int64) (string, error)) {
	globalsMu.Lock()
	AccountIdentityForTask = fn
	globalsMu.Unlock()
}

// CurrentAccountIdentityForTask returns the installed resolver (nil when absent).
func CurrentAccountIdentityForTask() func(taskID int64) (string, error) {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return AccountIdentityForTask
}

// SetAccountResearcherAliases installs the researcher alias provider.
func SetAccountResearcherAliases(fn func() (map[string]string, error)) {
	globalsMu.Lock()
	AccountResearcherAliases = fn
	globalsMu.Unlock()
}

// CurrentAccountResearcherAliases returns the installed provider (nil when absent).
func CurrentAccountResearcherAliases() func() (map[string]string, error) {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return AccountResearcherAliases
}

// SetAccountAliasFamilyForTask installs the per-task alias-family resolver.
func SetAccountAliasFamilyForTask(fn func(taskID int64) (string, error)) {
	globalsMu.Lock()
	AccountAliasFamilyForTask = fn
	globalsMu.Unlock()
}

// CurrentAccountAliasFamilyForTask returns the installed resolver (nil when absent).
func CurrentAccountAliasFamilyForTask() func(taskID int64) (string, error) {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return AccountAliasFamilyForTask
}

// SetAccountRoleCoverageForTask installs the observed principal/matrix coverage provider.
func SetAccountRoleCoverageForTask(fn func(ctx context.Context, taskID int64, host string) (map[string]any, error)) {
	globalsMu.Lock()
	AccountRoleCoverageForTask = fn
	globalsMu.Unlock()
}

// CurrentAccountRoleCoverageForTask returns the installed coverage provider.
func CurrentAccountRoleCoverageForTask() func(ctx context.Context, taskID int64, host string) (map[string]any, error) {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return AccountRoleCoverageForTask
}

// SetAccountSessionSavedHook installs the vault-session principal binding hook.
func SetAccountSessionSavedHook(fn func(ctx context.Context, taskID int64, pub account.PublicAccount, authHeader, cookie, csrf string) error) {
	globalsMu.Lock()
	AccountSessionSavedHook = fn
	globalsMu.Unlock()
}

// CurrentAccountSessionSavedHook returns the installed session binding hook.
func CurrentAccountSessionSavedHook() func(ctx context.Context, taskID int64, pub account.PublicAccount, authHeader, cookie, csrf string) error {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return AccountSessionSavedHook
}

// --- Vision authorizer ---

// SetAuthorizeVisionAnalysis installs the vision authorizer.
func SetAuthorizeVisionAnalysis(fn VisionActionAuthorizer) {
	globalsMu.Lock()
	AuthorizeVisionAnalysis = fn
	globalsMu.Unlock()
}

// CurrentAuthorizeVisionAnalysis returns the installed authorizer (nil when absent).
func CurrentAuthorizeVisionAnalysis() VisionActionAuthorizer {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return AuthorizeVisionAnalysis
}

// --- Surface fetchers ---

// SurfaceFetchFunc fetches one URL through the engine egress path.
type SurfaceFetchFunc func(ctx context.Context, rawURL string) (status int, contentType string, body []byte, err error)

// SurfaceFetchHeadersFunc is SurfaceFetch with caller-supplied request headers.
type SurfaceFetchHeadersFunc func(ctx context.Context, rawURL string, headers map[string]string) (status int, contentType string, body []byte, respHeaders map[string][]string, err error)

// SetSurfaceFetch installs the surface fetcher.
func SetSurfaceFetch(fn SurfaceFetchFunc) {
	globalsMu.Lock()
	SurfaceFetch = fn
	globalsMu.Unlock()
}

// CurrentSurfaceFetch returns the installed fetcher (nil when absent).
func CurrentSurfaceFetch() SurfaceFetchFunc {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return SurfaceFetch
}

// SetSurfaceFetchHeaders installs the header-capable surface fetcher.
func SetSurfaceFetchHeaders(fn SurfaceFetchHeadersFunc) {
	globalsMu.Lock()
	SurfaceFetchHeaders = fn
	globalsMu.Unlock()
}

// CurrentSurfaceFetchHeaders returns the installed fetcher (nil when absent).
func CurrentSurfaceFetchHeaders() SurfaceFetchHeadersFunc {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return SurfaceFetchHeaders
}

// --- Wrap-up overrides ---

// SetWrapupOverride installs the wrap-up prompt override.
func SetWrapupOverride(fn func(agentKey string) (string, bool)) {
	globalsMu.Lock()
	WrapupOverride = fn
	globalsMu.Unlock()
}

// CurrentWrapupOverride returns the installed override (nil when absent).
func CurrentWrapupOverride() func(agentKey string) (string, bool) {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return WrapupOverride
}

// SetWrapupMaxTurnsOverride installs the wrap-up turn-budget override.
func SetWrapupMaxTurnsOverride(fn func(agentKey string) (int, bool)) {
	globalsMu.Lock()
	WrapupMaxTurnsOverride = fn
	globalsMu.Unlock()
}

// CurrentWrapupMaxTurnsOverride returns the installed override (nil when absent).
func CurrentWrapupMaxTurnsOverride() func(agentKey string) (int, bool) {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return WrapupMaxTurnsOverride
}

// SetWrapupTaskTimeoutOverride installs the task-timeout wrap-up prompt override.
func SetWrapupTaskTimeoutOverride(fn func(agentKey string) (string, bool)) {
	globalsMu.Lock()
	WrapupTaskTimeoutOverride = fn
	globalsMu.Unlock()
}

// CurrentWrapupTaskTimeoutOverride returns the installed override (nil when absent).
func CurrentWrapupTaskTimeoutOverride() func(agentKey string) (string, bool) {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return WrapupTaskTimeoutOverride
}

// SetWrapupTaskTimeoutTurnsOverride installs the task-timeout turn-budget override.
func SetWrapupTaskTimeoutTurnsOverride(fn func(agentKey string) (int, bool)) {
	globalsMu.Lock()
	WrapupTaskTimeoutTurnsOverride = fn
	globalsMu.Unlock()
}

// CurrentWrapupTaskTimeoutTurnsOverride returns the installed override (nil when absent).
func CurrentWrapupTaskTimeoutTurnsOverride() func(agentKey string) (int, bool) {
	globalsMu.RLock()
	defer globalsMu.RUnlock()
	return WrapupTaskTimeoutTurnsOverride
}
