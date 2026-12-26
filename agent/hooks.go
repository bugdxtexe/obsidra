package agent

import (
	"context"
	"sync"

	actool "obsidra-sdk/tool"
)

// The three host hooks (ToolAugment, ToolResolve, PromptOverride) are package
// globals: the server wires them at startup, tests swap them per case, and
// agent loops read them from background goroutines. An unsynchronized swap is a
// genuine data race — a restored planner loop once read ToolAugment while a
// later test wrote it. Every read now snapshots under the read lock and every
// write goes through a setter, so a swap can never interleave with a running
// loop.

var hooksMu sync.RWMutex

// ToolDeferral optionally selects tools whose schemas should be withheld for
// one run (while remaining unlocked and discoverable via SearchExtraTools).
// It runs after ToolResolve and finding workflow decoration, so it sees the
// final permitted tool set.
var ToolDeferral func(ctx context.Context, agentKey string, tools []actool.CoreTool) []string

// SetToolAugment installs the augment hook (the server's visibility wiring).
func SetToolAugment(fn func(ctx context.Context, agentKey string) (extra []actool.CoreTool, def DeferredInfo, cleanup func())) {
	hooksMu.Lock()
	ToolAugment = fn
	hooksMu.Unlock()
}

// SetToolResolve installs the resolve hook (the tools-table filter).
func SetToolResolve(fn func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool) {
	hooksMu.Lock()
	ToolResolve = fn
	hooksMu.Unlock()
}

// SetPromptOverride installs the prompt-template hook (DB-stored templates).
func SetPromptOverride(fn func(agentKey string) (string, bool)) {
	hooksMu.Lock()
	PromptOverride = fn
	hooksMu.Unlock()
}

// SetToolDeferral installs the optional per-run deferred-tool selector.
func SetToolDeferral(fn func(ctx context.Context, agentKey string, tools []actool.CoreTool) []string) {
	hooksMu.Lock()
	ToolDeferral = fn
	hooksMu.Unlock()
}

// CurrentToolAugment returns the installed augment hook.
func CurrentToolAugment() func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
	hooksMu.RLock()
	defer hooksMu.RUnlock()
	return ToolAugment
}

// CurrentToolResolve returns the installed resolve hook.
func CurrentToolResolve() func(context.Context, string, []actool.CoreTool) []actool.CoreTool {
	hooksMu.RLock()
	defer hooksMu.RUnlock()
	return ToolResolve
}

// CurrentPromptOverride returns the installed prompt hook.
func CurrentPromptOverride() func(string) (string, bool) {
	hooksMu.RLock()
	defer hooksMu.RUnlock()
	return PromptOverride
}

// CurrentToolDeferral returns the installed deferred-tool selector.
func CurrentToolDeferral() func(context.Context, string, []actool.CoreTool) []string {
	hooksMu.RLock()
	defer hooksMu.RUnlock()
	return ToolDeferral
}

// hookSnapshot is one consistent read of all three hooks.
type hookSnapshot struct {
	augment  func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func())
	resolve  func(context.Context, string, []actool.CoreTool) []actool.CoreTool
	prompt   func(string) (string, bool)
	deferral func(context.Context, string, []actool.CoreTool) []string
}

func snapshotHooks() hookSnapshot {
	hooksMu.RLock()
	defer hooksMu.RUnlock()
	return hookSnapshot{augment: ToolAugment, resolve: ToolResolve, prompt: PromptOverride, deferral: ToolDeferral}
}
