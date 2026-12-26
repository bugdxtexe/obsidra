package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"obsidra-sdk/agentcore"
	"obsidra-sdk/harness"
	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/egress"
	"obsidra/llmpool"
	"obsidra/netguard"
	"obsidra/uapool"
)

const (
	subprobeMaxConcurrent = 2
	subprobeMaxTotal      = 6
	subprobeDefaultMin    = 3
	subprobeMaxMin        = 4
	subprobeMaxOutputLen  = 2500
	subprobeMaxTurns      = 15
)

// SubprobeRunner executes one bounded fast-tier sub-chore and returns compact text.
type SubprobeRunner func(ctx context.Context, task string, maxDur time.Duration) (string, error)

// subprobeAllowedTools is the explicit allowlist of tools a subprobe may use
// (AG-12). The old denylist removed only six names, so subprobes inherited
// every graph write (record_capability, insert_assets, ingest_*, checkpoints)
// and the credential tool (obsidra_test_account, whose reveal action discloses
// secrets) while being labeled read-only chores. Allowlisting inverts that:
// unknown/future tools are excluded by default, and only shell/file reads
// confined to the subprobe dir plus read-only domain/recall/traffic reads
// pass. Bash stays because the chores (bundle mining, endpoint fuzzing) are
// shell work — which is exactly why spawn_subprobe itself is NOT read-only.
var subprobeAllowedTools = map[string]bool{
	"Bash": true, "Read": true, "LS": true, "Glob": true, "Grep": true,
	"list_findings": true, "list_assets": true, "list_facts": true,
	"graph_overview": true, "node_detail": true, "list_goals": true,
	"get_worker_trace": true, "search_all_worker_traces": true, "get_worker_output": true,
	"honeypot_check": true, "canonical_surface_matrix": true, "knowledge_lookup": true,
	"coverage_worklist": true, "authz_sweep_plan": true, "threat_model": true, "assumption_ledger": true,
	"expand_digest":  true,
	"traffic_search": true, "traffic_get": true, "traffic_blob": true,
	"js_inventory": true,
	"hunt_memory":  true, "recall_learnings": true, "capture_control": true, "recall_controls": true, "oob_hits": true,
	"kb_search": true, "kb_show": true,
}

// subprobeTools filters a parent tool list down to the subprobe allowlist.
func subprobeTools(base []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(base))
	for _, t := range base {
		if t != nil && subprobeAllowedTools[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

// NewSubprobeTool constructs the bounded spawn_subprobe tool with default
// chain_lead limits (max 2 concurrent, max 6 total).
func NewSubprobeTool(runner SubprobeRunner) actool.CoreTool {
	return NewSubprobeToolWithLimits(runner, subprobeMaxConcurrent, subprobeMaxTotal)
}

// NewSubprobeToolWithLimits constructs the bounded spawn_subprobe tool with
// per-tier concurrency and total caps so both standard workers (1 concurrent,
// 3 total) and chain_lead/candidate_prereq workers (2 concurrent, 6 total) can
// offload noisy chores without polluting their main reasoning context.
func NewSubprobeToolWithLimits(runner SubprobeRunner, maxConcurrent, maxTotal int) actool.CoreTool {
	if maxConcurrent <= 0 {
		maxConcurrent = subprobeMaxConcurrent
	}
	if maxTotal <= 0 {
		maxTotal = subprobeMaxTotal
	}
	var (
		mu     sync.Mutex
		active int
		total  int
	)
	// NOT read-only (AG-12 honesty): the runner executes a shell sub-agent
	// confined to the subprobe dir, so schedulers must not treat this as a
	// harmless read. (The subprobe's own tool list is allowlist-filtered to
	// reads + Bash; see subprobeAllowedTools.)
	return actool.Build(actool.Spec{
		Name:        "spawn_subprobe",
		Description: fmt.Sprintf("Offload a noisy, bounded sub-chore (bundle mining, endpoint/param fuzzing, bypass matrix, or single-endpoint check) to a fast 1–4 minute sub-probe so raw command dumps do not pollute your main reasoning context. Hard caps: max %d concurrent, max %d total for this run. Returns a concise summary (<=2500 chars).", maxConcurrent, maxTotal),
		Schema: obj(map[string]any{
			"task":    str("concrete, self-contained sub-chore description (target URL/file + exact question to answer + expected compact output)"),
			"minutes": map[string]any{"type": "integer", "description": "timebox in minutes (1-4, default 3)"},
		}, "task"),
		ReadOnly:   func(json.RawMessage) bool { return false },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Task    string `json:"task"`
				Minutes int    `json:"minutes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid spawn_subprobe input: " + err.Error()), nil
			}
			task := strings.TrimSpace(a.Task)
			if task == "" {
				return actool.Errorf("task is required"), nil
			}
			mins := a.Minutes
			if mins <= 0 {
				mins = subprobeDefaultMin
			}
			if mins > subprobeMaxMin {
				mins = subprobeMaxMin
			}
			maxDur := time.Duration(mins) * time.Minute

			mu.Lock()
			if total >= maxTotal {
				mu.Unlock()
				return actool.Errorf(fmt.Sprintf("subprobe total limit (%d) reached for this run; finish with existing evidence", maxTotal)), nil
			}
			if active >= maxConcurrent {
				mu.Unlock()
				return actool.Errorf(fmt.Sprintf("subprobe concurrent limit (%d) reached; wait for an in-flight subprobe to finish", maxConcurrent)), nil
			}
			active++
			total++
			seq := total
			mu.Unlock()
			defer func() {
				mu.Lock()
				active--
				mu.Unlock()
			}()

			if runner == nil {
				return actool.Errorf("subprobe runner is unavailable"), nil
			}
			subCtx, cancel := context.WithTimeout(llmpool.WithPreference(ctx, llmpool.PreferenceFast), maxDur)
			defer cancel()

			out, err := runner(subCtx, task, maxDur)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("subprobe #%d failed: %v", seq, err)), nil
			}
			out = strings.TrimSpace(out)
			if utf8.RuneCountInString(out) > subprobeMaxOutputLen {
				out = string([]rune(out)[:subprobeMaxOutputLen]) + "\n...(subprobe output truncated to keep chain_lead context clean)"
			}
			return actool.Text(fmt.Sprintf("[subprobe #%d result]\n%s", seq, out)), nil
		},
	})
}

// innerHooksProvider is optionally implemented by wrapper hooks (such as the
// engine's steerHooks) so a sub-probe can retain the underlying read-only/safety
// guard hooks without sharing the parent worker's drainSteer, writeGate, or
// probedNoWriteNudge state.
type innerHooksProvider interface {
	InnerHooks() harness.HookRunner
}

// buildSubprobeRunner wires a lightweight isolated agentcore session for a
// chain_lead worker's spawn_subprobe calls, sharing the parent worker's proxy,
// CA cert, sandbox, and read-only traffic/JS tools without sharing parent
// steerHooks/writeGate state.
func (w *Worker) buildSubprobeRunner(taskID int64, runDir string, hooks harness.HookRunner, baseTools []actool.CoreTool) SubprobeRunner {
	var seqMu sync.Mutex
	seq := 0
	return func(ctx context.Context, task string, maxDur time.Duration) (string, error) {
		seqMu.Lock()
		seq++
		subDir := filepath.Join(runDir, fmt.Sprintf("subprobe-%d", seq))
		seqMu.Unlock()
		PrepareTaskRunDir(w.workDir, taskID, subDir)

		// Subprobes get only the explicit allowlist (AG-12): execution/read
		// tools for bounded chores, never graph writes, credential tools, or
		// recursive spawning.
		subTools := subprobeTools(baseTools)
		subTools = WrapSinglePageOutputBudget(subTools, filepath.Join(subDir, ".tool-spill"), DefaultSinglePageToolBytes)

		sysPrompt := "You are a fast, bounded sub-probe spawned by a chain_lead security operator. Execute ONLY the requested sub-chore within your timebox, using the recording proxy and authorized scope. Return a concise, factual summary (exact URLs, status codes, traffic IDs, discovered routes/tokens/bypasses, or exact negative evidence) under 2000 characters. Do not wander outside the sub-chore."
		opts := agentcore.Options{
			Provider:                 w.prov,
			SystemPrompt:             []string{sysPrompt},
			Tools:                    subTools,
			PermissionMode:           permission.ModeBypass,
			EnableWebFetch:           true,
			WebFetchProxy:            w.proxyAddr,
			WebFetchURLPolicy:        netguard.Policy,
			WebFetchUserAgents:       suffixUserAgents(uapool.All(), w.uaSuffix),
			WebFetchProxies:          egressPool(w.egressProxies),
			WebFetchCACert:           w.proxyCACert,
			WebFetchTransportWrapper: egress.WebFetchWrapper,
			BashEnv:                  withTaskSandbox(w.workDir, taskID, subDir, withUASuffix(proxyEnvForTask(w.proxyAddr, w.proxyCACert, taskID), w.uaSuffix)),
			WorkingDir:               subDir,
			ToolOutputDir:            cmdOutDir(subDir),
			MaxTurns:                 subprobeMaxTurns,
			MaxDuration:              maxDur,
			Compaction:               compactionConfig(32_000),
			NonStreaming:             w.nonStreaming(),
			MaxTokens:                w.maxTokens(),
		}
		if hp, ok := hooks.(innerHooksProvider); ok {
			if inner := hp.InnerHooks(); inner != nil {
				opts.Hooks = inner
			}
		}
		text, _, err := captureRun(ctx, opts, task, nil)
		return text, err
	}
}
