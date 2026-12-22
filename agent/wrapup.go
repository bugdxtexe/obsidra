package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"obsidra-sdk/harness"
	"obsidra/db"
	"obsidra/jsanalysis"
)

// Wrap-up (settlement) prompt: when an agent is terminated because it [ran out of
// steps (MaxTurns)] or [timed out (run_seconds/MaxDuration)], the SDK's settlement
// phase injects this prompt so the agent first persists what it already identified
// but never wrote back, then outputs a one-sentence summary, avoiding a messy finish.
//
// Each agent's wrap-up prompt can be overridden in the backend as needed (stored in
// agents.wrapup_prompt); empty means the built-in default here is used. Only the
// [prompt body] is editable; which tools are disabled and how many turns the wrap-up
// itself gets are fixed code policy.

// WrapupOverride, if set, returns the stored wrap-up prompt for an agent key and
// whether a non-empty one exists. Wired by the server to the agents table (like
// PromptOverride for system prompts). nil / empty → the built-in default is used.
var WrapupOverride func(agentKey string) (string, bool)

// WrapupMaxTurnsOverride, if set, returns the admin-configured turn budget for the
// wrap-up phase of an agent and whether a positive one exists. Wired to the agents
// table. nil / ≤0 → the built-in per-agent default (wrapupTurnDefaults) is used.
var WrapupMaxTurnsOverride func(agentKey string) (int, bool)

// Built-in default wrap-up prompts, indexed by agent key. worker reuses the
// historically hard-coded settleWrapUpPrompt (defined in worker.go); planner and
// mainagent each have their own version; anything not matched (custom agents) falls
// back to the generic one.
var wrapupDefaults = map[string]string{
	"worker":    settleWrapUpPrompt,
	"planner":   plannerWrapUpDefault,
	"mainagent": mainAgentWrapUpDefault,
}

// wrapupTurnDefaults holds the built-in turn budget for each agent's [own] wrap-up
// phase (can be overridden by a backend value > 0). All are 10 turns, guaranteeing
// enough steps to persist results during wrap-up. Unmatched keys use genericWrapupTurns.
var wrapupTurnDefaults = map[string]int{
	"worker": 10, // workers write back many facts during wrap-up
	// planner and mainagent wrap-up prompts ask only for the conclusions already
	// worked out (one add_intent batch / a sentence). 10 turns let a 5-minute
	// planning round run ~11 minutes: r5 task 107 had 5/19 rounds end at
	// 8-12.5 min after the budget hit because the wrap-up phase kept taking
	// 10 more model turns with the wall-clock deadline lifted.
	"planner":   3,
	"mainagent": 3,
}

const genericWrapupTurns = 10

const plannerWrapUpDefault = "You are about to run out of steps for this round of planning - note that only [this round] is ending; the system will wake you again as the situation changes for you to keep planning, so this is not the end of the task and you need not close out the entire plan here. Land the conclusions you have already thought through this round so it is not wasted, but also [do not force out intents just to wrap up] (0 intents this round is still a perfectly normal result): (1) if you have decided an exploration direction that [should be dispatched right now], submit it in one batch with a single add_intent (do not hold back what you have already worked out); (2) for a goal that some finding/fact has already proven achieved, call prove_goal to mark it met (do not miss it); (3) if you identified a serial exploitation chain that has to be stepped through, note it with TodoWrite so the next wake-up can dispatch the next step. When done, end this round directly; no summary text needed."

const mainAgentWrapUpDefault = "Your step budget is nearly exhausted and this interaction is about to end. Do not start any new exploration/operations. In **a single plain-text sentence**, summarize the current progress, the key conclusions, and the recommended next step for the user."

const genericWrapUpDefault = "You are about to be terminated because the budget ran out. First write back the results you completed but never persisted, then in **a single plain-text sentence** summarize what you did and the key conclusions you reached (that sentence is displayed as the result of this run)."

// WrapupDefault returns the built-in default wrap-up prompt for an agent key —
// used by the admin UI as the "restore default" value and empty-field placeholder.
func WrapupDefault(agentKey string) string {
	if d, ok := wrapupDefaults[agentKey]; ok {
		return d
	}
	return genericWrapUpDefault
}

// WrapupTurnsDefault returns the built-in wrap-up turn budget for an agent key —
// used by the admin UI as the "0 = default N" hint.
func WrapupTurnsDefault(agentKey string) int {
	if n, ok := wrapupTurnDefaults[agentKey]; ok {
		return n
	}
	return genericWrapupTurns
}

// resolveWrapup returns the effective wrap-up prompt: the DB override (if set and
// non-empty) over the built-in default.
func resolveWrapup(agentKey string) string {
	if fn := CurrentWrapupOverride(); fn != nil {
		if t, ok := fn(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return WrapupDefault(agentKey)
}

// resolveWrapupTurns returns the effective wrap-up turn budget: a positive DB
// override over the built-in per-agent default.
func resolveWrapupTurns(agentKey string) int {
	if fn := CurrentWrapupMaxTurnsOverride(); fn != nil {
		if v, ok := fn(agentKey); ok && v > 0 {
			return v
		}
	}
	return WrapupTurnsDefault(agentKey)
}

// wrapupSettlement builds the settlement config for an agent's run. Prompt and the
// turn budget are admin-editable per agent; disabled tools are code-owned policy so
// a user can't edit away the "stop probing" guardrail. Resolved fresh each run
// (reads DB live), so edits apply on the next run without a restart.
func wrapupSettlement(agentKey string, disabledTools []string) *harness.Settlement {
	return &harness.Settlement{
		Prompt:        resolveWrapup(agentKey),
		DisabledTools: disabledTools,
		MaxTurns:      resolveWrapupTurns(agentKey),
	}
}

// ---------- Task-level timeout wrap-up prompts (see docs/task-timeout-and-wrapup-design.md) ----------
//
// These are a [second set] distinct from the per-run wrap-up prompts: per-run means
// "this run's budget is used up"; task timeout means "the whole task is due and about
// to end". The semantics are often opposite (especially for planner: per-run says
// "don't stop, keep planning", task timeout says "stop planning at the deadline and
// make the final judgment"). Configured only for worker/planner.

// WrapupTaskTimeoutOverride / ...TurnsOverride: DB overrides for the task-timeout
// wrap-up prompt and turn count (wired to agents.task_timeout_wrapup_prompt /
// _max_turns, worker/planner only).
var (
	WrapupTaskTimeoutOverride      func(agentKey string) (string, bool)
	WrapupTaskTimeoutTurnsOverride func(agentKey string) (int, bool)
)

var taskTimeoutWrapupDefaults = map[string]string{
	"worker":  workerTaskTimeoutDefault,
	"planner": plannerTaskTimeoutDefault,
}

const workerTaskTimeoutDefault = "**The whole task has reached its timeout limit and is about to end** (this is not your run's budget, it is the entire exploration reaching its deadline). This is the last chance: (1) if your last Bash command was interrupted while writing output files (`.tmp`, `.out`, `.json`), inspect those newest files in your working directory with `Read` first so no just-captured finding or evidence is stranded on disk; (2) persist [everything] you have identified but have not written back - new assets with insert_assets, exploration conclusions/facts with record_fact, confirmed vulnerabilities with report_finding; (3) do not start any new command/probe; (4) **lastly, in a single plain-text sentence**, summarize your key conclusions on this intent."

const plannerTaskTimeoutDefault = "**The whole task has reached its timeout limit and is about to end** (not this round - the entire task is terminating). Based on the current [full] set of facts and findings, make the final goal judgment: for goals already proven by evidence, call prove_goal to mark them met (do not miss any). **Do not generate any new intents** (an intent dispatched now will not be executed). Finish the judgment and wrap up; no summary text needed."

// TaskTimeoutWrapupDefault returns an agent's built-in task-timeout wrap-up prompt
// (for backend placeholders / restore default).
func TaskTimeoutWrapupDefault(agentKey string) string {
	return taskTimeoutWrapupDefaults[agentKey] // unconfigured (mainagent/chat) returns an empty string
}

// resolveTaskTimeoutWrapup: DB override (non-empty) > built-in default. An empty
// string means this agent has no task-timeout prompt (not worker/planner), in which
// case the caller should fall back to the per-run prompt.
func resolveTaskTimeoutWrapup(agentKey string) string {
	if fn := CurrentWrapupTaskTimeoutOverride(); fn != nil {
		if t, ok := fn(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return TaskTimeoutWrapupDefault(agentKey)
}

func resolveTaskTimeoutTurns(agentKey string) int {
	if fn := CurrentWrapupTaskTimeoutTurnsOverride(); fn != nil {
		if v, ok := fn(agentKey); ok && v > 0 {
			return v
		}
	}
	return resolveWrapupTurns(agentKey) // default: keep using the per-run turn count
}

// wrapupSettlementForTask builds settlement for a worker/planner run that is aware
// of the task deadline. See §5 of the design doc:
//   - clamped=true  → this run is clamped by the task deadline: a Timeout wrap-up
//     means the task is due → use the task-timeout prompt; a MaxTurns wrap-up means
//     steps ran out first inside the clamped window while the task still has a few
//     minutes left → fall back to the per-run prompt.
//   - clamped=false → the task still has time: both reasons use the per-run prompt
//     (i.e. this degrades to wrapupSettlement).
//
// PromptByReason handed to the harness picks the prompt on the spot by the [actual]
// reason at wrap-up time, so there is no build-time mismatch.
func wrapupSettlementForTask(agentKey string, disabledTools []string, clamped bool) *harness.Settlement {
	perRun := resolveWrapup(agentKey)
	st := &harness.Settlement{
		Prompt:        perRun, // fallback (also the value for both reasons when not clamped)
		DisabledTools: disabledTools,
		MaxTurns:      resolveWrapupTurns(agentKey),
	}
	if clamped {
		if tt := resolveTaskTimeoutWrapup(agentKey); tt != "" {
			st.PromptByReason = map[harness.TerminalReason]string{
				harness.ReasonTimeout:  tt,     // the task is due
				harness.ReasonMaxTurns: perRun, // steps ran out first, the task still has time
			}
			st.MaxTurns = resolveTaskTimeoutTurns(agentKey)
		}
	}
	return st
}

var strandedArtifactSignalRe = regexp.MustCompile(`(?i)"notice"\s*:\s*"[^"]{8,}"`)

// StrandedArtifact captures a high-signal output file left behind in an intent's
// working directory right before a deadline or step-budget interrupt.
type StrandedArtifact struct {
	File    string
	ModTime time.Time
	Matches []string
	Snippet string
}

// ScanStrandedRunDirArtifacts inspects regular files modified within maxAge inside
// runDir (ignoring .tool-spill and cmd-output) for high-signal unpersisted markers
// such as notice payloads written seconds before timeout.
func ScanStrandedRunDirArtifacts(runDir string, maxAge time.Duration) []StrandedArtifact {
	if strings.TrimSpace(runDir) == "" {
		return nil
	}
	if maxAge <= 0 {
		maxAge = 3 * time.Minute
	}
	entries, err := os.ReadDir(runDir)
	if err != nil {
		return nil
	}
	cutoff := time.Now().Add(-maxAge)
	var out []StrandedArtifact
	for _, ent := range entries {
		if ent.IsDir() || strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		info, ierr := ent.Info()
		if ierr != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 256<<10 {
			continue
		}
		if info.ModTime().Before(cutoff) {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(runDir, ent.Name()))
		if rerr != nil || len(raw) == 0 {
			continue
		}
		text := string(raw)
		found := strandedArtifactSignalRe.FindAllString(text, 6)
		if len(found) == 0 {
			continue
		}
		// Deduplicate matched signals.
		seen := map[string]bool{}
		var uniq []string
		for _, m := range found {
			if !seen[m] {
				seen[m] = true
				uniq = append(uniq, m)
			}
		}
		snip := strings.TrimSpace(text)
		if len(snip) > 360 {
			snip = runeBoundaryHead(snip, 360) + "..."
		}
		snip, _ = jsanalysis.RedactText(snip)
		out = append(out, StrandedArtifact{
			File:    ent.Name(),
			ModTime: info.ModTime(),
			Matches: uniq,
			Snippet: snip,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModTime.After(out[j].ModTime) })
	if len(out) > 6 {
		out = out[:6]
	}
	return out
}

// harvestStrandedRunDirArtifacts records a deduplicated hint node for any
// high-signal output files written right before a deadline/budget interrupt so
// discoveries are never lost on disk.
func harvestStrandedRunDirArtifacts(ts *db.ExplorationStore, intentID int64, runDir string) int {
	if ts == nil || runDir == "" {
		return 0
	}
	arts := ScanStrandedRunDirArtifacts(runDir, 3*time.Minute)
	if len(arts) == 0 {
		return 0
	}
	var parts []string
	for _, a := range arts {
		parts = append(parts, fmt.Sprintf("%s (%s): %s", a.File, strings.Join(a.Matches, ", "), a.Snippet))
	}
	text := fmt.Sprintf("Auto-recovered high-signal artifact(s) left in intent %d working dir (%s) at budget/deadline wrap-up: %s",
		intentID, runDir, strings.Join(parts, " | "))
	if len(text) > 1500 {
		text = runeBoundaryHead(text, 1500) + "..."
	}
	// 3-layer contract (P3): the recovered text can exceed the gist budget,
	// so the hint carries a ≤280-rune single-line gist in text and the full
	// recovered text in detail (fetched via node_detail, never in overviews).
	_, _ = ts.AddNode(db.KindHint, map[string]any{
		"text":            firstLine(text, gistMaxRunes-1),
		"detail":          text,
		"dedup_key":       fmt.Sprintf("stranded_artifact|i%d", intentID),
		"source_intent":   intentID,
		"recovered_files": len(arts),
	}, 0, "active", "system", nil)
	return len(arts)
}
