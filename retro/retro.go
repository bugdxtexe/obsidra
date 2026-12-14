// Package retro builds a step/cost ledger for an Obsidra run.
//
// It classifies every tool command into target, analysis, paperwork or wait,
// attributes per-call token usage to those commands, and reports target-touch
// percentage plus tokens per confirmed finding. Activity.usage rows in Obsidra
// store cumulative per-worker session counters, so call tokens are computed as
// deltas between consecutive usage rows for the same worker.
package retro

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// Category is the top-level cost bucket for a step or command.
type Category string

const (
	CatTarget    Category = "target"
	CatAnalysis  Category = "analysis"
	CatPaperwork Category = "paperwork"
	CatWait      Category = "wait"
)

var categoryOrder = []Category{CatTarget, CatAnalysis, CatPaperwork, CatWait}

// Activity is the subset of the activity table used by the ledger. Rows may be
// supplied as JSONL from psql row_to_json or loaded directly by the CLI.
type Activity struct {
	ID               int64     `json:"id"`
	ExplorationID    int64     `json:"exploration_id"`
	Worker           string    `json:"worker"`
	Kind             string    `json:"kind"`
	Tool             string    `json:"tool"`
	Summary          string    `json:"summary"`
	Detail           string    `json:"detail"`
	IsError          bool      `json:"is_error"`
	InputTokens      int64     `json:"input_tokens"`
	OutputTokens     int64     `json:"output_tokens"`
	CacheReadTokens  int64     `json:"cache_read_tokens"`
	CacheWriteTokens int64     `json:"cache_write_tokens"`
	CreatedAt        time.Time `json:"created_at"`
}

// Finding is the subset of findings used to compute cost per confirmed finding.
type Finding struct {
	ID       int64  `json:"id"`
	Status   string `json:"status"`
	Name     string `json:"name"`
	POELevel int    `json:"poe_level"`
	Worker   string `json:"worker"`
}

// LLMUsage is one llm_usage row (per-call tokens/cost, unlike the cumulative
// activity usage counters). Cost is optional if callers only export activity.
type LLMUsage struct {
	Worker       string  `json:"worker"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CacheRead    int64   `json:"cache_read"`
	CacheWrite   int64   `json:"cache_write"`
	CostUSD      float64 `json:"cost_usd"`
}

// Input is the full set of rows for one task/exploration.
type Input struct {
	TaskID      int64
	Label       string
	TargetHosts []string
	Activities  []Activity
	Findings    []Finding
	LLMUsage    []LLMUsage
}

// Step is one attributed LLM call window for a worker. Commands are the
// tool_use commands emitted during that call; tokens are the delta between
// consecutive cumulative usage counters for the worker.
type Step struct {
	Worker           string   `json:"worker"`
	UsageActivityID  int64    `json:"usage_activity_id"`
	Category         Category `json:"category"`
	Tools            []string `json:"tools"`
	Commands         int      `json:"commands"`
	InputTokens      int64    `json:"input_tokens"`
	OutputTokens     int64    `json:"output_tokens"`
	CacheReadTokens  int64    `json:"cache_read_tokens"`
	CacheWriteTokens int64    `json:"cache_write_tokens"`
	NonCachedInput   int64    `json:"non_cached_input_tokens"`
	CostUSD          float64  `json:"cost_usd"`
}

// CategoryStat aggregates commands/tokens for one classification bucket.
type CategoryStat struct {
	Category         Category `json:"category"`
	Commands         int      `json:"commands"`
	CommandPct       float64  `json:"command_pct"`
	InputTokens      int64    `json:"input_tokens"`
	InputTokenPct    float64  `json:"input_token_pct"`
	OutputTokens     int64    `json:"output_tokens"`
	CacheReadTokens  int64    `json:"cache_read_tokens"`
	CacheWriteTokens int64    `json:"cache_write_tokens"`
	Steps            int      `json:"steps"`
	AvgContextTokens float64  `json:"avg_context_tokens"`
	CostUSD          float64  `json:"cost_usd"`
}

// WorkerStat aggregates one worker's commands and token consumption.
type WorkerStat struct {
	Worker           string  `json:"worker"`
	Commands         int     `json:"commands"`
	TargetCommands   int     `json:"target_commands"`
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	AvgContext       float64 `json:"avg_context_tokens"`
	MaxContext       int64   `json:"max_context_tokens"`
	CostUSD          float64 `json:"cost_usd"`
}

// ToolStat aggregates one tool's commands and tokens (tokens allocated equally
// across commands that share one LLM call).
type ToolStat struct {
	Tool         string   `json:"tool"`
	Category     Category `json:"category"`
	Commands     int      `json:"commands"`
	Errors       int      `json:"errors"`
	InputTokens  int64    `json:"input_tokens"`
	OutputTokens int64    `json:"output_tokens"`
}

// Command is one classified tool_use row. Tokens are that command's share of
// its LLM step; no raw summary/detail is included so the ledger is safe to
// export without target evidence or flag material.
type Command struct {
	ID           int64    `json:"id"`
	Worker       string   `json:"worker"`
	Tool         string   `json:"tool"`
	Category     Category `json:"category"`
	StepUsageID  int64    `json:"step_usage_activity_id"`
	InputTokens  int64    `json:"input_tokens"`
	OutputTokens int64    `json:"output_tokens"`
	IsError      bool     `json:"is_error"`
}

// Totals is the run-level scoreboard.
type Totals struct {
	Commands                int     `json:"commands"`
	ToolErrors              int     `json:"tool_errors"`
	ToolErrorPct            float64 `json:"tool_error_pct"`
	LLMCalls                int     `json:"llm_calls"`
	LLMUsageCalls           int     `json:"llm_usage_calls"`
	Steps                   int     `json:"steps"`
	StepsWithCommands       int     `json:"steps_with_commands"`
	StepsWithoutCommands    int     `json:"steps_without_commands"`
	InputTokens             int64   `json:"input_tokens"`
	OutputTokens            int64   `json:"output_tokens"`
	CacheReadTokens         int64   `json:"cache_read_tokens"`
	CacheReadPct            float64 `json:"cache_read_pct"`
	CacheWriteTokens        int64   `json:"cache_write_tokens"`
	CacheWritePct           float64 `json:"cache_write_pct"`
	LLMUsageInputTokens     int64   `json:"llm_usage_input_tokens"`
	LLMUsageOutputTokens    int64   `json:"llm_usage_output_tokens"`
	LLMUsageCacheRead       int64   `json:"llm_usage_cache_read"`
	LLMUsageCacheWrite      int64   `json:"llm_usage_cache_write"`
	CostUSD                 float64 `json:"cost_usd"`
	CostAvailable           bool    `json:"cost_available"`
	AvgContextPerCall       float64 `json:"avg_context_per_call"`
	MaxContextPerCall       int64   `json:"max_context_per_call"`
	FindingTotal            int     `json:"finding_total"`
	ConfirmedFindings       int     `json:"confirmed_findings"`
	TargetTouchPct          float64 `json:"target_touch_pct"`
	TargetTokenSharePct     float64 `json:"target_token_share_pct"`
	InputTokensPerConfirmed float64 `json:"input_tokens_per_confirmed_finding"`
	TotalTokensPerConfirmed float64 `json:"total_tokens_per_confirmed_finding"`
	CostPerConfirmed        float64 `json:"cost_per_confirmed_finding"`
}

// Report is the complete retro output.
type Report struct {
	TaskID       int64          `json:"task_id"`
	Label        string         `json:"label,omitempty"`
	GeneratedAt  time.Time      `json:"generated_at"`
	TargetHosts  []string       `json:"target_hosts,omitempty"`
	Totals       Totals         `json:"totals"`
	Categories   []CategoryStat `json:"categories"`
	Workers      []WorkerStat   `json:"workers"`
	Tools        []ToolStat     `json:"tools"`
	Commands     []Command      `json:"commands"`
	Steps        []Step         `json:"steps"`
	TopSteps     []Step         `json:"top_steps"`
	FindingStats map[string]int `json:"finding_status_counts"`
	Notes        []string       `json:"notes,omitempty"`
}

// ClassifyCommand assigns one tool_use command to a category.
//
// Rules are deterministic and deliberately conservative:
//   - explicit target tools (http/browser/mobile/test-account/...) are target;
//   - Bash is target when it invokes a network client or references a target
//     host, wait when it is a sleep/poll without target work, analysis otherwise;
//   - recording/proof/dispatch tools are paperwork;
//   - read/search/trace/knowledge tools are analysis.
func ClassifyCommand(tool, summary, detail string, targetHosts []string) Category {
	t := strings.ToLower(strings.TrimSpace(tool))
	if t == "" {
		return CatAnalysis
	}
	if t == "sleep" || t == "wait" || t == "browser_wait" {
		return CatWait
	}
	// Explicit target-facing tools.
	switch t {
	case "http_request", "http_session", "obsidra_test_account", "obsidra_mail",
		"traffic_send", "traffic_replay", "send_request", "intercept_replay",
		"grpc_request", "websocket_send":
		return CatTarget
	}
	if strings.HasPrefix(t, "mcp__") {
		switch {
		case strings.Contains(t, "browser"), strings.Contains(t, "mobile"),
			strings.Contains(t, "android"), strings.Contains(t, "ios"),
			strings.Contains(t, "http"), strings.Contains(t, "fetch"):
			return CatTarget
		default:
			return CatAnalysis
		}
	}
	for _, p := range []string{"browser_", "mobile_", "android_", "ios_", "adb_", "emulator_"} {
		if strings.HasPrefix(t, p) {
			return CatTarget
		}
	}
	// Explicit paperwork / bookkeeping / dispatch.
	switch t {
	case "record_fact", "add_hint", "add_intent", "insert_assets", "insert_asset",
		"set_surface_verdict", "record_coverage", "record_capability",
		"record_chain_checkpoint", "report_finding", "update_finding", "prove_goal",
		"steer_work", "set_goals", "set_constraints", "propose_hypothesis",
		"record_hypothesis", "add_hypothesis", "record_asset", "add_asset":
		return CatPaperwork
	}
	for _, p := range []string{"record_", "set_", "add_", "insert_", "report_",
		"update_", "create_", "delete_", "prove_", "steer_", "mark_", "upsert_"} {
		if strings.HasPrefix(t, p) {
			return CatPaperwork
		}
	}
	if t == "bash" {
		cmd := bashCommand(summary, detail)
		if isTargetBash(cmd, targetHosts) {
			return CatTarget
		}
		if isWaitBash(cmd) {
			return CatWait
		}
		return CatAnalysis
	}
	// list_*, get_*, search_*, traffic_*, knowledge and trace reads all fall
	// through to analysis; unknown tools are treated as analysis and remain
	// visible in the tool table for audit.
	return CatAnalysis
}

var targetNetworkTokens = []string{
	"curl", "wget", "ffuf", "nmap", "naabu", "httpx", "katana", "nuclei",
	"openssl", "s_client", "grpcurl", "websocat", "nc ", "netcat", "telnet",
	"dig ", "nslookup", "whois", "ssh ", "scp ", "http.client", "urllib",
	"requests", "aiohttp", "socket.", "fetch(", "axios", "playwright",
}

func isTargetBash(cmd string, targetHosts []string) bool {
	c := strings.ToLower(cmd)
	if c == "" {
		return false
	}
	net := false
	for _, tok := range targetNetworkTokens {
		if strings.Contains(c, tok) {
			net = true
			break
		}
	}
	if !net && (strings.Contains(c, "http://") || strings.Contains(c, "https://")) {
		// A URL alone is target-ish only if a client/browser invocation is
		// present; grep/cat of captured URLs is analysis.
		for _, tok := range []string{"curl", "wget", "python", "node", "npx", "playwright", "chrome", "chromium", "go run"} {
			if strings.Contains(c, tok) {
				net = true
				break
			}
		}
	}
	if net {
		return true
	}
	hostMatch := false
	for _, h := range targetHosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" && strings.Contains(c, h) {
			hostMatch = true
			break
		}
	}
	if !hostMatch {
		return false
	}
	// A target host inside local read-only inspection (grep/cat/jq of a
	// capture) is analysis, not a target-touching command. Treat the host as
	// target only when an execution/network client is driving it.
	for _, tok := range []string{"python", "node ", "ruby", "perl", "php", "go run", "bash -c", "sh -c", "npx ", "./"} {
		if strings.Contains(c, tok) {
			return true
		}
	}
	return false
}

func isWaitBash(cmd string) bool {
	c := strings.TrimSpace(strings.ToLower(cmd))
	if c == "" {
		return false
	}
	if strings.HasPrefix(c, "sleep ") || strings.HasPrefix(c, "sleep\t") || strings.HasPrefix(c, "wait") {
		return true
	}
	// A local polling loop (sleep without any target client) is wait.
	return strings.Contains(c, "sleep ") && !strings.Contains(c, "http") && !strings.Contains(c, "curl")
}

func bashCommand(summary, detail string) string {
	parse := func(raw string) (string, bool) {
		raw = strings.TrimSpace(raw)
		raw = strings.TrimPrefix(raw, "Bash")
		raw = strings.TrimSpace(raw)
		if i := strings.Index(raw, "{"); i >= 0 {
			var p struct {
				Command string `json:"command"`
			}
			if err := json.Unmarshal([]byte(raw[i:]), &p); err == nil && p.Command != "" {
				return p.Command, true
			}
		}
		return "", false
	}
	if c, ok := parse(summary); ok {
		return c
	}
	if c, ok := parse(detail); ok {
		return c
	}
	return summary + "\n" + detail
}

// BuildReport computes the ledger for one task.
func BuildReport(in Input) Report {
	now := time.Now().UTC()
	acts := append([]Activity(nil), in.Activities...)
	sort.SliceStable(acts, func(i, j int) bool { return acts[i].ID < acts[j].ID })
	workersAct := map[string][]Activity{}
	for _, a := range acts {
		workersAct[a.Worker] = append(workersAct[a.Worker], a)
	}
	workerNames := make([]string, 0, len(workersAct))
	for w := range workersAct {
		workerNames = append(workerNames, w)
	}
	sort.Strings(workerNames)

	catStats := map[Category]*CategoryStat{}
	for _, c := range categoryOrder {
		catStats[c] = &CategoryStat{Category: c}
	}
	toolStats := map[string]*ToolStat{}
	workerStats := map[string]*WorkerStat{}
	var steps []Step
	var commandLedger []Command
	var totalInput, totalOutput, totalCacheRead, totalCacheWrite int64
	var totalCommands, totalErrors int
	var stepsWithCommands, stepsWithoutCommands int
	var maxContext int64

	for _, w := range workerNames {
		ws := &WorkerStat{Worker: w}
		workerStats[w] = ws
		rows := workersAct[w]
		var commands []Activity
		var usages []Activity
		for _, a := range rows {
			switch a.Kind {
			case "tool_use":
				commands = append(commands, a)
			case "usage":
				usages = append(usages, a)
			}
		}
		// Cumulative counters are per worker session; reset deltas on shrink.
		var prevIn, prevOut, prevCacheRead, prevCacheWrite int64
		prevUsageID := int64(0)
		assign := func(st *Step) {
			// commands in (prevUsageID, usageID] belong to this LLM step
			var stepCmds []Activity
			// Workers interleave in the global activity table; use the ID window.
			for _, c := range commands {
				if c.ID > prevUsageID && c.ID <= st.UsageActivityID {
					stepCmds = append(stepCmds, c)
				}
			}
			st.Commands = len(stepCmds)
			st.Tools = make([]string, 0, len(stepCmds))
			stepCats := map[Category]int{}
			for _, c := range stepCmds {
				cat := ClassifyCommand(c.Tool, c.Summary, c.Detail, in.TargetHosts)
				st.Tools = append(st.Tools, c.Tool)
				stepCats[cat]++
			}
			if len(stepCmds) > 0 {
				// Dominant category by command count; ties resolve in
				// categoryOrder (target before analysis before paperwork).
				best := CatAnalysis
				bestN := -1
				for _, c := range categoryOrder {
					if n := stepCats[c]; n > bestN {
						best, bestN = c, n
					}
				}
				st.Category = best
				stepsWithCommands++
			} else {
				hasResult := false
				for _, a := range rows {
					if a.ID > prevUsageID && a.ID <= st.UsageActivityID && a.Kind == "result" {
						hasResult = true
						break
					}
				}
				if hasResult {
					st.Category = CatPaperwork
				} else {
					st.Category = CatAnalysis
				}
				stepsWithoutCommands++
			}
			if len(stepCmds) > 0 {
				n := int64(len(stepCmds))
				baseIn := st.InputTokens / n
				baseOut := st.OutputTokens / n
				for k, c := range stepCmds {
					shareIn, shareOut := baseIn, baseOut
					if k == len(stepCmds)-1 {
						shareIn += st.InputTokens - baseIn*n
						shareOut += st.OutputTokens - baseOut*n
					}
					cat := ClassifyCommand(c.Tool, c.Summary, c.Detail, in.TargetHosts)
					cs := catStats[cat]
					cs.Commands++
					cs.InputTokens += shareIn
					cs.OutputTokens += shareOut
					ws.Commands++
					ws.InputTokens += shareIn
					ws.OutputTokens += shareOut
					if cat == CatTarget {
						ws.TargetCommands++
					}
					key := c.Tool + "\x00" + string(cat)
					ts := toolStats[key]
					if ts == nil {
						ts = &ToolStat{Tool: c.Tool, Category: cat}
						toolStats[key] = ts
					}
					ts.Commands++
					ts.InputTokens += shareIn
					ts.OutputTokens += shareOut
					if c.IsError {
						ts.Errors++
						totalErrors++
					}
					commandLedger = append(commandLedger, Command{
						ID: c.ID, Worker: w, Tool: c.Tool, Category: cat,
						StepUsageID: st.UsageActivityID, InputTokens: shareIn, OutputTokens: shareOut, IsError: c.IsError,
					})
				}
			} else {
				catStats[st.Category].InputTokens += st.InputTokens
				catStats[st.Category].OutputTokens += st.OutputTokens
				ws.InputTokens += st.InputTokens
				ws.OutputTokens += st.OutputTokens
			}
			// cache reads are step-level; add to category/worker by step category
			catStats[st.Category].CacheReadTokens += st.CacheReadTokens
			catStats[st.Category].CacheWriteTokens += st.CacheWriteTokens
			ws.CacheReadTokens += st.CacheReadTokens
			ws.CacheWriteTokens += st.CacheWriteTokens
			catStats[st.Category].Steps++
			if st.InputTokens > ws.MaxContext {
				ws.MaxContext = st.InputTokens
			}
			steps = append(steps, *st)
			prevUsageID = st.UsageActivityID
		}

		for _, u := range usages {
			deltaIn := u.InputTokens - prevIn
			if deltaIn < 0 {
				deltaIn = u.InputTokens
			}
			deltaOut := u.OutputTokens - prevOut
			if deltaOut < 0 {
				deltaOut = u.OutputTokens
			}
			deltaCache := u.CacheReadTokens - prevCacheRead
			if deltaCache < 0 {
				deltaCache = u.CacheReadTokens
			}
			deltaWrite := u.CacheWriteTokens - prevCacheWrite
			if deltaWrite < 0 {
				deltaWrite = u.CacheWriteTokens
			}
			prevIn, prevOut, prevCacheRead, prevCacheWrite = u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens
			nonCached := deltaIn - deltaCache
			if nonCached < 0 {
				nonCached = 0
			}
			st := Step{
				Worker:           w,
				UsageActivityID:  u.ID,
				InputTokens:      deltaIn,
				OutputTokens:     deltaOut,
				CacheReadTokens:  deltaCache,
				CacheWriteTokens: deltaWrite,
				NonCachedInput:   nonCached,
			}
			if deltaIn > maxContext {
				maxContext = deltaIn
			}
			assign(&st)
		}
		// Trailing commands after the last usage row (in-flight/cut-off steps).
		for _, c := range commands {
			if c.ID <= prevUsageID {
				continue
			}
			cat := ClassifyCommand(c.Tool, c.Summary, c.Detail, in.TargetHosts)
			cs := catStats[cat]
			cs.Commands++
			key := c.Tool + "\x00" + string(cat)
			toolStats[key] = ensureTool(toolStats[key], c.Tool, cat)
			toolStats[key].Commands++
			if c.IsError {
				toolStats[key].Errors++
				totalErrors++
			}
			ws.Commands++
			if cat == CatTarget {
				ws.TargetCommands++
			}
			steps = append(steps, Step{
				Worker:       w,
				Category:     cat,
				Tools:        []string{c.Tool},
				Commands:     1,
				OutputTokens: 0,
			})
			catStats[cat].Steps++
			stepsWithCommands++
			commandLedger = append(commandLedger, Command{
				ID: c.ID, Worker: w, Tool: c.Tool, Category: cat, IsError: c.IsError,
			})
		}
	}

	// totals from command counts
	for _, c := range categoryOrder {
		cs := catStats[c]
		totalCommands += cs.Commands
	}
	// Recompute totals from steps (deltas) and command allocations.
	var sumIn, sumOut, sumCache, sumCacheWrite int64
	for _, st := range steps {
		sumIn += st.InputTokens
		sumOut += st.OutputTokens
		sumCache += st.CacheReadTokens
		sumCacheWrite += st.CacheWriteTokens
	}
	// category inputs are authoritative for command allocation; totalInput is
	// the sum of step deltas (includes zero-command steps).
	totalInput, totalOutput, totalCacheRead, totalCacheWrite = sumIn, sumOut, sumCache, sumCacheWrite
	// Confirmed findings.
	statusCounts := map[string]int{}
	confirmed := 0
	for _, f := range in.Findings {
		s := strings.ToLower(strings.TrimSpace(f.Status))
		statusCounts[s]++
		if s == "confirmed" {
			confirmed++
		}
	}

	// Cost: total from llm_usage, allocated proportionally by token share.
	var totalCost float64
	var llmIn, llmOut, llmCacheRead, llmCacheWrite int64
	for _, u := range in.LLMUsage {
		totalCost += u.CostUSD
		llmIn += u.InputTokens
		llmOut += u.OutputTokens
		llmCacheRead += u.CacheRead
		llmCacheWrite += u.CacheWrite
	}
	costAvailable := len(in.LLMUsage) > 0
	var weightTotal float64
	for _, st := range steps {
		weightTotal += float64(st.InputTokens + st.OutputTokens)
	}
	if weightTotal > 0 && totalCost > 0 {
		for i := range steps {
			w := float64(steps[i].InputTokens+steps[i].OutputTokens) / weightTotal
			steps[i].CostUSD = round4(totalCost * w)
		}
	}
	// Re-allocate cost to categories/workers by their input+output token shares.
	var tokenTotal int64
	for _, c := range categoryOrder {
		tokenTotal += catStats[c].InputTokens + catStats[c].OutputTokens
	}
	if tokenTotal > 0 && totalCost > 0 {
		for _, c := range categoryOrder {
			cs := catStats[c]
			share := float64(cs.InputTokens+cs.OutputTokens) / float64(tokenTotal)
			cs.CostUSD = round4(totalCost * share)
		}
		for _, ws := range workerStats {
			share := float64(ws.InputTokens+ws.OutputTokens) / float64(tokenTotal)
			ws.CostUSD = round4(totalCost * share)
		}
	}
	// Category averages and percentages.
	for _, c := range categoryOrder {
		cs := catStats[c]
		if totalCommands > 0 {
			cs.CommandPct = round2(100 * float64(cs.Commands) / float64(totalCommands))
		}
		if totalInput > 0 {
			cs.InputTokenPct = round2(100 * float64(cs.InputTokens) / float64(totalInput))
		}
		if cs.Steps > 0 {
			cs.AvgContextTokens = round1(float64(cs.InputTokens) / float64(cs.Steps))
		}
	}
	for _, ws := range workerStats {
		calls := 0
		for _, st := range steps {
			if st.Worker == ws.Worker {
				calls++
			}
		}
		if calls > 0 {
			ws.AvgContext = round1(float64(ws.InputTokens) / float64(calls))
		}
	}
	tools := make([]ToolStat, 0, len(toolStats))
	for _, ts := range toolStats {
		tools = append(tools, *ts)
	}
	sort.SliceStable(tools, func(i, j int) bool {
		if tools[i].InputTokens == tools[j].InputTokens {
			if tools[i].Commands == tools[j].Commands {
				if tools[i].Tool == tools[j].Tool {
					return tools[i].Category < tools[j].Category
				}
				return tools[i].Tool < tools[j].Tool
			}
			return tools[i].Commands > tools[j].Commands
		}
		return tools[i].InputTokens > tools[j].InputTokens
	})
	if len(tools) > 20 {
		tools = tools[:20]
	}
	workers := make([]WorkerStat, 0, len(workerStats))
	for _, ws := range workerStats {
		workers = append(workers, *ws)
	}
	sort.SliceStable(workers, func(i, j int) bool { return workers[i].InputTokens > workers[j].InputTokens })
	sort.SliceStable(steps, func(i, j int) bool {
		if steps[i].InputTokens == steps[j].InputTokens {
			return steps[i].OutputTokens > steps[j].OutputTokens
		}
		return steps[i].InputTokens > steps[j].InputTokens
	})
	allSteps := append([]Step(nil), steps...)
	sort.SliceStable(allSteps, func(i, j int) bool {
		if allSteps[i].Worker == allSteps[j].Worker {
			return allSteps[i].UsageActivityID < allSteps[j].UsageActivityID
		}
		return allSteps[i].Worker < allSteps[j].Worker
	})
	sort.SliceStable(commandLedger, func(i, j int) bool { return commandLedger[i].ID < commandLedger[j].ID })
	topSteps := steps
	if len(topSteps) > 15 {
		topSteps = topSteps[:15]
	}
	llmCalls := 0
	for _, a := range acts {
		if a.Kind == "usage" {
			llmCalls++
		}
	}
	t := Totals{
		Commands:             totalCommands,
		ToolErrors:           totalErrors,
		LLMCalls:             llmCalls,
		LLMUsageCalls:        len(in.LLMUsage),
		Steps:                len(steps),
		StepsWithCommands:    stepsWithCommands,
		StepsWithoutCommands: stepsWithoutCommands,
		InputTokens:          totalInput,
		OutputTokens:         totalOutput,
		CacheReadTokens:      totalCacheRead,
		CacheWriteTokens:     totalCacheWrite,
		LLMUsageInputTokens:  llmIn,
		LLMUsageOutputTokens: llmOut,
		LLMUsageCacheRead:    llmCacheRead,
		LLMUsageCacheWrite:   llmCacheWrite,
		CostUSD:              round4(totalCost),
		CostAvailable:        costAvailable,
		MaxContextPerCall:    maxContext,
		FindingTotal:         len(in.Findings),
		ConfirmedFindings:    confirmed,
		TargetTouchPct:       round2(100 * float64(catStats[CatTarget].Commands) / math.Max(1, float64(totalCommands))),
		TargetTokenSharePct:  round2(100 * float64(catStats[CatTarget].InputTokens) / math.Max(1, float64(totalInput))),
	}
	if totalCommands > 0 {
		t.ToolErrorPct = round2(100 * float64(totalErrors) / float64(totalCommands))
	}
	if llmCalls > 0 {
		t.AvgContextPerCall = round1(float64(totalInput) / float64(llmCalls))
	}
	if totalInput > 0 {
		t.CacheReadPct = round2(100 * float64(totalCacheRead) / float64(totalInput))
		t.CacheWritePct = round2(100 * float64(totalCacheWrite) / float64(totalInput))
	}
	if confirmed > 0 {
		t.InputTokensPerConfirmed = round1(float64(totalInput) / float64(confirmed))
		t.TotalTokensPerConfirmed = round1(float64(totalInput+totalOutput) / float64(confirmed))
		if costAvailable {
			t.CostPerConfirmed = round4(totalCost / float64(confirmed))
		}
	}
	categories := make([]CategoryStat, 0, len(categoryOrder))
	for _, c := range categoryOrder {
		categories = append(categories, *catStats[c])
	}
	notes := []string{
		"commands = tool_use rows; tokens are per-call deltas of cumulative activity.usage counters per worker",
		"multi-command LLM steps split that step's tokens equally across commands; cache reads are step-level",
		"step category = dominant command category (ties: target > analysis > paperwork > wait); zero-command steps go to analysis, or paperwork when the window contains a result",
		"cost from llm_usage is allocated by input+output token share; exact per-step cost is not stored",
	}
	if len(in.LLMUsage) > 0 {
		notes = append(notes, fmt.Sprintf("llm_usage total input=%d vs activity delta input=%d (ratio %.3f); cache_read=%d cache_write=%d",
			llmIn, totalInput, ratioOrZero(llmIn, totalInput), llmCacheRead, llmCacheWrite))
	}
	return Report{
		TaskID:       in.TaskID,
		Label:        in.Label,
		GeneratedAt:  now,
		TargetHosts:  append([]string(nil), in.TargetHosts...),
		Totals:       t,
		Categories:   categories,
		Workers:      workers,
		Tools:        tools,
		Commands:     commandLedger,
		Steps:        allSteps,
		TopSteps:     topSteps,
		FindingStats: statusCounts,
		Notes:        notes,
	}
}

func ensureTool(ts *ToolStat, tool string, cat Category) *ToolStat {
	if ts == nil {
		return &ToolStat{Tool: tool, Category: cat}
	}
	return ts
}

func ratioOrZero(a, b int64) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }
func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round4(v float64) float64 { return math.Round(v*10000) / 10000 }

// Markdown renders a compact post-run retro report.
func (r Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Obsidra retro — task %d", r.TaskID)
	if r.Label != "" {
		fmt.Fprintf(&b, " (%s)", r.Label)
	}
	fmt.Fprintf(&b, "\n\nGenerated %s", r.GeneratedAt.Format(time.RFC3339))
	if len(r.TargetHosts) > 0 {
		fmt.Fprintf(&b, " · target hosts: %s", strings.Join(r.TargetHosts, ", "))
	}
	b.WriteString("\n\n## Scoreboard\n\n")
	t := r.Totals
	fmt.Fprintf(&b, "- **Commands:** %d (tool errors %d, %.1f%%) · LLM calls: %d · steps: %d\n", t.Commands, t.ToolErrors, t.ToolErrorPct, t.LLMCalls, t.Steps)
	fmt.Fprintf(&b, "- **Tokens:** input %.1fM · output %.1fM · cache-read %.1fM (%.1f%% of input) · cache-write %.1fM (%.1f%%) · avg context/call %.0f · max context/call %d\n",
		float64(t.InputTokens)/1e6, float64(t.OutputTokens)/1e6, float64(t.CacheReadTokens)/1e6, t.CacheReadPct,
		float64(t.CacheWriteTokens)/1e6, t.CacheWritePct, t.AvgContextPerCall, t.MaxContextPerCall)
	if t.LLMUsageInputTokens > 0 {
		fmt.Fprintf(&b, "- **LLM usage (authoritative):** %d calls · input %.1fM · output %.1fM · cache-read %.1fM · cache-write %.1fM (activity delta ratio %.3f)\n",
			t.LLMUsageCalls, float64(t.LLMUsageInputTokens)/1e6, float64(t.LLMUsageOutputTokens)/1e6,
			float64(t.LLMUsageCacheRead)/1e6, float64(t.LLMUsageCacheWrite)/1e6, ratioOrZero(t.LLMUsageInputTokens, t.InputTokens))
	}
	if t.CostAvailable {
		fmt.Fprintf(&b, "- **Cost:** $%.2f\n", t.CostUSD)
	}
	fmt.Fprintf(&b, "- **Target touch:** %.1f%% of commands · %.1f%% of input tokens\n", t.TargetTouchPct, t.TargetTokenSharePct)
	fmt.Fprintf(&b, "- **Findings:** %d total · %d confirmed · input tokens/confirmed %.0f · total tokens/confirmed %.0f", t.FindingTotal, t.ConfirmedFindings, t.InputTokensPerConfirmed, t.TotalTokensPerConfirmed)
	if t.CostAvailable {
		fmt.Fprintf(&b, " · $%.2f/confirmed", t.CostPerConfirmed)
	}
	b.WriteString("\n\n## Categories\n\n")
	b.WriteString("| Category | Commands | Cmd % | Input tokens | Input % | Output | Cache-read | Cache-write | Steps | Avg context | Cost |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, c := range r.Categories {
		fmt.Fprintf(&b, "| %s | %d | %.1f%% | %.1fM | %.1f%% | %.1fM | %.1fM | %.1fM | %d | %.0f | $%.2f |\n",
			c.Category, c.Commands, c.CommandPct, float64(c.InputTokens)/1e6, c.InputTokenPct,
			float64(c.OutputTokens)/1e6, float64(c.CacheReadTokens)/1e6, float64(c.CacheWriteTokens)/1e6, c.Steps, c.AvgContextTokens, c.CostUSD)
	}
	b.WriteString("\n## Workers\n\n| Worker | Commands | Target cmds | Input | Output | Cache-read | Cache-write | Avg context | Max context | Cost |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, w := range r.Workers {
		fmt.Fprintf(&b, "| %s | %d | %d | %.1fM | %.1fM | %.1fM | %.1fM | %.0f | %d | $%.2f |\n",
			w.Worker, w.Commands, w.TargetCommands, float64(w.InputTokens)/1e6, float64(w.OutputTokens)/1e6,
			float64(w.CacheReadTokens)/1e6, float64(w.CacheWriteTokens)/1e6, w.AvgContext, w.MaxContext, w.CostUSD)
	}
	b.WriteString("\n## Top tools by input tokens\n\n| Tool | Category | Commands | Errors | Input | Output |\n|---|---|---:|---:|---:|---:|\n")
	for _, ts := range r.Tools {
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %.1fM | %.1fM |\n", ts.Tool, ts.Category, ts.Commands, ts.Errors, float64(ts.InputTokens)/1e6, float64(ts.OutputTokens)/1e6)
	}
	if len(r.TopSteps) > 0 {
		b.WriteString("\n## Most expensive steps\n\n| Worker | Step | Category | Commands | Input | Output | Cache-read | Cache-write | Cost |\n|---|---:|---|---:|---:|---:|---:|---:|---:|\n")
		for _, s := range r.TopSteps {
			fmt.Fprintf(&b, "| %s | %d | %s | %d (%s) | %d | %d | %d | %d | $%.2f |\n",
				s.Worker, s.UsageActivityID, s.Category, s.Commands, strings.Join(s.Tools, ","), s.InputTokens, s.OutputTokens,
				s.CacheReadTokens, s.CacheWriteTokens, s.CostUSD)
		}
	}
	if len(r.FindingStats) > 0 {
		b.WriteString("\n## Finding status\n\n")
		keys := make([]string, 0, len(r.FindingStats))
		for k := range r.FindingStats {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "- %s: %d\n", k, r.FindingStats[k])
		}
	}
	if len(r.Notes) > 0 {
		b.WriteString("\n## Method notes\n\n")
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
	}
	return b.String()
}
