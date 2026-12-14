package retro

import (
	"strings"
	"testing"
	"time"
)

func TestClassifyCommand(t *testing.T) {
	hosts := []string{"app.example.test"}
	bash := func(cmd string) string {
		return `Bash {"command":"` + cmd + `"}`
	}
	cases := []struct {
		name, tool, summary, detail string
		want                        Category
	}{
		{"http", "http_request", `GET /api/partner/v1/session`, "", CatTarget},
		{"browser", "browser_click", `{"ref":"e1"}`, "", CatTarget},
		{"mobile", "mobile_tap", "tap login", "", CatTarget},
		{"test-account", "obsidra_test_account", "create seeded partner", "", CatTarget},
		{"record", "record_fact", `{"summary":"payout observed"}`, "", CatPaperwork},
		{"prove", "prove_goal", `{"reason":"done"}`, "", CatPaperwork},
		{"steer", "steer_work", `{"worker":"work#1"}`, "", CatPaperwork},
		{"hint", "add_hint", `{"text":"try payout field"}`, "", CatPaperwork},
		{"sleep-tool", "sleep", "30", "", CatWait},
		{"browser-wait", "browser_wait", "wait for navigation", "", CatWait},
		{"curl", "Bash", bash("curl -s https://app.example.test/api/v1/status"), "", CatTarget},
		{"ffuf", "Bash", bash("ffuf -u https://app.example.test/FUZZ -w words"), "", CatTarget},
		{"python-url", "Bash", bash(`python3 -c 'import requests; requests.get("https://app.example.test")'`), "", CatTarget},
		{"python-host", "Bash", bash("python3 exploit.py app.example.test"), "", CatTarget},
		{"grep-host-is-analysis", "Bash", bash("grep -R app.example.test /tmp/out"), "", CatAnalysis},
		{"cat-is-analysis", "Bash", bash("cat /tmp/out"), "", CatAnalysis},
		{"sleep-bash", "Bash", bash("sleep 30"), "", CatWait},
		{"date-is-analysis", "Bash", bash("date -u"), "", CatAnalysis},
		{"unknown-list", "list_findings", `{}`, "", CatAnalysis},
		{"unknown-traffic", "traffic_get", `{"id":"x"}`, "", CatAnalysis},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyCommand(tc.tool, tc.summary, tc.detail, hosts); got != tc.want {
				t.Fatalf("ClassifyCommand(%q, %q) = %q, want %q", tc.tool, tc.summary, got, tc.want)
			}
		})
	}
}

func syntheticInput() Input {
	bash := func(cmd string) string { return `Bash {"command":"` + cmd + `"}` }
	return Input{
		TaskID:      80,
		Label:       "synthetic",
		TargetHosts: []string{"app.example.test"},
		Activities: []Activity{
			{ID: 1, Worker: "w1", Kind: "tool_use", Tool: "http_request", Summary: `GET /api/partner/v1/statement`, CreatedAt: timeZero},
			{ID: 2, Worker: "w1", Kind: "tool_result", Tool: "http_request", Summary: "200 payout BBCTF{secret-value}", CreatedAt: timeZero},
			{ID: 3, Worker: "w1", Kind: "usage", InputTokens: 1000, OutputTokens: 100, CacheReadTokens: 200, CacheWriteTokens: 50, CreatedAt: timeZero},
			{ID: 4, Worker: "w1", Kind: "tool_use", Tool: "record_fact", Summary: `{"summary":"payout observed"}`, CreatedAt: timeZero},
			{ID: 5, Worker: "w1", Kind: "tool_result", Tool: "record_fact", Summary: "ok", CreatedAt: timeZero},
			{ID: 6, Worker: "w1", Kind: "usage", InputTokens: 2400, OutputTokens: 240, CacheReadTokens: 500, CacheWriteTokens: 100, CreatedAt: timeZero},
			{ID: 7, Worker: "w1", Kind: "tool_use", Tool: "Bash", Summary: bash("sleep 30"), CreatedAt: timeZero},
			{ID: 8, Worker: "w1", Kind: "tool_use", Tool: "Bash", Summary: bash("grep -R foo /tmp/out"), CreatedAt: timeZero},
			{ID: 9, Worker: "w1", Kind: "usage", InputTokens: 3000, OutputTokens: 340, CacheReadTokens: 800, CacheWriteTokens: 150, CreatedAt: timeZero},
			{ID: 10, Worker: "w2", Kind: "tool_use", Tool: "http_request", Summary: `GET /api/partner/v1/commissions`, CreatedAt: timeZero},
			{ID: 11, Worker: "w2", Kind: "usage", InputTokens: 800, OutputTokens: 80, CacheReadTokens: 100, CacheWriteTokens: 20, CreatedAt: timeZero},
			{ID: 12, Worker: "w2", Kind: "tool_use", Tool: "record_fact", Summary: `{"summary":"trailing"}`, CreatedAt: timeZero},
		},
		Findings: []Finding{
			{ID: 1, Status: "confirmed", Name: "A", POELevel: 4},
			{ID: 2, Status: "pending", Name: "B"},
			{ID: 3, Status: "confirmed", Name: "C", POELevel: 2},
		},
		LLMUsage: []LLMUsage{
			{Worker: "w1", InputTokens: 3000, OutputTokens: 340, CacheRead: 800, CacheWrite: 150, CostUSD: 1.00},
			{Worker: "w2", InputTokens: 800, OutputTokens: 80, CacheRead: 100, CacheWrite: 20, CostUSD: 0.50},
		},
	}
}

func TestBuildReportTotalsAndAllocation(t *testing.T) {
	r := BuildReport(syntheticInput())
	tot := r.Totals
	if tot.Commands != 6 || tot.ToolErrors != 0 || tot.ToolErrorPct != 0 {
		t.Fatalf("commands/errors = %d/%d %.2f", tot.Commands, tot.ToolErrors, tot.ToolErrorPct)
	}
	if tot.LLMCalls != 4 || tot.LLMUsageCalls != 2 || tot.Steps != 5 || tot.StepsWithCommands != 5 || tot.StepsWithoutCommands != 0 {
		t.Fatalf("calls/steps = llm %d/%d usage %d steps %d with %d without %d",
			tot.LLMCalls, tot.LLMUsageCalls, tot.LLMUsageCalls, tot.Steps, tot.StepsWithCommands, tot.StepsWithoutCommands)
	}
	if tot.InputTokens != 3800 || tot.OutputTokens != 420 || tot.CacheReadTokens != 900 || tot.CacheWriteTokens != 170 {
		t.Fatalf("tokens in/out/cache r/w = %d/%d/%d/%d", tot.InputTokens, tot.OutputTokens, tot.CacheReadTokens, tot.CacheWriteTokens)
	}
	if tot.CacheReadPct != 23.68 || tot.CacheWritePct != 4.47 {
		t.Fatalf("cache pct read/write = %.2f/%.2f", tot.CacheReadPct, tot.CacheWritePct)
	}
	if tot.LLMUsageInputTokens != 3800 || tot.LLMUsageOutputTokens != 420 || tot.LLMUsageCacheRead != 900 || tot.LLMUsageCacheWrite != 170 {
		t.Fatalf("llm_usage totals = %+v", tot)
	}
	if tot.TargetTouchPct != 33.33 || tot.TargetTokenSharePct != 47.37 {
		t.Fatalf("target touch/token share = %.2f/%.2f", tot.TargetTouchPct, tot.TargetTokenSharePct)
	}
	if tot.AvgContextPerCall != 950 || tot.MaxContextPerCall != 1400 {
		t.Fatalf("avg/max context = %.1f/%d", tot.AvgContextPerCall, tot.MaxContextPerCall)
	}
	if tot.FindingTotal != 3 || tot.ConfirmedFindings != 2 {
		t.Fatalf("findings = %d/%d", tot.FindingTotal, tot.ConfirmedFindings)
	}
	if tot.InputTokensPerConfirmed != 1900 || tot.TotalTokensPerConfirmed != 2110 || tot.CostPerConfirmed != 0.75 {
		t.Fatalf("per confirmed = %.0f/%.0f/%.4f", tot.InputTokensPerConfirmed, tot.TotalTokensPerConfirmed, tot.CostPerConfirmed)
	}
	if tot.CostUSD != 1.5 || !tot.CostAvailable {
		t.Fatalf("cost = %.4f available=%v", tot.CostUSD, tot.CostAvailable)
	}
	wantCats := map[Category]CategoryStat{
		CatTarget:    {Commands: 2, InputTokens: 1800, OutputTokens: 180, CacheReadTokens: 300, CacheWriteTokens: 70, Steps: 2, CostUSD: 0.7038},
		CatAnalysis:  {Commands: 1, InputTokens: 300, OutputTokens: 50, CacheReadTokens: 300, CacheWriteTokens: 50, Steps: 1, CostUSD: 0.1244},
		CatPaperwork: {Commands: 2, InputTokens: 1400, OutputTokens: 140, CacheReadTokens: 300, CacheWriteTokens: 50, Steps: 2, CostUSD: 0.5474},
		CatWait:      {Commands: 1, InputTokens: 300, OutputTokens: 50, CacheReadTokens: 0, CacheWriteTokens: 0, Steps: 0, CostUSD: 0.1244},
	}
	for _, c := range r.Categories {
		want := wantCats[c.Category]
		if c.Commands != want.Commands || c.InputTokens != want.InputTokens || c.OutputTokens != want.OutputTokens ||
			c.CacheReadTokens != want.CacheReadTokens || c.CacheWriteTokens != want.CacheWriteTokens ||
			c.Steps != want.Steps || c.CostUSD != want.CostUSD {
			t.Fatalf("category %s = %+v, want %+v", c.Category, c, want)
		}
	}
	if tot.TargetTouchPct != 33.33 {
		t.Fatalf("target touch = %.2f", tot.TargetTouchPct)
	}
	// Every tool_use command is accounted for exactly once.
	var toolCmds int
	for _, tool := range r.Tools {
		toolCmds += tool.Commands
	}
	if toolCmds != 6 {
		t.Fatalf("tool commands = %d, want 6", toolCmds)
	}
	if len(r.Commands) != 6 || len(r.Steps) != 5 {
		t.Fatalf("full ledgers commands=%d steps=%d", len(r.Commands), len(r.Steps))
	}
	cmdCats := map[Category]int{}
	for _, c := range r.Commands {
		cmdCats[c.Category]++
	}
	if cmdCats[CatTarget] != 2 || cmdCats[CatAnalysis] != 1 || cmdCats[CatPaperwork] != 2 || cmdCats[CatWait] != 1 {
		t.Fatalf("command ledger categories = %v", cmdCats)
	}
	if r.Steps[0].UsageActivityID > r.Steps[1].UsageActivityID && r.Steps[0].Worker == r.Steps[1].Worker {
		t.Fatalf("steps not chronological within worker: %+v", r.Steps)
	}
	if len(r.Workers) != 2 || r.Workers[0].Worker != "w1" || r.Workers[0].MaxContext != 1400 || r.Workers[0].Commands != 4 {
		t.Fatalf("workers = %+v", r.Workers)
	}
	// The raw target secret in a tool result must never leak into the report.
	if md := r.Markdown(); strings.Contains(md, "BBCTF{") {
		t.Fatalf("markdown leaked flag material")
	}
	if md := r.Markdown(); !strings.Contains(md, "Target touch") || !strings.Contains(md, "cache-write") || !strings.Contains(md, "tokens/confirmed") {
		t.Fatalf("markdown missing scoreboard fields:\n%s", md)
	}
}

func TestBuildReportZeroCommandStepsAndCounterReset(t *testing.T) {
	in := Input{
		TaskID: 1,
		Activities: []Activity{
			{ID: 1, Worker: "planner", Kind: "tool_use", Tool: "http_request", Summary: "GET /x", CreatedAt: timeZero},
			{ID: 2, Worker: "planner", Kind: "usage", InputTokens: 1000, OutputTokens: 100, CreatedAt: timeZero},
			// No command between these two usage rows: planner-only step.
			{ID: 3, Worker: "planner", Kind: "result", Tool: "planner", Summary: "plan", CreatedAt: timeZero},
			{ID: 4, Worker: "planner", Kind: "usage", InputTokens: 1500, OutputTokens: 150, CreatedAt: timeZero},
			// One more bare call with no result: analysis fallback.
			{ID: 5, Worker: "planner", Kind: "usage", InputTokens: 1800, OutputTokens: 180, CreatedAt: timeZero},
			// Counter reset on a shrink: next absolute value is the delta.
			{ID: 6, Worker: "w2", Kind: "tool_use", Tool: "http_request", Summary: "GET /y", CreatedAt: timeZero},
			{ID: 7, Worker: "w2", Kind: "usage", InputTokens: 500, OutputTokens: 50, CreatedAt: timeZero},
			{ID: 8, Worker: "w2", Kind: "tool_use", Tool: "record_fact", Summary: "{}", CreatedAt: timeZero},
			{ID: 9, Worker: "w2", Kind: "usage", InputTokens: 200, OutputTokens: 20, CreatedAt: timeZero},
		},
	}
	r := BuildReport(in)
	if r.Totals.Steps != 5 || r.Totals.StepsWithCommands != 3 || r.Totals.StepsWithoutCommands != 2 {
		t.Fatalf("steps = %+v", r.Totals)
	}
	if r.Totals.InputTokens != 2500 || r.Totals.OutputTokens != 250 {
		t.Fatalf("delta tokens wrong: in=%d out=%d", r.Totals.InputTokens, r.Totals.OutputTokens)
	}
	// w2's reset step counts 200, not 200-500 or 700.
	var w2 WorkerStat
	for _, w := range r.Workers {
		if w.Worker == "w2" {
			w2 = w
		}
	}
	if w2.InputTokens != 700 || w2.Commands != 2 || w2.AvgContext != 350 {
		t.Fatalf("w2 reset handling = %+v", w2)
	}
	// planner: one command step + zero-command result step (paperwork) + zero-command bare call (analysis).
	var plannerPaperwork, plannerAnalysis int
	for _, c := range r.Categories {
		if c.Category == CatPaperwork {
			plannerPaperwork = c.Steps
		}
		if c.Category == CatAnalysis {
			plannerAnalysis = c.Steps
		}
	}
	if plannerPaperwork != 2 || plannerAnalysis != 1 { // paperwork: planner result step + w2 record step; analysis: planner bare call
		t.Fatalf("zero-command categories paperwork=%d analysis=%d", plannerPaperwork, plannerAnalysis)
	}
}

var timeZero = time.Time{}
