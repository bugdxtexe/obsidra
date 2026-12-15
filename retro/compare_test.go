package retro

import (
	"math"
	"strings"
	"testing"
)

func testReport(taskID int64, confirmed int, cost float64) Report {
	return Report{
		TaskID: taskID,
		Label:  "t",
		Totals: Totals{
			Commands: 100, ToolErrors: 10, LLMUsageCalls: 50,
			InputTokens: 1_000_000, OutputTokens: 100_000,
			CacheReadPct: 50, CacheWritePct: 2, CostUSD: cost,
			AvgContextPerCall: 20000, MaxContextPerCall: 50000,
			FindingTotal: confirmed, ConfirmedFindings: confirmed,
			TargetTouchPct: 30, TargetTokenSharePct: 40,
			InputTokensPerConfirmed: 1_000_000 / float64(confirmed),
			CostPerConfirmed:        cost / float64(confirmed),
		},
		Categories: []CategoryStat{
			{Category: CatTarget, InputTokens: 400_000, CostUSD: cost * 0.4},
			{Category: CatAnalysis, InputTokens: 500_000, CostUSD: cost * 0.5},
			{Category: CatPaperwork, InputTokens: 100_000, CostUSD: cost * 0.1},
		},
		Workers: []WorkerStat{
			{Worker: "planner", InputTokens: 500_000, CostUSD: cost * 0.5},
			{Worker: "work#1", InputTokens: 300_000, CostUSD: cost * 0.3},
		},
	}
}

func rowByMetric(t *testing.T, c Comparison, metric string) CompareRow {
	t.Helper()
	for _, r := range c.Rows {
		if r.Metric == metric {
			return r
		}
	}
	t.Fatalf("comparison missing row %q", metric)
	return CompareRow{}
}

func TestCompareBuildsDeltasAndMarkdown(t *testing.T) {
	base := testReport(81, 1, 4.00)
	newer := testReport(90, 2, 6.00)
	newer.Totals.ToolErrors = 4
	newer.Totals.CacheReadPct = 70
	newer.Workers = append(newer.Workers, WorkerStat{Worker: "cold_validator", InputTokens: 20_000, CostUSD: 0.05})
	c := Compare(base, newer)
	if c.BaseTaskID != 81 || c.NewTaskID != 90 {
		t.Fatalf("ids = %d/%d", c.BaseTaskID, c.NewTaskID)
	}
	conf := rowByMetric(t, c, "Confirmed findings")
	if conf.Base != 1 || conf.New != 2 || conf.Delta != 1 || conf.DeltaPct == nil || *conf.DeltaPct != 100 {
		t.Fatalf("confirmed row = %+v", conf)
	}
	cost := rowByMetric(t, c, "Cost USD")
	if cost.Delta != 2 || cost.DeltaPct == nil || *cost.DeltaPct != 50 {
		t.Fatalf("cost row = %+v", cost)
	}
	cpc := rowByMetric(t, c, "Cost/confirmed")
	if math.Abs(cpc.Base-4) > 1e-9 || math.Abs(cpc.New-3) > 1e-9 || cpc.DeltaPct == nil || math.Abs(*cpc.DeltaPct+25) > 1e-9 {
		t.Fatalf("cost/confirmed row = %+v", cpc)
	}
	if r := rowByMetric(t, c, "Tool errors"); r.Delta != -6 || r.DeltaPct == nil || *r.DeltaPct != -60 {
		t.Fatalf("tool errors row = %+v", r)
	}
	if r := rowByMetric(t, c, "Worker input tokens: cold_validator"); r.Base != 0 || r.Delta != 20000 || r.DeltaPct != nil {
		t.Fatalf("cold_validator row = %+v", r)
	}
	if r := rowByMetric(t, c, "Category input tokens: target"); r.Base != 400000 || r.New != 400000 || r.Delta != 0 {
		t.Fatalf("category row = %+v", r)
	}
	md := c.Markdown()
	for _, want := range []string{
		"# Obsidra retro A/B — task 81 vs task 90",
		"| Confirmed findings | 1 | 2 | +1 | +100.0% |",
		"| Cost/confirmed | $4.00 | $3.00 | -$1.00 | -25.0% |",
		"| Tool errors | 10 | 4 | -6 | -60.0% |",
		"Worker input tokens: cold_validator",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	// Zero-base rows have no percentage.
	zeroBase := testReport(1, 1, 1)
	zeroBase.Totals.ToolErrors = 0
	zeroBase.Totals.CacheReadPct = 0
	c2 := Compare(zeroBase, newer)
	if r := rowByMetric(t, c2, "Tool errors"); r.Base != 0 || r.DeltaPct != nil {
		t.Fatalf("zero-base delta pct = %+v", r)
	}
}

func TestCompareWorkerRowsAreCapped(t *testing.T) {
	base := testReport(1, 1, 1)
	base.Workers = nil
	for i := 0; i < 20; i++ {
		base.Workers = append(base.Workers, WorkerStat{Worker: "w" + string(rune('a'+i)), InputTokens: int64(1000 + i), CostUSD: 0.01})
	}
	c := Compare(base, testReport(2, 1, 1))
	count := 0
	for _, r := range c.Rows {
		if strings.HasPrefix(r.Metric, "Worker input tokens: ") {
			count++
		}
	}
	if count != 15 {
		t.Fatalf("worker rows = %d, want cap 15", count)
	}
	if len(c.Notes) == 0 || !strings.Contains(c.Notes[0], "omitted") {
		t.Fatalf("missing cap note: %v", c.Notes)
	}
}
