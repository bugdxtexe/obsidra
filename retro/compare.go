package retro

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// CompareRow is one base-vs-new metric row. Delta = New - Base. DeltaPct is
// relative to Base and nil when Base is zero.
type CompareRow struct {
	Metric   string   `json:"metric"`
	Unit     string   `json:"unit"`
	Base     float64  `json:"base"`
	New      float64  `json:"new"`
	Delta    float64  `json:"delta"`
	DeltaPct *float64 `json:"delta_pct,omitempty"`
}

// Comparison is the raw A/B ledger comparison between two retro reports. The
// bench driver owns outcome/flag comparison; this owns cost, context, cache,
// target-touch, findings and per-worker lane spend.
type Comparison struct {
	BaseTaskID  int64        `json:"base_task_id"`
	NewTaskID   int64        `json:"new_task_id"`
	BaseLabel   string       `json:"base_label,omitempty"`
	NewLabel    string       `json:"new_label,omitempty"`
	GeneratedAt time.Time    `json:"generated_at"`
	Rows        []CompareRow `json:"rows"`
	Notes       []string     `json:"notes,omitempty"`
}

func cmpRow(metric, unit string, base, nw float64) CompareRow {
	d := nw - base
	row := CompareRow{Metric: metric, Unit: unit, Base: base, New: nw, Delta: d}
	if base != 0 {
		pct := d / math.Abs(base) * 100
		pct = math.Round(pct*10) / 10
		row.DeltaPct = &pct
	}
	return row
}

func categoryTotal(r Report, cat Category) CategoryStat {
	for _, c := range r.Categories {
		if c.Category == cat {
			return c
		}
	}
	return CategoryStat{Category: cat}
}

// Compare builds the deterministic ledger comparison. Rows are ordered:
// findings -> cost/tokens/cache -> calls/commands/errors -> context/target ->
// per-category input tokens -> per-worker input tokens (union, largest first,
// capped at 15).
func Compare(base, newer Report) Comparison {
	c := Comparison{
		BaseTaskID:  base.TaskID,
		NewTaskID:   newer.TaskID,
		BaseLabel:   base.Label,
		NewLabel:    newer.Label,
		GeneratedAt: time.Now().UTC(),
	}
	b, n := base.Totals, newer.Totals
	c.Rows = append(c.Rows,
		cmpRow("Confirmed findings", "count", float64(b.ConfirmedFindings), float64(n.ConfirmedFindings)),
		cmpRow("Findings total", "count", float64(b.FindingTotal), float64(n.FindingTotal)),
		cmpRow("Cost USD", "usd", b.CostUSD, n.CostUSD),
		cmpRow("Input tokens", "tokens", float64(b.InputTokens), float64(n.InputTokens)),
		cmpRow("Output tokens", "tokens", float64(b.OutputTokens), float64(n.OutputTokens)),
		cmpRow("Cache-read share", "%", b.CacheReadPct, n.CacheReadPct),
		cmpRow("Cache-write share", "%", b.CacheWritePct, n.CacheWritePct),
		cmpRow("LLM calls", "count", float64(b.LLMUsageCalls), float64(n.LLMUsageCalls)),
		cmpRow("Commands", "count", float64(b.Commands), float64(n.Commands)),
		cmpRow("Tool errors", "count", float64(b.ToolErrors), float64(n.ToolErrors)),
		cmpRow("Avg context/call", "tokens", b.AvgContextPerCall, n.AvgContextPerCall),
		cmpRow("Max context/call", "tokens", float64(b.MaxContextPerCall), float64(n.MaxContextPerCall)),
		cmpRow("Target touch", "%", b.TargetTouchPct, n.TargetTouchPct),
		cmpRow("Target token share", "%", b.TargetTokenSharePct, n.TargetTokenSharePct),
		cmpRow("Input tokens/confirmed", "tokens", b.InputTokensPerConfirmed, n.InputTokensPerConfirmed),
		cmpRow("Cost/confirmed", "usd", b.CostPerConfirmed, n.CostPerConfirmed),
	)
	for _, cat := range categoryOrder {
		bc, nc := categoryTotal(base, cat), categoryTotal(newer, cat)
		c.Rows = append(c.Rows,
			cmpRow("Category input tokens: "+string(cat), "tokens", float64(bc.InputTokens), float64(nc.InputTokens)),
			cmpRow("Category cost: "+string(cat), "usd", bc.CostUSD, nc.CostUSD),
		)
	}
	// Worker lanes: union; keep lanes with any commands/tokens/cost, sorted by
	// max input tokens (base or new), capped to keep the table readable.
	bw, nw := map[string]WorkerStat{}, map[string]WorkerStat{}
	names := map[string]bool{}
	for _, w := range base.Workers {
		bw[w.Worker] = w
		names[w.Worker] = true
	}
	for _, w := range newer.Workers {
		nw[w.Worker] = w
		names[w.Worker] = true
	}
	var workers []string
	for name := range names {
		workers = append(workers, name)
	}
	sort.Slice(workers, func(i, j int) bool {
		mi := maxInt64(bw[workers[i]].InputTokens, nw[workers[i]].InputTokens)
		mj := maxInt64(bw[workers[j]].InputTokens, nw[workers[j]].InputTokens)
		if mi != mj {
			return mi > mj
		}
		return workers[i] < workers[j]
	})
	const maxWorkerRows = 15
	for i, name := range workers {
		if i >= maxWorkerRows {
			c.Notes = append(c.Notes, fmt.Sprintf("%d lower-spend worker lanes omitted", len(workers)-maxWorkerRows))
			break
		}
		wb, wn := bw[name], nw[name]
		c.Rows = append(c.Rows,
			cmpRow("Worker input tokens: "+name, "tokens", float64(wb.InputTokens), float64(wn.InputTokens)),
			cmpRow("Worker cost: "+name, "usd", wb.CostUSD, wn.CostUSD),
		)
	}
	return c
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func formatCompareValue(v float64, unit string) string {
	switch unit {
	case "usd":
		return fmt.Sprintf("$%.2f", v)
	case "%":
		return fmt.Sprintf("%.1f%%", v)
	case "tokens":
		if math.Abs(v) >= 1_000_000 {
			return fmt.Sprintf("%.2fM", v/1_000_000)
		}
		if math.Abs(v) >= 10_000 {
			return fmt.Sprintf("%.1fk", v/1_000)
		}
		return fmt.Sprintf("%.0f", v)
	default:
		return fmt.Sprintf("%.0f", v)
	}
}

func formatCompareDelta(d float64, unit string) string {
	sign := "+"
	if d < 0 {
		sign = "-"
	}
	return sign + formatCompareValue(math.Abs(d), unit)
}

// Markdown renders the comparison as a compact base-vs-new table.
func (c Comparison) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Obsidra retro A/B — task %d vs task %d\n\n", c.BaseTaskID, c.NewTaskID)
	baseLabel, newLabel := c.BaseLabel, c.NewLabel
	if baseLabel == "" {
		baseLabel = fmt.Sprintf("task %d", c.BaseTaskID)
	}
	if newLabel == "" {
		newLabel = fmt.Sprintf("task %d", c.NewTaskID)
	}
	fmt.Fprintf(&b, "Generated %s · base: %s · new: %s\n\n", c.GeneratedAt.UTC().Format(time.RFC3339), baseLabel, newLabel)
	fmt.Fprintln(&b, "| Metric | Base | New | Δ | Δ% |")
	fmt.Fprintln(&b, "|---|---:|---:|---:|---:|")
	for _, row := range c.Rows {
		pct := "—"
		if row.DeltaPct != nil {
			pct = fmt.Sprintf("%+.1f%%", *row.DeltaPct)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
			row.Metric, formatCompareValue(row.Base, row.Unit), formatCompareValue(row.New, row.Unit),
			formatCompareDelta(row.Delta, row.Unit), pct)
	}
	if len(c.Notes) > 0 {
		b.WriteString("\n")
		for _, note := range c.Notes {
			fmt.Fprintf(&b, "- %s\n", note)
		}
	}
	return b.String()
}
