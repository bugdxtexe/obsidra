package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// FactSubtypeFlagGap marks a planner flag-gap ledger entry: one missing flag or
// bug the goal still requires, with its mechanism hypothesis, motivating
// evidence, next decisive test and kill criterion. Stored as a fact node (the
// same pattern as chain checkpoints) so it survives rounds and is visible to
// node_detail/list_facts; the latest node per gap key wins.
const FactSubtypeFlagGap = "flag_gap"

// FlagGapEntry is one row of the planner's flag-gap ledger.
type FlagGapEntry struct {
	Gap           string `json:"gap"`
	Hypothesis    string `json:"hypothesis"`
	Evidence      string `json:"evidence"`
	NextTest      string `json:"next_test"`
	KillCriterion string `json:"kill_criterion"`
	Status        string `json:"status"` // open | testing | killed | confirmed
}

func normalizeFlagGapStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "open":
		return "open"
	case "testing", "in_progress", "in-progress":
		return "testing"
	case "killed", "dead", "closed", "exhausted":
		return "killed"
	case "confirmed", "found", "proven", "solved":
		return "confirmed"
	}
	return ""
}

// Validate enforces the ledger contract: every open entry names the gap and
// carries a mechanism hypothesis, the next decisive test and the kill criterion
// that retires it. Closing an entry (killed/confirmed) only needs the gap key.
func (e FlagGapEntry) Validate() error {
	if strings.TrimSpace(e.Gap) == "" {
		return fmt.Errorf("gap is required: a short stable key for the missing flag or bug (e.g. \"flag 2\" or \"estate peer gate\")")
	}
	st := normalizeFlagGapStatus(e.Status)
	if st == "" {
		return fmt.Errorf("status must be open, testing, killed or confirmed")
	}
	if st == "confirmed" || st == "killed" {
		return nil
	}
	if strings.TrimSpace(e.Hypothesis) == "" {
		return fmt.Errorf("hypothesis is required: the mechanism you believe yields this missing flag/bug")
	}
	if strings.TrimSpace(e.NextTest) == "" {
		return fmt.Errorf("next_test is required: the next decisive request/experiment that moves this gap")
	}
	if strings.TrimSpace(e.KillCriterion) == "" {
		return fmt.Errorf("kill_criterion is required: the observable result that would retire this hypothesis")
	}
	return nil
}

func (e FlagGapEntry) normalized() FlagGapEntry {
	e.Gap = strings.TrimSpace(e.Gap)
	e.Hypothesis = strings.TrimSpace(e.Hypothesis)
	e.Evidence = strings.TrimSpace(e.Evidence)
	e.NextTest = strings.TrimSpace(e.NextTest)
	e.KillCriterion = strings.TrimSpace(e.KillCriterion)
	e.Status = normalizeFlagGapStatus(e.Status)
	if e.Status == "" {
		e.Status = "open"
	}
	return e
}

func (e FlagGapEntry) CompactSummary() string {
	return fmt.Sprintf("Flag gap %q [%s]: %s -> next: %s | kill: %s",
		clipCoverageRunes(e.Gap, 60), e.Status, clipCoverageRunes(e.Hypothesis, 140),
		clipCoverageRunes(e.NextTest, 120), clipCoverageRunes(e.KillCriterion, 100))
}

// ParseFlagGapNode extracts a ledger entry from a fact node if present.
func ParseFlagGapNode(n *db.Node) (FlagGapEntry, bool) {
	if n == nil || n.Kind != db.KindFact || len(n.Payload) == 0 {
		return FlagGapEntry{}, false
	}
	var p struct {
		Subtype       string `json:"subtype"`
		Gap           string `json:"gap"`
		Hypothesis    string `json:"hypothesis"`
		Evidence      string `json:"evidence"`
		NextTest      string `json:"next_test"`
		KillCriterion string `json:"kill_criterion"`
		Status        string `json:"status"`
	}
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != FactSubtypeFlagGap || strings.TrimSpace(p.Gap) == "" {
		return FlagGapEntry{}, false
	}
	e := FlagGapEntry{Gap: p.Gap, Hypothesis: p.Hypothesis, Evidence: p.Evidence,
		NextTest: p.NextTest, KillCriterion: p.KillCriterion, Status: p.Status}.normalized()
	return e, true
}

// flagGapLedgerRow is one returned ledger entry with the fact node it came from.
type flagGapLedgerRow struct {
	FlagGapEntry
	NodeID int64 `json:"node_id"`
}

// flagGapLedgerRows returns the latest entry per gap key: open/testing entries
// first (newest first), then killed/confirmed. limit<=0 returns everything.
func (t *ToolSet) flagGapLedgerRows(limit int) []flagGapLedgerRow {
	if t == nil || t.ts == nil {
		return nil
	}
	facts, err := t.ts.ListByKind(db.KindFact, 800) // newest first
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	rows := make([]flagGapLedgerRow, 0, 8)
	for _, n := range facts {
		e, ok := ParseFlagGapNode(n)
		if !ok {
			continue
		}
		key := strings.ToLower(e.Gap)
		if seen[key] {
			continue
		}
		seen[key] = true
		rows = append(rows, flagGapLedgerRow{FlagGapEntry: e, NodeID: n.ID})
	}
	openRank := func(s string) int {
		if s == "open" || s == "testing" {
			return 0
		}
		return 1
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ri, rj := openRank(rows[i].Status), openRank(rows[j].Status)
		if ri != rj {
			return ri < rj
		}
		return rows[i].NodeID > rows[j].NodeID
	})
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

// flagGapCounts returns open, killed and confirmed counts over the latest entry
// per gap key.
func (t *ToolSet) flagGapCounts() (open, killed, confirmed int) {
	for _, r := range t.flagGapLedgerRows(0) {
		switch r.Status {
		case "killed":
			killed++
		case "confirmed":
			confirmed++
		default:
			open++
		}
	}
	return
}

func (t *ToolSet) flagGapLedger() actool.CoreTool {
	return t.readExpTool("flag_gap_ledger",
		"Read the planner's flag-gap ledger: the latest entry per missing flag/bug (gap key, mechanism hypothesis, evidence, next decisive test, kill criterion, status). Call it at the start of a round while the goal is unmet; dispatch the next_test of open entries first, never re-dispatch a killed gap, and update entries with record_flag_gap.",
		obj(map[string]any{
			"limit":  intp("maximum entries to return (default 20, max 50)"),
			"status": str("optional filter: open | testing | killed | confirmed"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Status string `json:"status"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 20
			}
			if limit > 50 {
				limit = 50
			}
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("flag_gap_ledger needs a task-bound exploration store and task id"), nil
			}
			want := ""
			if strings.TrimSpace(a.Status) != "" {
				want = normalizeFlagGapStatus(a.Status)
				if want == "" {
					return actool.Errorf("status must be open, testing, killed or confirmed"), nil
				}
			}
			rows := t.flagGapLedgerRows(0)
			out := make([]flagGapLedgerRow, 0, len(rows))
			for _, r := range rows {
				if want != "" && r.Status != want {
					continue
				}
				out = append(out, r)
			}
			total := len(out)
			if len(out) > limit {
				out = out[:limit]
			}
			open, killed, confirmed := t.flagGapCounts()
			return jsonResult(map[string]any{
				"entries":   out,
				"total":     total,
				"open":      open,
				"killed":    killed,
				"confirmed": confirmed,
				"note":      "One entry per missing flag/bug. Dispatch the next_test of open entries first; never re-dispatch a killed gap; update an entry with record_flag_gap (same gap key) as evidence lands, and mark it confirmed when the bug is proven.",
			})
		})
}

func (t *ToolSet) recordFlagGap() actool.CoreTool {
	return t.writeExpTool("record_flag_gap",
		"Upsert one entry of the planner's flag-gap ledger: a missing flag or bug the goal still requires, with the mechanism hypothesis, the evidence motivating it, the next decisive test, and the kill criterion. Call it while the goal is unmet - one entry per missing flag/bug - and update the entry (same gap key) as evidence lands. status=confirmed closes it as a proven bug; status=killed closes it when the kill criterion is met (never re-dispatch a killed gap).",
		obj(map[string]any{
			"gap":            str("stable key for the missing flag/bug, e.g. \"flag 2\" or \"estate peer gate\""),
			"hypothesis":     str("mechanism hypothesis: what you believe yields this missing flag/bug"),
			"evidence":       str("the evidence that motivates the hypothesis (facts, exchange ids, response quotes)"),
			"next_test":      str("the next decisive request/experiment that moves this gap"),
			"kill_criterion": str("the observable result that would retire this hypothesis"),
			"status":         map[string]any{"type": "string", "enum": []string{"open", "testing", "killed", "confirmed"}, "description": "ledger state (default open)"},
		}, "gap"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var e FlagGapEntry
			if err := json.Unmarshal(in, &e); err != nil {
				return actool.Errorf("record_flag_gap: invalid JSON: " + err.Error()), nil
			}
			e = e.normalized()
			if err := e.Validate(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("record_flag_gap needs a task-bound exploration store and task id"), nil
			}
			payload := map[string]any{
				"subtype":        FactSubtypeFlagGap,
				"gap":            e.Gap,
				"hypothesis":     e.Hypothesis,
				"evidence":       e.Evidence,
				"next_test":      e.NextTest,
				"kill_criterion": e.KillCriterion,
				"status":         e.Status,
				"summary":        e.CompactSummary(),
				"confidence":     "inferred",
			}
			id, err := t.ts.AddNode(db.KindFact, payload, 7, "confirmed", t.worker, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			open, killed, confirmed := t.flagGapCounts()
			return jsonResult(map[string]any{
				"node_id":   id,
				"entry":     e,
				"open":      open,
				"killed":    killed,
				"confirmed": confirmed,
				"summary":   e.CompactSummary(),
			})
		})
}
