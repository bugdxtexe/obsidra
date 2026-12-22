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

// The threat-model and assumption ledgers are fact nodes (the same storage
// pattern the chain checkpoint and the retired flag-gap ledger used) so they
// survive rounds and are visible to node_detail/list_facts. The latest node per
// key wins.
//
// Why these exist (Gablewrick r4 postmortem): the planner kept a flat gap list
// whose only terminal states were confirmed/killed. A direction that depended on
// a value nobody could guess yet (an estate peer enrolment record, a release
// credential) was "killed" after a failed guess sweep and never revisited, and
// no artifact recorded the model of the target that would have said where the
// value could come from. Threat-model rows say what the target is made of;
// assumption rows say what we believe and how it could be falsified or reopened.
const (
	// FactSubtypeThreatModel marks a row of the target model: an actor, asset,
	// trust boundary, flow or proof-trigger condition.
	FactSubtypeThreatModel = "threat_model"
	// FactSubtypeAssumption marks an explicit belief about the target with its
	// provenance, falsifier and reopen triggers.
	FactSubtypeAssumption = "assumption"
)

var threatModelSections = map[string]bool{
	"actor": true, "asset": true, "boundary": true, "flow": true, "trigger": true,
}

var threatModelStatuses = map[string]bool{"assumed": true, "verified": true}

var assumptionStatuses = map[string]bool{
	"assumed": true, "verified": true, "refuted": true, "needs_source": true,
}

func normalizeThreatModelSection(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "actor", "actors":
		return "actor"
	case "asset", "assets":
		return "asset"
	case "boundary", "boundaries", "trust_boundary", "trust-boundary":
		return "boundary"
	case "flow", "flows":
		return "flow"
	case "trigger", "triggers", "proof_trigger", "proof-trigger", "trigger_condition":
		return "trigger"
	}
	return ""
}

func normalizeThreatModelStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "assumed", "open", "hypothesis":
		return "assumed"
	case "verified", "confirmed", "proven":
		return "verified"
	}
	return ""
}

func normalizeAssumptionStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "assumed", "open":
		return "assumed"
	case "verified", "confirmed", "proven":
		return "verified"
	case "refuted", "false", "disproven":
		return "refuted"
	case "needs_source", "needs-source", "blocked", "value_gated", "value-gated", "needs_value":
		return "needs_source"
	}
	return ""
}

// ThreatModelEntry is one row of the target model.
type ThreatModelEntry struct {
	Section   string   `json:"section"`   // actor | asset | boundary | flow | trigger
	Key       string   `json:"key"`       // stable key; add_intent model_ref cites it
	Statement string   `json:"statement"` // what the model claims about the target
	Evidence  string   `json:"evidence"`  // facts / exchange ids backing it
	Status    string   `json:"status"`    // assumed | verified
	Refs      []string `json:"refs,omitempty"`
	ReopenOn  string   `json:"reopen_on,omitempty"`
}

func (e ThreatModelEntry) normalized() ThreatModelEntry {
	e.Section = normalizeThreatModelSection(e.Section)
	e.Key = strings.ToLower(strings.TrimSpace(e.Key))
	e.Statement = strings.TrimSpace(e.Statement)
	e.Evidence = strings.TrimSpace(e.Evidence)
	e.Status = normalizeThreatModelStatus(e.Status)
	if e.Status == "" {
		e.Status = "assumed"
	}
	e.ReopenOn = strings.TrimSpace(e.ReopenOn)
	return e
}

// Validate enforces the row contract: every row names its section and key and
// states what the model claims; a verified row must carry its evidence.
func (e ThreatModelEntry) Validate() error {
	if e.Section == "" {
		return fmt.Errorf("section is required: actor | asset | boundary | flow | trigger")
	}
	if e.Key == "" {
		return fmt.Errorf("key is required: a short stable key for this model row (e.g. \"estate_edge\", \"flow:supersedes\", \"trigger:supersede_other_owner\")")
	}
	if e.Statement == "" {
		return fmt.Errorf("statement is required: what the model claims about the target")
	}
	if e.Status == "" {
		return fmt.Errorf("status must be assumed or verified")
	}
	if e.Status == "verified" && e.Evidence == "" {
		return fmt.Errorf("a verified row needs evidence (facts, exchange ids or response quotes)")
	}
	return nil
}

func (e ThreatModelEntry) Compact() string {
	ev := ""
	if e.Evidence != "" {
		ev = " | evidence: " + clipCoverageRunes(e.Evidence, 90)
	}
	return fmt.Sprintf("%s/%s [%s]: %s%s", e.Section, e.Key, e.Status, clipCoverageRunes(e.Statement, 180), ev)
}

// AssumptionEntry is one row of the assumption ledger: an explicit belief about
// the target that is not a vulnerability hypothesis.
type AssumptionEntry struct {
	Claim      string `json:"claim"`      // stable key, e.g. "estate_peer_record_source"
	Status     string `json:"status"`     // assumed | verified | refuted | needs_source
	Provenance string `json:"provenance"` // where the value could come from: producer | leak | transport | timing | unknown
	Falsifier  string `json:"falsifier"`  // observable result that would refute the claim
	Evidence   string `json:"evidence"`
	ReopenOn   string `json:"reopen_on"` // comma-separated artifacts/keywords that reopen this claim when they appear
}

func (e AssumptionEntry) normalized() AssumptionEntry {
	e.Claim = strings.ToLower(strings.TrimSpace(e.Claim))
	e.Status = normalizeAssumptionStatus(e.Status)
	if e.Status == "" {
		e.Status = "assumed"
	}
	e.Provenance = strings.TrimSpace(e.Provenance)
	e.Falsifier = strings.TrimSpace(e.Falsifier)
	e.Evidence = strings.TrimSpace(e.Evidence)
	e.ReopenOn = strings.TrimSpace(e.ReopenOn)
	return e
}

// Validate enforces the assumption contract: a claim names its key; an assumed
// claim carries a falsifier (what observation would refute it); a needs_source
// claim names the provenance it is waiting for (or "unknown"); verified and
// refuted claims carry the evidence that settled them.
func (e AssumptionEntry) Validate() error {
	if e.Claim == "" {
		return fmt.Errorf("claim is required: a short stable key for the belief (e.g. \"estate_peer_record_source\")")
	}
	switch e.Status {
	case "assumed":
		if e.Falsifier == "" {
			return fmt.Errorf("falsifier is required for an assumed claim: the observable result that would refute it")
		}
	case "needs_source":
		if e.Provenance == "" {
			return fmt.Errorf("provenance is required for needs_source: the source class you are waiting for (producer | leak | transport | timing | unknown)")
		}
	case "verified", "refuted":
		if e.Evidence == "" {
			return fmt.Errorf("evidence is required when marking an assumption %s", e.Status)
		}
	}
	return nil
}

func (e AssumptionEntry) Compact() string {
	return fmt.Sprintf("%s [%s]: provenance=%s falsifier=%s evidence=%s reopen_on=%s",
		clipCoverageRunes(e.Claim, 60), e.Status, clipCoverageRunes(e.Provenance, 80),
		clipCoverageRunes(e.Falsifier, 110), clipCoverageRunes(e.Evidence, 90), clipCoverageRunes(e.ReopenOn, 70))
}

// ParseThreatModelNode extracts a threat-model row from a fact node.
func ParseThreatModelNode(n *db.Node) (ThreatModelEntry, bool) {
	if n == nil || n.Kind != db.KindFact || len(n.Payload) == 0 {
		return ThreatModelEntry{}, false
	}
	var p struct {
		Subtype   string   `json:"subtype"`
		Section   string   `json:"section"`
		Key       string   `json:"key"`
		Statement string   `json:"statement"`
		Evidence  string   `json:"evidence"`
		Status    string   `json:"status"`
		Refs      []string `json:"refs"`
		ReopenOn  string   `json:"reopen_on"`
	}
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != FactSubtypeThreatModel || strings.TrimSpace(p.Key) == "" {
		return ThreatModelEntry{}, false
	}
	e := ThreatModelEntry{Section: p.Section, Key: p.Key, Statement: p.Statement, Evidence: p.Evidence,
		Status: p.Status, Refs: p.Refs, ReopenOn: p.ReopenOn}.normalized()
	if e.Section == "" || e.Status == "" {
		return ThreatModelEntry{}, false
	}
	return e, true
}

// ParseAssumptionNode extracts an assumption row from a fact node.
func ParseAssumptionNode(n *db.Node) (AssumptionEntry, bool) {
	if n == nil || n.Kind != db.KindFact || len(n.Payload) == 0 {
		return AssumptionEntry{}, false
	}
	var p struct {
		Subtype    string `json:"subtype"`
		Claim      string `json:"claim"`
		Status     string `json:"status"`
		Provenance string `json:"provenance"`
		Falsifier  string `json:"falsifier"`
		Evidence   string `json:"evidence"`
		ReopenOn   string `json:"reopen_on"`
	}
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != FactSubtypeAssumption || strings.TrimSpace(p.Claim) == "" {
		return AssumptionEntry{}, false
	}
	e := AssumptionEntry{Claim: p.Claim, Status: p.Status, Provenance: p.Provenance, Falsifier: p.Falsifier,
		Evidence: p.Evidence, ReopenOn: p.ReopenOn}.normalized()
	if e.Status == "" {
		return AssumptionEntry{}, false
	}
	return e, true
}

type threatModelRow struct {
	ThreatModelEntry
	NodeID int64 `json:"node_id"`
}

type assumptionRow struct {
	AssumptionEntry
	NodeID int64 `json:"node_id"`
}

var threatModelSectionOrder = map[string]int{"boundary": 0, "flow": 1, "trigger": 2, "actor": 3, "asset": 4}

// threatModelRows returns the latest row per key. limit<=0 returns everything.
func (t *ToolSet) threatModelRows(limit int) []threatModelRow {
	if t == nil || t.ts == nil {
		return nil
	}
	facts, err := t.ts.ListByKind(db.KindFact, 800) // newest first
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	rows := make([]threatModelRow, 0, 8)
	for _, n := range facts {
		e, ok := ParseThreatModelNode(n)
		if !ok || seen[e.Key] {
			continue
		}
		seen[e.Key] = true
		rows = append(rows, threatModelRow{ThreatModelEntry: e, NodeID: n.ID})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		si, sj := threatModelSectionOrder[rows[i].Section], threatModelSectionOrder[rows[j].Section]
		if si != sj {
			return si < sj
		}
		return rows[i].Key < rows[j].Key
	})
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

func (t *ToolSet) threatModelCounts() map[string]int {
	out := map[string]int{"total": 0, "verified": 0, "assumed": 0}
	for _, r := range t.threatModelRows(0) {
		out["total"]++
		if r.Status == "verified" {
			out["verified"]++
		} else {
			out["assumed"]++
		}
	}
	return out
}

// modelGaps returns the threat-model keys that no intent has cited in its
// model_ref yet: the rows the planner has modelled but never exercised.
func (t *ToolSet) modelGaps() []string {
	if t == nil || t.ts == nil {
		return nil
	}
	rows := t.threatModelRows(0)
	if len(rows) == 0 {
		return nil
	}
	referenced := map[string]bool{}
	if intents, err := t.ts.ListByKind(db.KindIntent, 500); err == nil {
		for _, n := range intents {
			var p struct {
				ModelRef string `json:"model_ref"`
			}
			if json.Unmarshal(n.Payload, &p) == nil && strings.TrimSpace(p.ModelRef) != "" {
				referenced[strings.ToLower(strings.TrimSpace(p.ModelRef))] = true
			}
		}
	}
	gaps := make([]string, 0, 4)
	for _, r := range rows {
		if !referenced[r.Key] {
			gaps = append(gaps, r.Key)
		}
	}
	if len(gaps) > 12 {
		gaps = gaps[:12]
	}
	return gaps
}

// assumptionRows returns the latest row per claim key. status!="" filters.
func (t *ToolSet) assumptionRows(limit int) []assumptionRow {
	if t == nil || t.ts == nil {
		return nil
	}
	facts, err := t.ts.ListByKind(db.KindFact, 800)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	rows := make([]assumptionRow, 0, 8)
	for _, n := range facts {
		e, ok := ParseAssumptionNode(n)
		if !ok || seen[e.Claim] {
			continue
		}
		seen[e.Claim] = true
		rows = append(rows, assumptionRow{AssumptionEntry: e, NodeID: n.ID})
	}
	rank := func(s string) int {
		switch s {
		case "needs_source":
			return 0
		case "assumed":
			return 1
		case "verified":
			return 2
		default:
			return 3
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ri, rj := rank(rows[i].Status), rank(rows[j].Status)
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

func (t *ToolSet) assumptionCounts() map[string]int {
	out := map[string]int{"total": 0, "assumed": 0, "verified": 0, "refuted": 0, "needs_source": 0}
	for _, r := range t.assumptionRows(0) {
		out["total"]++
		out[r.Status]++
	}
	return out
}

// assumptionReopenCandidates looks for facts newer than a needs_source/refuted
// assumption whose text matches one of its reopen_on keywords. It never mutates
// anything: it is the signal that an old assumption deserves another look.
func (t *ToolSet) assumptionReopenCandidates(limit int) []map[string]any {
	if t == nil || t.ts == nil {
		return nil
	}
	facts, err := t.ts.ListByKind(db.KindFact, 800)
	if err != nil {
		return nil
	}
	out := make([]map[string]any, 0, 4)
	for _, a := range t.assumptionRows(0) {
		if a.ReopenOn == "" || (a.Status != "needs_source" && a.Status != "refuted") {
			continue
		}
		var kws []string
		for _, k := range strings.Split(a.ReopenOn, ",") {
			if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
				kws = append(kws, k)
			}
		}
		if len(kws) == 0 {
			continue
		}
		for _, n := range facts {
			if n.ID <= a.NodeID {
				continue // only artifacts newer than the assumption
			}
			var p struct {
				Subtype string `json:"subtype"`
				Summary string `json:"summary"`
				Detail  string `json:"detail"`
			}
			if json.Unmarshal(n.Payload, &p) != nil {
				continue
			}
			if p.Subtype == FactSubtypeAssumption || p.Subtype == FactSubtypeThreatModel {
				continue
			}
			text := strings.ToLower(p.Summary + " " + p.Detail)
			for _, k := range kws {
				if strings.Contains(text, k) {
					out = append(out, map[string]any{
						"claim":   a.Claim,
						"keyword": k,
						"fact_id": n.ID,
						"fact":    clipCoverageRunes(p.Summary, 140),
					})
					break
				}
			}
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

// threatModelLedger is the read tool for the target model.
func (t *ToolSet) threatModelLedger() actool.CoreTool {
	return t.readExpTool("threat_model",
		"Read the task's threat model: rows for actors, assets, trust boundaries, flows and trigger conditions (key, statement, evidence, status), plus model_gaps - rows no intent has cited yet. Call it at the start of each round (graph_overview also carries a compact copy); cite the row key in add_intent model_ref; update rows with record_threat_model.",
		obj(map[string]any{
			"section": str("optional filter: actor | asset | boundary | flow | trigger"),
			"limit":   intp("maximum entries to return (default 30, max 60)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Section string `json:"section"`
				Limit   int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("threat_model needs a task-bound exploration store and task id"), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 30
			}
			if limit > 60 {
				limit = 60
			}
			want := ""
			if strings.TrimSpace(a.Section) != "" {
				want = normalizeThreatModelSection(a.Section)
				if want == "" {
					return actool.Errorf("section must be actor, asset, boundary, flow or trigger"), nil
				}
			}
			rows := t.threatModelRows(0)
			out := make([]threatModelRow, 0, len(rows))
			for _, r := range rows {
				if want != "" && r.Section != want {
					continue
				}
				out = append(out, r)
			}
			total := len(out)
			if len(out) > limit {
				out = out[:limit]
			}
			return jsonResult(map[string]any{
				"entries":    out,
				"total":      total,
				"counts":     t.threatModelCounts(),
				"model_gaps": t.modelGaps(),
				"note":       "Target model rows: actors, assets, trust boundaries, flows and proof-trigger conditions. Every add_intent should cite the key it tests in model_ref; update rows with record_threat_model; model_gaps are rows no intent has exercised yet.",
			})
		})
}

// recordThreatModel upserts one row of the target model.
func (t *ToolSet) recordThreatModel() actool.CoreTool {
	return t.writeExpTool("record_threat_model",
		"Upsert one row of the task's threat model: section (actor|asset|boundary|flow|trigger), key, statement (what the model claims about the target), evidence (facts/exchange ids), status (assumed|verified), optional refs and reopen_on. Record the model before/while dispatching: who the actors are, what assets and trust boundaries exist, which flows connect them, and - for every confirmed bug - a trigger row saying what state was touched, whether the response carried a proof token, and what condition would make it fire. Reuse the same key to update a row.",
		obj(map[string]any{
			"section":   map[string]any{"type": "string", "enum": []string{"actor", "asset", "boundary", "flow", "trigger"}, "description": "which part of the model this row is"},
			"key":       str("stable key for the row, e.g. \"estate_edge\", \"flow:supersedes\", \"trigger:supersede_other_owner\"; add_intent model_ref cites it"),
			"statement": str("what the model claims about the target (one or two sentences)"),
			"evidence":  str("facts, exchange ids or response quotes backing the row (required when status=verified)"),
			"status":    map[string]any{"type": "string", "enum": []string{"assumed", "verified"}, "description": "row confidence (default assumed)"},
			"refs":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional: node ids / route keys this row references"},
			"reopen_on": str("optional: artifacts/keywords that should make the planner revisit this row when they appear"),
		}, "section", "key", "statement"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var e ThreatModelEntry
			if err := json.Unmarshal(in, &e); err != nil {
				return actool.Errorf("record_threat_model: invalid JSON: " + err.Error()), nil
			}
			e = e.normalized()
			if err := e.Validate(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("record_threat_model needs a task-bound exploration store and task id"), nil
			}
			payload := map[string]any{
				"subtype":   FactSubtypeThreatModel,
				"section":   e.Section,
				"key":       e.Key,
				"statement": e.Statement,
				"evidence":  e.Evidence,
				"status":    e.Status,
				"summary":   e.Compact(),
				"confidence": func() string {
					if e.Status == "verified" {
						return "observed"
					}
					return "inferred"
				}(),
			}
			if len(e.Refs) > 0 {
				payload["refs"] = e.Refs
			}
			if e.ReopenOn != "" {
				payload["reopen_on"] = e.ReopenOn
			}
			id, err := t.ts.AddNode(db.KindFact, payload, 7, "confirmed", t.worker, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"node_id":    id,
				"entry":      e,
				"counts":     t.threatModelCounts(),
				"model_gaps": t.modelGaps(),
				"summary":    e.Compact(),
			})
		})
}

// assumptionLedger is the read tool for the assumption ledger.
func (t *ToolSet) assumptionLedger() actool.CoreTool {
	return t.readExpTool("assumption_ledger",
		"Read the task's assumption ledger: explicit beliefs about the target with status assumed | verified | refuted | needs_source, provenance (where a missing value could come from), falsifier, evidence and reopen_on. Also returns reopen_candidates: needs_source/refuted claims whose reopen_on keyword now matches a newer fact. Call it at the start of each round (graph_overview carries a compact copy). A value-gated direction is needs_source, not killed: keep it open until its mechanism is disproven or the value's source is found.",
		obj(map[string]any{
			"status": str("optional filter: assumed | verified | refuted | needs_source"),
			"limit":  intp("maximum entries to return (default 30, max 60)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Status string `json:"status"`
				Limit  int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("assumption_ledger needs a task-bound exploration store and task id"), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 30
			}
			if limit > 60 {
				limit = 60
			}
			want := ""
			if strings.TrimSpace(a.Status) != "" {
				want = normalizeAssumptionStatus(a.Status)
				if want == "" {
					return actool.Errorf("status must be assumed, verified, refuted or needs_source"), nil
				}
			}
			rows := t.assumptionRows(0)
			out := make([]assumptionRow, 0, len(rows))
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
			return jsonResult(map[string]any{
				"entries":           out,
				"total":             total,
				"counts":            t.assumptionCounts(),
				"reopen_candidates": t.assumptionReopenCandidates(6),
				"note":              "Explicit beliefs about the target. killed/refuted only when the mechanism is disproven; a value you cannot derive yet is needs_source with provenance and reopen_on. Update a claim with record_assumption (same claim key).",
			})
		})
}

// recordAssumption upserts one row of the assumption ledger.
func (t *ToolSet) recordAssumption() actool.CoreTool {
	return t.writeExpTool("record_assumption",
		"Upsert one row of the task's assumption ledger: claim (stable key), status assumed|verified|refuted|needs_source, provenance (where the missing value could come from: producer | leak | transport | timing | unknown), falsifier (the observable result that would refute the claim), evidence, reopen_on (comma-separated artifacts/keywords that reopen it). Use needs_source - not killed - when a direction is blocked on a value nobody can derive yet; use refuted only when the mechanism itself is disproven.",
		obj(map[string]any{
			"claim":      str("stable key for the belief, e.g. \"estate_peer_record_source\""),
			"status":     map[string]any{"type": "string", "enum": []string{"assumed", "verified", "refuted", "needs_source"}, "description": "belief state (default assumed)"},
			"provenance": str("for needs_source: the source class you are waiting for (producer | leak | transport | timing | unknown)"),
			"falsifier":  str("the observable result that would refute the claim (required for assumed)"),
			"evidence":   str("facts/exchange ids that settled it (required for verified/refuted)"),
			"reopen_on":  str("optional: comma-separated artifacts/keywords that should reopen this claim when they appear (e.g. \"handshake,enrolment\")"),
		}, "claim"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var e AssumptionEntry
			if err := json.Unmarshal(in, &e); err != nil {
				return actool.Errorf("record_assumption: invalid JSON: " + err.Error()), nil
			}
			e = e.normalized()
			if err := e.Validate(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("record_assumption needs a task-bound exploration store and task id"), nil
			}
			payload := map[string]any{
				"subtype":    FactSubtypeAssumption,
				"claim":      e.Claim,
				"status":     e.Status,
				"provenance": e.Provenance,
				"falsifier":  e.Falsifier,
				"evidence":   e.Evidence,
				"reopen_on":  e.ReopenOn,
				"summary":    e.Compact(),
				"confidence": func() string {
					if e.Status == "verified" {
						return "observed"
					}
					return "inferred"
				}(),
			}
			id, err := t.ts.AddNode(db.KindFact, payload, 7, "confirmed", t.worker, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"node_id": id,
				"entry":   e,
				"counts":  t.assumptionCounts(),
				"summary": e.Compact(),
			})
		})
}
