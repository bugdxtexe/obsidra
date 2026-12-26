package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

const (
	coverageFrontierField       = "coverage_frontier"
	plannerFrontierTopUncovered = 10
	workerFrontierTopUncovered  = 25
	maxFrontierCitations        = 20
)

// FrontierExchangeLookup resolves a cited traffic/exchange id to its recorded
// method and URL. It is wired once at startup from the traffic store (the same
// place SetDefaultTrafficURLResolver is wired), so every ToolSet uses it
// without adding state to ToolSet or touching shared tool files.
type FrontierExchangeLookup func(ctx context.Context, id string) (db.FrontierExchange, bool)

var (
	frontierLookupMu              sync.RWMutex
	defaultFrontierExchangeLookup FrontierExchangeLookup
)

// SetDefaultFrontierExchangeLookup installs the process-wide recorded-exchange
// lookup used by the proof-gated frontier. Pass nil to clear (proof then fails
// closed: no cited exchange can be resolved, so no clean claim can close a cell).
func SetDefaultFrontierExchangeLookup(fn FrontierExchangeLookup) {
	frontierLookupMu.Lock()
	defaultFrontierExchangeLookup = fn
	frontierLookupMu.Unlock()
}

func currentFrontierExchangeLookup() FrontierExchangeLookup {
	frontierLookupMu.RLock()
	fn := defaultFrontierExchangeLookup
	frontierLookupMu.RUnlock()
	return fn
}

// frontierExchangeIDRe matches Obsidra traffic exchange ids: UnixNano + "-" +
// per-process sequence (see traffic.nextExchangeID).
var frontierExchangeIDRe = regexp.MustCompile(`\b\d{13,20}-\d+\b`)

// FrontierCitedExchangeIDs extracts recorded-exchange ids cited in text
// (evidence/reason). Explicit ids can be supplied separately by the caller.
func FrontierCitedExchangeIDs(texts ...string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, 4)
	for _, text := range texts {
		for _, id := range frontierExchangeIDRe.FindAllString(text, -1) {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
			if len(out) >= maxFrontierCitations {
				return out
			}
		}
	}
	return out
}

func dedupeFrontierIDs(ids []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if len(out) >= maxFrontierCitations {
			break
		}
	}
	return out
}

// ResolveFrontierExchanges looks up each cited id in the live traffic store.
// Missing ids and lookup errors are dropped (fail closed): an unresolvable
// citation proves nothing. At most maxFrontierCitations ids are resolved.
func ResolveFrontierExchanges(ctx context.Context, ids []string, lookup FrontierExchangeLookup) []db.FrontierExchange {
	if lookup == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	out := make([]db.FrontierExchange, 0, len(ids))
	for i, id := range dedupeFrontierIDs(ids) {
		if i >= maxFrontierCitations {
			break
		}
		ex, ok := lookup(ctx, id)
		if !ok {
			continue
		}
		if strings.TrimSpace(ex.ID) == "" {
			ex.ID = id
		}
		out = append(out, ex)
	}
	return out
}

// ResolveFrontierProof extracts cited ids from the claim text, resolves them
// against recorded traffic, and applies the pure proof gate. With a nil lookup
// it fails closed: nothing is proven, the cell stays open.
func ResolveFrontierProof(ctx context.Context, key db.FrontierKey, outcome, evidence, reason string, explicitIDs []string, lookup FrontierExchangeLookup) db.FrontierProofResult {
	ids := append([]string{}, explicitIDs...)
	ids = append(ids, FrontierCitedExchangeIDs(evidence, reason)...)
	exchanges := ResolveFrontierExchanges(ctx, ids, lookup)
	return db.EvaluateFrontierProof(key, outcome, evidence, reason, exchanges)
}

// recordFrontierOutcome resolves the cited exchange ids and records the
// proof-gated outcome through the asset store.
func (t *ToolSet) recordFrontierOutcome(ctx context.Context, in db.FrontierOutcomeInput) (*db.FrontierOutcomeResult, error) {
	if t == nil {
		return nil, fmt.Errorf("coverage frontier needs a task context")
	}
	if t.taskID <= 0 && t.ts != nil {
		if id, err := t.ts.TaskID(); err == nil && id > 0 {
			t.taskID = id
		}
	}
	if t.as == nil && t.ts != nil && t.ts.DB() != nil {
		t.as = t.ts.DB().Assets()
	}
	if t.as == nil || t.taskID <= 0 {
		return nil, fmt.Errorf("coverage frontier requires a task-bound asset store and task id")
	}
	ids := append([]string{}, in.ExchangeIDs...)
	ids = append(ids, FrontierCitedExchangeIDs(in.Evidence, in.Reason)...)
	ids = dedupeFrontierIDs(ids)
	in.ExchangeIDs = ids
	in.Exchanges = ResolveFrontierExchanges(ctx, ids, currentFrontierExchangeLookup())
	if in.IntentID <= 0 {
		in.IntentID = t.ownerNode
	}
	return t.as.RecordFrontierOutcome(t.taskID, in)
}

// SeedFrontierFromCanonicalSurface materializes proof-gated frontier cells from
// the task's canonical routes and the supplied risk classes (all canonical
// classes when empty), using the task's credential usernames for actor-scoped
// classes. It then advances the coverage epoch. Wiring this after canonical
// surface ingestion or on a planner tick is enough to keep the frontier fresh.
func SeedFrontierFromCanonicalSurface(ctx context.Context, d *db.DB, as *db.AssetStore, taskID int64, riskAreas []string) (int, bool, error) {
	if d == nil || as == nil || taskID <= 0 {
		return 0, false, nil
	}
	routes, _, _, err := d.ListTaskCanonicalSurfaceAll(ctx, taskID)
	if err != nil {
		return 0, false, err
	}
	if len(riskAreas) == 0 {
		riskAreas = make([]string, 0, len(db.CanonicalCoverageClasses))
		for _, c := range db.CanonicalCoverageClasses {
			riskAreas = append(riskAreas, c.Key)
		}
	}
	cells := db.BuildFrontierCells(routes, riskAreas, as.TaskFrontierActors(taskID))
	added, capped, err := as.SeedCoverageFrontier(taskID, cells)
	if err != nil {
		return added, capped, err
	}
	if err := as.AdvanceFrontierEpoch(taskID, ""); err != nil {
		return added, capped, err
	}
	return added, capped, nil
}

func (t *ToolSet) loadCoverageFrontier(topN int) (*db.CoverageFrontierReport, error) {
	if t == nil {
		return nil, nil
	}
	if t.taskID <= 0 && t.ts != nil {
		if id, err := t.ts.TaskID(); err == nil && id > 0 {
			t.taskID = id
		}
	}
	if t.as == nil && t.ts != nil && t.ts.DB() != nil {
		t.as = t.ts.DB().Assets()
	}
	if t.as == nil || t.taskID <= 0 {
		return nil, nil
	}
	return t.as.CoverageFrontierSummary(t.taskID, topN)
}

func frontierStateSummary(rep *db.CoverageFrontierReport) string {
	if rep == nil {
		return "empty"
	}
	parts := make([]string, 0, 6)
	for _, st := range []string{
		db.FrontierStateUntested,
		db.FrontierStateRunning,
		db.FrontierStateVerifiedClean,
		db.FrontierStateVulnerable,
		db.FrontierStateOutOfScope,
		db.FrontierStateWaived,
	} {
		if n := rep.CountsByState[st]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", st, n))
		}
	}
	if len(parts) == 0 {
		return "empty"
	}
	return strings.Join(parts, ", ")
}

func frontierCellLine(c db.FrontierCell) string {
	line := "- " + c.String()
	if c.Late {
		line += " [late]"
	}
	return line
}

// renderCoverageFrontier renders the planner's proof-gated frontier block. It
// returns "" for an empty frontier so tasks without seeded cells pay no prompt
// overhead.
func renderCoverageFrontier(rep *db.CoverageFrontierReport, env dataEnvelope) string {
	if rep == nil || len(rep.TopUncovered) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n\n[Coverage frontier (proof-gated): open %d (blocking %d, late %d) / total %d (%s); completion requires 0 blocking open cells or an operator waiver]",
		rep.OpenCount, rep.BlockingOpenCount(), rep.LateOpenCount, rep.TotalCount, frontierStateSummary(rep))
	if rep.Capped {
		fmt.Fprintf(&b, "\n(candidate enumeration stopped at the %d-cell cap; scope-declared candidates beyond the cap are not represented)", db.MaxFrontierCellsPerTask)
	}
	if len(rep.RiskClasses) > 0 {
		fmt.Fprintf(&b, " risk_classes=[%s]", strings.Join(rep.RiskClasses, ", "))
	}
	lines := make([]string, 0, len(rep.TopUncovered))
	for _, c := range rep.TopUncovered {
		lines = append(lines, frontierCellLine(c))
	}
	b.WriteString("\nTop uncovered frontier cells (dispatch intents targeting these and record outcomes with record_frontier_coverage; a cell closes only when evidence cites a recorded exchange id that requested this surface with this method — a GET probe cannot close a POST cell, and an anon probe cannot close an authenticated actor cell):\n")
	b.WriteString(env.wrap(coverageFrontierField, strings.Join(lines, "\n")))
	if rem := rep.OpenCount - len(rep.TopUncovered); rem > 0 {
		fmt.Fprintf(&b, "\n- and %d more uncovered cells", rem)
	}
	return b.String()
}

func renderWorkerCoverageFrontier(rep *db.CoverageFrontierReport, env dataEnvelope) string {
	if rep == nil || len(rep.TopUncovered) == 0 {
		return ""
	}
	lines := make([]string, 0, len(rep.TopUncovered))
	for _, c := range rep.TopUncovered {
		parts := []string{"surface=" + c.Surface, "risk_area=" + c.RiskArea}
		if c.Method != "" {
			parts = append(parts, "method="+c.Method)
		}
		if c.Actor != "" {
			parts = append(parts, "actor="+c.Actor)
		}
		lines = append(lines, "- "+strings.Join(parts, " | "))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n\n[Seeded open coverage frontier cells (reference for record_frontier_coverage; open %d, blocking %d / total %d)]:\n",
		rep.OpenCount, rep.BlockingOpenCount(), rep.TotalCount)
	b.WriteString("Stay on your assigned intent. Reuse the exact surface, risk_area, method and actor below. A cell closes only when the evidence cites the id of a recorded exchange of this task that requested that surface with that method: a GET probe cannot close a POST cell, and an anon probe cannot close an authenticated actor cell. Report vulnerabilities with reported (the finding is the proof); needs_follow_up leaves the cell open.\n")
	b.WriteString(env.wrap(coverageFrontierField, strings.Join(lines, "\n")))
	if rem := rep.OpenCount - len(rep.TopUncovered); rem > 0 {
		fmt.Fprintf(&b, "\n- and %d more open frontier cells", rem)
	}
	return b.String()
}

// coverageFrontierBlock returns the planner's proof-gated frontier block.
func (t *ToolSet) coverageFrontierBlock(env dataEnvelope) string {
	if t == nil || t.coverageDisabled {
		return ""
	}
	rep, err := t.loadCoverageFrontier(plannerFrontierTopUncovered)
	if err != nil || rep == nil || len(rep.TopUncovered) == 0 {
		return ""
	}
	return renderCoverageFrontier(rep, env)
}

// workerCoverageFrontierBlock returns a bounded, untrusted-data-framed block of
// the task's open frontier cells for a worker prompt.
func (t *ToolSet) workerCoverageFrontierBlock(env dataEnvelope) string {
	if t == nil || t.coverageDisabled {
		return ""
	}
	rep, err := t.loadCoverageFrontier(workerFrontierTopUncovered)
	if err != nil || rep == nil || len(rep.TopUncovered) == 0 {
		return ""
	}
	return renderWorkerCoverageFrontier(rep, env)
}

// coverageFrontierBlocker returns a non-empty refusal message when the task has
// blocking open frontier cells (untested/running cells known at the current
// frozen epoch), or "" when none remain or the feature is disabled.
func (t *ToolSet) coverageFrontierBlocker() (string, error) {
	if t == nil || t.coverageDisabled {
		return "", nil
	}
	rep, err := t.loadCoverageFrontier(5)
	if err != nil || rep == nil {
		return "", err
	}
	blocking := rep.BlockingOpenCount()
	if blocking == 0 {
		return "", nil
	}
	preview := make([]string, 0, len(rep.TopUncovered))
	for _, c := range rep.TopUncovered {
		if c.Late {
			continue
		}
		preview = append(preview, c.String())
	}
	if len(preview) == 0 {
		return fmt.Sprintf("proof-gated coverage frontier requires 0 uncovered cells (%d remaining); record proven outcomes via record_frontier_coverage or have an operator waive them", blocking), nil
	}
	detail := strings.Join(preview, "; ")
	if rem := blocking - len(preview); rem > 0 {
		detail += fmt.Sprintf(" (+%d more)", rem)
	}
	return fmt.Sprintf("proof-gated coverage frontier requires 0 uncovered cells (%d remaining: %s); record proven outcomes via record_frontier_coverage or have an operator waive them", blocking, detail), nil
}

// coverageFrontierOpen returns the number of blocking open frontier cells.
func (t *ToolSet) coverageFrontierOpen() (int, error) {
	if t == nil || t.coverageDisabled {
		return 0, nil
	}
	rep, err := t.loadCoverageFrontier(1)
	if err != nil || rep == nil {
		return 0, err
	}
	return rep.BlockingOpenCount(), nil
}

var defaultFrontierGate = NewFrontierGate()

// frontierBlindSpotBlocker enforces the route/auth-aware blind-spot veto for
// any coverage-enabled task with canonical routes/probes. Seeding frontier
// cells is still explicit, but an unseeded task cannot silently conclude with
// unprobed routes or anon-only sensitive routes.
func (t *ToolSet) frontierBlindSpotBlocker() (string, error) {
	if t == nil || t.coverageDisabled || t.as == nil || t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
		return "", nil
	}
	veto, _, err := defaultFrontierGate.EvaluateTask(context.Background(), t.ts.DB(), t.taskID, nil, nil)
	if err != nil {
		return "", err
	}
	if veto != nil {
		return veto.Error(), nil
	}
	return "", nil
}

// FrontierStatusTool is the read tool for the proof-gated coverage frontier.
// Register it on ToolSet.PlannerTools / worker tool lists in agent/tools.go.
func (t *ToolSet) FrontierStatusTool() actool.CoreTool {
	return t.readExpTool("coverage_frontier",
		"Read the proof-gated coverage frontier for this task: per (surface, risk_area, method, actor) cells with state, open/blocking counts, stalled cells and the top uncovered cells. A clean/ruled_out cell closes only when a recorded exchange matching its surface and HTTP method is cited; a GET probe never closes a POST cell and an anon probe never closes an authenticated actor cell. Use this alongside coverage_matrix/coverage_worklist to see what is still unproven.",
		obj(map[string]any{"top": intp("maximum uncovered cells to return (default 10, max 50)")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.coverageDisabled {
				return actool.Errorf("the coverage feature is off for this task"), nil
			}
			var a struct {
				Top int `json:"top"`
			}
			_ = json.Unmarshal(in, &a)
			top := a.Top
			if top <= 0 {
				top = plannerFrontierTopUncovered
			}
			if top > 50 {
				top = 50
			}
			if t.taskID <= 0 && t.ts != nil {
				if id, err := t.ts.TaskID(); err == nil && id > 0 {
					t.taskID = id
				}
			}
			if t.as == nil && t.ts != nil && t.ts.DB() != nil {
				t.as = t.ts.DB().Assets()
			}
			if t.as != nil && t.ts != nil && t.ts.DB() != nil {
				if cur, cerr := t.as.CoverageFrontierSummary(t.taskID, 1); cerr == nil && cur != nil && cur.TotalCount == 0 {
					_, _, _ = SeedFrontierFromCanonicalSurface(context.Background(), t.ts.DB(), t.as, t.taskID, nil)
				}
			}
			rep, err := t.loadCoverageFrontier(top)
			if err != nil {
				return actool.Errorf("reading the coverage frontier: " + err.Error()), nil
			}
			if rep == nil {
				return actool.Errorf("coverage frontier requires a task-bound asset store"), nil
			}
			return jsonResult(map[string]any{
				"counts_by_state":     rep.CountsByState,
				"open_count":          rep.OpenCount,
				"blocking_open_count": rep.BlockingOpenCount(),
				"late_open_count":     rep.LateOpenCount,
				"total_count":         rep.TotalCount,
				"capped":              rep.Capped,
				"stalled_count":       rep.StalledCount,
				"epoch":               rep.Epoch,
				"max_epochs":          rep.MaxEpochs,
				"risk_classes":        rep.RiskClasses,
				"top_uncovered":       rep.TopUncovered,
				"proof_gate_enabled":  rep.ProofGateEnabled,
				"note":                "Open cells are unproven. A clean/ruled_out claim closes a cell only when evidence cites a recorded exchange id that requested the same surface with the same HTTP method; reported closes it as vulnerable; needs_follow_up leaves it open.",
			})
		})
}

// RecordFrontierOutcomeTool is the write tool for proof-gated frontier
// outcomes. Register it next to record_coverage in agent/tools.go.
func (t *ToolSet) RecordFrontierOutcomeTool() actool.CoreTool {
	return t.writeExpTool("record_frontier_coverage",
		"Record one proof-gated coverage-frontier outcome for a (surface, risk_area, method, actor) cell. no_issue_found and ruled_out close the cell ONLY when evidence/exchange_ids cite a recorded exchange of this task that requested the same surface with the same HTTP method; otherwise the cell stays open and the result says what proof is missing. reported marks the cell vulnerable (the finding is the proof). needs_follow_up leaves the cell open. Reuse the exact surface, risk_area, method and actor of the seeded cell; a GET probe cannot close a POST cell.",
		obj(map[string]any{
			"surface":      str("the cell surface (host/path, URL, or target for target-scoped classes)"),
			"risk_area":    str("risk class, e.g. idor, injection, route_discovery"),
			"method":       str("HTTP method of the cell, e.g. GET or POST (empty for target-scoped cells)"),
			"actor":        str("caller identity of the cell: anon, a task credential username, or empty for actor-agnostic cells"),
			"outcome":      map[string]any{"type": "string", "enum": []string{db.OutcomeReported, db.OutcomeNoIssueFound, db.OutcomeRuledOut, db.OutcomeNotApplicable, db.OutcomeNeedsFollowUp}, "description": "claimed result for this cell"},
			"evidence":     str("for no_issue_found: must cite the recorded exchange id (traffic id) that requested this surface with this method"),
			"reason":       str("for ruled_out / not_applicable: why; a concrete route still needs a matching recorded exchange"),
			"exchange_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional explicit recorded exchange ids (also extracted from evidence/reason)"},
		}, "surface", "risk_area", "outcome"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.coverageDisabled {
				return actool.Errorf("the coverage feature is off for this task"), nil
			}
			var a struct {
				Surface     string   `json:"surface"`
				RiskArea    string   `json:"risk_area"`
				Method      string   `json:"method"`
				Actor       string   `json:"actor"`
				Outcome     string   `json:"outcome"`
				Evidence    string   `json:"evidence"`
				Reason      string   `json:"reason"`
				ExchangeIDs []string `json:"exchange_ids"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			res, err := t.recordFrontierOutcome(ctx, db.FrontierOutcomeInput{
				Key:         db.FrontierKey{Surface: a.Surface, RiskArea: a.RiskArea, Method: a.Method, Actor: a.Actor},
				Outcome:     a.Outcome,
				Evidence:    clipCoverageRunes(a.Evidence, 500),
				Reason:      clipCoverageRunes(a.Reason, 500),
				ExchangeIDs: a.ExchangeIDs,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if !res.Proven {
				return jsonResult(map[string]any{
					"proven": false, "stored": res.Stored, "state": res.Cell.State,
					"surface": res.Cell.Surface, "risk_area": res.Cell.RiskArea,
					"method": res.Cell.Method, "actor": res.Cell.Actor,
					"message": res.Message,
				})
			}
			return jsonResult(map[string]any{
				"proven": true, "stored": res.Stored, "state": res.Cell.State,
				"surface": res.Cell.Surface, "risk_area": res.Cell.RiskArea,
				"method": res.Cell.Method, "actor": res.Cell.Actor,
				"proof_exchange_ids": res.Cell.ProofExchangeIDs,
				"message":            res.Message,
			})
		})
}
