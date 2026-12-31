package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

// Structured experiment metadata and outcome capture (US4 / schema v66).
//
// Planner-path intents must declare an experiment object: expected outcome,
// finite non-negative value estimate, uncertainty rationale, at least one
// falsifier and competing hypothesis ids (when alternatives exist). Legacy
// callers omitting the object are still accepted and flagged
// legacy_unstructured (VOI = 0, EV-only ordering).

const (
	experimentExpectedMax   = 500
	experimentRationaleMax  = 1000
	experimentFalsifierMax  = 300
	experimentControlMax    = 500
	experimentFalsifiersMax = 10
	experimentHypothesesMax = 16
)

// ExperimentBudget holds per-intent/experiment tighter caps.
type ExperimentBudget struct {
	MaxIntents   int     `json:"max_intents,omitempty"`
	MaxCostUSD   float64 `json:"max_cost_usd,omitempty"`
	MaxToolCalls int     `json:"max_tool_calls,omitempty"`
}

// Experiment is the structured uncertainty/experiment block on an intent.
type Experiment struct {
	ExpectedOutcome        string           `json:"expected_outcome"`
	ValueEstimateUSD       float64          `json:"value_estimate_usd"`
	ValueEstimatePresent   bool             `json:"-"`
	UncertaintyRationale   string           `json:"uncertainty_rationale"`
	Falsifiers             []string         `json:"falsifiers"`
	NegativeControl        string           `json:"negative_control,omitempty"`
	CompetingHypothesisIDs []int64          `json:"competing_hypothesis_ids"`
	Uncertainty            float64          `json:"uncertainty,omitempty"`
	CostEstimateUSD        float64          `json:"cost_estimate_usd,omitempty"`
	Budget                 ExperimentBudget `json:"budget,omitempty"`
	QuestionKey            string           `json:"question_key,omitempty"`
}

var (
	// ErrExperimentInvalid marks invalid experiment metadata.
	ErrExperimentInvalid = errors.New("invalid experiment metadata")
	// ErrExperimentRequired marks a planner-path intent missing experiment fields.
	ErrExperimentRequired = errors.New("experiment metadata required on planner-path intents")
)

func numberFromMap(m map[string]any, key string) (float64, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, false
		}
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	}
	return 0, false
}

func intFromMap(m map[string]any, key string) (int, bool) {
	f, ok := numberFromMap(m, key)
	if !ok || f != math.Trunc(f) {
		return 0, false
	}
	return int(f), true
}

func stringSliceFromMap(m map[string]any, key string) ([]string, bool, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil, false, nil
	}
	arr, ok := raw.([]any)
	if !ok {
		if ss, ok2 := raw.([]string); ok2 {
			return ss, true, nil
		}
		return nil, false, fmt.Errorf("%w: %s must be an array", ErrExperimentInvalid, key)
	}
	out := make([]string, 0, len(arr))
	for _, v := range arr {
		s, ok := v.(string)
		if !ok {
			return nil, false, fmt.Errorf("%w: %s entries must be strings", ErrExperimentInvalid, key)
		}
		out = append(out, strings.TrimSpace(s))
	}
	return out, true, nil
}

func int64SliceFromMap(m map[string]any, key string) ([]int64, bool, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil, false, nil
	}
	switch arr := raw.(type) {
	case []int64:
		return arr, true, nil
	case []any:
		out := make([]int64, 0, len(arr))
		for _, v := range arr {
			switch x := v.(type) {
			case float64:
				if x != math.Trunc(x) || x <= 0 {
					return nil, false, fmt.Errorf("%w: %s entries must be positive integers", ErrExperimentInvalid, key)
				}
				out = append(out, int64(x))
			case int:
				if x <= 0 {
					return nil, false, fmt.Errorf("%w: %s entries must be positive integers", ErrExperimentInvalid, key)
				}
				out = append(out, int64(x))
			case int64:
				if x <= 0 {
					return nil, false, fmt.Errorf("%w: %s entries must be positive integers", ErrExperimentInvalid, key)
				}
				out = append(out, x)
			default:
				return nil, false, fmt.Errorf("%w: %s entries must be positive integers", ErrExperimentInvalid, key)
			}
		}
		return out, true, nil
	}
	return nil, false, fmt.Errorf("%w: %s must be an array", ErrExperimentInvalid, key)
}

// ParseExperimentPayload parses an intent payload's experiment object.
// present=false means no experiment block (legacy).
func ParseExperimentPayload(payload map[string]any) (exp *Experiment, present bool, err error) {
	raw, ok := payload["experiment"]
	if !ok || raw == nil {
		return nil, false, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		if rawExp, ok2 := raw.(*Experiment); ok2 && rawExp != nil {
			cp := *rawExp
			return &cp, true, nil
		}
		// JSON raw message from intentItem.Experiment.
		if rm, ok3 := raw.(json.RawMessage); ok3 {
			if len(strings.TrimSpace(string(rm))) == 0 || strings.TrimSpace(string(rm)) == "null" {
				return nil, false, nil
			}
			decoded := map[string]any{}
			if jerr := json.Unmarshal(rm, &decoded); jerr != nil {
				return nil, false, fmt.Errorf("%w: experiment must be a JSON object", ErrExperimentInvalid)
			}
			m = decoded
		} else {
			return nil, false, fmt.Errorf("%w: experiment must be an object", ErrExperimentInvalid)
		}
	}
	if len(m) == 0 {
		return nil, false, nil
	}
	exp = &Experiment{}
	if s, ok := m["expected_outcome"].(string); ok {
		exp.ExpectedOutcome = strings.TrimSpace(s)
	}
	if v, ok := numberFromMap(m, "value_estimate_usd"); ok {
		if v < 0 {
			return nil, true, fmt.Errorf("%w: value_estimate_usd must be >= 0", ErrExperimentInvalid)
		}
		exp.ValueEstimateUSD, exp.ValueEstimatePresent = v, true
	} else if _, has := m["value_estimate_usd"]; has {
		return nil, true, fmt.Errorf("%w: value_estimate_usd must be a finite number", ErrExperimentInvalid)
	}
	if s, ok := m["uncertainty_rationale"].(string); ok {
		exp.UncertaintyRationale = strings.TrimSpace(s)
	}
	fals, falsPresent, ferr := stringSliceFromMap(m, "falsifiers")
	if ferr != nil {
		return nil, true, ferr
	}
	exp.Falsifiers = fals
	_ = falsPresent
	if rawCtl, has := m["negative_control"]; has && rawCtl != nil {
		ctl, ok := rawCtl.(string)
		if !ok || strings.TrimSpace(ctl) == "" {
			return nil, true, fmt.Errorf("%w: negative_control must be a non-empty string", ErrExperimentInvalid)
		}
		exp.NegativeControl = strings.TrimSpace(ctl)
	}
	comps, compsPresent, cerr := int64SliceFromMap(m, "competing_hypothesis_ids")
	if cerr != nil {
		return nil, true, cerr
	}
	exp.CompetingHypothesisIDs = comps
	if !compsPresent {
		// Track presence by storing nil vs empty slice; required validation checks nil.
		exp.CompetingHypothesisIDs = nil
	}
	if u, ok := numberFromMap(m, "uncertainty"); ok {
		if u < 0 || u > 1 {
			return nil, true, fmt.Errorf("%w: uncertainty must be in [0,1]", ErrExperimentInvalid)
		}
		exp.Uncertainty = u
	} else if _, has := m["uncertainty"]; has {
		return nil, true, fmt.Errorf("%w: uncertainty must be a number in [0,1]", ErrExperimentInvalid)
	}
	if v, ok := numberFromMap(m, "cost_estimate_usd"); ok {
		if v < 0 {
			return nil, true, fmt.Errorf("%w: cost_estimate_usd must be >= 0", ErrExperimentInvalid)
		}
		exp.CostEstimateUSD = v
	} else if _, has := m["cost_estimate_usd"]; has {
		return nil, true, fmt.Errorf("%w: cost_estimate_usd must be a finite number >= 0", ErrExperimentInvalid)
	}
	if s, ok := m["question_key"].(string); ok {
		exp.QuestionKey = strings.TrimSpace(s)
	}
	if braw, ok := m["budget"]; ok && braw != nil {
		bm, ok := braw.(map[string]any)
		if !ok {
			return nil, true, fmt.Errorf("%w: budget must be an object", ErrExperimentInvalid)
		}
		if v, has := bm["max_intents"]; has {
			n, ok := intFromMap(bm, "max_intents")
			if !ok || n < 0 {
				return nil, true, fmt.Errorf("%w: budget.max_intents must be an integer >= 0", ErrExperimentInvalid)
			}
			exp.Budget.MaxIntents = n
			_ = v
		}
		if _, has := bm["max_cost_usd"]; has {
			v, ok := numberFromMap(bm, "max_cost_usd")
			if !ok || v < 0 {
				return nil, true, fmt.Errorf("%w: budget.max_cost_usd must be a number >= 0", ErrExperimentInvalid)
			}
			exp.Budget.MaxCostUSD = v
		}
		if _, has := bm["max_tool_calls"]; has {
			n, ok := intFromMap(bm, "max_tool_calls")
			if !ok || n < 0 {
				return nil, true, fmt.Errorf("%w: budget.max_tool_calls must be an integer >= 0", ErrExperimentInvalid)
			}
			if n > 0 {
				return nil, true, fmt.Errorf("%w: budget.max_tool_calls is not yet enforced; omit it or set 0", ErrExperimentInvalid)
			}
			exp.Budget.MaxToolCalls = n
		}
	}
	return exp, true, nil
}

// ValidateExperiment enforces the structured-field contract. alternativesExist
// requires non-empty competing_hypothesis_ids (when competing explanations
// exist); required=true is the planner-path contract.
func ValidateExperiment(exp *Experiment, required, alternativesExist bool) error {
	if exp == nil {
		if required {
			return fmt.Errorf("%w: expected_outcome, value_estimate_usd, uncertainty_rationale, falsifiers, competing_hypothesis_ids are required", ErrExperimentRequired)
		}
		return nil
	}
	if strings.TrimSpace(exp.ExpectedOutcome) == "" || utf8.RuneCountInString(exp.ExpectedOutcome) > experimentExpectedMax {
		return fmt.Errorf("%w: expected_outcome must be 1..%d characters", ErrExperimentInvalid, experimentExpectedMax)
	}
	if !exp.ValueEstimatePresent {
		return fmt.Errorf("%w: value_estimate_usd is required", ErrExperimentInvalid)
	}
	if exp.ValueEstimateUSD > 1e9 {
		return fmt.Errorf("%w: value_estimate_usd must be <= 1e9", ErrExperimentInvalid)
	}
	if exp.CostEstimateUSD > 1e9 {
		return fmt.Errorf("%w: cost_estimate_usd must be <= 1e9", ErrExperimentInvalid)
	}
	if strings.TrimSpace(exp.UncertaintyRationale) == "" || utf8.RuneCountInString(exp.UncertaintyRationale) > experimentRationaleMax {
		return fmt.Errorf("%w: uncertainty_rationale must be 1..%d characters", ErrExperimentInvalid, experimentRationaleMax)
	}
	if len(exp.Falsifiers) == 0 {
		return fmt.Errorf("%w: at least one falsifier is required", ErrExperimentInvalid)
	}
	if len(exp.Falsifiers) > experimentFalsifiersMax {
		return fmt.Errorf("%w: at most %d falsifiers", ErrExperimentInvalid, experimentFalsifiersMax)
	}
	for _, f := range exp.Falsifiers {
		if strings.TrimSpace(f) == "" || utf8.RuneCountInString(f) > experimentFalsifierMax {
			return fmt.Errorf("%w: falsifiers must be non-empty and <=%d characters", ErrExperimentInvalid, experimentFalsifierMax)
		}
	}
	if exp.NegativeControl != "" && utf8.RuneCountInString(exp.NegativeControl) > experimentControlMax {
		return fmt.Errorf("%w: negative_control must be <=%d characters", ErrExperimentInvalid, experimentControlMax)
	}
	// F3 (slice-4 review): an empty array cannot satisfy "alternatives exist";
	// duplicate ids are rejected so the same id cannot inflate distinguishing power.
	if alternativesExist && len(exp.CompetingHypothesisIDs) == 0 {
		return fmt.Errorf("%w: competing_hypothesis_ids must be non-empty when alternatives exist", ErrExperimentInvalid)
	}
	if len(exp.CompetingHypothesisIDs) > experimentHypothesesMax {
		return fmt.Errorf("%w: at most %d competing_hypothesis_ids", ErrExperimentInvalid, experimentHypothesesMax)
	}
	seenComp := map[int64]bool{}
	for _, id := range exp.CompetingHypothesisIDs {
		if id <= 0 {
			return fmt.Errorf("%w: competing_hypothesis_ids must be positive", ErrExperimentInvalid)
		}
		if seenComp[id] {
			return fmt.Errorf("%w: duplicate competing_hypothesis_ids entry %d", ErrExperimentInvalid, id)
		}
		seenComp[id] = true
	}
	return nil
}

// PrepareIntentExperimentPayload validates/annotates an intent payload. When
// required (planner path) a valid experiment object is mandatory. Legacy
// callers without one are accepted and flagged legacy_unstructured.
func PrepareIntentExperimentPayload(payload map[string]any, required, alternativesExist bool) (*Experiment, error) {
	if payload == nil {
		return nil, fmt.Errorf("%w: payload is nil", ErrExperimentInvalid)
	}
	exp, present, err := ParseExperimentPayload(payload)
	if err != nil {
		return nil, err
	}
	if !present {
		if required {
			return nil, fmt.Errorf("%w: expected_outcome, value_estimate_usd, uncertainty_rationale, falsifiers, competing_hypothesis_ids are required; legacy clients may omit the experiment object but such intents are flagged legacy_unstructured and scored EV-only", ErrExperimentRequired)
		}
		payload["legacy_unstructured"] = true
		return nil, nil
	}
	if err := ValidateExperiment(exp, true, alternativesExist); err != nil {
		return nil, err
	}
	delete(payload, "legacy_unstructured")
	return exp, nil
}

// ExperimentFromNodePayload extracts experiment metadata from an intent node
// payload (nil for legacy intents).
func ExperimentFromNodePayload(payload json.RawMessage) *Experiment {
	m := map[string]any{}
	if json.Unmarshal(payload, &m) != nil {
		return nil
	}
	exp, present, err := ParseExperimentPayload(m)
	if err != nil || !present {
		return nil
	}
	return exp
}

// ExperimentOutcome is one settled/pending experiment outcome row.
type ExperimentOutcome struct {
	ID                int64           `json:"id"`
	IntentID          int64           `json:"intent_id"`
	TaskID            int64           `json:"task_id"`
	HypothesisIDs     []int64         `json:"hypothesis_ids"`
	ExpectedOutcome   json.RawMessage `json:"expected_outcome"`
	ActualOutcome     json.RawMessage `json:"actual_outcome"`
	ExpectedValue     float64         `json:"expected_value"`
	VOIScore          float64         `json:"voi_score"`
	ActualCostUSD     float64         `json:"actual_cost_usd"`
	CalibrationSignal float64         `json:"calibration_signal"`
	Status            string          `json:"status"`
	CreatedAt         time.Time       `json:"created_at"`
	SettledAt         *time.Time      `json:"settled_at,omitempty"`
}

type experimentOutcomeScanner interface{ Scan(...any) error }

func scanExperimentOutcome(sc experimentOutcomeScanner) (ExperimentOutcome, error) {
	var o ExperimentOutcome
	var hypsRaw []byte
	var expRaw, actRaw []byte
	var settled sql.NullTime
	err := sc.Scan(&o.ID, &o.IntentID, &o.TaskID, &hypsRaw, &expRaw, &actRaw, &o.ExpectedValue, &o.VOIScore, &o.ActualCostUSD, &o.CalibrationSignal, &o.Status, &o.CreatedAt, &settled)
	if err != nil {
		return o, err
	}
	o.HypothesisIDs = parseInt64Array(hypsRaw)
	o.ExpectedOutcome = json.RawMessage(expRaw)
	o.ActualOutcome = json.RawMessage(actRaw)
	if settled.Valid {
		t := settled.Time
		o.SettledAt = &t
	}
	return o, nil
}

// parseInt64Array handles pg bigint[] text representation ("{1,2}") as well as
// JSON arrays.
func parseInt64Array(raw []byte) []int64 {
	out := []int64{}
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "{}" || s == "null" {
		return out
	}
	if strings.HasPrefix(s, "[") {
		logDiscarded("experiment string-slice unmarshal", json.Unmarshal([]byte(s), &out))
		return out
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "}"), "{")
	for _, part := range strings.Split(s, ",") {
		var n int64
		if _, err := fmt.Sscanf(strings.TrimSpace(part), "%d", &n); err == nil {
			out = append(out, n)
		}
	}
	return out
}

const experimentOutcomeCols = `id,intent_id,task_id,hypothesis_ids,expected_outcome,actual_outcome,expected_value,voi_score,actual_cost_usd,calibration_signal,status,created_at,settled_at`

// SettleExperimentOutcome idempotently records/updates the outcome for an
// experiment intent with deterministic calibration residual. Actual cost defaults
// to consumed cost reservations; a successful run with no consumed row falls back
// to the experiment cost estimate, released/blocked runs report 0.
func (d *DB) SettleExperimentOutcome(ctx context.Context, intentID int64, actualOutcome map[string]any, actualCostUSD *float64) (ExperimentOutcome, error) {
	if d == nil {
		return ExperimentOutcome{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if intentID <= 0 {
		return ExperimentOutcome{}, fmt.Errorf("%w: intent_id must be positive", ErrExperimentInvalid)
	}
	var taskID int64
	var rawPayload []byte
	var evScore, voiScore float64
	err := d.QueryRowContext(ctx, `
SELECT t.id, n.payload, n.ev_score, n.voi_score
FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE n.id=$1 AND n.kind='intent'`, intentID).Scan(&taskID, &rawPayload, &evScore, &voiScore)
	if errors.Is(err, sql.ErrNoRows) {
		return ExperimentOutcome{}, fmt.Errorf("%w: intent %d not found", ErrExperimentInvalid, intentID)
	}
	if err != nil {
		return ExperimentOutcome{}, err
	}
	payloadMap := map[string]any{}
	logDiscarded("experiment payload unmarshal", json.Unmarshal(rawPayload, &payloadMap))
	exp, present, perr := ParseExperimentPayload(payloadMap)
	if perr != nil || !present {
		exp = nil
	}
	expectedOutcome := map[string]any{}
	hypIDs := []int64{}
	expectedProb := 0.5
	if exp != nil {
		expectedOutcome["expected_outcome"] = exp.ExpectedOutcome
		expectedOutcome["value_estimate_usd"] = exp.ValueEstimateUSD
		expectedOutcome["falsifiers"] = exp.Falsifiers
		expectedOutcome["uncertainty_rationale"] = exp.UncertaintyRationale
		expectedOutcome["cost_estimate_usd"] = exp.CostEstimateUSD
		hypIDs = append(hypIDs, exp.CompetingHypothesisIDs...)
	}
	if h, ok := payloadMap["hypothesis_id"]; ok {
		if f, ok := h.(float64); ok && f > 0 {
			found := false
			for _, id := range hypIDs {
				if id == int64(f) {
					found = true
				}
			}
			if !found {
				hypIDs = append(hypIDs, int64(f))
			}
		}
	}
	if rawEv, ok := payloadMap["ev"].(map[string]any); ok {
		if l, ok := rawEv["likelihood"].(float64); ok && l > 0 && l <= 1 {
			expectedProb = l
		}
	}
	actual := map[string]any{}
	for k, v := range actualOutcome {
		actual[k] = v
	}
	actualSuccess := 0.0
	if s, ok := actual["success"].(bool); ok {
		if s {
			actualSuccess = 1
		}
	} else if st, ok := actual["state"].(string); ok {
		switch st {
		case "done", "confirmed", "met":
			actualSuccess = 1
		}
	}
	calibration := math.Round((actualSuccess-expectedProb)*10000) / 10000
	cost := 0.0
	if actualCostUSD != nil {
		if *actualCostUSD < 0 || math.IsNaN(*actualCostUSD) || math.IsInf(*actualCostUSD, 0) {
			return ExperimentOutcome{}, fmt.Errorf("%w: actual_cost_usd must be finite and >= 0", ErrExperimentInvalid)
		}
		cost = *actualCostUSD
	} else {
		_ = d.QueryRowContext(ctx, `SELECT COALESCE(SUM(amount),0) FROM budget_reservations WHERE intent_id=$1 AND kind='cost_usd' AND state='consumed'`, intentID).Scan(&cost)
		// F5 (slice-4 review): only a successful/done experiment may report the
		// pre-run estimate as actual cost when no consumed settlement exists;
		// released/blocked runs cost 0.
		if cost == 0 && exp != nil && actualSuccess == 1 {
			cost = exp.CostEstimateUSD
		}
	}
	expJSON, _ := json.Marshal(expectedOutcome)
	actJSON, _ := json.Marshal(actual)
	now := time.Now().UTC()
	var o ExperimentOutcome
	var hypsRaw, expRaw, actRaw []byte
	var settled sql.NullTime
	err = d.QueryRowContext(ctx, `
INSERT INTO rsi_experiment_outcomes(intent_id,task_id,hypothesis_ids,expected_outcome,actual_outcome,expected_value,voi_score,actual_cost_usd,calibration_signal,status,settled_at)
VALUES($1,$2,$3::bigint[],$4::jsonb,$5::jsonb,$6,$7,$8,$9,'settled',$10)
ON CONFLICT (intent_id) DO UPDATE SET
  hypothesis_ids=EXCLUDED.hypothesis_ids, expected_outcome=EXCLUDED.expected_outcome, actual_outcome=EXCLUDED.actual_outcome,
  expected_value=EXCLUDED.expected_value, voi_score=EXCLUDED.voi_score, actual_cost_usd=EXCLUDED.actual_cost_usd,
  calibration_signal=EXCLUDED.calibration_signal, status='settled', settled_at=EXCLUDED.settled_at
RETURNING `+experimentOutcomeCols, intentID, taskID, int64ArrayLiteral(hypIDs), string(expJSON), string(actJSON), evScore, voiScore, cost, calibration, now).Scan(
		&o.ID, &o.IntentID, &o.TaskID, &hypsRaw, &expRaw, &actRaw, &o.ExpectedValue, &o.VOIScore, &o.ActualCostUSD, &o.CalibrationSignal, &o.Status, &o.CreatedAt, &settled)
	if err != nil {
		return ExperimentOutcome{}, err
	}
	o.HypothesisIDs = parseInt64Array(hypsRaw)
	o.ExpectedOutcome = json.RawMessage(expRaw)
	o.ActualOutcome = json.RawMessage(actRaw)
	if settled.Valid {
		t := settled.Time
		o.SettledAt = &t
	}
	return o, nil
}

func int64ArrayLiteral(ids []int64) string {
	if len(ids) == 0 {
		return "{}"
	}
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, fmt.Sprintf("%d", id))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// GetExperimentOutcome returns an intent's outcome or (nil, nil).
func (d *DB) GetExperimentOutcome(ctx context.Context, intentID int64) (*ExperimentOutcome, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	o, err := scanExperimentOutcome(d.QueryRowContext(ctx, `SELECT `+experimentOutcomeCols+` FROM rsi_experiment_outcomes WHERE intent_id=$1`, intentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &o, nil
}

// ExperimentOutcomeFilter selects outcomes for list views.
type ExperimentOutcomeFilter struct {
	TaskID int64
	Status string
}

// ListExperimentOutcomes returns outcomes newest first.
func (d *DB) ListExperimentOutcomes(ctx context.Context, f ExperimentOutcomeFilter, limit int, beforeID int64) ([]ExperimentOutcome, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := []string{"1=1"}
	args := []any{}
	if f.TaskID > 0 {
		args = append(args, f.TaskID)
		where = append(where, fmt.Sprintf("task_id=$%d", len(args)))
	}
	if s := strings.TrimSpace(f.Status); s != "" {
		if s != "pending" && s != "settled" {
			return nil, false, fmt.Errorf("%w: status must be pending or settled", ErrExperimentInvalid)
		}
		args = append(args, s)
		where = append(where, fmt.Sprintf("status=$%d", len(args)))
	}
	if beforeID > 0 {
		args = append(args, beforeID)
		where = append(where, fmt.Sprintf("id < $%d", len(args)))
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT `+experimentOutcomeCols+` FROM rsi_experiment_outcomes WHERE %s ORDER BY id DESC LIMIT $%d`, strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []ExperimentOutcome{}
	for rows.Next() {
		o, err := scanExperimentOutcome(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// settleExperimentForIntentState is called from SetNodeState on terminal intent
// states; best-effort, idempotent.
func (s *ExplorationStore) settleExperimentForIntentState(intentID int64, state string) {
	if s == nil || s.db == nil || intentID <= 0 {
		return
	}
	node, err := s.GetNode(intentID)
	if err != nil || node == nil || node.Kind != KindIntent {
		return
	}
	// R1 (slice-4 re-review): budget first, then outcome. Only `done` consumes
	// reservations; blocked/exhausted/stopped/deleted release them so the outcome
	// reports actual_cost_usd from consumed cost reservations (or estimate only for
	// a successful run with no consumed row).
	if berr := s.db.SettleIntentBudget(context.Background(), intentID, nil, state != "done"); berr != nil {
		logDiscarded("settle intent budget for terminal state", berr)
	}
	actual := map[string]any{"state": state}
	if _, oerr := s.db.SettleExperimentOutcome(context.Background(), intentID, actual, nil); oerr != nil {
		logDiscarded("settle experiment outcome for terminal state", oerr)
	}
}

// ExperimentIntentView is one experiment-capable intent with metadata, EV/VOI
// scores and its outcome (if settled).
type ExperimentIntentView struct {
	IntentID           int64              `json:"intent_id"`
	TaskID             int64              `json:"task_id"`
	ExplorationID      int64              `json:"exploration_id"`
	Summary            string             `json:"summary"`
	State              string             `json:"state"`
	LegacyUnstructured bool               `json:"legacy_unstructured"`
	Experiment         *Experiment        `json:"experiment,omitempty"`
	ExpectedValue      float64            `json:"expected_value"`
	VOIScore           float64            `json:"voi_score"`
	TotalScore         float64            `json:"total_score"`
	EV                 map[string]any     `json:"ev,omitempty"`
	Outcome            *ExperimentOutcome `json:"outcome,omitempty"`
	CreatedAt          time.Time          `json:"created_at"`
}

func experimentIntentViewFromRow(ctx context.Context, d *DB, intentID, taskID, explorationID int64, rawPayload []byte, evScore, voiScore float64, state string, createdAt time.Time) (ExperimentIntentView, error) {
	v := ExperimentIntentView{IntentID: intentID, TaskID: taskID, ExplorationID: explorationID, State: state, ExpectedValue: evScore, VOIScore: voiScore, TotalScore: math.Round((evScore+voiScore)*100) / 100, CreatedAt: createdAt}
	m := map[string]any{}
	logDiscarded("experiment intent view payload unmarshal", json.Unmarshal(rawPayload, &m))
	if s, ok := m["summary"].(string); ok {
		v.Summary = s
	}
	v.LegacyUnstructured = true
	if exp, present, err := ParseExperimentPayload(m); err == nil && present {
		v.Experiment = exp
		v.LegacyUnstructured = false
	}
	if ev, ok := m["ev"].(map[string]any); ok {
		v.EV = ev
	}
	if out, oerr := d.GetExperimentOutcome(ctx, intentID); oerr == nil {
		v.Outcome = out
	}
	return v, nil
}

// ListExperimentIntents lists experiment intents newest first.
func (d *DB) ListExperimentIntents(ctx context.Context, taskID int64, limit int, beforeID int64) ([]ExperimentIntentView, bool, error) {
	return d.ListExperimentIntentsByStatus(ctx, taskID, "", limit, beforeID)
}

// ListExperimentIntentsByStatus applies the outcomes status filter (pending|
// settled) before LIMIT so pagination/cursors are correct (F8 slice-4 review).
func (d *DB) ListExperimentIntentsByStatus(ctx context.Context, taskID int64, status string, limit int, beforeID int64) ([]ExperimentIntentView, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	// F4: every intent is listed; those without an experiment object (including
	// pre-v66 rows written before legacy_unstructured existed) are flagged legacy.
	where := []string{"n.kind='intent'"}
	args := []any{}
	if taskID > 0 {
		args = append(args, taskID)
		where = append(where, fmt.Sprintf("t.id=$%d", len(args)))
	}
	if beforeID > 0 {
		args = append(args, beforeID)
		where = append(where, fmt.Sprintf("n.id < $%d", len(args)))
	}
	// F8: status filter in SQL before LIMIT.
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "" {
		if status != "pending" && status != "settled" {
			return nil, false, fmt.Errorf("%w: status must be pending or settled", ErrExperimentInvalid)
		}
		if status == "settled" {
			where = append(where, `EXISTS (SELECT 1 FROM rsi_experiment_outcomes o WHERE o.intent_id=n.id)`)
		} else {
			where = append(where, `NOT EXISTS (SELECT 1 FROM rsi_experiment_outcomes o WHERE o.intent_id=n.id)`)
		}
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`
SELECT n.id, t.id, n.exploration_id, n.payload, n.ev_score, n.voi_score, n.state, n.created_at
FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE %s ORDER BY n.id DESC LIMIT $%d`, strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	type row struct {
		intentID, taskID, expID int64
		payload                 []byte
		ev, voi                 float64
		state                   string
		createdAt               time.Time
	}
	var rawRows []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.intentID, &r.taskID, &r.expID, &r.payload, &r.ev, &r.voi, &r.state, &r.createdAt); err != nil {
			rows.Close()
			return nil, false, err
		}
		rawRows = append(rawRows, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(rawRows) > limit
	if hasMore {
		rawRows = rawRows[:limit]
	}
	out := make([]ExperimentIntentView, 0, len(rawRows))
	for _, r := range rawRows {
		v, err := experimentIntentViewFromRow(ctx, d, r.intentID, r.taskID, r.expID, r.payload, r.ev, r.voi, r.state, r.createdAt)
		if err != nil {
			return nil, false, err
		}
		out = append(out, v)
	}
	return out, hasMore, nil
}

// GetExperimentIntentDetail returns one intent's experiment metadata and outcome.
func (d *DB) GetExperimentIntentDetail(ctx context.Context, intentID int64) (*ExperimentIntentView, error) {
	if d == nil || intentID <= 0 {
		return nil, nil
	}
	var taskID, expID int64
	var raw []byte
	var ev, voi float64
	var state string
	var createdAt time.Time
	err := d.QueryRowContext(ctx, `
SELECT t.id, n.exploration_id, n.payload, n.ev_score, n.voi_score, n.state, n.created_at
FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE n.id=$1 AND n.kind='intent'`, intentID).Scan(&taskID, &expID, &raw, &ev, &voi, &state, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v, err := experimentIntentViewFromRow(ctx, d, intentID, taskID, expID, raw, ev, voi, state, createdAt)
	if err != nil {
		return nil, err
	}
	return &v, nil
}
