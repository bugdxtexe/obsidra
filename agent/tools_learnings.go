package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// TargetLearningStore provides evidence-gated, expiring single-line target memory.
type TargetLearningStore interface {
	AdmitTargetLearning(ctx context.Context, l db.TargetLearning) (db.TargetLearning, error)
	ListActiveTargetLearnings(ctx context.Context, taskID int64, host, kind string, limit int) ([]db.TargetLearning, error)
	UpsertWorkingControl(ctx context.Context, c db.WorkingControl) (db.WorkingControl, error)
	ListActiveWorkingControls(ctx context.Context, host, root string, limit int) ([]db.WorkingControl, error)
	VerifyWorkingControlRef(ctx context.Context, ref string) (bool, error)
}

// ExchangeVerifier confirms that a traffic exchange ID actually exists in the
// recording store before code will admit a learning citing it.
type ExchangeVerifier func(ctx context.Context, exchangeID string) bool

// SetTargetLearningStore wires evidence-gated expiring memory into a ToolSet.
func (t *ToolSet) SetTargetLearningStore(store TargetLearningStore, verify ExchangeVerifier) {
	t.learningStore = store
	t.exchangeVerifier = verify
}

func (t *ToolSet) targetLearningTools() []actool.CoreTool {
	if t.learningStore == nil || t.ts == nil {
		return nil
	}
	return append([]actool.CoreTool{t.admitLearningTool(), t.recallLearningsTool()}, t.workingControlTools()...)
}

func (t *ToolSet) admitLearningTool() actool.CoreTool {
	return t.writeExpTool("admit_learning",
		"Admit ONE single-line, evidence-gated learning into expiring target memory (fact, setup_recipe, tried_dead_end, or proven_primitive). "+
			"Code REJECTS any opinion without a real recorded traffic exchange_id (and setup_recipe / proven_primitive ALSO require a distinct control_exchange_id proving a working control baseline) "+
			"plus a machine-checkable death_condition so the learning automatically expires if later traffic contradicts it.",
		obj(map[string]any{
			"host":                 str("target hostname this learning applies to"),
			"kind":                 map[string]any{"type": "string", "enum": []string{"fact", "setup_recipe", "tried_dead_end", "proven_primitive"}},
			"line":                 str("single-line atomic statement (<=320 chars, no newlines) stating what was proven"),
			"evidence_exchange_id": str("recorded traffic exchange ID from traffic_search that directly proves this line"),
			"control_exchange_id":  str("recorded negative/control traffic exchange ID (REQUIRED for setup_recipe and proven_primitive)"),
			"death_condition": map[string]any{
				"type":        "object",
				"description": "machine-checkable expiration condition: when later traffic matches host/method/path_prefix and violates expected_status/must_contain or hits contradict_status_codes/must_not_contain, this learning expires automatically",
				"properties": map[string]any{
					"method":                  str("HTTP method to watch (optional)"),
					"path_prefix":             str("URL path prefix to watch, e.g. /api/v1/auth"),
					"expected_status":         map[string]any{"type": "integer", "description": "HTTP status expected to hold; any different status expires this learning"},
					"contradict_status_codes": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "HTTP statuses that contradict this learning"},
					"must_contain":            str("response snippet expected to remain present"),
					"must_not_contain":        str("response snippet that contradicts this learning"),
				},
			},
		}, "host", "kind", "line", "evidence_exchange_id", "death_condition"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host               string            `json:"host"`
				Kind               string            `json:"kind"`
				Line               string            `json:"line"`
				EvidenceExchangeID string            `json:"evidence_exchange_id"`
				ControlExchangeID  string            `json:"control_exchange_id"`
				DeathCondition     db.DeathCondition `json:"death_condition"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid admit_learning input"), nil
			}
			evID := strings.TrimSpace(a.EvidenceExchangeID)
			ctrlID := strings.TrimSpace(a.ControlExchangeID)
			if t.exchangeVerifier != nil {
				if !t.exchangeVerifier(ctx, evID) {
					return actool.Errorf(fmt.Sprintf("admission refused: evidence_exchange_id %q was not found in recorded traffic; run the request through the proxy and cite its real traffic_id", evID)), nil
				}
				if ctrlID != "" && !t.exchangeVerifier(ctx, ctrlID) {
					return actool.Errorf(fmt.Sprintf("admission refused: control_exchange_id %q was not found in recorded traffic", ctrlID)), nil
				}
			}
			learning := db.TargetLearning{
				TaskID:             t.taskID,
				Host:               a.Host,
				Kind:               a.Kind,
				Line:               a.Line,
				EvidenceExchangeID: evID,
				ControlExchangeID:  ctrlID,
				DeathCondition:     a.DeathCondition,
			}
			saved, err := t.learningStore.AdmitTargetLearning(ctx, learning)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("admission refused: %v", err)), nil
			}
			raw, _ := json.Marshal(saved)
			return actool.Text(string(raw)), nil
		})
}

func (t *ToolSet) recallLearningsTool() actool.CoreTool {
	return t.readExpTool("recall_learnings",
		"Recall active (non-expired), evidence-backed single-line learnings for this task. Expired/contradicted facts and broken setup recipes are automatically excluded.",
		obj(map[string]any{
			"host":  str("optional hostname filter"),
			"kind":  map[string]any{"type": "string", "enum": []string{"fact", "setup_recipe", "tried_dead_end", "proven_primitive"}},
			"limit": map[string]any{"type": "integer", "default": 40, "minimum": 1, "maximum": 200},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host  string `json:"host"`
				Kind  string `json:"kind"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			rows, err := t.learningStore.ListActiveTargetLearnings(ctx, t.taskID, a.Host, a.Kind, a.Limit)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("recall_learnings failed: %v", err)), nil
			}
			raw, _ := json.Marshal(map[string]any{
				"task_id": t.taskID,
				"count":   len(rows),
				"active":  rows,
			})
			return actool.Text(string(raw)), nil
		})
}
