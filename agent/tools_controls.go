package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "obsidra-sdk/tool"

	"obsidra/db"
)

// Working-control memory tools: capture a recipe only when both its working
// evidence row and its distinct control row resolve to recorded rows, and
// recall active controls across runs.

func (t *ToolSet) workingControlTools() []actool.CoreTool {
	return []actool.CoreTool{t.captureControlTool(), t.recallControlsTool()}
}

func (t *ToolSet) captureControlTool() actool.CoreTool {
	return t.writeExpTool("capture_control",
		"Capture ONE evidence-gated working control (a proven target recipe) into cross-run memory. "+
			"Code REFUSES unless BOTH evidence_ref (the working row) and control_ref (the distinct negative/control row) resolve to recorded activity/finding/node/receipt/exchange rows; "+
			"the recipe stores only field names/actions/markers (never secret or flag values), and code owns a 24h last-confirmed expiry plus contradiction triggers. "+
			"Re-capturing the same (host,name) refreshes last_confirmed_at and increments confirmations. No opinions: only captured evidence counts.",
		obj(map[string]any{
			"host":                    str("target hostname this control applies to"),
			"name":                    str("stable lower-case control key, e.g. mark_review_payout"),
			"line":                    str("single-line atomic recipe <=320 chars, no flag/secret values"),
			"action":                  str("target action/field discriminator, e.g. mark_review"),
			"method":                  str("HTTP method, e.g. POST"),
			"path_prefix":             str("URL path prefix, e.g. /api/partner/v1/export"),
			"required_fields":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "request field names required for the working path (e.g. [\"payout\"])"},
			"expected_status":         map[string]any{"type": "integer", "description": "success status (200-399) for the working request"},
			"response_marker":         str("short marker proving the working outcome, e.g. receipt"),
			"contradict_status_codes": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "statuses that kill this control when later observed on the same target path"},
			"contradict_marker":       str("response marker that kills this control when observed later"),
			"evidence_ref":            str("recorded working evidence pointer: activity:<id> | finding:<id> | node:<id> | receipt:<id> | exchange:<id>"),
			"control_ref":             str("recorded distinct negative/control pointer with the same pointer syntax"),
			"finding_id":              map[string]any{"type": "integer", "description": "optional finding pointer for this control"},
		}, "host", "name", "line", "evidence_ref", "control_ref", "contradict_status_codes"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host                  string   `json:"host"`
				Name                  string   `json:"name"`
				Line                  string   `json:"line"`
				Action                string   `json:"action"`
				Method                string   `json:"method"`
				PathPrefix            string   `json:"path_prefix"`
				RequiredFields        []string `json:"required_fields"`
				ExpectedStatus        int      `json:"expected_status"`
				ResponseMarker        string   `json:"response_marker"`
				ContradictStatusCodes []int    `json:"contradict_status_codes"`
				ContradictMarker      string   `json:"contradict_marker"`
				EvidenceRef           string   `json:"evidence_ref"`
				ControlRef            string   `json:"control_ref"`
				FindingID             int64    `json:"finding_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid capture_control input"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("capture_control unavailable: no task context"), nil
			}
			verify := func(ref, label string) (string, error) {
				ref = strings.TrimSpace(ref)
				kind, _, ok := db.ParseWorkingControlRef(ref)
				if !ok {
					return "", fmt.Errorf("%s %q is not a recorded-row pointer (activity:/finding:/node:/receipt:/exchange:<id>)", label, ref)
				}
				if kind == "exchange" {
					id := strings.TrimSpace(ref[len("exchange:"):])
					if t.exchangeVerifier == nil || !t.exchangeVerifier(ctx, id) {
						return "", fmt.Errorf("%s exchange %q was not found in recorded traffic", label, id)
					}
					return ref, nil
				}
				found, err := t.learningStore.VerifyWorkingControlRef(ctx, ref)
				if err != nil {
					return "", fmt.Errorf("%s verification failed: %v", label, err)
				}
				if !found {
					return "", fmt.Errorf("%s %q does not resolve to a recorded row", label, ref)
				}
				return ref, nil
			}
			ev, err := verify(a.EvidenceRef, "evidence_ref")
			if err != nil {
				return actool.Errorf(fmt.Sprintf("capture refused: %v", err)), nil
			}
			ctrl, err := verify(a.ControlRef, "control_ref")
			if err != nil {
				return actool.Errorf(fmt.Sprintf("capture refused: %v", err)), nil
			}
			c := db.WorkingControl{
				Host: a.Host, Name: a.Name, Line: a.Line,
				RunTaskID: t.taskID, FindingID: a.FindingID,
				EvidenceRef: ev, ControlRef: ctrl,
				Recipe: db.WorkingControlRecipe{
					Action: a.Action, Method: a.Method, PathPrefix: a.PathPrefix,
					RequiredFields: a.RequiredFields, ExpectedStatus: a.ExpectedStatus,
					ResponseMarker: a.ResponseMarker, ContradictStatusCodes: a.ContradictStatusCodes,
					ContradictMarker: a.ContradictMarker,
				},
			}
			saved, err := t.learningStore.UpsertWorkingControl(ctx, c)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("capture refused: %v", err)), nil
			}
			raw, _ := json.Marshal(saved)
			return actool.Text(string(raw)), nil
		})
}

func (t *ToolSet) recallControlsTool() actool.CoreTool {
	return t.readExpTool("recall_controls",
		"Recall active, non-expired working controls captured from recorded evidence in earlier runs for a host (or sibling hosts under a root domain). "+
			"Each row carries the captured recipe, run pointer, evidence/control pointers, last_confirmed_at and expires_at; expired or contradicted controls are excluded automatically.",
		obj(map[string]any{
			"host":        str("hostname to recall working controls for"),
			"root_domain": str("optional root domain to include sibling hosts"),
			"limit":       map[string]any{"type": "integer", "default": 5, "minimum": 1, "maximum": 20},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host       string `json:"host"`
				RootDomain string `json:"root_domain"`
				Limit      int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Host) == "" && strings.TrimSpace(a.RootDomain) == "" {
				return actool.Errorf("pass host or root_domain: working controls are keyed by host"), nil
			}
			rows, err := t.learningStore.ListActiveWorkingControls(ctx, a.Host, a.RootDomain, a.Limit)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("recall_controls failed: %v", err)), nil
			}
			raw, _ := json.Marshal(map[string]any{"count": len(rows), "controls": rows})
			return actool.Text(string(raw)), nil
		})
}
