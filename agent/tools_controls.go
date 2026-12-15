package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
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
			"Code REFUSES unless BOTH evidence_ref (the working row) and control_ref (the distinct negative/control row) resolve to recorded activity/finding/node/receipt/exchange rows OF THIS TASK whose content matches the control's host/method/path (exchange refs must also resolve a URL and be in task scope); "+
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
			host, herr := db.NormalizeWorkingControlHost(a.Host)
			if herr != nil {
				return actool.Errorf(fmt.Sprintf("capture refused: %v", herr)), nil
			}
			recipe := db.WorkingControlRecipe{
				Action:                strings.TrimSpace(a.Action),
				Method:                strings.ToUpper(strings.TrimSpace(a.Method)),
				PathPrefix:            strings.TrimSpace(a.PathPrefix),
				RequiredFields:        a.RequiredFields,
				ExpectedStatus:        a.ExpectedStatus,
				ResponseMarker:        strings.TrimSpace(a.ResponseMarker),
				ContradictStatusCodes: a.ContradictStatusCodes,
				ContradictMarker:      strings.TrimSpace(a.ContradictMarker),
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
					if t.trafficURLResolver == nil {
						return "", fmt.Errorf("%s exchange %q cannot be host/path-verified: traffic URL resolver is unavailable; use an activity/finding ref or ensure the resolver is wired", label, id)
					}
					rawURL, resolved := t.trafficURLResolver(id)
					if !resolved || strings.TrimSpace(rawURL) == "" {
						return "", fmt.Errorf("%s exchange %q has no resolvable URL for host/path verification", label, id)
					}
					parsed, perr := url.Parse(strings.TrimSpace(rawURL))
					if perr != nil || parsed.Hostname() == "" {
						return "", fmt.Errorf("%s exchange %q URL is not absolute", label, id)
					}
					urlHost := strings.ToLower(parsed.Hostname())
					if urlHost != host && !strings.HasSuffix(urlHost, "."+host) {
						return "", fmt.Errorf("%s exchange %q target host %q does not match control host %q", label, id, urlHost, host)
					}
					// The exchange URL carries host+path but not the HTTP method.
					urlRecipe := recipe
					urlRecipe.Method = ""
					if !db.WorkingControlEvidenceMatches(host, urlRecipe, rawURL) {
						return "", fmt.Errorf("%s exchange %q does not match the control's host/path_prefix recipe", label, id)
					}
					if recipe.PathPrefix != "" && !strings.HasPrefix(parsed.Path, recipe.PathPrefix) {
						return "", fmt.Errorf("%s exchange %q path %q does not start with path_prefix %q", label, id, parsed.Path, recipe.PathPrefix)
					}
					if t.as != nil && t.taskID > 0 {
						allowed, aerr := t.as.TaskAllowsHostAuthorized(t.taskID, urlHost)
						if aerr != nil {
							return "", fmt.Errorf("%s exchange %q scope check failed: %v", label, id, aerr)
						}
						if !allowed {
							return "", fmt.Errorf("%s exchange %q host %q is outside this task's scope", label, id, urlHost)
						}
					}
					return ref, nil
				}
				scopeCtx := db.WithWorkingControlVerifyScope(ctx, db.WorkingControlVerifyScope{
					TaskID: t.taskID, Host: host, Recipe: recipe,
				})
				found, err := t.learningStore.VerifyWorkingControlRef(scopeCtx, ref)
				if err != nil {
					return "", fmt.Errorf("%s verification failed: %v", label, err)
				}
				if !found {
					return "", fmt.Errorf("%s %q does not resolve to recorded evidence of this task whose content matches the control's host/method/path_prefix recipe", label, ref)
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
				Host: host, Name: a.Name, Line: a.Line,
				RunTaskID: t.taskID, FindingID: a.FindingID,
				EvidenceRef: ev, ControlRef: ctrl,
				Recipe: recipe,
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
		"Recall active, non-expired working controls captured from recorded evidence in earlier runs for a host (or sibling hosts under a root domain). Host and root_domain must be hostnames (no wildcards) and, when the task has a scope, must be within this task's authorized scope; recall never dumps controls from unrelated programs. "+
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
			host, root := strings.TrimSpace(a.Host), strings.TrimSpace(a.RootDomain)
			if host != "" {
				h, herr := db.NormalizeWorkingControlHost(host)
				if herr != nil {
					return actool.Errorf(fmt.Sprintf("recall_controls refused: invalid host: %v", herr)), nil
				}
				host = h
			}
			if root != "" {
				r, rerr := db.NormalizeWorkingControlHost(root)
				if rerr != nil {
					return actool.Errorf(fmt.Sprintf("recall_controls refused: invalid root_domain: %v", rerr)), nil
				}
				root = r
			}
			if t.taskID > 0 {
				if t.as == nil {
					return actool.Errorf("recall_controls refused: task scope is unavailable for this task, so host scope cannot be verified"), nil
				}
				for label, h := range map[string]string{"host": host, "root_domain": root} {
					if h == "" {
						continue
					}
					allowed, aerr := t.as.TaskAllowsHostAuthorized(t.taskID, h)
					if aerr != nil {
						return actool.Errorf(fmt.Sprintf("recall_controls refused: %s scope check failed: %v", label, aerr)), nil
					}
					if !allowed {
						return actool.Errorf(fmt.Sprintf("recall_controls refused: %s %q is outside this task's scope", label, h)), nil
					}
				}
			}
			rows, err := t.learningStore.ListActiveWorkingControls(ctx, host, root, a.Limit)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("recall_controls failed: %v", err)), nil
			}
			// Belt-and-braces per-row scope filtering: even if a query pattern matched a
			// stored host outside the authorized scope (e.g. a legacy wildcard row), it is
			// never returned to an agent working under a declared task scope.
			if t.taskID > 0 && t.as != nil {
				filtered := make([]db.WorkingControl, 0, len(rows))
				for _, c := range rows {
					allowed, aerr := t.as.TaskAllowsHostAuthorized(t.taskID, c.Host)
					if aerr != nil || !allowed {
						continue
					}
					filtered = append(filtered, c)
				}
				rows = filtered
			}
			raw, _ := json.Marshal(map[string]any{"count": len(rows), "controls": rows})
			return actool.Text(string(raw)), nil
		})
}
