package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

func (t *ToolSet) canonicalSurfaceMatrix() actool.CoreTool {
	return t.readExpTool(
		"canonical_surface_matrix",
		"Read the task's deterministic canonical route inventory (authority x method x path_template), typed input vectors across all 9 parameter locations (path, query, header, cookie, json_path, form, multipart, graphql_arg, xml_path) including object-ID and state-token flags, and active structured hypotheses.",
		obj(map[string]any{
			"limit": intp("maximum canonical routes and hypotheses to return (default 100, max 500)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return jsonResult(map[string]any{
					"routes":     []db.CanonicalRoute{},
					"inputs":     []db.CanonicalInput{},
					"hypotheses": []db.Hypothesis{},
				})
			}
			routes, inputs, hypotheses, err := t.ts.DB().ListTaskCanonicalSurface(ctx, t.taskID, a.Limit)
			if err != nil {
				return actool.Errorf("canonical surface read failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"routes":     routes,
				"inputs":     inputs,
				"hypotheses": hypotheses,
			})
		},
	)
}

// validateProposeHypothesisState enforces the AG-7 split of duties: workers
// propose non-terminal hypotheses; only the planner closes them (via
// upsert_hypothesis, behind the exhaustion gate). A worker filing
// state=refuted directly bypassed that gate and marked the direction's
// coordinates tested task-wide. Returns "" when the proposal is valid.
func validateProposeHypothesisState(state, terminalCause string) string {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "", "proposed", "testing", "queued":
		// non-terminal: valid
	case "confirmed", "refuted", "blocked":
		return fmt.Sprintf("state %q is terminal: propose_hypothesis only accepts non-terminal states (proposed, testing, queued). Record the outcome as a fact (record_fact) and leave closing to the planner's upsert_hypothesis, which enforces the exhaustion gate", strings.TrimSpace(state))
	default:
		return fmt.Sprintf("state %q is not a valid hypothesis state (proposed, queued, testing)", strings.TrimSpace(state))
	}
	if strings.TrimSpace(terminalCause) != "" {
		return "terminal_cause is a terminal annotation and cannot be set by propose_hypothesis: record the outcome as a fact (record_fact) and leave closing (with its cause) to the planner's upsert_hypothesis"
	}
	return ""
}

func (t *ToolSet) proposeHypothesis() actool.CoreTool {
	return t.writeExpTool(
		"propose_hypothesis",
		"Record a structured, durable vulnerability hypothesis in the task's hypothesis ledger (replacing ad-hoc prose handoffs) with target route/input coordinates, precondition exchange ID, and confidence, waking the Planner on newly proposed leads. Non-terminal states only (proposed/testing/queued): closing a hypothesis is the planner's upsert_hypothesis, behind its exhaustion gate.",
		obj(map[string]any{
			"vuln_class":               str("normalized vulnerability class (e.g. idor, bfla, auth-bypass, ssrf, sqli, xss, business-logic, race-condition)"),
			"claim_summary":            str("concise technical hypothesis and required differential test"),
			"route_id":                 intp("optional canonical_routes.id"),
			"input_id":                 intp("optional canonical_inputs.id"),
			"matrix_cell_id":           intp("optional auth_matrix_cells.id"),
			"precondition_exchange_id": str("optional captured traffic exchange id establishing the baseline or anomaly"),
			"confidence":               map[string]any{"type": "number", "description": "confidence 0..1 (default 0.5)"},
			"state":                    map[string]any{"type": "string", "enum": []string{"proposed", "queued", "testing"}, "description": "non-terminal hypothesis lifecycle state (default proposed); terminal states are refused here — the planner closes via upsert_hypothesis"},
		}, "vuln_class", "claim_summary"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				VulnClass              string  `json:"vuln_class"`
				ClaimSummary           string  `json:"claim_summary"`
				RouteID                int64   `json:"route_id"`
				InputID                int64   `json:"input_id"`
				MatrixCellID           int64   `json:"matrix_cell_id"`
				PreconditionExchangeID string  `json:"precondition_exchange_id"`
				Confidence             float64 `json:"confidence"`
				State                  string  `json:"state"`
				TerminalCause          string  `json:"terminal_cause"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid propose_hypothesis input"), nil
			}
			vc := db.NormalizeIntentClass(strings.TrimSpace(a.VulnClass))
			if vc == "" {
				vc = strings.TrimSpace(a.VulnClass)
			}
			summary := strings.TrimSpace(a.ClaimSummary)
			if vc == "" || summary == "" {
				return actool.Errorf("vuln_class and claim_summary are required"), nil
			}
			if why := validateProposeHypothesisState(a.State, a.TerminalCause); why != "" {
				return actool.Errorf(why), nil
			}
			state := strings.ToLower(strings.TrimSpace(a.State))
			if state == "" {
				state = "proposed"
			}
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("propose_hypothesis requires an active task exploration context"), nil
			}
			var parentIntent *int64
			if t.ownerNode > 0 {
				id := t.ownerNode
				parentIntent = &id
			}
			var routePtr, inputPtr, cellPtr *int64
			if a.RouteID > 0 {
				r := a.RouteID
				routePtr = &r
			}
			if a.InputID > 0 {
				i := a.InputID
				inputPtr = &i
			}
			if a.MatrixCellID > 0 {
				c := a.MatrixCellID
				cellPtr = &c
			}
			id, err := t.ts.DB().ProposeHypothesis(ctx, db.Hypothesis{
				TaskID:                 t.taskID,
				ExplorationID:          t.ts.ID(),
				ParentIntentID:         parentIntent,
				RouteID:                routePtr,
				InputID:                inputPtr,
				MatrixCellID:           cellPtr,
				VulnClass:              vc,
				PreconditionExchangeID: strings.TrimSpace(a.PreconditionExchangeID),
				ClaimSummary:           summary,
				Confidence:             a.Confidence,
				State:                  state,
				TerminalCause:          "",
			})
			if err != nil {
				return actool.Errorf("failed to record hypothesis: " + err.Error()), nil
			}
			switch {
			case t.notifyHint != nil:
				t.notifyHint([]string{fmt.Sprintf("[hypothesis #%d %s] %s", id, vc, summary)})
			case t.notify != nil:
				t.notify()
			}
			return actool.Text(fmt.Sprintf("hypothesis recorded: %d", id)), nil
		},
	)
}

// activeIntentByExactSummary returns the id of an open/running intent whose
// summary is identical (case/space-normalised) to newSummary. It is the
// idempotent-retry path of add_intent: a round timeout can interrupt the tool
// after the rows were created, and the planner's retry sends the same batch
// again. Exact-summary matches return the existing id instead of a duplicate
// error; a different mechanism on the same class+assets is still refused by
// isDuplicateActiveIntent.
func activeIntentByExactSummary(newSummary string, nodes []*db.Node) (int64, bool) {
	norm := strings.ToLower(strings.TrimSpace(newSummary))
	if norm == "" {
		return 0, false
	}
	for _, n := range nodes {
		if n == nil || n.Kind != db.KindIntent || (n.State != "open" && n.State != "running") {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		existing, _ := p["summary"].(string)
		if strings.ToLower(strings.TrimSpace(existing)) == norm {
			return n.ID, true
		}
	}
	return 0, false
}

// isDuplicateActiveIntent checks whether a candidate intent duplicates an already
// open or running intent by exact summary or by (vuln_class, sorted_asset_ids).
//
// Two kinds of intent are exempt from the coarse class+anchor rule because they
// are bounded, mechanism-specific dispatches: escalation intents
// (escalation_finding_id) and triage-feedback follow-ups (follow_up_finding_id).
// Without the follow-up exemption a single-asset target made every second
// same-class follow-up a false duplicate: a triage-feedback follow-up intent
// (same class, same single asset) was refused as a duplicate of another
// same-class intent in the same batch, leaving the triage feedback open.
func isDuplicateActiveIntent(newClass, newSummary string, newAnchors []int64, newEscalationID, newFollowUpFindingID int64, nodes []*db.Node) (int64, bool) {
	normSummary := strings.ToLower(strings.TrimSpace(newSummary))
	normClass := db.NormalizeIntentClass(newClass)
	targetAnchors := sortedUniqueInt64s(newAnchors)

	for _, n := range nodes {
		if n == nil || n.Kind != db.KindIntent || (n.State != "open" && n.State != "running") {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		existingSummary, _ := p["summary"].(string)
		if normSummary != "" && strings.ToLower(strings.TrimSpace(existingSummary)) == normSummary {
			return n.ID, true
		}
		if newEscalationID > 0 || newFollowUpFindingID > 0 || normClass == "" || len(targetAnchors) == 0 {
			continue
		}
		if esc, ok := p["escalation_finding_id"].(float64); ok && esc > 0 {
			continue
		}
		if fu, ok := p["follow_up_finding_id"].(float64); ok && fu > 0 {
			continue
		}
		existingClass, _ := db.IntentClassOf(p, existingSummary)
		if existingClass != normClass {
			continue
		}
		existingAnchors := extractNodeAnchors(n, p)
		if sameSortedInt64Slice(targetAnchors, existingAnchors) {
			return n.ID, true
		}
	}
	return 0, false
}

func extractNodeAnchors(n *db.Node, p map[string]any) []int64 {
	if len(n.Anchors) > 0 {
		return sortedUniqueInt64s(n.Anchors)
	}
	raw, ok := p["asset_ids"].([]any)
	if !ok {
		return nil
	}
	var out []int64
	for _, v := range raw {
		switch id := v.(type) {
		case float64:
			if id > 0 {
				out = append(out, int64(id))
			}
		case int64:
			if id > 0 {
				out = append(out, id)
			}
		}
	}
	return sortedUniqueInt64s(out)
}

func sortedUniqueInt64s(in []int64) []int64 {
	if len(in) == 0 {
		return nil
	}
	cp := make([]int64, 0, len(in))
	seen := map[int64]bool{}
	for _, v := range in {
		if v > 0 && !seen[v] {
			seen[v] = true
			cp = append(cp, v)
		}
	}
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	return cp
}

func sameSortedInt64Slice(a, b []int64) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

var (
	structuredFactHostRE   = regexp.MustCompile(`\bhost=([^\s]+)`)
	structuredFactMethodRE = regexp.MustCompile(`\bmethod=([A-Z]+)`)
	structuredFactTplRE    = regexp.MustCompile(`\btemplate=([^\s]+)`)
	structuredFactStatusRE = regexp.MustCompile(`\bstatus=([1-5][0-9]{2})\b`)
	inlineHTTPMethodURLRE  = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://[^\s"'<>]+)`)
	inlineHTTPStatusRE     = regexp.MustCompile(`(?i)(?:HTTP(?:/[12](?:\.\d)?)?\s+|status[=:\s]+)([1-5][0-9]{2})\b`)
	numericPathSegRE       = regexp.MustCompile(`^[0-9]+$`)
)

// extractObservationFromFact derives a structured ObservationRow from a worker's
// recorded fact so the observations table is populated passively from fact writes.
func extractObservationFromFact(taskID, expID, intentID, factNodeID int64, worker, summary, detail string, primaryAssetID int64) (db.ObservationRow, bool) {
	combined := strings.TrimSpace(detail + "\n" + summary)
	if combined == "" {
		return db.ObservationRow{}, false
	}
	var host, method, urlTpl string
	var status int

	if hm := structuredFactHostRE.FindStringSubmatch(combined); len(hm) == 2 {
		host = strings.ToLower(strings.TrimSpace(hm[1]))
	}
	if mm := structuredFactMethodRE.FindStringSubmatch(combined); len(mm) == 2 {
		method = strings.ToUpper(strings.TrimSpace(mm[1]))
	}
	if tm := structuredFactTplRE.FindStringSubmatch(combined); len(tm) == 2 {
		urlTpl = strings.TrimSpace(tm[1])
	}
	if sm := structuredFactStatusRE.FindStringSubmatch(combined); len(sm) == 2 {
		status, _ = strconv.Atoi(sm[1])
	}

	if host == "" || urlTpl == "" {
		if m := inlineHTTPMethodURLRE.FindStringSubmatch(combined); len(m) == 3 {
			if u, err := url.Parse(strings.TrimRight(m[2], ".,;:!)")); err == nil && u.Hostname() != "" {
				method = strings.ToUpper(m[1])
				host = strings.ToLower(u.Hostname())
				urlTpl = normalizeFactPathTemplate(u.Path)
			}
		}
	}
	if status == 0 {
		if sm := inlineHTTPStatusRE.FindStringSubmatch(combined); len(sm) == 2 {
			status, _ = strconv.Atoi(sm[1])
		}
	}
	if host == "" || urlTpl == "" {
		return db.ObservationRow{}, false
	}
	if method == "" {
		method = "GET"
	}
	statusClass := ""
	if status >= 100 && status < 600 {
		statusClass = fmt.Sprintf("%dxx", status/100)
	}
	return db.ObservationRow{
		TaskID:        taskID,
		ExplorationID: expID,
		IntentID:      intentID,
		Worker:        worker,
		Host:          host,
		Method:        method,
		URLTemplate:   urlTpl,
		Status:        status,
		StatusClass:   statusClass,
		Shape:         summary,
		Tier:          "fact",
		AssetID:       primaryAssetID,
		FactNodeID:    factNodeID,
	}, true
}

func normalizeFactPathTemplate(p string) string {
	if p == "" || p == "/" {
		return "/"
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if numericPathSegRE.MatchString(s) {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

// buildCanonicalSurfaceBacklog builds a compact summary of discovered canonical
// routes, high-value input vectors (object IDs, JSON/form parameters), and open
// hypotheses for injection into graph_overview so the planner never runs out of
// concrete targets as older facts fold into cold_digests.
func buildCanonicalSurfaceBacklog(routes []db.CanonicalRoute, inputs []db.CanonicalInput, hypotheses []db.Hypothesis) map[string]any {
	if len(routes) == 0 && len(inputs) == 0 && len(hypotheses) == 0 {
		return nil
	}
	routeByID := make(map[int64]db.CanonicalRoute, len(routes))
	for _, r := range routes {
		routeByID[r.ID] = r
	}
	var highValueInputs []map[string]any
	untestedTotal, untestedObjectIDs := 0, 0
	for _, in := range inputs {
		untested := len(in.TestedClasses) == 0
		if untested {
			untestedTotal++
			if in.IsObjectID {
				untestedObjectIDs++
			}
		}
		if len(highValueInputs) >= 15 {
			continue
		}
		if !in.IsObjectID && in.Location != "json_path" && in.Location != "form" && in.Location != "graphql_arg" {
			continue
		}
		entry := map[string]any{
			"input_id":     in.ID,
			"route_id":     in.RouteID,
			"location":     in.Location,
			"param_name":   in.ParamName,
			"type":         in.InferredType,
			"is_object_id": in.IsObjectID,
			"untested":     untested,
		}
		if len(in.TestedClasses) > 0 {
			entry["tested_classes"] = in.TestedClasses
		}
		if r, ok := routeByID[in.RouteID]; ok {
			entry["route"] = db.CanonicalMethodLabel(r.Method) + " " + r.Authority + r.PathTemplate
		}
		highValueInputs = append(highValueInputs, entry)
	}
	var openHyps []db.Hypothesis
	for _, h := range hypotheses {
		if h.State == "proposed" || h.State == "queued" || h.State == "testing" {
			openHyps = append(openHyps, h)
		}
	}
	return map[string]any{
		"routes_total":          len(routes),
		"inputs_total":          len(inputs),
		"untested_inputs_total": untestedTotal,
		"untested_object_ids":   untestedObjectIDs,
		"high_value_inputs":     highValueInputs,
		"open_hypotheses":       openHyps,
		"note":                  "Authoritative canonical route/input inventory and open hypotheses. untested_inputs_total/untested_object_ids count inputs whose tested_classes is empty; dispatch intents against untested object-ID inputs first (IDOR/BOLA is the highest-yield class on multi-tenant targets), then untested json_path/form inputs, across distinct routes and vulnerability classes; call canonical_surface_matrix or list_untested_assets for full pages. The untested counts shrink only when intents anchored on those routes complete.",
	}
}
