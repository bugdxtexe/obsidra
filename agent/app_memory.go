package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	acperm "obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/db"
)

var appVersionPathRe = regexp.MustCompile(`(?i)/(?:api/)?v[0-9]+(?:/|$)`)

func normalizeAppLabel(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var out []string
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		if tok == "" || len(tok) >= 32 {
			continue
		}
		if regexp.MustCompile(`^\d{8}$`).MatchString(tok) ||
			regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`).MatchString(tok) ||
			regexp.MustCompile(`^[0-9a-f]{7,}$`).MatchString(tok) ||
			regexp.MustCompile(`^r\d+$`).MatchString(tok) ||
			regexp.MustCompile(`^v\d+$`).MatchString(tok) ||
			regexp.MustCompile(`^\d{4}t\d{6}z$`).MatchString(tok) {
			continue
		}
		out = append(out, tok)
	}
	return strings.Join(out, " ")
}

func appKeyFor(program, fingerprint string) string {
	raw := strings.TrimSpace(program) + "|" + strings.TrimSpace(fingerprint)
	sum := sha256.Sum256([]byte(raw))
	return "app:" + hex.EncodeToString(sum[:8])
}

// appFamilyIdentity derives a stable app-family key from program/company
// identity plus app-level fingerprints (title/app name/technologies), never from
// the randomized target hostname. Operators can override it in app_memory.
func appFamilyIdentity(t *ToolSet) db.AppResearchState {
	if t == nil || t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
		return db.AppResearchState{}
	}
	var program, fingerprint string
	task, err := t.ts.DB().GetTask(t.taskID)
	if err == nil && task != nil {
		if len(task.CompanyIDs) > 0 {
			ids := append([]int64(nil), task.CompanyIDs...)
			sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
			parts := make([]string, 0, len(ids))
			for _, id := range ids {
				parts = append(parts, fmt.Sprint(id))
			}
			program = "company:" + strings.Join(parts, ",")
		}
		if program == "" {
			if norm := normalizeAppLabel(task.Name); norm != "" {
				program = "task:" + norm
			}
		}
	}
	if t.as != nil {
		var parts []string
		for _, typ := range []string{"app", "http_service"} {
			assets, aerr := t.as.QueryByTask(t.taskID, typ, 30, 0)
			if aerr != nil {
				continue
			}
			for _, a := range assets {
				if a == nil {
					continue
				}
				label := strings.TrimSpace(a.AppName)
				if label == "" {
					label = strings.TrimSpace(a.PageTitle)
				}
				if label == "" {
					continue
				}
				part := typ + ":" + normalizeAppLabel(label)
				if len(a.Technologies) > 0 {
					tech := append([]string(nil), a.Technologies...)
					sort.Strings(tech)
					part += "|" + normalizeAppLabel(strings.Join(tech, ","))
				}
				parts = append(parts, part)
			}
		}
		if len(parts) > 0 {
			sort.Strings(parts)
			unique := parts[:0]
			for _, p := range parts {
				if len(unique) == 0 || unique[len(unique)-1] != p {
					unique = append(unique, p)
				}
			}
			fingerprint = strings.Join(unique, ";")
		}
	}
	if fingerprint == "" && task != nil {
		fingerprint = normalizeAppLabel(task.Name)
	}
	if program == "" && fingerprint == "" {
		program = fmt.Sprintf("task:%d", t.taskID)
		fingerprint = fmt.Sprintf("task:%d", t.taskID)
	}
	if program == "" {
		program = "program:" + fingerprint
	}
	if fingerprint == "" {
		fingerprint = "unknown"
	}
	return db.AppResearchState{
		AppKey:          appKeyFor(program, fingerprint),
		ProgramIdentity: program,
		AppFingerprint:  fingerprint,
	}
}

func currentTargetRevision(t *ToolSet) string {
	if t == nil || t.ts == nil {
		return ""
	}
	if id, _, no := latestTargetEpoch(t.ts); id > 0 {
		if no > 0 {
			return fmt.Sprintf("epoch:%.0f", no)
		}
		return fmt.Sprintf("epoch_id:%d", id)
	}
	return ""
}

func clipAppList(in []string, max int) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = clipCoverageRunes(s, 240)
		if s != "" {
			out = append(out, s)
		}
		if max > 0 && len(out) >= max {
			break
		}
	}
	return out
}

func appStateSummary(st *db.AppResearchState) map[string]any {
	if st == nil {
		return nil
	}
	out := map[string]any{
		"app_key": st.AppKey, "program_identity": st.ProgramIdentity,
		"app_fingerprint": st.AppFingerprint, "target_revision": st.TargetRevision,
		"last_task_id": st.LastTaskID, "updated_at": st.UpdatedAt,
		"counts": map[string]int{
			"known_routes": len(st.KnownRoutes), "parameters": len(st.Parameters),
			"api_versions": len(st.APIVersions), "tested_authz_cells": len(st.TestedAuthzCells),
			"dead_ends": len(st.DeadEnds), "verified_primitives": len(st.VerifiedPrimitives),
			"failed_escalations": len(st.FailedEscalations), "frontier": len(st.Frontier),
			"decoy_patterns": len(st.DecoyPatterns), "notes": len(st.Notes),
		},
	}
	for k, v := range map[string][]string{
		"known_routes": st.KnownRoutes, "parameters": st.Parameters, "api_versions": st.APIVersions,
		"tested_authz_cells": st.TestedAuthzCells, "dead_ends": st.DeadEnds,
		"verified_primitives": st.VerifiedPrimitives, "failed_escalations": st.FailedEscalations,
		"frontier": st.Frontier, "decoy_patterns": st.DecoyPatterns, "notes": st.Notes,
	} {
		if len(v) > 0 {
			out[k] = clipAppList(v, 10)
		}
	}
	return out
}

func (t *ToolSet) appResearchStateBlock() map[string]any {
	id := appFamilyIdentity(t)
	if id.AppKey == "" {
		return nil
	}
	st, err := t.ts.DB().GetAppResearchState(context.Background(), id.AppKey)
	block := map[string]any{
		"app_key": id.AppKey, "program_identity": id.ProgramIdentity,
		"app_fingerprint": id.AppFingerprint, "state_found": err == nil && st != nil,
		"current_target_revision": currentTargetRevision(t),
		"note":                    "Program/app-family state carried across runs (never hostname-keyed). Use prior routes/dead ends/primitives/frontier; verify target_revision before trusting stale state; call app_memory(action=capture) to merge this run's state.",
	}
	if err == nil && st != nil {
		block["state"] = appStateSummary(st)
		cur := currentTargetRevision(t)
		if st.TargetRevision != "" && cur != "" && st.TargetRevision != cur {
			block["stale"] = true
			block["stale_note"] = "stored target_revision differs from current epoch; revalidate prior state before reusing it"
		}
	}
	return block
}

func (t *ToolSet) appMemory() actool.CoreTool {
	strArray := map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	if t.expOnly == nil {
		t.expOnly = map[string]bool{}
	}
	t.expOnly["app_memory"] = true
	actionOf := func(in json.RawMessage) string {
		var a struct {
			Action string `json:"action"`
		}
		_ = json.Unmarshal(in, &a)
		a.Action = strings.ToLower(strings.TrimSpace(a.Action))
		if a.Action == "" {
			return "get"
		}
		return a.Action
	}
	return actool.Build(actool.Spec{
		Name:        "app_memory",
		Description: "Read or update program/app-family research state carried across runs (keyed by program identity + app fingerprint, never randomized hostname). action=get returns stored state; action=save merges explicit fields/notes; action=capture snapshots the current task's canonical routes, parameters, API versions, coverage/authz cells, dead ends, confirmed/primitive findings, failed escalations and open frontier into app state. target_revision guards stale reuse.",
		Schema: obj(map[string]any{
			"action":           map[string]any{"type": "string", "enum": []string{"get", "save", "capture"}, "description": "default get"},
			"app_key":          str("optional explicit app key override; omit to derive from program+app fingerprint"),
			"program_identity": str("optional program/company identity override"),
			"app_fingerprint":  str("optional app fingerprint override (title/app name/technologies, never hostname)"),
			"target_revision":  str("optional target revision/epoch guard"),
			"known_routes":     strArray, "parameters": strArray, "api_versions": strArray,
			"tested_authz_cells": strArray, "dead_ends": strArray, "verified_primitives": strArray,
			"failed_escalations": strArray, "frontier": strArray, "decoy_patterns": strArray, "notes": strArray,
		}),
		ReadOnly:   func(in json.RawMessage) bool { return actionOf(in) == "get" },
		Concurrent: func(in json.RawMessage) bool { return actionOf(in) == "get" },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
			return acperm.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return t.needExploration("app_memory", func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				if t == nil || t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
					return actool.Errorf("app_memory needs a task context"), nil
				}
				var a struct {
					Action             string   `json:"action"`
					AppKey             string   `json:"app_key"`
					ProgramIdentity    string   `json:"program_identity"`
					AppFingerprint     string   `json:"app_fingerprint"`
					TargetRevision     string   `json:"target_revision"`
					KnownRoutes        []string `json:"known_routes"`
					Parameters         []string `json:"parameters"`
					APIVersions        []string `json:"api_versions"`
					TestedAuthzCells   []string `json:"tested_authz_cells"`
					DeadEnds           []string `json:"dead_ends"`
					VerifiedPrimitives []string `json:"verified_primitives"`
					FailedEscalations  []string `json:"failed_escalations"`
					Frontier           []string `json:"frontier"`
					DecoyPatterns      []string `json:"decoy_patterns"`
					Notes              []string `json:"notes"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf("invalid app_memory input: " + err.Error()), nil
				}
				action := strings.ToLower(strings.TrimSpace(a.Action))
				if action == "" {
					action = "get"
				}
				ident := appFamilyIdentity(t)
				if strings.TrimSpace(a.AppKey) != "" {
					ident.AppKey = strings.TrimSpace(a.AppKey)
				}
				if ident.AppKey == "" {
					return actool.Errorf("cannot derive app_key; pass app_key or program_identity+app_fingerprint"), nil
				}
				if a.ProgramIdentity != "" {
					ident.ProgramIdentity = strings.TrimSpace(a.ProgramIdentity)
				}
				if a.AppFingerprint != "" {
					ident.AppFingerprint = strings.TrimSpace(a.AppFingerprint)
				}
				if a.TargetRevision != "" {
					ident.TargetRevision = strings.TrimSpace(a.TargetRevision)
				} else if cur := currentTargetRevision(t); cur != "" {
					ident.TargetRevision = cur
				}
				if action == "get" {
					st, err := t.ts.DB().GetAppResearchState(ctx, ident.AppKey)
					if err != nil {
						return actool.Errorf("app_memory get: " + err.Error()), nil
					}
					out := map[string]any{"app_key": ident.AppKey, "found": st != nil, "program_identity": ident.ProgramIdentity, "app_fingerprint": ident.AppFingerprint, "current_target_revision": currentTargetRevision(t)}
					if st != nil {
						out["state"] = st
						if st.TargetRevision != "" && ident.TargetRevision != "" && st.TargetRevision != ident.TargetRevision {
							out["stale"] = true
							out["stale_note"] = "stored target_revision differs from current epoch; revalidate before reuse"
						}
					}
					return jsonResult(out)
				}
				upd := ident
				upd.LastTaskID = t.taskID
				upd.KnownRoutes, upd.Parameters, upd.APIVersions = a.KnownRoutes, a.Parameters, a.APIVersions
				upd.TestedAuthzCells, upd.DeadEnds, upd.VerifiedPrimitives = a.TestedAuthzCells, a.DeadEnds, a.VerifiedPrimitives
				upd.FailedEscalations, upd.DecoyPatterns, upd.Notes = a.FailedEscalations, a.DecoyPatterns, a.Notes
				if a.Frontier != nil {
					upd.Frontier = a.Frontier
				}
				if action == "capture" {
					snap := t.captureAppResearchState(ctx)
					// Explicit fields in the request win over captured values.
					if len(a.KnownRoutes) == 0 {
						upd.KnownRoutes = snap.KnownRoutes
					}
					if len(a.Parameters) == 0 {
						upd.Parameters = snap.Parameters
					}
					if len(a.APIVersions) == 0 {
						upd.APIVersions = snap.APIVersions
					}
					if len(a.TestedAuthzCells) == 0 {
						upd.TestedAuthzCells = snap.TestedAuthzCells
					}
					if len(a.DeadEnds) == 0 {
						upd.DeadEnds = snap.DeadEnds
					}
					if len(a.VerifiedPrimitives) == 0 {
						upd.VerifiedPrimitives = snap.VerifiedPrimitives
					}
					if len(a.FailedEscalations) == 0 {
						upd.FailedEscalations = snap.FailedEscalations
					}
					if a.Frontier == nil {
						upd.Frontier = snap.Frontier
					}
				} else if action != "save" {
					return actool.Errorf("action must be get, save or capture"), nil
				}
				if err := t.ts.DB().UpsertAppResearchState(ctx, &upd); err != nil {
					return actool.Errorf("app_memory save: " + err.Error()), nil
				}
				st, _ := t.ts.DB().GetAppResearchState(ctx, upd.AppKey)
				return jsonResult(map[string]any{"app_key": upd.AppKey, "saved": true, "state": st})
			})(ctx, in)
		},
	})
}

// captureAppResearchState builds a deterministic snapshot of the current task
// for app-family memory. It is read-only; the caller merges and persists it.
func (t *ToolSet) captureAppResearchState(ctx context.Context) db.AppResearchState {
	out := db.AppResearchState{}
	if t == nil || t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
		return out
	}
	if routes, inputs, _, err := t.ts.DB().ListTaskCanonicalSurface(ctx, t.taskID, 500); err == nil {
		for _, r := range routes {
			label := db.CanonicalMethodLabel(r.Method) + " " + r.Authority + r.PathTemplate
			out.KnownRoutes = append(out.KnownRoutes, label)
			if appVersionPathRe.MatchString(r.PathTemplate) {
				if m := appVersionPathRe.FindString(strings.ToLower(r.PathTemplate)); m != "" {
					out.APIVersions = append(out.APIVersions, strings.Trim(m, "/"))
				}
			}
		}
		for _, in := range inputs {
			if strings.TrimSpace(in.ParamName) != "" {
				out.Parameters = append(out.Parameters, in.ParamName)
			}
			if len(in.TestedClasses) > 0 {
				for _, c := range in.TestedClasses {
					out.TestedAuthzCells = append(out.TestedAuthzCells, fmt.Sprintf("input:%d|%s", in.ID, c))
				}
			}
		}
	}
	if t.as != nil {
		if ledger, err := t.as.CoverageLedger(t.taskID); err == nil && ledger != nil {
			for _, e := range ledger.Entries {
				switch e.Outcome {
				case "no_issue_found", "not_applicable", "ruled_out":
					out.DeadEnds = append(out.DeadEnds, clipCoverageRunes(e.Surface+" | "+e.RiskArea+" | "+e.Outcome, 200))
				case "reported":
					out.VerifiedPrimitives = append(out.VerifiedPrimitives, clipCoverageRunes(e.Surface+" | "+e.RiskArea, 200))
				}
				if e.RiskArea != "" && (strings.Contains(e.RiskArea, "idor") || strings.Contains(e.RiskArea, "auth") || strings.Contains(e.RiskArea, "access")) {
					out.TestedAuthzCells = append(out.TestedAuthzCells, clipCoverageRunes(e.Surface+" | "+e.RiskArea+" | "+e.Outcome, 200))
				}
			}
		}
	}
	if findings, err := t.ts.ListByKind(db.KindFinding, 200); err == nil {
		for _, n := range findings {
			if n == nil {
				continue
			}
			st, found, serr := t.ts.FindingStatusForNode(n.ID)
			if serr != nil || !found || (st != db.FindingConfirmed && st != db.FindingPrimitive) {
				continue
			}
			var p struct {
				Name     string `json:"name"`
				Summary  string `json:"summary"`
				Severity string `json:"severity"`
			}
			_ = json.Unmarshal(n.Payload, &p)
			label := p.Name
			if label == "" {
				label = p.Summary
			}
			out.VerifiedPrimitives = append(out.VerifiedPrimitives, clipCoverageRunes(fmt.Sprintf("finding:%d|%s|%s|%s", n.ID, st, p.Severity, label), 240))
		}
	}
	if rows, err := t.ts.DB().QueryContext(ctx, `SELECT fe.finding_id, fe.hypothesis, fe.result FROM finding_escalations fe JOIN findings f ON f.id=fe.finding_id WHERE f.task_id=$1 AND fe.status='not_escalatable' ORDER BY fe.updated_at DESC LIMIT 50`, t.taskID); err == nil {
		for rows.Next() {
			var fid int64
			var hyp, res string
			if rows.Scan(&fid, &hyp, &res) == nil {
				out.FailedEscalations = append(out.FailedEscalations, clipCoverageRunes(fmt.Sprintf("finding:%d|%s|%s", fid, hyp, res), 240))
			}
		}
		rows.Close()
	}
	out.Frontier = []string{}
	if intents, err := t.ts.ListByKind(db.KindIntent, 300); err == nil {
		for _, n := range intents {
			if n == nil || (n.State != "open" && n.State != "running") {
				continue
			}
			var p struct {
				Summary string `json:"summary"`
			}
			_ = json.Unmarshal(n.Payload, &p)
			if strings.TrimSpace(p.Summary) != "" {
				out.Frontier = append(out.Frontier, clipCoverageRunes(p.Summary, 200))
			}
		}
	}
	out.TargetRevision = currentTargetRevision(t)
	return out
}

// CaptureAppResearchStateForTask is the deterministic end-of-task snapshot
// entry point used by the server when a task reaches a terminal status. It
// derives the program/app-family key, snapshots the task's routes/coverage/
// primitives/failed escalations/frontier, and merges them into durable state.
func CaptureAppResearchStateForTask(ctx context.Context, d *db.DB, taskID int64) error {
	if d == nil || taskID <= 0 {
		return nil
	}
	task, err := d.GetTask(taskID)
	if err != nil || task == nil {
		return err
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "system")
	ts.SetTaskID(taskID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ident := appFamilyIdentity(ts)
	if ident.AppKey == "" {
		return nil
	}
	snap := ts.captureAppResearchState(ctx)
	snap.AppKey = ident.AppKey
	snap.ProgramIdentity = ident.ProgramIdentity
	snap.AppFingerprint = ident.AppFingerprint
	snap.LastTaskID = taskID
	if snap.TargetRevision == "" {
		snap.TargetRevision = currentTargetRevision(ts)
	}
	return d.UpsertAppResearchState(ctx, &snap)
}
