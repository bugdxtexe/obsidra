package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/runctx"
)

// decodeToolInputLogged unmarshals a tool's JSON input into v, logging any
// decode failure under the tool's name (site). XC-12 pass-6 deliberate
// policy: at validated tool-input sites the zero value already fails closed
// on the validation check that follows (required field empty/invalid), so
// this helper deliberately keeps that behavior and only adds the missing
// log line — previously the decode error was discarded outright and
// the generic validation message was indistinguishable from an honestly
// missing field. It returns nothing and changes no control flow: callers
// keep their existing validation and error returns verbatim. Cosmetic/DTO
// decodes (stored payloads, configs, hints) do NOT use this helper.
func decodeToolInputLogged(site string, in json.RawMessage, v any) {
	if err := json.Unmarshal(in, v); err != nil {
		log.Printf("[tool-input] %s: undecodable input (%v); zero value fails closed on validation", site, err)
	}
}

// jsonResult marshals v to a JSON tool result.
func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// This file implements the P2 "cross-task orchestration toolset" (docs benchmark orchestration, section 2 P2). These are host tools -- they need
// access to Manager (any task's Store), Engine (pause), and the create-task flow, so they live in the server layer.
// Read tools redirect the "existing per-task tools" onto the target task's store (building a temporary ToolSet
// and calling the corresponding tool), reusing exactly the same logic; control tools (spawn/pause) call Manager/Engine directly.
// Like the traffic tools they are seeded into the tools table and bound per agent (visible only when bound to an orchestration agent).

func defaultDeferredSystemToolNames() []string {
	// Existing built-in tools are always visible to their bound agents; only
	// custom/MCP/skill-gated tools use the deferred path.
	return nil
}

// hostTools is the runtime host-tool provider fed to ToolAugment: traffic tools
// (gated by capture) + cross-task orchestration tools + user-defined custom tools.
// The second return is the names of custom tools flagged `deferred` (schema
// withheld, routed via SearchExtraTools/ExecuteExtraTool). Per-agent binding still
// decides who actually sees any of them.
//
//nolint:unused // used as the hostTools provider in wireAgentAugment
func (s *Server) hostTools() ([]actool.CoreTool, map[string][]string) {
	tools := append(s.m.HostTools(), s.orchestrationTools()...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, s.platformTools()...) // platform operation tools (create/modify skills/tools/MCP, used by Auto)
	tools = append(tools, s.reconTools()...)
	tools = append(tools, s.wideScopeTools()...)
	tools = append(tools, s.jsTools()...)
	tools = append(tools, s.serviceIntelTools()...)
	tools = append(tools, s.programIntelTools()...)
	tools = append(tools, s.browserTools()...)
	tools = append(tools, s.toolSMSInbox())
	deferred := map[string][]string{}
	custom, err := s.customTools()
	if err != nil {
		log.Printf("[custom-tool] failed to load: %v", err)
	} else {
		tools = append(tools, custom...)
		// deferred custom tools → name -> its bound agent keys. ToolAugment turns a
		// name into a deferred entry only for agents it's actually bound to (so we don't
		// advertise a tool the per-agent binding will drop from the callable set).
		if rows, rerr := s.m.pg.ListCustomTools(); rerr == nil {
			for _, t := range rows {
				if t.Deferred && t.Enabled {
					deferred[t.Key] = t.Agents
				}
			}
		}
	}
	for key, agents := range s.deferredSystemTools(defaultDeferredSystemToolNames()...) {
		deferred[key] = agents
	}
	return tools, deferred
}

// orchestrationTools returns the cross-task tool set. Bound per-agent via the
// tools table (default: no binding — opt-in for orchestration agents).
func (s *Server) orchestrationTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolListTasks(),
		s.toolListLLMProfiles(),
		s.toolSpawnTask(),
		s.toolPauseTask(),
		s.toolGetTaskGraph(),
		s.toolListTaskFindings(),
		s.toolAddHint(),
		s.toolGetWorkerTrace(),
		s.toolListWorkerTraces(),
		s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(),
		s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(),
		s.toolBindFindingTraffic(),
		s.toolBindReviewerEvidence(),
		s.toolRecordArtifactReceipt(),
		s.toolRecordSecondAccountReplay(),
		s.toolFindFindingCandidates(),
		s.toolCheckSubmissionReadiness(),
		s.toolRecordFindingSubmission(),
		s.toolFindingSubmissionStatus(),
		s.toolRootCauseClusters(),
		s.toolRenderEvidenceScreenshot(),
		s.toolAndroidStealthBrowse(),
		s.toolObsidraMail(),
		s.toolHTTPRequest(),
		s.toolIdentityFlow(),
		s.toolGraphQLProbe(),
		s.toolWebSocketProbe(),
		s.toolHostHeaderProbe(),
		s.toolCacheProbe(),
		s.toolUploadProbe(),
		s.toolRaceProbe(),
		s.toolHTTPSession(),
		s.toolDiffResponses(),
		s.toolHiddenGemRecon(),
		s.toolRequestDeepRecon(),
		s.toolSetFindingTriage(),
		s.toolUpdateFindingEscalation(),
		s.toolConfirmFindingEscalation(),
		s.toolDismissEscalationCandidate(),
		s.toolReopenEscalationCandidate(),
		s.toolDismissTriageFeedback(),
		s.toolTaskPreflight(),
		s.toolRequestMobilePentest(),
		s.toolMobileEnsureDevice(),
		s.toolMobileShutdownDevice(),
		s.toolMobilePipeline(),
		s.toolMobileDoctor(),
		s.toolMobileDeeplinkProbe(),
		s.toolMobileReverse(),
		s.ToolMobileUIObserve(),
		s.ToolMobileUIAction(),
		s.toolMobileScreenWalk(),
		s.toolMobileVPN(),
		s.toolRequestOperatorOTP(),
		s.toolMobileSMSRead(),
		s.toolDeclareDependencyScope(),
	}
}

// toolRequestMobilePentest hands a mobile-app assessment to the dedicated
// mobile-pentest agent. The tool call itself is the trigger: the scheduler fires that
// agent on_tool_call with the task context plus this tool's input and return, so the
// caller only has to name the app and the objective. The work happens in a separate
// conversation with its own device/MCP tools, not in the caller's turn.
func (s *Server) toolRequestMobilePentest() actool.CoreTool {
	return wrTool("request_mobile_pentest",
		"Hand a mobile app (Android/iOS) assessment to the dedicated mobile-pentest agent: it acquires/reverses the APK or IPA, drives an emulator/real device through the mobile MCP tools, instruments with frida/objection, captures evidence and hands confirmed issues back as hints. Use this instead of driving devices from your own turn. Call it once per app/objective. The agent runs in its own conversation and files confirmed issues back into this task through add_task_hint: a hint is a brief, not a finding and does not trigger triage by itself — the task's planner/agent must register it with report_finding. No tracked intent appears in the graph for it, so do not poll the graph waiting for one, and do not duplicate the mobile work yourself.",
		objSchema(map[string]any{
			"app":       strParam("authorized app artifact: package name (e.g. com.example.app), APK/IPA path or download URL, or the app-store page in scope"),
			"objective": strParam("what to assess or prove on that app (e.g. exported components and deep-link authorization; payment-flow tampering with two accounts; token storage)"),
			"notes":     strParam("optional: test accounts/credentials, device or OS constraints, scope boundaries, already-known endpoints"),
		}, "app", "objective"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ App, Objective, Notes string }
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			a.App, a.Objective, a.Notes = strings.TrimSpace(a.App), strings.TrimSpace(a.Objective), strings.TrimSpace(a.Notes)
			if a.App == "" || a.Objective == "" {
				return actool.Errorf("app and objective are required"), nil
			}
			if tid := runctx.From(ctx).TaskID; tid > 0 {
				if excluded, reason := s.taskPackageExcluded(tid, a.App); excluded {
					return actool.Errorf(fmt.Sprintf("app %s is explicitly out of scope (%s); do not test or install it", a.App, reason)), nil
				}
			}
			a2, err := s.m.pg.GetAgentByKey(mobilePentestAgentKey)
			if err != nil || a2 == nil || !a2.Enabled {
				return actool.Errorf("the mobile-pentest agent is not available on this deployment; fall back to the android-pentesting skill with Bash for static analysis"), nil
			}
			msg := "Mobile assessment handed off to the mobile-pentest agent.\nApp: " + a.App + "\nObjective: " + a.Objective
			if a.Notes != "" {
				msg += "\nNotes: " + a.Notes
			}
			msg += "\nThe agent was woken with this task's context. Do not duplicate its work in this turn; continue with your other intents."
			return actool.Text(msg), nil
		})
}

// --- schema helpers ---

func strParam(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// parseProfileID reads an LLM profile id from a tool arg that may arrive as a JSON
// number (5) or a numeric string ("5"); returns 0 when absent/unparseable.
func parseProfileID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		return v
	}
	return 0
}

func objSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func wrTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// delegateToTask resolves the `task_id` in the input, builds a ToolSet bound to
// that task's store, strips task_id, and calls the chosen per-task tool — so the
// cross-task read reuses the exact in-task logic against another task.
func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID string `json:"task_id"`
	}
	decodeToolInputLogged("delegate_to_task", in, &head)
	if strings.TrimSpace(head.TaskID) == "" {
		return actool.Errorf("task_id is required"), nil
	}
	t, ok := s.m.Task(head.TaskID)
	if !ok {
		return actool.Errorf("task not found: " + head.TaskID), nil
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(in, &m)
	delete(m, "task_id")
	inner, _ := json.Marshal(m)
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if s.m != nil {
		tsx.SetTrafficURLResolver(trafficURLResolverFor(s.m.Traffic())) // AG-4
		if tid, terr := parseTaskID(t.ID); terr == nil && tid > 0 {
			tsx.SetTaskID(tid)
			tsx.SetCoverageEnabled(s.m.Assets() == nil || s.m.Assets().CoverageEnabled(tid))
		}
	}
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	tsx.SetNotify(t.Notify)         // generic wake-up (write ops without a dedicated callback use it; read tools are a no-op)
	tsx.SetNotifyHint(t.NotifyHint) // add_hint -> records "a human added N strategic hints: ..." and wakes the planner
	return pick(tsx).Call(ctx, inner, nil)
}

// --- tools ---

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"List all tasks (id/description/goal/status/run time/parent task/LLM profile); the orchestration agent uses it to see the whole picture, spot tasks stuck too long, and see which LLM each uses. Run time: running = created->now, terminal = created->last activity (seconds). llm_profile: the profile name used by the task's planner/worker, (active profile) = follows the globally active one.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			lastAct, _ := s.m.PG().LastActivityAll()
			// id -> name to resolve each task's pinned LLM profile.
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.deriveTaskStatus(t)
				end := lastAct[t.ExpID]
				if live := s.engine.LastActivity(t.ID); live > end {
					end = live
				}
				dur := int64(0)
				if status == "running" {
					dur = time.Now().Unix() - t.CreatedAt
				} else if end > t.CreatedAt {
					dur = end - t.CreatedAt
				}
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.goalText(), "status": status, "run_seconds": dur}
				if t.ParentRef != "" {
					row["parent_ref"] = t.ParentRef
				}
				llmState := t.llmStateSnapshot()
				if llmState.ProfileID == nil {
					row["llm_profile"] = "(active profile)"
				} else if n, ok := profName[*llmState.ProfileID]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d(deleted)", *llmState.ProfileID)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

// toolListLLMProfiles lists the available LLM profiles (name/model/active) so an
// orchestration agent can pick one for spawn_task's llm_profile. Never leaks keys.
func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"List the available LLM profiles: id, name, model, format, and whether it is the currently active one. Use id for spawn_task's llm_profile_id param to give a subtask its own LLM (e.g. a cheap model for recon, a strong one for exploitation). No API keys included.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{
					"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault,
				})
			}
			return jsonResult(map[string]any{"profiles": out})
		})
}

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"Create a subtask and start the exploration engine, returning task_id. Use it to dispatch one independent piece of work as a separate task. parent_ref is optional: set the parent task id of the current orchestration for parent-child linking.",
		objSchema(map[string]any{
			"description":            strParam("task description (short title)"),
			"goal":                   strParam("task goal (what should be achieved)"),
			"parent_ref":             strParam("optional: parent task id (for parent-child linking)"),
			"source_task_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": fmt.Sprintf("optional: ids of source tasks to inherit read-only (max %d). The subtask may reference the assets/conclusions these tasks already established as a starting point; unlike parent_ref's pure parent-child pointer, this is content inheritance.", db.MaxTaskSourceCount)},
			"company_ids":            map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": fmt.Sprintf("optional: company ids whose current asset scope the subtask starts from (max %d). Association only: it does not copy assets or force intents.", db.MaxTaskCompanyCount)},
			"llm_profile_id":         map[string]any{"type": "integer", "description": "optional: LLM profile id for this subtask's planner/worker (see list_llm_profiles); empty inherits the parent task, then falls back to the globally active profile"},
			"timeout_seconds":        map[string]any{"type": "integer", "description": "optional: task-level timeout (seconds). When reached it triggers a graceful wrap-up and enters the timeout terminal state; empty or 0 = no limit"},
			"plan_heartbeat_seconds": map[string]any{"type": "integer", "description": "optional: planner heartbeat interval (seconds). When this much time passes since the last planning round ended / the task started with no trigger in between -> one planning round is triggered (deadlock backstop + wake-up to supervise in-flight workers). Empty or 0 = default 600 (10min);"},
			"seed_first_intent":      map[string]any{"type": "boolean", "description": "optional: can be enabled for simple tasks; on creation a seed intent (content = description + goal) is dispatched so the worker starts testing without waiting for the first planner round; default false (standard plan-then-execute)."},
		}, "description", "goal"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Description          string          `json:"description"`
				Goal                 string          `json:"goal"`
				ParentRef            string          `json:"parent_ref"`
				SourceTaskIDs        []string        `json:"source_task_ids"`
				CompanyIDs           []int64         `json:"company_ids"`
				LLMProfileID         json.RawMessage `json:"llm_profile_id"`
				TimeoutSeconds       int             `json:"timeout_seconds"`
				PlanHeartbeatSeconds int             `json:"plan_heartbeat_seconds"`
				SeedFirstIntent      bool            `json:"seed_first_intent"`
			}
			decodeToolInputLogged("spawn_task", in, &a)
			if strings.TrimSpace(a.Description) == "" {
				a.Description = "Untitled task"
			}
			if strings.TrimSpace(a.Goal) == "" {
				return actool.Errorf("goal is required"), nil
			}
			if a.TimeoutSeconds < 0 {
				a.TimeoutSeconds = 0
			}
			// Read-only source tasks: count cap + each id valid/deduplicated/existing; validation matches the HTTP create-task path.
			if len(a.SourceTaskIDs) > db.MaxTaskSourceCount {
				return actool.Errorf(fmt.Sprintf("at most %d related tasks can be selected", db.MaxTaskSourceCount)), nil
			}
			sourceIDs := make([]int64, 0, len(a.SourceTaskIDs))
			seenSources := map[int64]bool{}
			for _, raw := range a.SourceTaskIDs {
				id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
				if err != nil || id <= 0 || seenSources[id] {
					return actool.Errorf("related task id is invalid or duplicated"), nil
				}
				if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
					return actool.Errorf(fmt.Sprintf("related task #%d does not exist", id)), nil
				}
				seenSources[id] = true
				sourceIDs = append(sourceIDs, id)
			}
			// Company association: normalize (dedupe, cap, positive ids) with the same helper the HTTP create-task path uses.
			companyIDs, err := db.NormalizeTaskCompanyIDs(a.CompanyIDs)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("invalid company association: at most %d valid companies", db.MaxTaskCompanyCount)), nil
			}
			// A spawned subtask inherits its parent's program/company association
			// when the caller did not pass one; otherwise app-family memory would
			// key the subtask by its per-task fallback and never share state.
			if len(companyIDs) == 0 && a.ParentRef != "" {
				if pt, ok := s.m.Task(a.ParentRef); ok && len(pt.CompanyIDs) > 0 {
					if inherited, ierr := db.NormalizeTaskCompanyIDs(pt.CompanyIDs); ierr == nil {
						companyIDs = inherited
					}
				}
			}
			// LLM profile resolution: explicit id > inherit parent's pin > active(nil).
			var pin *int64
			if id := parseProfileID(a.LLMProfileID); id > 0 {
				if _, ok := s.loadProfileConfig(id); !ok {
					return actool.Errorf(fmt.Sprintf("LLM profile #%d does not exist or has no API key set", id)), nil
				}
				pin = &id
			} else if a.ParentRef != "" {
				if pt, ok := s.m.Task(a.ParentRef); ok {
					pin = pt.LLMProfileID
				}
			}
			var llmIDs []int64
			if pin != nil {
				llmIDs = []int64{*pin}
			}
			t, err := s.m.CreateTaskWithOptions(a.Description, a.Goal, db.TaskCreateOptions{
				Name:                 a.Description,
				SourceTaskIDs:        sourceIDs,
				CompanyIDs:           companyIDs,
				LLMProfileIDs:        llmIDs,
				TimeoutSeconds:       a.TimeoutSeconds,
				PlanHeartbeatSeconds: a.PlanHeartbeatSeconds,
			})
			if err != nil {
				if errors.Is(err, db.ErrTaskCompanyNotFound) {
					return actool.Errorf("associated company does not exist or is invalid"), nil
				}
				return actool.Errorf(err.Error()), nil
			}
			if a.ParentRef != "" {
				t.ParentRef = a.ParentRef
				if id, e := strconv.ParseInt(t.ID, 10, 64); e == nil {
					_ = s.m.PG().SetParentRef(id, a.ParentRef)
				}
			}
			// Shared post-create flow, reusing the same launchTask as the HTTP create-task path (server.go createTask):
			// seed + visible background goal decomposition (round 0 / LLM steps / per-goal items) + engine.Run.
			// seed_first_intent defaults to false (standard plan-then-execute); simple tasks can enable it to dispatch one work test directly.
			s.launchTask(t, a.Description+" "+a.Goal, a.SeedFirstIntent)
			return actool.Text(fmt.Sprintf("task created: %s", t.ID)), nil
		})
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "Pause the given task (stops its planner/worker loop).",
		objSchema(map[string]any{"task_id": strParam("id of the task to pause")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			decodeToolInputLogged("pause_task", in, &a)
			t, ok := s.m.Task(a.TaskID)
			if !ok {
				return actool.Errorf("task not found: " + a.TaskID), nil
			}
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + a.TaskID), nil
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return roTool("get_task_graph", "Read an overview of the given task's exploration graph (same as graph_overview: asset counts/frontier/findings/coverage etc.); specify the task with task_id.",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GraphOverviewTool)
		})
}

func (s *Server) toolListTaskFindings() actool.CoreTool {
	return roTool("list_task_findings", "Read the given task's confirmed findings (including proof of concept; each carries id/task_id/intent_id/vulnclass/severity/summary/status); specify the task with task_id.",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListFindingsTool)
		})
}

func (s *Server) toolAddHint() actool.CoreTool {
	return wrTool("add_task_hint", "Inject strategic hints into the given task (its planner reads them when generating intents next round).\n"+
		"* Prefer batch: put multiple hints in the hints array in one submission (returns an ids array, same length and order as hints, id=0 for failed items); for a single hint omit hints and pass top-level text.",
		objSchema(map[string]any{
			"task_id":      strParam("task id"),
			"hints":        map[string]any{"type": "array", "description": "[prefer this] array of hints; each element has the same fields as the top level (text/detail/asset_ids/traffic_refs).", "items": objSchema(map[string]any{"text": strParam("hint gist, one line, ≤280 chars"), "detail": strParam("optional full hint detail (multi-line evidence/brief); text stays the one-line gist"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()})},
			"text":         strParam("[single] hint gist, one line, ≤280 chars"),
			"detail":       strParam("optional full hint detail (multi-line evidence/brief); text stays the one-line gist"),
			"traffic_refs": agent.HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "asset ids to anchor on (optional, 0/1/many; asset ids within this task)"},
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddHintTool)
		})
}

func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return roTool("get_task_worker_trace",
		"See how one work (intent) in the given task executed: get_task_worker_trace(task_id, intent_id) shows the step summary; pass step_ids=[...] to get the full content of those steps (at most 5 at a time, extra ones only return the first 5).",
		objSchema(map[string]any{
			"task_id":   strParam("task id"),
			"intent_id": map[string]any{"type": "integer", "description": "intent id (the work within this task)"},
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "optional: ids of the steps whose full content to fetch (at most 5 at a time; extra ones only return the first 5, the rest are listed in omitted_step_ids)"},
		}, "task_id", "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GetWorkerTraceTool)
		})
}

func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return roTool("list_task_worker_traces", "List which works (intents) ran in the given task + each step count, to find works worth inspecting (then use get_task_worker_trace).",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListWorkerTracesTool)
		})
}

func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return roTool("search_task_worker_traces", "Keyword-search the execution trace of all works in the given task (returns matching step summaries + intent_id).",
		objSchema(map[string]any{"task_id": strParam("task id"), "q": strParam("search keyword")}, "task_id", "q"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SearchWorkerTracesTool)
		})
}

func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return roTool("get_task_node_detail",
		"Read the full content of one exploration graph node in the given task (finding/fact/intent/goal: summary + details/evidence/PoC). id is the exploration node id (e.g. returned by report_finding, or the id from list_task_findings). Use it to fetch a finding's full evidence before writing a vulnerability report.",
		objSchema(map[string]any{
			"task_id": strParam("task id"),
			"id":      map[string]any{"type": "integer", "description": "exploration graph node id (not an asset id)"},
		}, "task_id", "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).NodeDetailTool)
		})
}

// toolUpdateFindingReport writes/overwrites a finding's detailed Markdown report.
// finding_id is the id report_finding returned ("finding recorded: <id>", the
// finding node id). The write (SetFindingReportByNodeID) is keyed by node_id and
// task-agnostic, so this host tool needs no task_id / exploration store.
func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"Write/update the [detailed report] for an already registered finding (full Markdown text, replacing the old content wholesale). finding_id is the id report_finding returned (the number in \"finding recorded: <id>\"). Report shape (YesWeHack default): ## Description, ## Vulnerability discovery, ## Proof of Concept, ## Exploitation, ## Impact, plus ## Remediation / ## References only when genuinely warranted. You may also correct the structured claim (conditions, controls, observed, inference, unknowns): pass all five when any is supplied; this bumps the evidence version and re-queues triage/cold review, so a stale claim can be fixed without re-registering the finding.",
		objSchema(map[string]any{
			"finding_id":       map[string]any{"type": "integer", "description": "target finding id (the id returned by report_finding)"},
			"report":           strParam("full detailed report text, Markdown format"),
			"evidence_version": map[string]any{"type": "integer", "description": "the evidence version returned by get_finding_traffic; prevents a report from overwriting newer evidence changes"},
			"poe_level":        map[string]any{"type": "integer", "description": "deprecated/ignored: the host derives the proof-of-exploitation level from bound evidence (proof/verification traffic = L3, plus a baseline/negative control = L4). Bind the evidence instead of declaring a level."},
			"evidence_quotes":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "exact lines copied from a bound proof/verification response body (get_finding_traffic). Never from memory; the server checks each one verbatim after whitespace normalization."},
			"conditions":       strParam("optional structured claim correction: target epoch/revision, accounts/roles/principals and configuration/conditions under which the effect was observed; supply all five claim fields together"),
			"controls":         strParam("optional structured claim correction: baseline/negative-control evidence and how it differs from the proof; supply all five claim fields together"),
			"observed":         strParam("optional structured claim correction: raw observation/effect actually seen, separated from inference; supply all five claim fields together"),
			"inference":        strParam("optional structured claim correction: security conclusion drawn from the observation; supply all five claim fields together"),
			"unknowns":         strParam("optional structured claim correction: what the proof does NOT establish and open questions; supply all five claim fields together"),
		}, "finding_id", "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceVersion *int64          `json:"evidence_version"`
				FindingID       json.RawMessage `json:"finding_id"`
				Report          string          `json:"report"`
				PoELevel        *int            `json:"poe_level"`
				EvidenceQuotes  []string        `json:"evidence_quotes"`
				Conditions      string          `json:"conditions"`
				Controls        string          `json:"controls"`
				Observed        string          `json:"observed"`
				Inference       string          `json:"inference"`
				Unknowns        string          `json:"unknowns"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid update_finding_report input: " + err.Error()), nil
			}
			nodeID := parseProfileID(a.FindingID)
			if nodeID <= 0 {
				return actool.Errorf("invalid finding_id"), nil
			}
			if a.PoELevel != nil && (*a.PoELevel < 0 || *a.PoELevel > 4) {
				return actool.Errorf(fmt.Sprintf("invalid poe_level %d (want 0-4)", *a.PoELevel)), nil
			}
			claim := map[string]string{
				"conditions": strings.TrimSpace(a.Conditions), "controls": strings.TrimSpace(a.Controls),
				"observed": strings.TrimSpace(a.Observed), "inference": strings.TrimSpace(a.Inference),
				"unknowns": strings.TrimSpace(a.Unknowns),
			}
			claimProvided := false
			for _, v := range claim {
				if v != "" {
					claimProvided = true
				}
			}
			if claimProvided {
				var missing []string
				for _, k := range []string{"conditions", "controls", "observed", "inference", "unknowns"} {
					if claim[k] == "" {
						missing = append(missing, k)
					}
				}
				if len(missing) > 0 {
					return actool.Errorf("update_finding_report structured claim update requires all five non-empty fields; missing: " + strings.Join(missing, ", ")), nil
				}
			}
			notFound := actool.Errorf(fmt.Sprintf("no finding record found for finding_id=%d (register it with report_finding first)", nodeID))
			findingID, err := s.m.pg.FindingIDByNodeID(nodeID)
			if errors.Is(err, sql.ErrNoRows) {
				return notFound, nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var n int64
			if claimProvided {
				n, err = s.m.pg.SetFindingReportAndClaimVersionByNodeID(ctx, nodeID, a.Report, claim, a.EvidenceVersion)
			} else {
				n, err = s.m.pg.SetFindingReportVersionByNodeID(ctx, nodeID, a.Report, a.EvidenceVersion)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == 0 {
				return notFound, nil
			}
			// POE is derived from bound evidence; a declared poe_level is accepted for
			// compatibility but never trusted (it cannot raise the gate it feeds).
			poe := s.derivePOE(ctx, findingID)
			status, note := s.assessFindingVerification(ctx, findingID, poe, a.EvidenceQuotes)
			if err := s.m.pg.SetFindingVerification(findingID, status, poe, note); err != nil {
				return actool.Errorf("report saved, but verification not recorded: " + err.Error()), nil
			}
			msg := fmt.Sprintf("finding %d report updated (%d chars)\nverification: %s", nodeID, len(a.Report), status)
			if status == db.VerificationVerified {
				msg += fmt.Sprintf(" (POE L%d)", poe)
			} else {
				msg += " - " + note + "\nwarning: report saved but finding is not verified. Verified requires bound proof/verification traffic plus exact quotes from those response bodies (POE is derived from bindings; declaring a level does not count)."
			}
			if claimProvided {
				if f2, ferr := s.m.pg.GetFinding(findingID); ferr == nil && f2 != nil {
					msg += fmt.Sprintf("\nstructured claim updated; evidence version bumped to %d", f2.EvidenceVersion)
				} else {
					msg += "\nstructured claim updated; evidence version bumped"
				}
				if s.rearmFindingTriageAfterEvidence(ctx, findingID, "claim") {
					msg += "; triage re-queued"
				}
			}
			return actool.Text(msg), nil
		})
}

// deriveTaskStatus mirrors listTasks' status derivation for the list_tasks tool.
func (s *Server) deriveTaskStatus(t *Task) string {
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	}
	return "created"
}

// orchestrationToolSeeds seeds the cross-task tools into the tools table so they
// are bindable per-agent (default: bound to nobody — opt-in for orchestration
// agents). First-insert only, like the traffic seeds.
func (s *Server) seedOrchestrationTools() {
	s.seedReconTools()
	s.seedWideScopeTools()
	s.seedJSTools()
	s.seedServiceIntel()
	s.seedProgramIntel()
	s.seedBrowserTools()
	s.seedMobileMCP()   // mobile-next/mobile-mcp as the device-automation MCP server
	s.seedHexBrainMCP() // internal HexBrain MCP preset (disabled until operator enables it)
	s.seedDefaultH1Gateways()
	s.seedAndroidStealthBrowserTool()
	s.seedObsidraMailTool()
	s.seedHTTPWorkbenchTools()
	s.seedSMSTools()
	s.seedReconHunterAgent()
	// task-op + platform tools default-bind to the built-in Auto agent (it exists to
	// operate the platform). SeedTool applies on first insert; rows already seeded in old DBs are bound by seedAutoDefaultBindings.
	autoAgents, _ := json.Marshal([]string{"auto"})
	for _, t := range s.orchestrationTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings := autoAgents
		if t.Name() == "bind_finding_traffic" {
			bindings = json.RawMessage(`["reporter"]`)
		} else if t.Name() == renderEvidenceScreenshotToolName {
			bindings = json.RawMessage(`["auto","reporter","triager","worker"]`)
		} else if t.Name() == identityFlowToolName {
			bindings = json.RawMessage(`["auto","worker","planner"]`)
		} else if t.Name() == graphQLProbeToolName {
			bindings = json.RawMessage(`["auto","worker","planner"]`)
		} else if t.Name() == raceProbeToolName {
			bindings = json.RawMessage(`["auto","worker","planner"]`)
		} else if t.Name() == taskPreflightToolName {
			bindings = json.RawMessage(`["worker","planner"]`)
		} else if t.Name() == recordFindingSubmissionToolName {
			bindings = json.RawMessage(`["auto","planner","triager"]`)
		} else if t.Name() == findingSubmissionStatusToolName || t.Name() == rootCauseClustersToolName {
			bindings = json.RawMessage(`["auto","worker","planner","triager"]`)
		}
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings)
	}
	if v, _, _ := s.m.pg.GetSetting("identity_flow_tool_v1"); v != "true" {
		for _, agentKey := range []string{"worker", "planner"} {
			if err := s.m.pg.AddAgentToToolBinding(agentKey, []string{identityFlowToolName}); err != nil {
				log.Printf("[identity-flow] bind %s failed: %v", agentKey, err)
			}
		}
		if err := s.m.pg.SetSetting("identity_flow_tool_v1", "true"); err != nil {
			log.Printf("[identity-flow] record seed flag failed: %v", err)
		}
	}
	if v, _, _ := s.m.pg.GetSetting("task_preflight_tool_v1"); v != "true" {
		for _, agentKey := range []string{"worker", "planner"} {
			if err := s.m.pg.AddAgentToToolBinding(agentKey, []string{taskPreflightToolName}); err != nil {
				log.Printf("[preflight] bind %s failed: %v", agentKey, err)
			}
		}
		if err := s.m.pg.SetSetting("task_preflight_tool_v1", "true"); err != nil {
			log.Printf("[preflight] record seed flag failed: %v", err)
		}
	}
	if v, _, _ := s.m.pg.GetSetting("finding_lifecycle_tools_v1"); v != "true" {
		for _, agentKey := range []string{"auto", "planner", "triager"} {
			if err := s.m.pg.AddAgentToToolBinding(agentKey, []string{recordFindingSubmissionToolName}); err != nil {
				log.Printf("[finding-lifecycle] bind %s failed: %v", agentKey, err)
			}
		}
		for _, agentKey := range []string{"auto", "worker", "planner", "triager"} {
			if err := s.m.pg.AddAgentToToolBinding(agentKey, []string{findingSubmissionStatusToolName, rootCauseClustersToolName}); err != nil {
				log.Printf("[finding-lifecycle] bind %s failed: %v", agentKey, err)
			}
		}
		if err := s.m.pg.SetSetting("finding_lifecycle_tools_v1", "true"); err != nil {
			log.Printf("[finding-lifecycle] record seed flag failed: %v", err)
		}
	}
	if v, _, _ := s.m.pg.GetSetting("graphql_probe_tool_v1"); v != "true" {
		for _, agentKey := range []string{"worker", "planner"} {
			if err := s.m.pg.AddAgentToToolBinding(agentKey, []string{graphQLProbeToolName}); err != nil {
				log.Printf("[graphql-probe] bind %s failed: %v", agentKey, err)
			}
		}
		if err := s.m.pg.SetSetting("graphql_probe_tool_v1", "true"); err != nil {
			log.Printf("[graphql-probe] record seed flag failed: %v", err)
		}
	}
	if v, _, _ := s.m.pg.GetSetting("race_probe_tool_v1"); v != "true" {
		for _, agentKey := range []string{"worker", "planner"} {
			if err := s.m.pg.AddAgentToToolBinding(agentKey, []string{raceProbeToolName}); err != nil {
				log.Printf("[race-probe] bind %s failed: %v", agentKey, err)
			}
		}
		if err := s.m.pg.SetSetting("race_probe_tool_v1", "true"); err != nil {
			log.Printf("[race-probe] record seed flag failed: %v", err)
		}
	}
	for _, t := range s.platformTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, autoAgents)
	}
	s.refreshBuiltinToolSchemas()
	s.seedAutoDefaultBindings()
	s.seedPlannerDefaultBindings()
	s.seedPlannerListAssetsBinding()
	s.seedCompanyScopeRebind()
	s.seedWorkerReadToolsUnbind() // unbind list_facts/list_companies/list_worker_traces from worker defaults (one-shot)
	s.seedWorkerReadbackRebind()  // repairs an old migration's accidental removal: re-binds search_all_worker_traces/get_worker_trace/node_detail to worker (one-shot)
	s.seedAutoReportFindingBinding()
	_ = s.m.pg.AddAgentToToolBinding("worker", []string{"update_finding_escalation"})
	s.seedPlannerEscalationDismiss()
	s.seedPlannerEscalationReopen()
	s.seedPlannerTriageFeedbackTools()
	s.unbindGoalMetDefault()
	s.reconcileInventoryBindings()
	s.reseedGoalsPrompt()             // goals prompt gains the "extract operating constraints" step -> append a new default version on old DBs (one-shot)
	s.reseedGoalsPromptNoDefaultCap() // goals prompt: no invented 12-intent cap + explicit goal_mode (one-shot, marker-gated)
	s.reseedPromptsDeCTF()            // de-CTF wording: stale seeded planner/goals/auto prompts + triager lead-to-finding paragraph (one-shot, marker-gated)
	s.reseedPlannerPromptAntiTunnel() // planner prompt: coverage-first, anti-tunnel dispatch rules (one-shot, marker-gated)
	s.removeCTFFlagGapTools()         // remove the CTF-only flag-gap ledger tools from existing DBs (one-shot)
	s.reseedMainAgentPrompt()         // mainagent prompt gains "after goals are met, add_intent asks whether to register a goal" (one-shot)
	s.reseedPlannerPrompt()           // planner prompt: 3-layer gist contract (single-line ≤280-rune summary/hint, detail via node_detail) (one-shot)
	s.reseedWorkerPrompt()            // worker prompt: 3-layer gist contract for fact summaries/hints (one-shot)
	s.seedReporterAgent()             // seed the "Report writer" agent + tool bindings + finding trigger (one-shot)
	s.upgradeReporterTriggerMessage() // old-DB migration: make the reporter pass evidence_version back (one-shot)
	s.upgradeReporterPromptYWH()      // old-DB migration: reporter prompt gains the YesWeHack default structure (untouched defaults only, one-shot)
	s.seedFindingTrafficTools()       // add the optional evidence params and read-only evidence tools, preserving user config
	s.seedFindingWorkflowTools()
	s.seedTriagerAgent()       // seed the LLM triage reviewer and route findings through it
	s.seedMobilePentestAgent() // seed the mobile-pentest agent + request_mobile_pentest handoff
	// Note: pentest's default tool bindings need no migration -- BuiltinToolSeeds already
	// seeds list_assets/insert_assets/report_finding/list_findings/list_companies together with
	// pentest on a fresh init (the project has no legacy DB yet, so no migration is done).
}

// refreshBuiltinToolSchemas propagates code schema/description changes on the
// orchestration + platform tools into already-seeded rows ONCE per version flag —
// SeedTool is first-insert-only, so a new param (e.g. spawn_task's llm_profile) never
// reaches an old DB otherwise. Preserves each tool's agent binding + enabled flag.
//
// One integer version replaces the per-migration boolean flags that used to accumulate
// here: a stale flag key (the v8 test deleting v8_poe_params while v9 guarded the code)
// silently skipped the refresh, which is what made the schema-drift test fail for weeks
// while looking "pre-existing". Bump toolSchemaRefreshVersion on every code-default
// schema/description change.
const toolSchemaRefreshVersion = 27 // 27: traffic_refs accepts flow_id-only refs (anyOf), list_surface finding_id accepts numeric strings; 26: add_intent role, report_finding new_information, traffic_refs flow_id alias, and surface/threat/reviewer-feedback tools; 25: refresh stale builtin coverage/authz/evidence/goal schemas (prove_goal exhausted, record_coverage wordlist_run, coverage_matrix include_details, etc.) and second_account_replay integer finding_id; 24: browser_session status resolves the current lease when lease_id is omitted; new browser DOM/walk actions; 23: record_fact gains source provenance; new ARTEX-inspired tools (traffic_signals/object_flow/diff_identity/blind_diff, probes/AuthMatrix, coverage_frontier, ingest_source_surface); 22: update_finding_report gains optional structured claim corrections; 21: report_finding gains the required structured claim fields (conditions/controls/observed/inference/unknowns) on existing DBs; 20: set_finding_triage status enum gains primitive + check_submission_readiness gains optional readiness inputs; 19: planner gains reopen_escalation_candidate + dismiss_triage_feedback; 18: set_finding_triage gains suggested_next_test + structured CVSS v3.1 fields

// bump this when the schema/descriptions below change.
func (s *Server) refreshBuiltinToolSchemas() {
	const versionKey = "tool_schema_version"
	current := 0
	if v, _, _ := s.m.pg.GetSetting(versionKey); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			current = n
		}
	}
	if current >= toolSchemaRefreshVersion {
		return
	}
	tools := append(append(s.orchestrationTools(), s.platformTools()...), s.browserTools()...)
	for _, t := range tools {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[tools] refresh %s schema failed: %v", t.Name(), err)
		}
	}
	// Also refresh some built-in agent tools to the code defaults:
	//   - goal_met: the description seeded in old DBs carries the misleading "end this planning round",
	//     which lets the planner treat it as a way to "end an empty round" and declare the whole task done right after start.
	//   - insert_assets: adds the related parameter (marks whether an asset relates to the current task and thus enters coverage);
	//     SeedTool is first-insert only, so schemas already seeded in old DBs would otherwise never get this new param.
	//   - list_facts: switched to pagination, adding limit/before/q; a schema already seeded in old DBs would otherwise
	//     show "no parameters" on the tool management page, and the model would not get these parameter descriptions.
	//   - add_intent + upsert_hypothesis (v10): the hypothesis ledger moved onto the
	//     hypotheses table; add_intent gained route_id/input_id for the coordinate-based
	//     closed-hypothesis guard, and upsert_hypothesis gained vuln_class/route_id/
	//     input_id/terminal_cause. Old seeded schemas would hide the parameters from the
	//     model, leaving the guard with no inputs.
	refreshBuiltin := map[string]bool{"goal_met": true, "insert_assets": true, "list_facts": true, "add_intent": true, "upsert_hypothesis": true, "obsidra_test_account": true, "set_goals": true, "report_finding": true,
		// v25: coverage/authz/evidence/goal schemas that drifted while SeedTool
		// stayed first-insert-only (e.g. prove_goal's exhausted flag and
		// record_coverage's nested wordlist_run/traffic_ids).
		"coverage_matrix": true, "prove_goal": true, "record_coverage": true, "propose_hypothesis": true,
		"kill_work": true, "list_findings": true, "node_detail": true, "add_hint": true,
		"coverage_audit": true, "coverage_frontier": true, "coverage_worklist": true,
		"record_frontier_coverage": true, "set_surface_verdict": true, "mark_classes_inapplicable": true,
		"list_untested_assets": true,
		// v17: add_intent gained model_ref/kind and upsert_hypothesis gained
		// terminal_cause needs_source (6315b46), and the threat-model /
		// assumption ledger descriptions were made target-agnostic (94fea01).
		// SeedTool is first-insert only, so old DB rows hid these params from
		// the model until refreshed here.
		"threat_model": true, "record_threat_model": true, "assumption_ledger": true, "record_assumption": true}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !refreshBuiltin[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[tools] refresh %s desc failed: %v", sd.Key, err)
		}
	}
	_ = s.m.pg.SetSetting(versionKey, strconv.Itoa(toolSchemaRefreshVersion))
	log.Printf("[tools] refreshed orchestration/platform tool schemas to code defaults (schema version %d)", toolSchemaRefreshVersion)
}

// unbindGoalMetDefault removes goal_met's default "planner" binding ONCE (guarded by
// a settings flag), so existing DBs match the new default of NO agent. goal_met bypasses
// per-goal prove_goal to declare the whole task done — powerful/risky and redundant with
// the prove_goal→auto-complete path — so it ships unbound; users can re-bind it per agent
// in the UI. A user's own binding to another agent is untouched (we only strip planner).
func (s *Server) unbindGoalMetDefault() {
	const flag = "goal_met_unbind_default_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("planner", "goal_met"); err != nil {
		log.Printf("[tools] failed to unbind goal_met from planner: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// reseedGoalsPrompt refreshes the goals goal-decomposer prompt to the [current code default] -- because the default body gained
// the "first extract operating constraints (set_constraints), then decompose goals" step, and SeedPromptIfEmpty is first-insert
// only, so an existing version 1 in an old DB never gets it. Version management is used here: [append a new version] and switch to it
// (ResetPromptToDefault); older versions stay in history, so a user who customized it can recover it from version records. Guarded by a settings flag -> one-shot;
// bump this flag when the default changes again. Fresh DBs need nothing (SeedPromptIfEmpty already seeded the latest default).
func (s *Server) reseedGoalsPrompt() {
	const flag = "goals_prompt_constraint_step_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt once regardless of success
	a, err := s.m.pg.GetAgentByKey("goals")
	if err != nil || a == nil {
		return // when a fresh DB has no agent row yet, seedPrompts seeds the latest default directly, so no migration is needed
	}
	tmpl := agent.BuiltinPromptSeeds()["goals"]
	if tmpl == "" {
		return
	}
	// A fresh DB already seeded the latest default via seedPrompts -> the current version equals the code default, so no duplicate version is needed.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to reseed goals prompt to the new default: %v", err)
		return
	}
	log.Printf("[prompts] appended a new default version of the goals prompt (adds the extract-constraints step, one-shot)")
}

// reseedGoalsPromptNoDefaultCap refreshes old DBs whose goals prompt still
// tells the decomposer to invent a default "sane cap (about 12)" for every
// finite goal. SeedPromptIfEmpty is first-insert only and the earlier
// reseedGoalsPrompt one-shot is already spent on those DBs, so without this
// upgrade every new task keeps stamping budget_max_intents=12 into its goal
// payload and strands multi-step goals at 12 intents. Marker-gated: only the
// untouched old seeded wording is upgraded; operator edits are preserved.
func (s *Server) reseedGoalsPromptNoDefaultCap() {
	const flag = "goals_prompt_no_default_intent_cap_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt once regardless of success
	a, err := s.m.pg.GetAgentByKey("goals")
	if err != nil || a == nil {
		return // fresh DBs seed the latest default directly via seedPrompts
	}
	tmpl := agent.BuiltinPromptSeeds()["goals"]
	if tmpl == "" {
		return
	}
	cur, err := s.m.pg.CurrentPrompt(a.ID)
	if err != nil {
		log.Printf("[prompts] reading goals prompt before no-default-cap upgrade: %v", err)
		return
	}
	if cur == tmpl {
		return // already current (fresh DB or previously upgraded)
	}
	oldMarkers := []string{
		"- budget_max_intents: a sane cap (about 12) for how many intents this goal may consume.",
	}
	newMarkers := []string{
		"never invent a default cap",
		"goal_mode (REQUIRED)",
	}
	if !promptMatchesOldSeededDefault(cur, oldMarkers, newMarkers) || s.promptCurrentVersionOperatorEdited(a.ID) {
		log.Printf("[prompts] goals prompt is customized or already upgraded; preserving it (skipping default reset)")
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to reseed goals prompt to the no-default-cap default: %v", err)
		return
	}
	log.Printf("[prompts] appended a new default version of the goals prompt (no invented intent cap + explicit goal_mode, one-shot)")
}

// removeCTFFlagGapTools deletes the CTF-only flag-gap ledger rows that older
// deployments seeded into the tools catalog. The feature was removed from the
// agent code; leaving its rows would keep two dead tools visible in the UI and
// bound to the planner. One-shot and idempotent.
func (s *Server) removeCTFFlagGapTools() {
	const flag = "remove_ctf_flag_gap_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	if _, err := s.m.pg.Exec(`DELETE FROM tools WHERE key IN ('flag_gap_ledger','record_flag_gap')`); err != nil {
		log.Printf("[tools] removing CTF flag-gap ledger tools: %v", err)
		return
	}
	log.Printf("[tools] removed CTF flag-gap ledger tools (flag_gap_ledger, record_flag_gap)")
}

// reseedPromptsDeCTF replaces the remaining CTF/lab wording that older seeded
// prompt versions carry (flag captures, proof tokens) with target-agnostic
// wording. The code defaults were de-CTF'd, but prompt seeding is first-insert
// only and upgrades are one-shot, so old DBs keep the stale text. Marker-gated:
// only untouched old seeded wording is reset; operator edits are preserved.
func (s *Server) reseedPromptsDeCTF() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "prompts_dectf_wording_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt once regardless of success
	pg := s.m.pg
	seeds := agent.BuiltinPromptSeeds()
	type spec struct {
		key        string
		oldMarkers []string
		newMarkers []string
	}
	for _, sp := range []spec{
		{key: "goals", oldMarkers: []string{"multi-step or multi-flag goals"}, newMarkers: []string{"multi-step goals"}},
		{key: "planner", oldMarkers: []string{"capturing N flags"}, newMarkers: []string{"a required number of confirmed findings"}},
		{key: "auto", oldMarkers: []string{"vulnerabilities (including flags)"}, newMarkers: []string{"vulnerabilities, get_task_worker_trace"}},
	} {
		tmpl := seeds[sp.key]
		if tmpl == "" {
			continue
		}
		a, err := pg.GetAgentByKey(sp.key)
		if err != nil || a == nil {
			continue
		}
		cur, err := pg.CurrentPrompt(a.ID)
		if err != nil || cur == tmpl {
			continue
		}
		if !promptMatchesOldSeededDefault(cur, sp.oldMarkers, sp.newMarkers) || s.promptCurrentVersionOperatorEdited(a.ID) {
			log.Printf("[prompts] %s prompt is customized or already de-CTF'd; preserving it", sp.key)
			continue
		}
		if _, err := pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] failed to reseed %s prompt to the de-CTF default: %v", sp.key, err)
			continue
		}
		log.Printf("[prompts] appended a new default version of the %s prompt (de-CTF wording, one-shot)", sp.key)
	}
	s.upgradeTriagerPromptDeCTF()
}

// promptMatchesOldSeededDefault reports whether a persisted prompt still carries
// the wording of the old built-in default (all oldMarkers present) and has not
// already been upgraded (no newMarkers present). Prompt upgrades use this
// marker gate like the triager upgrade: an operator-customized prompt that
// dropped or rewrote the old wording is left alone instead of being reset to
// the code default.
func promptMatchesOldSeededDefault(cur string, oldMarkers, newMarkers []string) bool {
	if strings.TrimSpace(cur) == "" {
		return false
	}
	for _, marker := range oldMarkers {
		if marker == "" || !strings.Contains(cur, marker) {
			return false
		}
	}
	for _, marker := range newMarkers {
		if marker != "" && strings.Contains(cur, marker) {
			return false
		}
	}
	return true
}

// promptCurrentVersionOperatorEdited reports whether the agent's CURRENT prompt
// version was saved by a non-system actor (the web UI/API records "ui"; seeds
// and built-in upgrades record "system"). An operator edit makes automatic
// reset-to-default unsafe even when old-default marker phrases happen to
// survive; a later system upgrade re-records "system" and the marker gate still
// applies.
func (s *Server) promptCurrentVersionOperatorEdited(agentID int64) bool {
	if s == nil || s.m == nil || s.m.pg == nil || agentID <= 0 {
		return true // fail closed: cannot prove the prompt is untouched
	}
	var by string
	if err := s.m.pg.QueryRow(`SELECT COALESCE(p.updated_by,'') FROM agents a
JOIN agent_prompts p ON p.id = a.current_prompt_id WHERE a.id=$1`, agentID).Scan(&by); err != nil {
		log.Printf("[prompts] checking current prompt actor for agent %d: %v", agentID, err)
		return true
	}
	by = strings.ToLower(strings.TrimSpace(by))
	return by != "" && by != "system"
}

// reseedMainAgentPrompt refreshes the mainagent prompt to the [current code default] -- the default body now
// defaults to action on safe in-scope goals (register the inferred goal with set_goals and dispatch) and asks the
// human only when the change is destructive or ambiguous. SeedPromptIfEmpty is first-insert only, so an existing
// version in an old DB never gets it. Version management [appends a new version] and switches to it
// (ResetPromptToDefault); older versions stay in history and are recoverable from version records if the user
// customized them. Guarded by a settings flag -> one-shot. Fresh DBs need nothing (SeedPromptIfEmpty already seeded
// the latest default). Marker-gated: only the old seeded wording is upgraded; operator-customized prompts are
// preserved (an operator edit is never overwritten automatically).
func (s *Server) reseedMainAgentPrompt() {
	const flag = "mainagent_prompt_default_to_action_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt once regardless of success
	a, err := s.m.pg.GetAgentByKey("mainagent")
	if err != nil || a == nil {
		return // when a fresh DB has no agent row yet, seedPrompts seeds the latest default directly, so no migration is needed
	}
	tmpl := agent.BuiltinPromptSeeds()["mainagent"]
	if tmpl == "" {
		return
	}
	// A fresh DB already seeded the latest default via seedPrompts -> the current version equals the code default, so no duplicate version is needed.
	cur, err := s.m.pg.CurrentPrompt(a.ID)
	if err != nil {
		log.Printf("[prompts] reading mainagent prompt before upgrade: %v", err)
		return
	}
	if cur == tmpl {
		return
	}
	// Marker gate (same pattern as the triager baseline upgrade): only the old
	// seeded mainagent wording is upgraded. A custom prompt that dropped or
	// rewrote the old "ask whether to register it as a formal goal" bullet is
	// left untouched. A current version saved by an operator (updated_by !=
	// "system") is also preserved even if old marker phrases survive.
	oldMarkers := []string{
		"ask whether to register it as a formal goal",
		"restate the goal you inferred to the human in one sentence",
	}
	newMarkers := []string{
		"act by default",
		"register the inferred goal with set_goals, tell the human in one sentence what goal you registered",
	}
	if !promptMatchesOldSeededDefault(cur, oldMarkers, newMarkers) || s.promptCurrentVersionOperatorEdited(a.ID) {
		log.Printf("[prompts] mainagent prompt is customized or already upgraded; preserving it (skipping default reset)")
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to reseed mainagent prompt to the new default: %v", err)
		return
	}
	log.Printf("[prompts] appended a new default version of the mainagent prompt (default-to-action on safe in-scope goals, one-shot)")
}

// reseedPlannerPrompt refreshes the planner prompt to the [current code default] -- the default body was condensed and refactored, "restraint" was downgraded
// to dedup only, "depth over coverage" was added, a hard floor "if goals are unmet and no intent is running you must produce one" was added, negative-conclusion review got an upper bound,
// and the 3-layer node contract was added (summary/hint text are single-line gists of at most 280 runes; longer detail goes in the detail field, fetched via node_detail).
// Bump the flag below on every substantive default change so existing old DBs refresh once more. SeedPromptIfEmpty is first-insert only,
// so an existing version in an old DB never gets it; version management [appends a new version] and switches to it (ResetPromptToDefault), and older versions
// stay in history and are recoverable from version records if the user customized them. Guarded by a settings flag -> one-shot. Fresh DBs need nothing
// (SeedPromptIfEmpty already seeded the latest default). Structurally identical to reseedGoalsPrompt.
func (s *Server) reseedPlannerPrompt() {
	const flag = "planner_prompt_3layer_gist_v3" // v3: hunter-behaviour pointers (attack-vector-ideation on stall, scoring + prospective kill, cohort repeats); supersedes planner_prompt_3layer_gist_v2
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt once regardless of success
	a, err := s.m.pg.GetAgentByKey("planner")
	if err != nil || a == nil {
		return // when a fresh DB has no agent row yet, seedPrompts seeds the latest default directly, so no migration is needed
	}
	tmpl := agent.BuiltinPromptSeeds()["planner"]
	if tmpl == "" {
		return
	}
	// A fresh DB already seeded the latest default via seedPrompts -> the current version equals the code default, so no duplicate version is needed.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to reseed planner prompt to the new default: %v", err)
		return
	}
	log.Printf("[prompts] appended a new default version of the planner prompt (3-layer gist contract + hunter behaviours: ideation pointer, scoring/kill, cohort repeats, one-shot)")
}

// reseedPlannerPromptAntiTunnel resets the persisted planner prompt template to
// the embedded default when it still carries the old depth-before-coverage
// wording (which pushed the planner to tunnel on the first lead). Marker-gated
// and operator-edit safe: a customized prompt that dropped the old wording is
// preserved. One-shot via a settings flag; fresh DBs already seed the latest.
func (s *Server) reseedPlannerPromptAntiTunnel() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "planner_prompt_anti_tunnel_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	a, err := s.m.pg.GetAgentByKey("planner")
	if err != nil || a == nil {
		return
	}
	tmpl := agent.BuiltinPromptSeeds()["planner"]
	if tmpl == "" {
		return
	}
	cur, err := s.m.pg.CurrentPrompt(a.ID)
	if err != nil || cur == tmpl {
		return
	}
	if !strings.Contains(cur, "**Depth before coverage**") || strings.Contains(cur, "Coverage first; depth in a bounded pass") {
		log.Printf("[prompts] planner prompt is customized or already anti-tunnel; preserving it")
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to reseed planner prompt to the anti-tunnel default: %v", err)
		return
	}
	log.Printf("[prompts] appended a new default version of the planner prompt (coverage-first anti-tunnel dispatch, one-shot)")
}

// reseedWorkerPrompt refreshes the worker prompt to the [current code default] -- in the default body the record_fact section dropped the whole sentence
// about "for negative conclusions write an observation plus a tentative reading", and decoupled confidence (observed/inferred) from "whether this intent's means are exhausted" (both misled the planner),
// while tightening the facts array to the rare exception of "fully independent items that cannot be merged", and stating the 3-layer node contract
// (every gist is a single line of at most 280 runes; the full expansion goes in detail and is fetched via node_detail). The flag below is bumped so existing old DBs refresh once more.
// SeedPromptIfEmpty is first-insert only, so an existing version in an old DB never gets it; version management [appends a new version] and switches to it; older versions stay recoverable in history.
// Guarded by a settings flag -> one-shot. Fresh DBs need nothing. Marker-gated like reseedMainAgentPrompt so an
// operator-customized prompt is preserved; only the old seeded wording is upgraded.
func (s *Server) reseedWorkerPrompt() {
	const flag = "worker_prompt_exhaustive_chain_v1" // v4: complete the intent's causal chain, record every verified rung, hand off out-of-scope leads, hunting-decision-logic slug; supersedes worker_prompt_3layer_gist_v3
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt once regardless of success
	a, err := s.m.pg.GetAgentByKey("worker")
	if err != nil || a == nil {
		return // when a fresh DB has no agent row yet, seedPrompts seeds the latest default directly, so no migration is needed
	}
	tmpl := agent.BuiltinPromptSeeds()["worker"]
	if tmpl == "" {
		return
	}
	// A fresh DB already seeded the latest default via seedPrompts -> the current version equals the code default, so no duplicate version is needed.
	cur, err := s.m.pg.CurrentPrompt(a.ID)
	if err != nil {
		log.Printf("[prompts] reading worker prompt before upgrade: %v", err)
		return
	}
	if cur == tmpl {
		return
	}
	// Marker gate: require the old seeded worker wording (three independent
	// sentences that the 1925475 rewrite replaced) and the absence of the new
	// wording. A custom prompt that edited any of these regions is preserved.
	oldMarkers := []string{
		"Evidence discipline (bb-mindsets)",
		"Do only the intent you were given, and climb its full 4-rung exploit chain before stopping",
		"complete that one intent, write the findings back into the knowledge graph, then stop and return",
	}
	newMarkers := []string{
		"Evidence discipline (hunting-decision-logic)",
		"Complete the intent you were given and its causal chain",
		"complete that intent AND its causal chain while the chain can still be advanced",
	}
	if !promptMatchesOldSeededDefault(cur, oldMarkers, newMarkers) || s.promptCurrentVersionOperatorEdited(a.ID) {
		log.Printf("[prompts] worker prompt is customized or already upgraded; preserving it (skipping default reset)")
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to reseed worker prompt to the new default: %v", err)
		return
	}
	log.Printf("[prompts] appended a new default version of the worker prompt (exhaustive causal chain + verified rungs + lead handoff, one-shot)")
}

// reporterToolCallMessage must unconditionally require reading get_finding_traffic once before writing the report.
// The tool is read-only and "does not depend on the capture switch", so manually bound evidence is readable whether or not auto binding is on. If this
// said "read only when auto binding is enabled", then with the default-off config the reporter would not pass evidence_version,
// SetFindingReportVersionByNodeID would write -1 per the legacy semantics, and the finding detail page and Markdown export would
// then permanently show "evidence changed, report pending update", with no entry point in the UI to clear it.
const reporterToolCallMessage = "A vulnerability was just registered by report_finding. Read finding_id (the standalone finding record ID) and finding_node_id (the exploration node ID) from the returned JSON, " +
	"then call get_finding_traffic(finding_id) to read the current evidence list and its version (an empty list is normal, write the report as usual); " +
	"if the run guidance enables automatic binding, verify and link this finding's traffic before reading. Use finding_node_id for node details. " +
	"Finally call update_finding_report(finding_id=finding_node_id, report, evidence_version=<the version actually read>) to save it; " +
	"evidence_version is mandatory, otherwise the report is marked as pending update forever. Do not mix the two ids."

// Legacy trigger message (0.3.8 and earlier). Only records still byte-identical to it are migrated; user edits are kept as-is.
const reporterToolCallMessageV1 = "A vulnerability was just registered by report_finding. Take finding_id " +
	"(the number inside \"finding recorded: <id>\" returned by the tool) and the task id from the trigger context, write the detailed report for that vulnerability as your role requires, " +
	"and finally call update_finding_report(finding_id, report) to save it."

// upgradeReporterTriggerMessage refreshes reporter trigger messages in old DBs that still carry the default wording.
// seedReporterAgent is guarded by reporter_agent_seed_v1 and only writes the trigger when creating the agent, so
// upgraded DBs never get the new wording -- the tool schema gets evidence_version via seedFindingTrafficTools,
// but nothing tells the reporter to use it. One-shot, and only untouched wording is overwritten.
func (s *Server) upgradeReporterTriggerMessage() {
	const flag = "reporter_trigger_evidence_version_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt once only
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] failed to read triggers: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || t.ToolCallMessage != reporterToolCallMessageV1 {
			continue // user-edited or not a finding trigger, leave it alone.
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] failed to upgrade trigger message: %v", err)
			return
		}
		log.Printf("[reporter] trigger message upgraded to read and pass evidence_version back")
	}
}

// upgradeReporterPromptYWH replaces the reporter agent's seeded default
// prompt with the YesWeHack-default structure on old DBs. One-shot and
// conservative: only an untouched seeded default (byte-identical to
// ReporterDefaultPromptV1) is replaced; a hand-edited prompt is left alone.
// Fresh DBs seed the current default directly and skip via the equality check.
func (s *Server) upgradeReporterPromptYWH() {
	const flag = "reporter_prompt_ywh_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt once only
	a, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil || a == nil {
		return // fresh DB seeds the latest default directly
	}
	cur, err := s.m.pg.CurrentPrompt(a.ID)
	if err != nil || cur == "" || cur == agent.ReporterDefaultPrompt {
		return // unreadable, empty, or already the current default
	}
	if cur != agent.ReporterDefaultPromptV1 {
		log.Printf("[prompts] reporter prompt was customised; leaving it untouched (YWH upgrade skipped)")
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[prompts] failed to upgrade reporter prompt to the YWH default: %v", err)
		return
	}
	log.Printf("[prompts] reporter prompt upgraded to the YesWeHack default structure (untouched seeded default only)")
}

// seedReporterAgent seeds a "Report writer" custom agent (builtin=false, editable/deletable in the UI):
// it binds update_finding_report + task query tools and attaches a trigger that "fires whenever report_finding is called"
// -- every registered finding wakes it to write a detailed report. One-shot (settings flag guarded): once the user deletes it, it is not recreated.
// Dependency: the orchestration tools were seeded into the tools table by SeedTool above this function, so the bindings resolve.
func (s *Server) seedReporterAgent() {
	const flag = "reporter_agent_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt once regardless of success

	if exist, _ := s.m.pg.GetAgentByKey("reporter"); exist != nil {
		return // key already taken (the user created it by hand) -- do not overwrite
	}
	a, err := s.m.pg.CreateAgent("reporter", "Report writer",
		"Detailed vulnerability report writing: triggered automatically when a finding is discovered; fetches the evidence and execution trace, then writes and stores a Markdown report.")
	if err != nil {
		log.Printf("[reporter] failed to create agent: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[reporter] failed to seed prompt: %v", err)
	}
	// Trigger run policy: parallel + none -- one report per finding, several findings run concurrently, each writing its own.
	// merge must be none: otherwise (default all) a wave of findings is merged into one run, making parallelism pointless.
	// maxParallel=5: at most 5 report sessions at a time, avoiding a burst of LLM calls.
	if err := s.m.pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
		log.Printf("[reporter] failed to set trigger run policy: %v", err)
	}
	// Bind the tools it needs: writing the report + reading evidence/execution trace/posture.
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report", "get_task_node_detail", "list_task_findings",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"get_task_graph",
	}); err != nil {
		log.Printf("[reporter] failed to bind tools: %v", err)
	}
	// Trigger: fires whenever report_finding is called (the tool returns "finding recorded: <id>" carrying finding_id,
	// and the task id is in the trigger message too).
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:        "reporter",
		Enabled:         true,
		OnToolCall:      true,
		ToolNames:       []string{"report_finding"},
		ToolCallMessage: reporterToolCallMessage,
	}); err != nil {
		log.Printf("[reporter] failed to create trigger: %v", err)
	}
	log.Printf("[reporter] seeded the \"Report writer\" agent + finding trigger")
}

const triagerEscalationToolCallMessage = "An escalation PROPOSAL was just recorded by update_finding_escalation; the finding's report and severity are unchanged until you confirm. Read finding_id and the recorded status/evidence from the returned JSON. Verify the chain evidence and POE independently, then call confirm_finding_escalation(finding_id, status=escalated|not_escalatable|needs_evidence, severity, report, evidence, result). When the chain folds another finding's root cause, also pass name and vulnclass for the combined impact and folded_finding_ids for the folded finding(s). Confirm escalated only when the chain is proven and the updated report exists; a root cause outside the chain must be a separate finding."

const triagerToolCallMessage = "A vulnerability was just registered by report_finding. Read finding_id (the standalone finding record id) and finding_node_id (the exploration node id) from the returned JSON, and task_id from the trigger context. " +
	"Triage it: get_task_node_detail(task_id, id=finding_node_id), get_finding_traffic(finding_id), list_task_findings(task_id), find_finding_candidates(finding_id). " +
	"Deduplicate only when the endpoint AND vulnclass AND root cause match; never merge across different endpoints. " +
	"Verification must stay BOUNDED: a few targeted requests, and record the verdict with set_finding_triage before any long verification sweep - if the evidence is not proven by then, use needs_evidence instead of keeping the finding pending. " +
	"Write the submission-ready report with update_finding_report(finding_id=finding_node_id, report, evidence_version=<version read>), then call " +
	"set_finding_triage(finding_id, status, reason, missing_evidence, duplicate_of) with status accepted/primitive/quarantined/needs_evidence/needs_review/duplicate. " +
	"A proven effect that is self-only, low-impact or not yet reportable must be status=primitive (kept alive as a chain input and escalation candidate), not quarantined; quarantine only a false positive, intended behavior, or a claim that is not a real effect. " +
	"Never accept without a non-empty report. Never use keyword matching to quarantine."

// seedTriagerAgent seeds the LLM triage reviewer (custom, editable) and moves the
// finding trigger from the reporter to the triager. One-shot: a deleted triager is
// not recreated, but an existing one is re-enabled each startup.
func (s *Server) seedTriagerAgent() {
	const flag = "triager_agent_seed_v1"
	createdAgent := false
	a, _ := s.m.pg.GetAgentByKey("triager")
	if a == nil {
		if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
			return // operator deleted it; do not recreate
		}
		created, err := s.m.pg.CreateAgent("triager", "Triage reviewer",
			"LLM triage reviewer: decides accepted/quarantined/needs_evidence/needs_review/duplicate for a finding, deduplicates within the endpoint boundary, verifies bounded live evidence, and writes the submission-ready detailed report.")
		if err != nil {
			log.Printf("[triager] failed to create agent: %v", err)
			return
		}
		a = created
		createdAgent = true
		if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.TriagerDefaultPrompt); err != nil {
			log.Printf("[triager] failed to seed prompt: %v", err)
		}
		_ = s.m.pg.SetSetting(flag, "true")
	}
	// The gate follows the agent's real state. It used to be set unconditionally: a
	// disabled or deleted triager then left every finding written as "pending" with no
	// agent able to triage it, while a restart silently flipped findings back to the
	// legacy keyword gate.
	if a != nil {
		agent.TriageAgentEnabled = a.Enabled
	} else {
		agent.TriageAgentEnabled = false
	}
	// The reporter must not write before triage; the triager writes the report itself.
	// This is a ONE-TIME hand-off: repeat it every startup and an operator who
	// deliberately enables the reporter as a fallback would have the choice silently
	// reverted on each restart.
	const reporterOffFlag = "triager_reporter_trigger_off_v1"
	if v, _, _ := s.m.pg.GetSetting(reporterOffFlag); v != "true" {
		if _, err := s.m.pg.Exec(`UPDATE agent_triggers SET enabled=false WHERE agent_key='reporter'`); err != nil {
			log.Printf("[triager] failed to disable reporter trigger: %v", err)
		} else if err := s.m.pg.SetSetting(reporterOffFlag, "true"); err != nil {
			log.Printf("[triager] failed to record the reporter hand-off: %v", err)
		}
	}
	if err := s.m.pg.SetAgentTriggerBehavior("triager", "parallel", "none", 5); err != nil {
		log.Printf("[triager] failed to set trigger policy: %v", err)
	}
	if err := s.m.pg.AddAgentToToolBinding("triager", []string{
		"find_finding_candidates", "check_submission_readiness", "set_finding_triage", "update_finding_report", "confirm_finding_escalation",
		"get_finding_traffic", "get_task_node_detail", "list_findings", "list_task_findings",
		"get_task_worker_trace", "search_task_worker_traces",
		"traffic_search", "traffic_get", "Bash", "browser_session", "obsidra_test_account", "WebFetch",
		"record_artifact_receipt", "record_second_account_replay", "bind_reviewer_evidence",
	}); err != nil {
		log.Printf("[triager] failed to bind tools: %v", err)
	}
	// Upgrade an existing report_finding trigger to the message that uses the
	// cross-task read tool: the triager runs as a conversation (no exploration
	// store), so list_findings answers "needs task context" and the old message
	// sent it at a tool it cannot use.
	const toolCallMsgFlag = "triager_tool_call_v2"
	if v, _, _ := s.m.pg.GetSetting(toolCallMsgFlag); v != "true" {
		upgraded := false
		if triggers, err := s.m.pg.ListTriggersFor("triager"); err == nil {
			for _, tr := range triggers {
				wantsReportFinding := false
				for _, name := range tr.ToolNames {
					if name == "report_finding" {
						wantsReportFinding = true
					}
				}
				if !tr.OnToolCall || tr.ToolCallMessage == triagerToolCallMessage || !wantsReportFinding {
					continue
				}
				tr.ToolCallMessage = triagerToolCallMessage
				if err := s.m.pg.UpdateTrigger(tr); err == nil {
					upgraded = true
				}
			}
		}
		if upgraded {
			_ = s.m.pg.SetSetting(toolCallMsgFlag, "true")
		}
	}
	if createdAgent && a != nil && a.ID > 0 {
		if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
			AgentKey:        "triager",
			Enabled:         true,
			OnToolCall:      true,
			ToolNames:       []string{"report_finding"},
			ToolCallMessage: triagerToolCallMessage,
		}); err != nil {
			log.Printf("[triager] failed to create trigger: %v", err)
		}
	}
	if a != nil {
		if current, err := s.m.pg.CurrentPrompt(a.ID); err == nil && (!strings.Contains(current, "escalation_hypothesis") || !strings.Contains(current, "confirm_finding_escalation")) {
			if _, err := s.m.pg.SavePrompt(a.ID, agent.TriagerDefaultPrompt, "add escalation candidate hypotheses", "system"); err != nil {
				log.Printf("[triager] failed to update prompt: %v", err)
			}
		}
	}
	// One-shot upgrades for the proposal/confirmation split: an existing install keeps its
	// seeded prompt and escalation trigger text, so the new contract must be pushed once.
	const escalationFoldFlag = "triager_escalation_fold_v2"
	if v, _, _ := s.m.pg.GetSetting(escalationFoldFlag); v != "true" {
		if a != nil {
			if current, err := s.m.pg.CurrentPrompt(a.ID); err == nil && !strings.Contains(current, "folded_finding_ids") {
				if _, err := s.m.pg.SavePrompt(a.ID, agent.TriagerDefaultPrompt, "escalation proposals and folded chains", "system"); err != nil {
					log.Printf("[triager] failed to upgrade escalation prompt: %v", err)
				}
			}
		}
		if triggers, err := s.m.pg.ListTriggersFor("triager"); err == nil {
			for _, tr := range triggers {
				wantsEscalation := false
				for _, name := range tr.ToolNames {
					if name == "update_finding_escalation" {
						wantsEscalation = true
					}
				}
				if !tr.OnToolCall || !wantsEscalation || tr.ToolCallMessage == triagerEscalationToolCallMessage {
					continue
				}
				tr.ToolCallMessage = triagerEscalationToolCallMessage
				if err := s.m.pg.UpdateTrigger(tr); err != nil {
					log.Printf("[triager] failed to upgrade escalation trigger: %v", err)
				}
			}
		}
		_ = s.m.pg.SetSetting(escalationFoldFlag, "true")
	}
	// Validator-stance upgrade: existing triager prompts predate the
	// cargo-cult-validation pointer paragraph; append the new default once
	// when the marker is absent (same content-check pattern as above).
	if a != nil {
		if current, err := s.m.pg.CurrentPrompt(a.ID); err == nil && !strings.Contains(current, "cargo-cult-validation") {
			if _, err := s.m.pg.SavePrompt(a.ID, agent.TriagerDefaultPrompt, "validator stance + cargo-cult-validation pointer", "system"); err != nil {
				log.Printf("[triager] failed to upgrade prompt with validator stance: %v", err)
			}
		}
	}
	// Baseline-requirement upgrade: IDOR/auth-bypass/tenant-isolation/BFLA findings now need a
	// proof binding PLUS a distinct baseline binding, and poe_level is derived from bound evidence
	// instead of being passed on update_finding_report. Existing prompts still carry the old
	// poe_level=<3 or 4> instruction; refresh the untouched seeded prompt once when the new
	// requirement marker is absent (operator-edited prompts that already dropped poe_level are
	// left alone).
	const baselineFlag = "triager_baseline_requirement_v1"
	if v, _, _ := s.m.pg.GetSetting(baselineFlag); v != "true" {
		if a != nil {
			if current, err := s.m.pg.CurrentPrompt(a.ID); err == nil &&
				!strings.Contains(current, "Proof binding plus baseline binding") &&
				strings.Contains(current, "poe_level=<3 or 4>") {
				if _, err := s.m.pg.SavePrompt(a.ID, agent.TriagerDefaultPrompt, "baseline binding acceptance requirement + derived poe_level", "system"); err != nil {
					log.Printf("[triager] failed to upgrade prompt with baseline requirement: %v", err)
				}
			}
		}
		_ = s.m.pg.SetSetting(baselineFlag, "true")
	}
	const escalationTriggerFlag = "triager_escalation_trigger_v1"
	if v, _, _ := s.m.pg.GetSetting(escalationTriggerFlag); v != "true" {
		if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
			AgentKey:        "triager",
			Enabled:         true,
			OnToolCall:      true,
			ToolNames:       []string{"update_finding_escalation"},
			ToolCallMessage: triagerEscalationToolCallMessage,
		}); err != nil {
			log.Printf("[triager] failed to create escalation trigger: %v", err)
		} else {
			_ = s.m.pg.SetSetting(escalationTriggerFlag, "true")
		}
	}
	s.ensureTriagePipelineTriggers()
	s.upgradeTriagerPrimitiveRollout()
	log.Printf("[triager] seeded the triage reviewer and disabled the reporter trigger")
}

// upgradeTriagerPrimitiveRollout is the one-shot migration for existing
// deployments whose triager was seeded before status=primitive existed. It
// refreshes the old untouched report_finding trigger message and the old
// system-seeded triager prompt once, preserving operator-edited prompts and
// custom trigger text.
func (s *Server) upgradeTriagerPrimitiveRollout() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "triager_primitive_rollout_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	if triggers, err := s.m.pg.ListTriggersFor("triager"); err == nil {
		for _, tr := range triggers {
			if tr == nil || !tr.OnToolCall || tr.ToolCallMessage == triagerToolCallMessage {
				continue
			}
			wantsReportFinding := false
			for _, name := range tr.ToolNames {
				if name == "report_finding" {
					wantsReportFinding = true
					break
				}
			}
			if !wantsReportFinding || strings.Contains(tr.ToolCallMessage, "accepted/primitive") {
				continue
			}
			// Only the pre-primitive default wording is migrated; operator-edited
			// trigger messages are left untouched.
			if !strings.Contains(tr.ToolCallMessage, "with status accepted/quarantined/needs_evidence/needs_review/duplicate.") {
				continue
			}
			tr.ToolCallMessage = triagerToolCallMessage
			if err := s.m.pg.UpdateTrigger(tr); err != nil {
				log.Printf("[triager] failed to upgrade primitive trigger message: %v", err)
			}
		}
	}
	a, err := s.m.pg.GetAgentByKey("triager")
	if err != nil || a == nil {
		return
	}
	cur, err := s.m.pg.CurrentPrompt(a.ID)
	if err != nil || strings.Contains(cur, "- primitive:") {
		return
	}
	oldMarkers := []string{
		"You are the **triage reviewer**",
		"cargo-cult-validation",
		"Proof binding plus baseline binding",
		"set_finding_triage",
	}
	if !promptMatchesOldSeededDefault(cur, oldMarkers, []string{"- primitive:"}) || s.promptCurrentVersionOperatorEdited(a.ID) {
		log.Printf("[triager] primitive prompt upgrade skipped: prompt is customized or already upgraded")
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, agent.TriagerDefaultPrompt); err != nil {
		log.Printf("[triager] failed to upgrade prompt for primitive rollout: %v", err)
		return
	}
	log.Printf("[triager] appended a new default prompt version with primitive triage wording (one-shot)")
}

// ensureAgentToolCallTrigger guarantees one on-tool-call trigger for agentKey/toolName
// exists, restoring it if the row was deleted. It never flips the enabled flag of an
// existing row: enabling/disabling is the operator's switch, a missing row is a defect.
func (s *Server) ensureAgentToolCallTrigger(agentKey, toolName, message string, enabled bool) {
	triggers, err := s.m.pg.ListTriggersFor(agentKey)
	if err != nil {
		log.Printf("[triggers] reading %s triggers: %v", agentKey, err)
		return
	}
	for _, tr := range triggers {
		if !tr.OnToolCall {
			continue
		}
		for _, name := range tr.ToolNames {
			if name == toolName {
				return // present; its enabled state is the operator's choice
			}
		}
	}
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:        agentKey,
		Enabled:         enabled,
		OnToolCall:      true,
		ToolNames:       []string{toolName},
		ToolCallMessage: message,
	}); err != nil {
		log.Printf("[triggers] restoring %s/%s trigger: %v", agentKey, toolName, err)
		return
	}
	log.Printf("[triggers] restored the missing %s trigger for %s", toolName, agentKey)
}

// ensureTriagePipelineTriggers reconciles the finding pipeline's trigger rows on every
// start. They used to be created once (at agent creation / under a settings flag), so a
// database whose rows were lost — agent_triggers is only emptied by the custom-agent
// delete path, but test fixtures and manual cleanup have done it — stayed silent forever:
// no finding woke the triager, no escalation proposal woke confirmation, and the reporter
// never ran. Missing rows are restored; existing rows keep whatever enabled state the
// operator set. The reporter trigger is recreated disabled on purpose: the triager writes
// the report (see seedTriagerAgent), the reporter is the fallback lane.
func (s *Server) ensureTriagePipelineTriggers() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if a, _ := s.m.pg.GetAgentByKey("triager"); a == nil {
		return // operator deleted the triager: do not resurrect its pipeline
	}
	s.ensureAgentToolCallTrigger("triager", "report_finding", triagerToolCallMessage, true)
	s.ensureAgentToolCallTrigger("triager", "update_finding_escalation", triagerEscalationToolCallMessage, true)
	if a, _ := s.m.pg.GetAgentByKey("reporter"); a != nil {
		s.ensureAgentToolCallTrigger("reporter", "report_finding", reporterToolCallMessage, false)
	}
}

// seedAutoReportFindingBinding adds "auto" to report_finding's binding ONCE so
// conversation-context agents can call it without requiring an intent_id.
func (s *Server) seedAutoReportFindingBinding() {
	const flag = "auto_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"report_finding"}); err != nil {
		log.Printf("[auto] failed to bind report_finding by default: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerDefaultBindings adds "planner" to report_finding's binding ONCE
// (guarded by a settings flag), so existing DBs — whose report_finding row was
// seeded as worker-only — also let the planner record findings. Fresh DBs already
// get it via PlannerTools(); this only backfills without overriding a user unbind.
func (s *Server) seedPlannerDefaultBindings() {
	const flag = "planner_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"report_finding"}); err != nil {
		log.Printf("[planner] failed to bind report_finding by default: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerListAssetsBinding adds "planner" to list_assets's binding ONCE
// (guarded by a settings flag), so existing DBs — whose list_assets row was seeded
// as auto/pentest-only — also let the planner query the asset store by DSL. Fresh
// DBs already get it via PlannerTools(); this only backfills without overriding a
// user unbind.
func (s *Server) seedPlannerListAssetsBinding() {
	const flag = "planner_list_assets_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"list_assets"}); err != nil {
		log.Printf("[planner] failed to bind list_assets by default: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedCompanyScopeRebind changes add_company_scope's default binding ONCE on
// existing DBs (guarded by a settings flag): the tool moves off worker and onto
// planner — defining a company's asset scope is a planning/main/auto concern, not
// something a worker does mid-exploration. Fresh DBs already get planner via
// PlannerTools() and lack worker via WorkerTools(); this only backfills old rows.
// One-shot + flag-guarded so a user who later re-binds worker isn't overridden.
func (s *Server) seedCompanyScopeRebind() {
	const flag = "company_scope_rebind_v1" // worker->planner default binding switch
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"add_company_scope"}); err != nil {
		log.Printf("[planner] failed to bind add_company_scope by default: %v", err)
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("worker", "add_company_scope"); err != nil {
		log.Printf("[worker] failed to unbind add_company_scope: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadToolsUnbind strips the read-context tools off worker's default
// binding ONCE on existing DBs (guarded by a settings flag): a worker executes one
// intent and writes back — reading facts/companies and listing all workers' traces is
// a planning/main concern, not the executor's. Fresh DBs already lack these via
// WorkerTools(); this only backfills old rows without overriding a user who
// deliberately re-binds worker. Each RemoveAgentFromTool is per-tool +
// membership-guarded, so planner/mainagent bindings of the same tool are untouched.
//
// NOTE: search_all_worker_traces / get_worker_trace / node_detail are intentionally NOT
// unbound — worker owns them for cross-work look-back + node drill-down (see WorkerTools).
// They used to be in this list back when worker lacked them; seedWorkerReadbackRebind
// repairs DBs whose old run stripped them.
func (s *Server) seedWorkerReadToolsUnbind() {
	const flag = "worker_readtools_unbind_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, k := range []string{
		"list_facts", "list_companies", "list_worker_traces",
	} {
		if err := s.m.pg.RemoveAgentFromTool("worker", k); err != nil {
			log.Printf("[worker] failed to unbind %s from worker: %v", k, err)
			return // on error the flag is not set, so retry on next start
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadbackRebind re-binds the cross-work look-back / drill-down tools onto
// worker ONCE (guarded by a settings flag): an earlier seedWorkerReadToolsUnbind wrongly
// stripped search_all_worker_traces / get_worker_trace / node_detail from worker after
// they had been added to WorkerTools(), so any DB that ran that migration lost them.
// Fresh DBs already have them via WorkerTools() and this is a harmless no-op there.
// One-shot + flag-guarded so a user who later deliberately unbinds them isn't overridden.
func (s *Server) seedWorkerReadbackRebind() {
	const flag = "worker_readback_rebind_v2" // v2: adds node_detail
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("worker", []string{
		"search_all_worker_traces", "get_worker_trace", "node_detail",
	}); err != nil {
		log.Printf("[worker] failed to re-bind look-back/detail tools: %v", err)
		return // on error the flag is not set, so retry on next start
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedProgramIntel keeps program_intel visible and bound to both the planner
// (choosing a target) and the worker (checking payout/scope while it executes).
func (s *Server) seedProgramIntel() {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	agents := json.RawMessage(`["planner","worker"]`)
	for _, tool := range s.programIntelTools() {
		schema, _ := json.Marshal(tool.InputSchema())
		if err := s.m.PG().SeedTool(tool.Name(), tool.Description(), schema, agents); err != nil {
			continue
		}
		if _, err := s.m.PG().Exec(`UPDATE tools SET deferred=false WHERE key=$1 AND system=true`, tool.Name()); err != nil {
			log.Printf("[tools] %s: deferred=false update: %v", tool.Name(), err)
		}
	}
	const flag = "program_intel_binding_v1"
	if v, _, _ := s.m.PG().GetSetting(flag); v != "true" {
		for _, agentKey := range []string{"planner", "worker"} {
			if err := s.m.PG().AddAgentToToolBinding(agentKey, []string{programIntelToolName}); err != nil {
				return
			}
		}
		_ = s.m.PG().SetSetting(flag, "true")
	}
}

// seedAutoDefaultBindings adds "auto" to the task-op + platform tools' bindings
// ONCE (guarded by a settings flag), so existing DBs whose tool rows were seeded
// before Auto existed still give Auto its default toolset — without re-adding it
// after a user deliberately unbinds.
func (s *Server) seedAutoDefaultBindings() {
	const flag = "auto_default_bindings_v3" // v3: replaces old asset tool names, adds insert_assets/add_company_scope
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := make([]string, 0, len(platformToolKeys)+12)
	for _, t := range s.orchestrationTools() {
		keys = append(keys, t.Name())
	}
	keys = append(keys, platformToolKeys...)
	// Asset tools: Auto operating the platform often needs to view/register assets and manage company scope.
	keys = append(keys, "insert_assets", "add_company_scope", "list_assets")
	if err := s.m.pg.AddAgentToToolBinding("auto", keys); err != nil {
		log.Printf("[auto] failed to apply default bindings: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
