package agent

import (
	"encoding/json"
	"fmt"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

const findingIDGuidance = "\n\n**Finding ID conventions**: finding_id is the standalone finding record ID; finding_node_id is the exploration node ID. The id returned by list_findings / list_task_findings / node_detail / get_task_node_detail stays the exploration node ID; read the standalone number from the finding_id in the same response. get_finding_traffic / bind_finding_traffic take the standalone finding_id. The legacy update_finding_report finding_id parameter still takes the finding_node_id. Do not pass the number on the first line of report_finding to the evidence tools, and do not guess other numbers after an ID error. If a finding's structured claim (conditions/controls/observed/inference/unknowns) is stale or contradicted by newer bound evidence, do not re-register the finding: call update_finding_report with the corrected report and all five claim fields; that bumps the evidence version and re-queues triage/cold review."

// The server supplies the persisted setting. A missing setting/host is off.
// Consulted at assembly and again on writes so an already-running session
// cannot keep binding after the user switches the feature off.
var FindingTrafficBindingEnabled func() bool

func findingTrafficBindingEnabled() bool {
	fn := CurrentFindingTrafficBindingEnabled()
	return fn != nil && fn()
}

// Applied after ToolResolve: user descriptions and prompts remain intact, while
// all actual reporters (including Planner and custom chat agents) see the same
// API contract. Disabled/unbound tools are never reintroduced here.
func findingWorkflowTools(agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	if !findingTrafficBindingEnabled() {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if tool.Name() == "bind_finding_traffic" {
				continue
			}
			if agentKey == "reporter" && (tool.Name() == "traffic_search" || tool.Name() == "traffic_get" || tool.Name() == "traffic_blob") {
				continue
			}
			switch tool.Name() {
			case "report_finding", "add_hint", "add_task_hint":
				// Work on a copy: toggling back on must restore the original schema.
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				if json.Unmarshal(raw, &schema) == nil {
					stripTrafficParameters(schema)
					tool = DecorateTool(tool, tool.Description(), schema)
				}
			}
			out = append(out, tool)
		}
		return out, ""
	}
	out := append([]actool.CoreTool(nil), tools...)
	has := map[string]bool{}
	for i, tool := range out {
		has[tool.Name()] = true
		note := ""
		switch tool.Name() {
		case "report_finding":
			note = "\nBy default the reporting Agent verifies and binds traffic before writing the report. The reporter keeps the verification commands, key output, existing real traffic IDs and their purpose in evidence so the reporting Agent can check them against the execution record; no extra packet hunting is needed just to bind. Explicit immediate binding is still supported: traffic_refs or evidence_hint_id may submit already-verified references, the latter reading the structured references of the hint named in this task; if either is invalid the whole report fails. TCP/no-packet cases do not need these optional parameters. The returned finding_id and finding_node_id are the standalone record and the exploration node respectively."
		case "add_hint", "add_task_hint":
			note = "\nWhen handing off a confirmed vulnerability, keep the verified traffic IDs, their purpose, notes, and order in the corresponding hint's traffic_refs (top level for a single one, in the matching hints element for a batch), and state in text which specific vulnerability it proves. The caller must not hand off text alone and drop existing traffic references. Unverified candidates may not be passed as evidence."
		case "get_finding_traffic", "bind_finding_traffic", "list_findings", "list_task_findings", "node_detail", "get_task_node_detail", "update_finding_report":
			note = findingIDGuidance
		}
		if note != "" {
			out[i] = DecorateTool(tool, tool.Description()+note, tool.InputSchema())
		}
	}
	guidance := ""
	if has["report_finding"] {
		// The acceptance standard travels with the tool, not in a skill the agent may never
		// load: a worker that does not know which classes are unpaid spends the round on
		// them and the report carries the result.
		guidance += "\n\n" + srcAcceptanceStandard
	}
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		guidance += "\n\n**Traffic evidence handoff (optional)**: automatic binding is normally done by the reporting Agent after the vulnerability is recorded and before the report is written. The reporter should keep the verification commands, key output, existing real traffic IDs and their purpose in evidence, with intent_id in the task, so the reporting Agent can trace it; no extra packet hunting is needed just to bind. When Auto / Planner reports on someone's behalf, do not drop references the executor already had. add_hint / add_task_hint can hand off with traffic_refs; explicit immediate binding still supports report_finding's traffic_refs / evidence_hint_id. Register TCP or no-packet cases as usual, never guess IDs, and never re-probe merely to fill in traffic."
		if has["add_task_hint"] && !has["add_hint"] {
			guidance += "\nWhen a platform conversation has no task context, do not call report_finding directly; hand off to the matching existing task through add_task_hint so the task Agent registers it, and verify the result with list_task_findings."
		}
		if has["prove_goal"] || has["goal_met"] {
			guidance += "\nBefore judging a goal complete, finish reporting/handing off the evidence you already have. Do not end the task or cancel Workers merely because a text-only vulnerability is registered while the evidence handoff is still unfinished; for no-packet cases, do not wait or force a capture."
		}
	}
	if has["update_finding_report"] && has["bind_finding_traffic"] && has["get_finding_traffic"] {
		guidance += "\n\n**Automatic traffic linking before reporting (enabled)**: you are responsible for verifying and binding traffic for the vulnerability triggered this time, then writing the report. First get the explicit finding_id and finding_node_id from the report_finding JSON or from get_task_node_detail / list_task_findings. Read the vulnerability details, the execution record of the corresponding intent, and the list of existing evidence, preferring the real IDs the reporter handed off. If this verification was HTTP and the traffic tools are available, filter candidates with traffic_search, then use traffic_get to confirm one by one that the request/response really supports the vulnerability; host name and timestamp only filter, they do not prove attribution. Link the confirmed evidence in reproduction order with bind_finding_traffic(finding_id, traffic_refs), choosing baseline / proof / verification / supporting and stating each purpose. Operate only on this vulnerability; do not create it again or re-probe the target. After a successful bind, call get_finding_traffic again for the latest version, read the body you need, and pass the version actually read as evidence_version to update_finding_report (whose finding_id parameter still takes the finding_node_id). Do not append bindings that already exist. For TCP, nothing captured, unavailable tools, or no exact match, skip automatic binding, write the report normally on text/command evidence, and state why; never guess to make the traffic add up. A failed bind is not reported as success; keep the existing evidence and explain in the report why nothing was bound."
	}
	if guidance != "" || has["get_finding_traffic"] || has["update_finding_report"] {
		guidance += findingIDGuidance
	}
	return out, guidance
}

func stripTrafficParameters(schema map[string]any) {
	props, _ := schema["properties"].(map[string]any)
	delete(props, "traffic_refs")
	delete(props, "evidence_hint_id")
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, key := range required {
			if key != "traffic_refs" && key != "evidence_hint_id" {
				kept = append(kept, key)
			}
		}
		schema["required"] = kept
	}
	if hints, ok := props["hints"].(map[string]any); ok {
		if items, ok := hints["items"].(map[string]any); ok {
			stripTrafficParameters(items)
		}
	}
}

// HintTrafficSchema is shared by the task-local and cross-task hint tools.
func HintTrafficSchema() map[string]any {
	item := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"traffic_id": str("real traffic/exchange ID returned by traffic_search"),
			"flow_id":    str("alias for traffic_id (captured flow/exchange id)"),
			"role":       str("baseline / proof / verification / supporting"),
			"note":       str("which conclusion this traffic supports"),
		},
		"anyOf": []any{
			map[string]any{"required": []string{"traffic_id"}},
			map[string]any{"required": []string{"flow_id"}},
		},
	}
	return map[string]any{"type": "array", "description": "Optional: verified traffic references that correspond to the specific vulnerability in this hint, order preserved; after handoff, report_finding can pass evidence_hint_id to carry these references. Each item needs traffic_id or its flow_id alias.", "items": item}
}

func (t *ToolSet) findingRefsFromHint(hintID int64, explicit []db.TrafficRef) ([]db.TrafficRef, error) {
	if hintID <= 0 {
		return db.NormalizeTrafficRefs(explicit)
	}
	n, err := t.ts.GetNode(hintID) // local store only: inherited hints cannot supply evidence
	if err != nil {
		return nil, err
	}
	if n == nil || n.Kind != db.KindHint {
		return nil, fmt.Errorf("evidence_hint_id=%d is not a hint node of this task: use the numeric id returned by add_hint (not an intent/finding/asset id); inherited hints cannot be bound directly", hintID)
	}
	var payload struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return nil, err
	}
	return db.NormalizeTrafficRefs(append(append([]db.TrafficRef{}, explicit...), payload.Refs...))
}
