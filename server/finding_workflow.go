package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/traffic"
)

func (s *Server) seedFindingWorkflowTools() {
	const hostSearchDescriptionFlag = "finding_workflow_tools_v3_host_search_description"
	if value, _, _ := s.m.pg.GetSetting(hostSearchDescriptionFlag); value != "true" {
		// Only replace the original built-in text. A user-edited description is
		// authoritative and must survive upgrades.
		legacy := "Query the target traffic the recording proxy has already captured (host is required; narrow further by URL substring or body keyword). body_contains does a full-text search over the captured request/response headers and bodies, supports any substring (at least 3 characters), and can be used to find passwords, keys, error messages, internal addresses and so on in responses. Returns only a very lightweight index (id/method/url/status/resp_len) with no response content. By default returns 3 rows, at most 10 per page; page through with page when there are many results (page starts at 0); use traffic_get(id) to see the raw request/response of one row. Reach for this first when revisiting resources already touched or looking for endpoints, instead of curling the same URL again."
		if _, err := s.m.pg.Exec(`UPDATE tools SET description=$1,updated_at=now() WHERE key='traffic_search' AND system AND description=$2`, traffic.TrafficSearchDescription, legacy); err != nil {
			// Log and leave the flag unset so the next startup retries; do not
			// return, or a transient error here would also skip the reporter
			// migration below — the two are independent.
			log.Printf("[evidence] upgrade traffic_search description: %v", err)
		} else {
			_ = s.m.pg.SetSetting(hostSearchDescriptionFlag, "true")
		}
	}
	const flag = "finding_workflow_tools_v2_reporter"
	if value, _, _ := s.m.pg.GetSetting(flag); value == "true" {
		return
	}
	for _, key := range []string{"report_finding", "add_hint", "add_task_hint"} {
		row, err := s.m.pg.GetTool(key)
		if err != nil {
			log.Printf("[evidence] load %s: %v", key, err)
			return
		}
		if row == nil || !row.System {
			continue
		}
		var schema map[string]any
		if err := json.Unmarshal(row.Schema, &schema); err != nil {
			log.Printf("[evidence] invalid schema for %s: %v", key, err)
			return
		}
		if schema == nil {
			log.Printf("[evidence] missing object schema for %s", key)
			return
		}
		props := objectProperty(schema, "properties")
		if key == "report_finding" {
			if _, exists := props["evidence_hint_id"]; !exists {
				props["evidence_hint_id"] = map[string]any{"type": "integer", "description": "optional: the ID of the hint in this task that corresponds to this finding; its stored traffic_refs are bound as well, omit when there is no hint"}
			}
		} else {
			if _, exists := props["traffic_refs"]; !exists {
				props["traffic_refs"] = agent.HintTrafficSchema()
			}
			hints := objectProperty(props, "hints")
			if _, exists := hints["type"]; !exists {
				hints["type"] = "array"
			}
			items := objectProperty(hints, "items")
			if _, ok := items["type"]; !ok {
				items["type"] = "object"
			}
			itemProps := objectProperty(items, "properties")
			for name, value := range map[string]any{"text": strParam("hint content"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()} {
				if _, exists := itemProps[name]; !exists {
					itemProps[name] = value
				}
			}
		}
		raw, _ := json.Marshal(schema)
		result, err := s.m.pg.Exec(`UPDATE tools SET schema=$2::jsonb,updated_at=now() WHERE key=$1 AND system AND schema=$3::jsonb`, key, string(raw), string(row.Schema))
		if err != nil {
			log.Printf("[evidence] upgrade %s: %v", key, err)
			return
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return
		} // preserve concurrent user edits
	}
	// Upgrade only the original default binding. Customized lists and enabled
	// flags survive; the one-time flag also preserves future user unbinding.
	readers := `["worker","reporter"]`
	for _, key := range []string{"traffic_search", "traffic_get", "traffic_blob"} {
		if _, err := s.m.pg.Exec(`UPDATE tools SET agents=$2::jsonb WHERE key=$1 AND system AND (agents='["worker"]'::jsonb OR (agents @> '["worker","planner","mainagent","auto","pentest"]'::jsonb AND jsonb_array_length(agents)=5))`, key, readers); err != nil {
			return
		}
	}
	if _, err := s.m.pg.Exec(`UPDATE tools SET agents=$1::jsonb WHERE key='get_finding_traffic' AND system AND agents @> '["auto","reporter"]'::jsonb AND jsonb_array_length(agents)=2`, `["auto","reporter","worker","planner","mainagent","pentest"]`); err != nil {
		return
	}
	// Replace the previous code default only; preserve customized binding lists.
	if _, err := s.m.pg.Exec(`UPDATE tools SET agents='["reporter"]'::jsonb WHERE key='bind_finding_traffic' AND system AND agents @> '["worker","planner","mainagent","auto","pentest"]'::jsonb AND jsonb_array_length(agents)=5`); err != nil {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{"bind_finding_traffic"}); err != nil {
		return
	}
	// Fresh-DB sequencing: sibling default-binding seeds (http-workbench,
	// triager, mobile) may already have appended agents to the reader tools
	// before this migration runs, so neither UPDATE predicate above matches
	// and the reporter binding would silently never land (flag still sets).
	// Append idempotently inside this one-time block to reader tools still
	// carrying the default worker audience — customized bindings without
	// worker stay untouched, and user unbinding later is preserved because
	// the flag gates re-entry.
	for _, key := range []string{"traffic_search", "traffic_get", "traffic_blob"} {
		row, err := s.m.pg.GetTool(key)
		if err != nil || row == nil {
			continue
		}
		if contains(row.Agents, "worker") && !contains(row.Agents, "reporter") {
			if err := s.m.pg.AddAgentToToolBinding("reporter", []string{key}); err != nil {
				return
			}
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func objectProperty(parent map[string]any, key string) map[string]any {
	value, ok := parent[key].(map[string]any)
	if !ok {
		value = map[string]any{}
		parent[key] = value
	}
	return value
}

func (s *Server) agentFindingTrafficAccess(ctx context.Context, id int64, write bool) error {
	if id <= 0 {
		return errors.New("finding_id must be a standalone finding record ID, not an exploration node ID")
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("%w: finding_id=%d. Evidence tools use standalone finding record IDs; read the finding_id field from list_task_findings / get_task_node_detail and do not pass id / finding_node_id", db.ErrFindingNotFound, id)
	}
	if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
		task := s.m.ResolveTask(strconv.FormatInt(ri.TaskID, 10))
		if task == nil {
			return errors.New("task not found")
		}
		_, inherited, allowed := findingProvenanceInTask(task, f.TaskID)
		if !allowed {
			return errors.New("the current task cannot read this finding")
		}
		if write && inherited {
			return errors.New("traffic evidence of an inherited finding is read-only, edit it in the source task")
		}
	}
	return nil
}

func (s *Server) toolBindFindingTraffic() actool.CoreTool {
	return s.bindFindingTrafficTool("bind_finding_traffic", true,
		"Bind verified real HTTP traffic to an already registered finding. finding_id uses the standalone finding record ID, not an exploration node ID. All references in one batch succeed or fail together, and re-referencing does not overwrite an existing note. Binding marks existing reports as stale; do not re-probe or re-create a finding just to attach a missing packet.")
}

// toolBindReviewerEvidence is the reviewer's version of the same binding. The auto-binding
// switch exists to keep AGENTS from silently attaching traffic on their own; a reviewer
// selecting the proof packet for a finding is a deliberate evidence decision and must not be
// blocked by it, otherwise triage of a captured HTTP finding dead-ends exactly the way the
// non-HTTP lane did (finding 1619: the triager had no binding tool at all).
func (s *Server) toolBindReviewerEvidence() actool.CoreTool {
	return s.bindFindingTrafficTool("bind_reviewer_evidence", false,
		"Reviewer-only: bind the captured HTTP traffic that proves this finding. Use it when the capture exists but no proof/verification binding does; the finding then verifies when the evidence quotes appear in the bound response bodies. finding_id uses the standalone finding record ID, and traffic refs come from traffic_search / get_finding_traffic.")
}

// bindFindingTrafficTool builds either binding tool; requireAutoGate is true for the
// agent-facing action and false for the reviewer action.
func (s *Server) bindFindingTrafficTool(name string, requireAutoGate bool, description string) actool.CoreTool {
	return wrTool(name, description,
		objSchema(map[string]any{"finding_id": strParam("standalone finding record ID, read from the finding_id field of list_task_findings / get_task_node_detail"), "traffic_refs": agent.HintTrafficSchema()}, "finding_id", "traffic_refs"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if requireAutoGate && !s.m.pg.GetBool(settingAgentTrafficBinding, true) {
				return actool.Errorf("agent automatic traffic binding is off; enable it in the system settings, or bind manually on the page."), nil
			}
			var args struct {
				FindingID json.RawMessage `json:"finding_id"`
				Refs      []db.TrafficRef `json:"traffic_refs"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id := parseProfileID(args.FindingID)
			if err := s.agentFindingTrafficAccess(ctx, id, true); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(args.Refs) == 0 {
				return actool.Errorf("binding needs at least one verified traffic_ref; do not call this tool when there is no traffic"), nil
			}
			beforeVersion := int64(-1)
			if tr, terr := s.m.pg.GetFindingTraffic(ctx, id); terr == nil && tr != nil {
				beforeVersion = tr.Version
			}
			// Preserve legacy unowned capture for operator/agent-selected evidence,
			// while refusing exchanges attributed to a different task.
			list, err := s.evidenceStore().BindAllowUnowned(ctx, id, args.Refs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// New evidence attached to a finding that was waiting for proof puts it
			// back in triage. A duplicate bind (same refs, version unchanged) must not
			// re-arm, and db.ReopenFindingForEvidence leaves pending/confirmed alone.
			if list != nil && list.Version != beforeVersion {
				s.rearmFindingTriageAfterEvidence(ctx, id, "bind")
			}
			return jsonResult(trafficSummary(list))
		})
}
