package server

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"obsidra/agent"
)

func TestPrimitiveTriageRolloutRefreshesSchemaTriggerAndPrompt(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg

	// Simulate an existing v19 deployment: old enum, old trigger message, old
	// system-seeded triager prompt, and the v19 schema-version marker.
	row, err := pg.GetTool("set_finding_triage")
	if err != nil || row == nil {
		t.Fatalf("tool row: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(row.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	props, _ := schema["properties"].(map[string]any)
	status, _ := props["status"].(map[string]any)
	status["enum"] = []string{"accepted", "quarantined", "needs_evidence", "needs_review", "duplicate"}
	raw, _ := json.Marshal(schema)
	agents, _ := json.Marshal(row.Agents)
	if err := pg.UpdateTool(row.Key, row.Description, raw, agents, row.Enabled); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting("tool_schema_version", "19"); err != nil {
		t.Fatal(err)
	}

	tri, err := pg.GetAgentByKey("triager")
	if err != nil || tri == nil {
		t.Fatalf("triager agent: %v", err)
	}
	oldPrompt := "You are the **triage reviewer** ... cargo-cult-validation ... Proof binding plus baseline binding ... " +
		"set_finding_triage(finding_id, status, reason). escalation_hypothesis confirm_finding_escalation folded_finding_ids. " +
		"The statuses are accepted, quarantined, needs_evidence, needs_review, duplicate."
	if _, err := pg.SavePrompt(tri.ID, oldPrompt, "legacy triager", "system"); err != nil {
		t.Fatal(err)
	}
	oldMessage := strings.Replace(triagerToolCallMessage, "accepted/primitive/quarantined", "accepted/quarantined", 1)
	oldMessage = strings.Replace(oldMessage,
		"A proven effect that is self-only, low-impact or not yet reportable must be status=primitive (kept alive as a chain input and escalation candidate), not quarantined; quarantine only a false positive, intended behavior, or a claim that is not a real effect. ",
		"", 1)
	triggers, err := pg.ListTriggersFor("triager")
	if err != nil {
		t.Fatal(err)
	}
	var reportTriggerFound bool
	for _, tr := range triggers {
		for _, name := range tr.ToolNames {
			if tr.OnToolCall && name == "report_finding" {
				tr.ToolCallMessage = oldMessage
				if err := pg.UpdateTrigger(tr); err != nil {
					t.Fatal(err)
				}
				reportTriggerFound = true
			}
		}
	}
	if !reportTriggerFound {
		t.Fatal("fixture missing triager report_finding trigger")
	}
	if _, err := pg.Exec(`DELETE FROM settings WHERE key='triager_primitive_rollout_v1'`); err != nil {
		t.Fatal(err)
	}

	s.refreshBuiltinToolSchemas()
	s.seedTriagerAgent()

	row, err = pg.GetTool("set_finding_triage")
	if err != nil || row == nil {
		t.Fatalf("reload tool: %v", err)
	}
	var refreshed map[string]any
	if err := json.Unmarshal(row.Schema, &refreshed); err != nil {
		t.Fatal(err)
	}
	rprops, _ := refreshed["properties"].(map[string]any)
	rstatus, _ := rprops["status"].(map[string]any)
	enum, _ := rstatus["enum"].([]any)
	hasPrimitive := false
	for _, v := range enum {
		if v == "primitive" {
			hasPrimitive = true
		}
	}
	if !hasPrimitive {
		t.Fatalf("refreshed set_finding_triage enum lacks primitive: %v", rstatus["enum"])
	}
	if v, _, _ := pg.GetSetting("tool_schema_version"); v != strconv.Itoa(toolSchemaRefreshVersion) {
		t.Fatalf("tool_schema_version = %q, want %d", v, toolSchemaRefreshVersion)
	}

	curPrompt, err := pg.CurrentPrompt(tri.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(curPrompt, "- primitive:") {
		t.Fatalf("triager prompt was not upgraded with primitive status wording")
	}
	if curPrompt != agent.TriagerDefaultPrompt {
		t.Fatalf("untouched old system prompt was not refreshed to current default")
	}

	var upgradedMessage string
	triggers, err = pg.ListTriggersFor("triager")
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range triggers {
		for _, name := range tr.ToolNames {
			if tr.OnToolCall && name == "report_finding" {
				upgradedMessage = tr.ToolCallMessage
			}
		}
	}
	if upgradedMessage != triagerToolCallMessage || !strings.Contains(upgradedMessage, "status=primitive") {
		t.Fatalf("triager trigger message was not upgraded with primitive wording: %q", upgradedMessage)
	}
}

func TestPrimitiveTriageRolloutPreservesOperatorPromptAndCustomTrigger(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	tri, err := pg.GetAgentByKey("triager")
	if err != nil || tri == nil {
		t.Fatalf("triager agent: %v", err)
	}
	customPrompt := "CUSTOM-TRIAGER: You are the **triage reviewer** ... cargo-cult-validation ... " +
		"Proof binding plus baseline binding ... set_finding_triage ... escalation_hypothesis confirm_finding_escalation folded_finding_ids. " +
		"Never use primitive unless the operator approves."
	if _, err := pg.SavePrompt(tri.ID, customPrompt, "operator customization", "ui"); err != nil {
		t.Fatal(err)
	}
	triggers, err := pg.ListTriggersFor("triager")
	if err != nil {
		t.Fatal(err)
	}
	const customMessage = "CUSTOM TRIGGER: run the operator's triage checklist."
	for _, tr := range triggers {
		for _, name := range tr.ToolNames {
			if tr.OnToolCall && name == "report_finding" {
				tr.ToolCallMessage = customMessage
				if err := pg.UpdateTrigger(tr); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if _, err := pg.Exec(`DELETE FROM settings WHERE key='triager_primitive_rollout_v1'`); err != nil {
		t.Fatal(err)
	}
	s.seedTriagerAgent()
	if cur, err := pg.CurrentPrompt(tri.ID); err != nil || cur != customPrompt {
		t.Fatalf("operator-customized triager prompt was clobbered: %q err=%v", cur, err)
	}
	triggers, err = pg.ListTriggersFor("triager")
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range triggers {
		for _, name := range tr.ToolNames {
			if tr.OnToolCall && name == "report_finding" && tr.ToolCallMessage != customMessage {
				t.Fatalf("custom triager trigger message was clobbered: %q", tr.ToolCallMessage)
			}
		}
	}
}
