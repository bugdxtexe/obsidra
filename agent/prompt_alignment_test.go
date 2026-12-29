package agent

import (
	"strings"
	"testing"
)

// Phase-0 prompt alignment: autonomous exhaustive hunting. These prompts are the
// model's standing instructions, so the behaviors that used to self-censor or stop
// early are asserted against the rendered defaults here.
func TestWorkerPromptIsAutonomousAndExhaustive(t *testing.T) {
	tmpl := workerDefaultTmpl
	for _, want := range []string{
		"complete that intent AND its causal chain while the chain can still be advanced on in-scope surface",
		"hunting-decision-logic",
		"Do not stop at the first obstacle",
		"never stop early just because a check is hard",
		"Hand off leads whose surface is outside this intent or outside this task's scope",
		"multiple independently verified rungs",
		"do not stop at Rung 1",
		"Scope containment",
	} {
		if !strings.Contains(tmpl, want) {
			t.Errorf("workerDefaultTmpl missing %q", want)
		}
	}
	for _, forbidden := range []string{
		"bb-mindsets",
		"climb its full 4-rung exploit chain before stopping",
		"then stop and return",
	} {
		if strings.Contains(tmpl, forbidden) {
			t.Errorf("workerDefaultTmpl still contains stale wording %q", forbidden)
		}
	}
}

func TestMainAgentPromptDefaultsToActionWhenSafe(t *testing.T) {
	tmpl := mainAgentDefaultTmpl
	for _, want := range []string{
		"act by default",
		"non-destructive",
		"Ask the human first only when the change is destructive or ambiguous",
	} {
		if !strings.Contains(tmpl, want) {
			t.Errorf("mainAgentDefaultTmpl missing %q", want)
		}
	}
	if strings.Contains(tmpl, "ask whether to register it as a formal goal") {
		t.Error("mainAgentDefaultTmpl still mandates asking before registering a goal")
	}
}

func TestMobilePentestPromptTreatsHintAsBriefNotFinding(t *testing.T) {
	tmpl := MobilePentestDefaultPrompt
	for _, want := range []string{
		"API behind the app",
		"10.0.2.2:8788",
		"report_finding refuses here",
		"add_task_hint",
		"A hint is a brief, not a finding",
		"does not trigger triage by itself",
		"must register the issue via report_finding",
		"do not call bind_finding_traffic now",
		"task-bound Photon SMS inbox via sms_inbox",
		"never sends",
	} {
		if !strings.Contains(tmpl, want) {
			t.Errorf("MobilePentestDefaultPrompt missing %q", want)
		}
	}
	for _, forbidden := range []string{
		"Bind the captured exchanges to confirmed findings",
		"the triager reviews it automatically",
		"1) grizzly rental",
	} {
		if strings.Contains(tmpl, forbidden) {
			t.Errorf("MobilePentestDefaultPrompt still contains stale wording %q", forbidden)
		}
	}
}
