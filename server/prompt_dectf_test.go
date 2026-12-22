package server

import (
	"strings"
	"testing"

	"obsidra/agent"
)

func TestDeCTFTriagerWording(t *testing.T) {
	old := "intro\n### Lead-to-finding rule and access-control floor (code-owned)\n" +
		`- **A demonstrated effect is a finding whether or not it returned a flag/proof token.** Grade a lead by reportability, never by whether it produced a new flag: "negative for a new flag" is not a quarantine reason and not a reason to drop a proven effect.` +
		"\n- next bullet stays\n"
	got, changed := deCTFTriagerWording(old)
	if !changed {
		t.Fatal("old CTF wording was not rewritten")
	}
	for _, bad := range []string{"flag/proof token", "new flag", "returned a flag"} {
		if strings.Contains(got, bad) {
			t.Fatalf("rewritten prompt still contains %q: %s", bad, got)
		}
	}
	if !strings.Contains(got, "in its own right") || !strings.Contains(got, "- next bullet stays") {
		t.Fatalf("rewritten prompt lost content: %s", got)
	}
	if _, again := deCTFTriagerWording(got); again {
		t.Fatal("rewrite is not idempotent")
	}
	// The code default sentence must already be the generic one.
	if !strings.Contains(agent.TriagerDefaultPrompt, "triage reviewer") {
		t.Fatal("triager default prompt missing")
	}
	if strings.Contains(triagerAccessControlFloorV3Addition, "proof token") {
		t.Fatal("code-default triager addition still carries CTF wording")
	}
}

// The stale DB prompt versions carry the old markers; the current code
// defaults carry the new markers, so the marker-gated reseed upgrades exactly
// the untouched old rows and leaves current/fresh prompts alone.
func TestDeCTFPromptMarkers(t *testing.T) {
	seeds := agent.BuiltinPromptSeeds()
	cases := []struct {
		key        string
		oldMarkers []string
		newMarkers []string
		oldPrompt  string
	}{
		{"goals", []string{"multi-step or multi-flag goals"}, []string{"multi-step goals"},
			"…A low quota strands multi-step or multi-flag goals before their success criteria are proven — the task timeout and task budget already bound total effort."},
		{"planner", []string{"capturing N flags"}, []string{"a required number of confirmed findings"},
			"…when a goal contains quantifiable conditions (coverage reaching X%, capturing N flags, obtaining a privilege), before prove_goal you must check…"},
		{"auto", []string{"vulnerabilities (including flags)"}, []string{"vulnerabilities, get_task_worker_trace"},
			"…list_task_findings to read a task's progress and vulnerabilities (including flags), get_task_worker_trace to see the execution process of one work…"},
	}
	for _, c := range cases {
		if !promptMatchesOldSeededDefault(c.oldPrompt, c.oldMarkers, c.newMarkers) {
			t.Errorf("%s: old seeded prompt does not match old markers", c.key)
		}
		tmpl := seeds[c.key]
		if tmpl == "" {
			t.Errorf("%s: missing code default", c.key)
			continue
		}
		for _, m := range c.newMarkers {
			if !strings.Contains(tmpl, m) {
				t.Errorf("%s: code default missing new marker %q", c.key, m)
			}
		}
		if promptMatchesOldSeededDefault(tmpl, c.oldMarkers, c.newMarkers) {
			t.Errorf("%s: code default still matches the old markers (would be reset every startup)", c.key)
		}
	}
}
