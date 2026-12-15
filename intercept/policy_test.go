package intercept

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func policyTestRules() []PolicyRule {
	return []PolicyRule{
		{ID: 3, Name: "[builtin] delete-style endpoint", Priority: 80, MatchTarget: "tool_input", MatchType: "regex", Pattern: `(?i)/delete(?:[/?#]|$)`, Action: "deny", Message: "delete endpoint blocked", TimeoutEnabled: false, TimeoutSeconds: 60, TimeoutAction: "deny"},
		{ID: 1, Name: "[builtin] recursive force delete", Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Pattern: `(?i)\brm\b.{0,80}--recursive`, Action: "deny", Message: "recursive delete blocked", TimeoutEnabled: false, TimeoutSeconds: 60, TimeoutAction: "deny"},
		{ID: 2, Name: "approval sample", Priority: 100, MatchTarget: "tool_input", MatchType: "string", Pattern: "requires approval", Action: "ask", Message: "approval needed", TimeoutEnabled: true, TimeoutSeconds: 120, TimeoutAction: "deny"},
		{ID: 4, Name: "allow read sample", Priority: 50, MatchTarget: "tool_name", MatchType: "string", Pattern: "Read", Action: "allow", Message: "", TimeoutEnabled: false, TimeoutSeconds: 0, TimeoutAction: ""},
	}
}

func policyTestTools(extra ...string) []string {
	tools := append([]string{}, defaultEnabledTools...)
	tools = append(tools, extra...)
	return tools
}

func policyTestJudge() PolicyJudge {
	return PolicyJudge{
		Enabled:           true,
		ProfileID:         7,
		FailAction:        "deny",
		TimeoutSeconds:    15,
		AskTimeoutSeconds: 300,
		AskTimeoutAction:  "deny",
		Prompt:            EffectiveJudgePrompt("Review policy S1: block direct destructive operations on production assets."),
	}
}

func policyTestAssetRules() []PolicyAssetRule {
	return []PolicyAssetRule{
		{ID: 2, Scope: "task", Action: "allow", Kind: "fuzzy_domain", Pattern: ".example.test", Note: "task allow"},
		{ID: 1, Scope: "global", Action: "block", Kind: "fuzzy_domain", Pattern: ".gov.cn", Note: "global block"},
		{ID: 1, Scope: "task", Action: "block", Kind: "exact_domain", Pattern: "prod.example.test", Note: "task block"},
	}
}

func policyTestSnapshot() PolicySnapshot {
	p := PolicySnapshot{
		Ruleset:        PolicyRuleset,
		SchemaVersion:  PolicySchemaVersion,
		TaskID:         "task-1",
		Revision:       2,
		GlobalRevision: 7,
		Source:         PolicySourceLiveUpdate,
		Rules:          policyTestRules(),
		EnabledTools:   policyTestTools("mcp__custom"),
		Judge:          policyTestJudge(),
		AssetRules:     policyTestAssetRules(),
	}
	p.Seal()
	return p
}

func policyClone(t *testing.T, p PolicySnapshot) PolicySnapshot {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var out PolicySnapshot
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	return out
}

func policyRemoveTool(p *PolicySnapshot, name string) {
	out := p.EnabledTools[:0]
	for _, tool := range p.EnabledTools {
		if tool != name {
			out = append(out, tool)
		}
	}
	p.EnabledTools = out
}

func TestPolicySealCanonicalizesAndIsStable(t *testing.T) {
	p := policyTestSnapshot()

	// Rules: priority DESC, then id ASC. 100/1 deny, 100/2 ask, 80/3 deny, 50/4 allow.
	var gotIDs []int64
	for _, r := range p.Rules {
		gotIDs = append(gotIDs, r.ID)
	}
	if !reflect.DeepEqual(gotIDs, []int64{1, 2, 3, 4}) {
		t.Fatalf("rule order ids = %v, want [1 2 3 4]", gotIDs)
	}

	// Tools: mandatory floor (defaultEnabledTools) plus the extra, sorted, deduped.
	if !sort.StringsAreSorted(p.EnabledTools) {
		t.Fatalf("enabled tools are not sorted: %v", p.EnabledTools)
	}
	if want := len(defaultEnabledTools) + 1; len(p.EnabledTools) != want {
		t.Fatalf("enabled tools = %v, want %d entries", p.EnabledTools, want)
	}
	if !containsPolicyTool(p.EnabledTools, "Bash") || !containsPolicyTool(p.EnabledTools, "mcp__custom") {
		t.Fatalf("enabled tools lost floor/extra: %v", p.EnabledTools)
	}

	// Asset rules: block before allow, global before task, kind/pattern deterministic.
	var gotAssets []string
	for _, r := range p.AssetRules {
		gotAssets = append(gotAssets, r.Action+":"+r.Scope+":"+r.Kind+":"+r.Pattern)
	}
	wantAssets := []string{
		"block:global:fuzzy_domain:.gov.cn",
		"block:task:exact_domain:prod.example.test",
		"allow:task:fuzzy_domain:.example.test",
	}
	if !reflect.DeepEqual(gotAssets, wantAssets) {
		t.Fatalf("asset rule order = %v, want %v", gotAssets, wantAssets)
	}

	if len(p.Digest) != 64 {
		t.Fatalf("digest length = %d, want 64", len(p.Digest))
	}
	for _, c := range p.Digest {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			t.Fatalf("digest %q is not lowercase hex", p.Digest)
		}
	}
	if err := p.Validate("task-1"); err != nil {
		t.Fatalf("sealed snapshot failed Validate: %v", err)
	}
	if err := policyClone(t, p).Validate("task-1"); err != nil {
		t.Fatalf("JSON round-tripped snapshot failed Validate: %v", err)
	}

	// Sealing is idempotent.
	again := p
	again.Seal()
	if again.Digest != p.Digest || !reflect.DeepEqual(again, p) {
		t.Fatalf("Seal is not idempotent: %q -> %q", p.Digest, again.Digest)
	}

	// A messy input with the same effective content produces the same digest.
	rules := policyTestRules()
	for i, j := 0, len(rules)-1; i < j; i, j = i+1, j-1 {
		rules[i], rules[j] = rules[j], rules[i]
	}
	for i := range rules {
		rules[i].Name = "  " + rules[i].Name + "  "
		rules[i].MatchTarget = " " + strings.ToUpper(rules[i].MatchTarget) + " "
		rules[i].MatchType = strings.ToUpper(rules[i].MatchType)
		rules[i].Action = strings.ToUpper(rules[i].Action)
		rules[i].TimeoutAction = strings.ToUpper(rules[i].TimeoutAction)
	}
	tools := policyTestTools("mcp__custom", " Bash ", "Bash", "", "  ")
	for i, j := 0, len(tools)-1; i < j; i, j = i+1, j-1 {
		tools[i], tools[j] = tools[j], tools[i]
	}
	assets := policyTestAssetRules()
	for i := range assets {
		assets[i].Scope = strings.ToUpper(assets[i].Scope)
		assets[i].Action = " " + strings.ToUpper(assets[i].Action) + " "
		assets[i].Kind = strings.ToUpper(assets[i].Kind)
		assets[i].Note = "  " + assets[i].Note + "  "
	}
	judge := policyTestJudge()
	judge.FailAction = "DENY"
	judge.AskTimeoutAction = " " + strings.ToUpper(judge.AskTimeoutAction)

	messy := PolicySnapshot{
		Ruleset: PolicyRuleset, SchemaVersion: PolicySchemaVersion,
		TaskID: "task-1", Revision: 2, GlobalRevision: 7, Source: PolicySourceLiveUpdate,
		Rules: rules, EnabledTools: tools, Judge: judge, AssetRules: assets,
	}
	messy.Seal()
	if messy.Digest != p.Digest {
		t.Fatalf("equivalent messy input has different digest: %q vs %q", messy.Digest, p.Digest)
	}
	if !reflect.DeepEqual(messy, p) {
		t.Fatalf("equivalent messy input did not canonicalize to the same snapshot:\n%#v\nvs\n%#v", messy, p)
	}

	// Nil slices normalize to non-nil empty slices, so JSON is stable.
	minimal := PolicySnapshot{
		Ruleset: PolicyRuleset, SchemaVersion: PolicySchemaVersion,
		TaskID: "task-2", Revision: 1, Source: PolicySourceSystemDefault,
		EnabledTools: policyTestTools(),
		Judge:        PolicyJudge{Enabled: false},
	}
	minimal.Seal()
	if minimal.Rules == nil || minimal.AssetRules == nil || minimal.EnabledTools == nil {
		t.Fatalf("nil slices were not normalized: %#v", minimal)
	}
	if err := minimal.Validate("task-2"); err != nil {
		t.Fatalf("minimal sealed snapshot failed Validate: %v", err)
	}
}

func TestPolicyValidateAcceptsSealedAndRejectsTamper(t *testing.T) {
	base := policyTestSnapshot()
	if err := base.Validate("task-1"); err != nil {
		t.Fatalf("base snapshot failed Validate: %v", err)
	}
	if err := base.Validate("task-2"); err == nil {
		t.Fatal("Validate accepted a snapshot for another task")
	}
	if err := base.Validate(""); err == nil {
		t.Fatal("Validate accepted an empty task id")
	}

	for _, tc := range []struct {
		name   string
		mutate func(*PolicySnapshot)
		want   string
	}{
		{"rule pattern", func(p *PolicySnapshot) { p.Rules[0].Pattern += "x" }, "digest"},
		{"rule action", func(p *PolicySnapshot) { p.Rules[2].Action = "allow" }, "digest"},
		{"judge prompt", func(p *PolicySnapshot) { p.Judge.Prompt += " edited" }, "digest"},
		{"judge enabled", func(p *PolicySnapshot) { p.Judge.Enabled = false }, "digest"},
		{"tools add", func(p *PolicySnapshot) { p.EnabledTools = append(p.EnabledTools, "extra-tool") }, "digest"},
		{"asset pattern", func(p *PolicySnapshot) { p.AssetRules[0].Pattern = "evil.test" }, "digest"},
		{"revision", func(p *PolicySnapshot) { p.Revision++ }, "digest"},
		{"global revision", func(p *PolicySnapshot) { p.GlobalRevision++ }, "digest"},
		{"source", func(p *PolicySnapshot) { p.Source = PolicySourceUser }, "digest"},
		{"task id", func(p *PolicySnapshot) { p.TaskID = "task-2" }, "task"},
		{"digest empty", func(p *PolicySnapshot) { p.Digest = "" }, "digest"},
		{"digest forged", func(p *PolicySnapshot) { p.Digest = strings.Repeat("a", 64) }, "digest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := policyClone(t, base)
			tc.mutate(&p)
			err := p.Validate("task-1")
			if err == nil {
				t.Fatal("tampered snapshot passed Validate")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate error = %q, want substring %q", err, tc.want)
			}
		})
	}

	// Reordering content without re-sealing: the digest still matches the
	// canonical form, so the snapshot must be rejected as non-canonical.
	t.Run("unsorted rules with matching digest", func(t *testing.T) {
		p := policyClone(t, base)
		p.Rules[0], p.Rules[1] = p.Rules[1], p.Rules[0]
		err := p.Validate("task-1")
		if err == nil || !strings.Contains(err.Error(), "canonical") {
			t.Fatalf("Validate = %v, want non-canonical error", err)
		}
	})
	t.Run("untrimmed rule name with matching digest", func(t *testing.T) {
		p := policyClone(t, base)
		p.Rules[0].Name = "  " + p.Rules[0].Name + "  "
		err := p.Validate("task-1")
		if err == nil || !strings.Contains(err.Error(), "canonical") {
			t.Fatalf("Validate = %v, want non-canonical error", err)
		}
	})
}

func TestPolicyValidateRejectsInvalidFields(t *testing.T) {
	base := policyTestSnapshot()
	for _, tc := range []struct {
		name   string
		mutate func(*PolicySnapshot)
		seal   bool
		want   string
	}{
		{"ruleset", func(p *PolicySnapshot) { p.Ruleset = "other-v1" }, true, "ruleset"},
		{"schema", func(p *PolicySnapshot) { p.SchemaVersion = 99 }, true, "schema"},
		{"empty task id", func(p *PolicySnapshot) { p.TaskID = "" }, true, "task"},
		{"whitespace task id", func(p *PolicySnapshot) { p.TaskID = "task 1" }, false, "task"},
		{"source", func(p *PolicySnapshot) { p.Source = "operator" }, true, "source"},
		{"revision zero", func(p *PolicySnapshot) { p.Revision = 0 }, true, "revision"},
		{"global revision negative", func(p *PolicySnapshot) { p.GlobalRevision = -1 }, true, "global_revision"},
		{"empty rule name", func(p *PolicySnapshot) { p.Rules[0].Name = "   " }, true, "invalid name"},
		{"negative rule id", func(p *PolicySnapshot) { p.Rules[0].ID = -1 }, true, "id must be >= 0"},
		{"duplicate rule id", func(p *PolicySnapshot) { p.Rules[1].ID = p.Rules[0].ID }, true, "duplicate rule id"},
		{"invalid regex", func(p *PolicySnapshot) { p.Rules[0].Pattern = `([` }, true, "invalid regex"},
		{"bad match target", func(p *PolicySnapshot) { p.Rules[0].MatchTarget = "tool_output" }, true, "match_target"},
		{"bad match type", func(p *PolicySnapshot) { p.Rules[0].MatchType = "glob" }, true, "match_type"},
		{"empty pattern", func(p *PolicySnapshot) { p.Rules[0].Pattern = "" }, true, "pattern"},
		{"bad action", func(p *PolicySnapshot) { p.Rules[0].Action = "block" }, true, "action"},
		{"negative timeout", func(p *PolicySnapshot) { p.Rules[0].TimeoutSeconds = -1 }, true, "timeout_seconds"},
		{"bad timeout action", func(p *PolicySnapshot) { p.Rules[0].TimeoutAction = "ask" }, true, "timeout_action"},
		{"missing mandatory tool", func(p *PolicySnapshot) { policyRemoveTool(p, "Bash") }, true, "mandatory tool"},
		{"empty tool after seal", func(p *PolicySnapshot) { p.EnabledTools = append(p.EnabledTools, "") }, false, "must not be empty"},
		{"duplicate tool after seal", func(p *PolicySnapshot) { p.EnabledTools = append(p.EnabledTools, "Bash") }, false, "canonical"},
		{"unsorted tools after seal", func(p *PolicySnapshot) {
			if len(p.EnabledTools) >= 2 {
				p.EnabledTools[0], p.EnabledTools[1] = p.EnabledTools[1], p.EnabledTools[0]
			}
		}, false, "canonical"},
		{"judge negative profile", func(p *PolicySnapshot) { p.Judge.ProfileID = -1 }, true, "profile_id"},
		{"judge enabled empty prompt", func(p *PolicySnapshot) { p.Judge.Prompt = "" }, true, "prompt"},
		{"judge bad fail action", func(p *PolicySnapshot) { p.Judge.FailAction = "block" }, true, "fail_action"},
		{"judge bad ask action", func(p *PolicySnapshot) { p.Judge.AskTimeoutAction = "ask" }, true, "ask_timeout_action"},
		{"judge zero timeout", func(p *PolicySnapshot) { p.Judge.TimeoutSeconds = 0 }, true, "timeout_seconds"},
		{"judge negative ask timeout", func(p *PolicySnapshot) { p.Judge.AskTimeoutSeconds = -1 }, true, "timeout_seconds"},
		{"asset bad scope", func(p *PolicySnapshot) { p.AssetRules[0].Scope = "other" }, true, "scope"},
		{"asset bad action", func(p *PolicySnapshot) { p.AssetRules[0].Action = "deny" }, true, "action"},
		{"asset bad kind", func(p *PolicySnapshot) { p.AssetRules[0].Kind = "regex" }, true, "kind"},
		{"asset empty pattern", func(p *PolicySnapshot) { p.AssetRules[0].Pattern = "" }, true, "pattern"},
		{"duplicate asset rule", func(p *PolicySnapshot) {
			p.AssetRules = append(p.AssetRules, p.AssetRules[0])
		}, true, "duplicate asset rule"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := policyClone(t, base)
			tc.mutate(&p)
			if tc.seal {
				p.Seal()
			}
			err := p.Validate("task-1")
			if err == nil {
				t.Fatal("invalid snapshot passed Validate")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate error = %q, want substring %q", err, tc.want)
			}
		})
	}
}

func TestPolicyPromptCarriesDigestRevisionRulesAndJudge(t *testing.T) {
	p := policyTestSnapshot()
	prompt := p.Prompt()
	for _, want := range []string{
		"## Guard policy (host snapshot)",
		"policy.v2",
		"digest=" + p.Digest,
		"global_revision=7",
		"source=live_update",
		"task=task-1",
		"Effective intercept rules: 2 deny, 1 ask, 1 allow",
		`deny "[builtin] recursive force delete"`,
		`ask "approval sample"`,
		`deny "[builtin] delete-style endpoint"`,
		`allow "allow read sample"`,
		fmt.Sprintf("Intercepted tools (%d): ", len(p.EnabledTools)),
		"Bash",
		"mcp__custom",
		"LLM fallback judge: enabled (fail_action=deny, timeout=15s, ask_timeout=300s/deny, prompt_sha256=" + p.JudgePromptDigest() + ")",
		"Asset intercept rules: 2 block, 1 allow",
		"Blocks: fuzzy_domain .gov.cn; exact_domain prod.example.test",
		"origin=platform_guard",
		"not target defense",
		"no OS or network sandbox",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("Prompt missing %q:\n%s", want, prompt)
		}
	}
	if again := p.Prompt(); again != prompt {
		t.Fatal("Prompt is not deterministic")
	}

	short := p.ShortPrompt()
	for _, want := range []string{
		"Guard policy.v2",
		"digest=" + p.Digest,
		"global_revision=7",
		"rules deny/ask/allow=2/1/1",
		fmt.Sprintf("tools=%d", len(p.EnabledTools)),
		"judge=enabled",
		"asset rules block/allow=2/1",
	} {
		if !strings.Contains(short, want) {
			t.Errorf("ShortPrompt missing %q:\n%s", want, short)
		}
	}
	if again := p.ShortPrompt(); again != short {
		t.Fatal("ShortPrompt is not deterministic")
	}

	// Disabled judge is rendered honestly and still validates.
	off := policyClone(t, p)
	off.Judge.Enabled = false
	off.Seal()
	if err := off.Validate("task-1"); err != nil {
		t.Fatalf("disabled-judge snapshot failed Validate: %v", err)
	}
	if off.Digest == p.Digest {
		t.Fatal("digest did not change after disabling the judge")
	}
	if !strings.Contains(off.Prompt(), "LLM fallback judge: disabled.") {
		t.Fatalf("disabled judge not disclosed:\n%s", off.Prompt())
	}
	if !strings.Contains(off.ShortPrompt(), "judge=disabled") {
		t.Fatalf("ShortPrompt did not disclose disabled judge: %s", off.ShortPrompt())
	}

	// Zero-rule / zero-asset snapshot with the mandatory tool floor.
	empty := policyClone(t, p)
	empty.Rules = nil
	empty.AssetRules = nil
	empty.Judge = PolicyJudge{Enabled: false}
	empty.EnabledTools = append([]string{}, defaultEnabledTools...)
	empty.Seal()
	if err := empty.Validate("task-1"); err != nil {
		t.Fatalf("empty-rules snapshot failed Validate: %v", err)
	}
	emptyPrompt := empty.Prompt()
	for _, want := range []string{
		"Effective intercept rules: 0 deny, 0 ask, 0 allow (priority order, first match wins).",
		"Asset intercept rules: 0 block, 0 allow",
		"LLM fallback judge: disabled.",
	} {
		if !strings.Contains(emptyPrompt, want) {
			t.Errorf("empty Prompt missing %q:\n%s", want, emptyPrompt)
		}
	}
	if strings.Contains(emptyPrompt, "Rules:") {
		t.Errorf("empty Prompt listed rules:\n%s", emptyPrompt)
	}
	if !strings.Contains(empty.ShortPrompt(), "rules deny/ask/allow=0/0/0") {
		t.Errorf("empty ShortPrompt missing zero counts: %s", empty.ShortPrompt())
	}
}

func TestPolicyPromptCapsLongListsDeterministically(t *testing.T) {
	base := policyTestSnapshot()
	p := policyClone(t, base)
	p.Rules = nil
	for i := 1; i <= 20; i++ {
		p.Rules = append(p.Rules, PolicyRule{
			ID: int64(i), Name: fmt.Sprintf("rule-%02d", i), Priority: 100,
			MatchTarget: "tool_input", MatchType: "string", Pattern: "probe",
			Action: "deny", TimeoutEnabled: false, TimeoutSeconds: 60, TimeoutAction: "deny",
		})
	}
	p.EnabledTools = policyTestTools()
	for i := 1; i <= 20; i++ {
		p.EnabledTools = append(p.EnabledTools, fmt.Sprintf("extra-tool-%02d", i))
	}
	p.AssetRules = nil
	for i := 1; i <= 10; i++ {
		p.AssetRules = append(p.AssetRules, PolicyAssetRule{
			ID: int64(i), Scope: "global", Action: "block", Kind: "exact_domain",
			Pattern: fmt.Sprintf("block-%02d.example.test", i),
		})
	}
	p.Seal()
	if err := p.Validate("task-1"); err != nil {
		t.Fatalf("capped snapshot failed Validate: %v", err)
	}
	prompt := p.Prompt()
	for _, want := range []string{
		"Effective intercept rules: 20 deny, 0 ask, 0 allow",
		"+8 more", // 20 rules, 12 shown
		"+8 more", // 32 tools (12 floor + 20 extra), 24 shown
		"+4 more", // 10 asset blocks, 6 shown
		"rule-12",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("capped Prompt missing %q:\n%s", want, prompt)
		}
	}
	if strings.Contains(prompt, "rule-13") {
		t.Errorf("capped Prompt leaked rule beyond cap:\n%s", prompt)
	}
	if again := p.Prompt(); again != prompt {
		t.Fatal("capped Prompt is not deterministic")
	}
	short := p.ShortPrompt()
	for _, want := range []string{"rules deny/ask/allow=20/0/0", "tools=32", "asset rules block/allow=10/0"} {
		if !strings.Contains(short, want) {
			t.Errorf("ShortPrompt missing %q: %s", want, short)
		}
	}
}

func TestPolicyJudgePromptDigestTracksPrompt(t *testing.T) {
	base := policyTestSnapshot()
	digestA := base.JudgePromptDigest()
	if len(digestA) != 64 {
		t.Fatalf("JudgePromptDigest length = %d, want 64", len(digestA))
	}
	p := policyClone(t, base)
	p.Judge.Prompt += "\nExtra rule: never delete anything."
	p.Seal()
	if err := p.Validate("task-1"); err != nil {
		t.Fatalf("edited-prompt snapshot failed Validate: %v", err)
	}
	if p.JudgePromptDigest() == digestA {
		t.Fatal("JudgePromptDigest did not change after editing the prompt")
	}
	if p.Digest == base.Digest {
		t.Fatal("snapshot digest did not change after editing the judge prompt")
	}
	if base.JudgePromptDigest() != digestA {
		t.Fatal("base snapshot judge prompt digest changed")
	}
	// Same prompt content on another copy produces the same prompt digest.
	other := policyClone(t, p)
	if other.JudgePromptDigest() != p.JudgePromptDigest() {
		t.Fatal("JudgePromptDigest is not content-deterministic")
	}
}

func TestPolicyDigestChangesWhenEffectiveFieldsChange(t *testing.T) {
	base := policyTestSnapshot()
	for _, tc := range []struct {
		name   string
		mutate func(*PolicySnapshot)
	}{
		{"rule pattern", func(p *PolicySnapshot) { p.Rules[0].Pattern += "x" }},
		{"rule action", func(p *PolicySnapshot) { p.Rules[2].Action = "allow" }},
		{"rule priority", func(p *PolicySnapshot) { p.Rules[2].Priority = 999 }},
		{"rule message", func(p *PolicySnapshot) { p.Rules[2].Message = "changed message" }},
		{"rule timeout", func(p *PolicySnapshot) { p.Rules[2].TimeoutSeconds = 61 }},
		{"rule timeout action", func(p *PolicySnapshot) { p.Rules[2].TimeoutAction = "allow" }},
		{"rule added", func(p *PolicySnapshot) {
			p.Rules = append(p.Rules, PolicyRule{ID: 9, Name: "extra", Priority: 1, MatchTarget: "tool_name", MatchType: "string", Pattern: "X", Action: "ask"})
		}},
		{"tool added", func(p *PolicySnapshot) { p.EnabledTools = append(p.EnabledTools, "extra-tool") }},
		{"judge prompt", func(p *PolicySnapshot) { p.Judge.Prompt += "x" }},
		{"judge fail action", func(p *PolicySnapshot) { p.Judge.FailAction = "ask" }},
		{"judge timeout", func(p *PolicySnapshot) { p.Judge.TimeoutSeconds = 16 }},
		{"judge enabled", func(p *PolicySnapshot) { p.Judge.Enabled = false }},
		{"asset pattern", func(p *PolicySnapshot) { p.AssetRules[0].Pattern = "changed.test" }},
		{"asset action", func(p *PolicySnapshot) { p.AssetRules[0].Action = "allow" }},
		{"asset scope", func(p *PolicySnapshot) { p.AssetRules[2].Scope = "global" }},
		{"revision", func(p *PolicySnapshot) { p.Revision = 3 }},
		{"global revision", func(p *PolicySnapshot) { p.GlobalRevision = 8 }},
		{"source", func(p *PolicySnapshot) { p.Source = PolicySourceUser }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := policyClone(t, base)
			tc.mutate(&p)
			p.Seal()
			if p.Digest == base.Digest {
				t.Fatalf("digest unchanged after %s", tc.name)
			}
			if err := p.Validate("task-1"); err != nil {
				t.Fatalf("changed snapshot failed Validate: %v", err)
			}
		})
	}
}

func TestPolicyRuleOrderMatchesPriorityThenID(t *testing.T) {
	p := policyClone(t, policyTestSnapshot())
	p.Rules = []PolicyRule{
		{ID: 9, Name: "p10-id9", Priority: 10, MatchTarget: "tool_name", MatchType: "string", Pattern: "A", Action: "deny"},
		{ID: 2, Name: "p10-id2", Priority: 10, MatchTarget: "tool_name", MatchType: "string", Pattern: "B", Action: "ask"},
		{ID: 7, Name: "p20-id7", Priority: 20, MatchTarget: "tool_name", MatchType: "string", Pattern: "C", Action: "allow"},
	}
	p.Seal()
	var ids []int64
	for _, r := range p.Rules {
		ids = append(ids, r.ID)
	}
	if !reflect.DeepEqual(ids, []int64{7, 2, 9}) {
		t.Fatalf("rule order ids = %v, want [7 2 9] (priority DESC, id ASC)", ids)
	}
	if err := p.Validate("task-1"); err != nil {
		t.Fatalf("reordered snapshot failed Validate: %v", err)
	}
}

func TestPolicySealCopiesCallerSlices(t *testing.T) {
	rules := policyTestRules()
	tools := policyTestTools("mcp__custom")
	assets := policyTestAssetRules()
	originalRuleName := rules[0].Name
	originalTool := tools[0]
	originalAssetPattern := assets[0].Pattern

	p := PolicySnapshot{
		Ruleset: PolicyRuleset, SchemaVersion: PolicySchemaVersion,
		TaskID: "task-1", Revision: 1, GlobalRevision: 0, Source: PolicySourceSystemDefault,
		Rules: rules, EnabledTools: tools, Judge: policyTestJudge(), AssetRules: assets,
	}
	p.Seal()
	p.Rules[0].Name = "mutated after seal"
	p.EnabledTools[0] = "mutated-tool"
	p.AssetRules[0].Pattern = "mutated-asset"

	if rules[0].Name != originalRuleName {
		t.Fatalf("Seal mutated caller rules slice: %q", rules[0].Name)
	}
	if tools[0] != originalTool {
		t.Fatalf("Seal mutated caller tools slice: %q", tools[0])
	}
	if assets[0].Pattern != originalAssetPattern {
		t.Fatalf("Seal mutated caller assets slice: %q", assets[0].Pattern)
	}
}
