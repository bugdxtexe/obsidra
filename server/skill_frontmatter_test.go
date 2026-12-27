package server

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestRewriteSkillFrontmatterQuotesColonDescription(t *testing.T) {
	in := "---\nname: test-skill\ndescription: old\n---\n\nBody stays verbatim\n"
	desc := "Use when: a target has an API; verify: authz"
	out, err := rewriteSkillFrontmatter([]byte(in), nil, &desc, nil, nil)
	if err != nil {
		t.Fatalf("rewriteSkillFrontmatter: %v", err)
	}
	text := string(out)
	if !strings.Contains(text, "\nBody stays verbatim\n") {
		t.Fatalf("body changed: %s", text)
	}
	start := strings.Index(text, "---")
	end := strings.Index(text[start+3:], "---")
	if end < 0 {
		t.Fatalf("frontmatter missing: %s", text)
	}
	fm := text[start+3 : start+3+end]
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(fm), &parsed); err != nil {
		t.Fatalf("frontmatter is not valid YAML: %v\n%s", err, text)
	}
	if parsed["description"] != desc {
		t.Fatalf("description = %q, want %q", parsed["description"], desc)
	}
}

func TestValidateSkillFrontmatterTextRejectsLineBreak(t *testing.T) {
	if err := validateSkillFrontmatterText("description", "line one\nline two"); err == nil {
		t.Fatal("newline in description must be rejected")
	}
	if err := validateSkillFrontmatterText("description", "ok: value"); err != nil {
		t.Fatalf("single-line colon value must be allowed: %v", err)
	}
}
