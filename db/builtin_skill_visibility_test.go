package db

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestHuntPackIsDefaultVisible: the deepened class skills ship visible to the
// built-in agents, and every default entry names a real skill directory. Without
// this, the class library is invisible until an operator toggles each skill.
func TestHuntPackIsDefaultVisible(t *testing.T) {
	if len(builtinSkillVisibilityHuntPack) != 74 {
		t.Fatalf("hunt pack has %d skills, want 74", len(builtinSkillVisibilityHuntPack))
	}
	for _, name := range builtinSkillVisibilityHuntPack {
		keys, ok := builtinSkillVisibility[name]
		if !ok {
			t.Errorf("hunt pack skill %q is not in builtinSkillVisibility", name)
			continue
		}
		got := map[string]bool{}
		for _, k := range keys {
			got[k] = true
		}
		for _, want := range []string{"auto", "pentest", "worker"} {
			if !got[want] {
				t.Errorf("hunt pack skill %q is not default-visible to %q", name, want)
			}
		}
		if _, err := os.Stat(filepath.Join("..", "skills", name, "SKILL.md")); err != nil {
			t.Errorf("hunt pack skill %q has no SKILL.md on disk: %v", name, err)
		}
	}
}

// TestDefaultVisibilityEntriesExist catches typos in any builtin default entry.
func TestDefaultVisibilityEntriesExist(t *testing.T) {
	for name := range builtinSkillVisibility {
		if _, err := os.Stat(filepath.Join("..", "skills", name, "SKILL.md")); err != nil {
			t.Errorf("builtinSkillVisibility names %q, which has no SKILL.md: %v", name, err)
		}
	}
}

// TestRoutedSkillSlugsVisibleToWorker: every slug that agent/skill_router.go routes
// to (classSkillMap + signalSkillRules) must be default-visible to the worker, or the
// auto-injected digest says `call Skill(<slug>)` while the Skill tool answers
// "unknown skill". The routed slugs are read from the router source so a new table
// entry cannot silently drift out of the visibility map.
func TestRoutedSkillSlugsVisibleToWorker(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "agent", "skill_router.go"))
	if err != nil {
		t.Fatalf("read skill_router.go: %v", err)
	}
	text := string(src)
	start := strings.Index(text, "var classSkillMap")
	end := strings.Index(text, "// SelectSkillsForIntent")
	if start < 0 || end <= start {
		t.Fatal("cannot locate the router tables in agent/skill_router.go")
	}
	block := text[start:end]
	routed := map[string]bool{}
	// classSkillMap values: `"class": {"slug1", "slug2"},`
	classLine := regexp.MustCompile(`(?m)^\s*"[a-z0-9-]+":\s*\{([^}]*)\}`)
	quoteds := regexp.MustCompile(`"([a-z][a-z0-9-]+)"`)
	for _, m := range classLine.FindAllStringSubmatch(block, -1) {
		for _, q := range quoteds.FindAllStringSubmatch(m[1], -1) {
			routed[q[1]] = true
		}
	}
	// signalSkillRules values: `{[]string{...}, "slug"},`
	signalLine := regexp.MustCompile(`(?m)\},\s*"([a-z][a-z0-9-]+)"\},`)
	for _, m := range signalLine.FindAllStringSubmatch(block, -1) {
		routed[m[1]] = true
	}
	if len(routed) < 40 {
		t.Fatalf("parsed only %d routed slugs from skill_router.go, want the full table (48)", len(routed))
	}
	for name := range routed {
		if _, err := os.Stat(filepath.Join("..", "skills", name, "SKILL.md")); err != nil {
			t.Errorf("routed slug %q has no SKILL.md on disk: %v", name, err)
			continue
		}
		keys, ok := builtinSkillVisibility[name]
		if !ok {
			t.Errorf("routed skill %q is missing from builtinSkillVisibility", name)
			continue
		}
		got := map[string]bool{}
		for _, k := range keys {
			got[k] = true
		}
		if !got["worker"] {
			t.Errorf("routed skill %q is not default-visible to the worker", name)
		}
	}
	// The planner's stuck/boundary guidance names hunting-decision-logic.
	if keys, ok := builtinSkillVisibility["hunting-decision-logic"]; !ok {
		t.Error("hunting-decision-logic missing from builtinSkillVisibility")
	} else {
		hasPlanner := false
		for _, k := range keys {
			if k == "planner" {
				hasPlanner = true
			}
		}
		if !hasPlanner {
			t.Error("hunting-decision-logic is not visible to the planner")
		}
	}
}
