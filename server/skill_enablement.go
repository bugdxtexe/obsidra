package server

import (
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"obsidra-sdk/skill"
	"obsidra/db"
)

// warnUnenabledSkills reports skills that exist on disk but are enabled for no agent. Skill
// visibility is opt-in per agent, so a new skill directory is inert until an operator enables
// it; three skills had accumulated in that state before anyone noticed, including one that had
// been "added" days earlier. This logs them at startup so the gap is visible in the log rather
// than discovered by asking whether a skill is actually reachable.
func (s *Server) warnUnenabledSkills() {
	if s == nil || s.m == nil || s.m.pg == nil || strings.TrimSpace(s.skillDir) == "" {
		return
	}
	reg, err := loadSkillsConfined(s.skillDir)
	if err != nil || reg == nil {
		return
	}
	enabled, err := s.m.pg.SkillsEnabledAnywhere()
	if err != nil {
		log.Printf("[skills] could not check which skills are enabled for an agent: %v", err)
		return
	}
	var missing []string
	for _, sk := range reg.List() {
		name := sk.Name
		if sk.Dir != "" {
			name = filepath.Base(sk.Dir)
		}
		if !enabled[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return
	}
	sort.Strings(missing)
	log.Printf("[skills] %d skill(s) are on disk but enabled for no agent, so no agent can invoke them: %s",
		len(missing), strings.Join(missing, ", "))
	// A directory count mismatch means a skill file failed to load at all, which is a different
	// defect from being disabled; say it rather than folding it into the same number.
	if entries, err := os.ReadDir(s.skillDir); err == nil {
		dirs := 0
		for _, e := range entries {
			if e.IsDir() {
				dirs++
			}
		}
		if dirs != len(reg.List()) {
			log.Printf("[skills] %d directories but %d skills loaded: a SKILL.md is missing or unparseable", dirs, len(reg.List()))
		}
	}
}

// defaultSkillAgents are the agents that execute hunts. The planner deliberately keeps
// its narrow decision set (see planner scope); extending it here would undo that
// separation.
var defaultSkillAgents = []string{"worker", "auto", "pentest"}

// skillsEnabledNowhere returns the on-disk skill names that no agent can currently
// invoke. Split out from the DB work so the selection is unit-testable.
func skillsEnabledNowhere(reg *skill.Registry, enabled map[string]bool) []string {
	if reg == nil {
		return nil
	}
	var missing []string
	for _, sk := range reg.List() {
		name := sk.Name
		if sk.Dir != "" {
			name = filepath.Base(sk.Dir)
		}
		if !enabled[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	return missing
}

// seedDefaultSkillVisibility enables the library skills that no agent can invoke for the
// hunting agents, once. Skill visibility is opt-in per agent, so skills added after the
// builtin visibility map were inert: 218 of 402 could not be invoked by anyone, and every
// startup warned about it. One-shot under a flag, so an operator's deliberate removals
// survive later restarts.
func (s *Server) seedDefaultSkillVisibility() {
	if s == nil || s.m == nil || s.m.pg == nil || strings.TrimSpace(s.skillDir) == "" {
		return
	}
	const flag = "skill_visibility_default_all_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	reg, err := loadSkillsConfined(s.skillDir)
	if err != nil || reg == nil {
		return
	}
	enabled, err := s.m.pg.SkillsEnabledAnywhere()
	if err != nil {
		log.Printf("[skills] could not read skill visibility for the default seed: %v", err)
		return
	}
	missing := skillsEnabledNowhere(reg, enabled)
	if len(missing) == 0 {
		_ = s.m.pg.SetSetting(flag, "true")
		return
	}
	var agents []*db.Agent
	for _, key := range defaultSkillAgents {
		a, aerr := s.m.pg.GetAgentByKey(key)
		if aerr != nil || a == nil {
			continue
		}
		agents = append(agents, a)
	}
	if len(agents) == 0 {
		return
	}
	added := 0
	for _, a := range agents {
		for _, name := range missing {
			if err := s.m.pg.ToggleSkillVisibility(a.ID, name, true); err != nil {
				log.Printf("[skills] enabling %q for %s: %v", name, a.Key, err)
				return // retry on the next start; the flag is written only on success
			}
			added++
		}
	}
	if err := s.m.pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[skills] recording the default visibility seed: %v", err)
	}
	log.Printf("[skills] enabled %d previously unreachable skill(s) for %s (one-time library default); planner keeps its narrow decision set",
		len(missing), strings.Join(defaultSkillAgents, ", "))
	_ = added
}
