package server

import (
	"log"
	"os"
	"path/filepath"
	"strings"
)

// reconcileSkillVisibility removes visibility rows for skills that no longer
// exist on disk (deleted playbooks otherwise linger in the DB/UI forever), and
// once backfills visibility for newly added library skills that no agent can
// invoke. On-disk skill directories are the source of truth.
func (s *Server) reconcileSkillVisibility() {
	if s == nil || s.m == nil || s.m.pg == nil || strings.TrimSpace(s.skillDir) == "" {
		return
	}
	entries, err := os.ReadDir(s.skillDir)
	if err != nil {
		log.Printf("[skills] reconcile: reading %s: %v", s.skillDir, err)
		return
	}
	valid := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		if st, serr := os.Stat(filepath.Join(s.skillDir, name, "SKILL.md")); serr == nil && st.Mode().IsRegular() {
			valid[name] = true
		}
	}
	if len(valid) == 0 {
		return
	}
	rows, err := s.m.pg.Query(`SELECT DISTINCT skill_name FROM agent_skill_visibility`)
	if err != nil {
		log.Printf("[skills] reconcile: reading visibility: %v", err)
		return
	}
	var stale []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			log.Printf("[skills] reconcile: scanning visibility: %v", err)
			return
		}
		if !valid[name] {
			stale = append(stale, name)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		log.Printf("[skills] reconcile: reading visibility: %v", err)
		return
	}
	rows.Close()
	if len(stale) > 0 {
		if _, err := s.m.pg.Exec(`DELETE FROM agent_skill_visibility WHERE skill_name = ANY($1::text[])`, stale); err != nil {
			log.Printf("[skills] reconcile: deleting %d stale skill rows: %v", len(stale), err)
		} else {
			log.Printf("[skills] reconcile: removed visibility rows for %d deleted skill(s)", len(stale))
		}
	}

	const flag = "skill_visibility_reconcile_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	enabled, err := s.m.pg.SkillsEnabledAnywhere()
	if err != nil {
		log.Printf("[skills] reconcile: reading enabled skills: %v", err)
		return
	}
	added := 0
	for name := range valid {
		if enabled[name] {
			continue
		}
		for _, key := range defaultSkillAgents {
			a, aerr := s.m.pg.GetAgentByKey(key)
			if aerr != nil || a == nil {
				continue
			}
			if err := s.m.pg.ToggleSkillVisibility(a.ID, name, true); err != nil {
				log.Printf("[skills] reconcile: enabling %s for %s: %v", name, key, err)
				return
			}
			added++
		}
	}
	if err := s.m.pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[skills] reconcile: recording flag: %v", err)
	}
	if added > 0 {
		log.Printf("[skills] reconcile: enabled %d visibility row(s) for newly added skills", added)
	}
}
