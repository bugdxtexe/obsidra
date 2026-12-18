package server

import (
	"context"
	"log"
	"sort"
	"strings"

	"obsidra/agent"
	"obsidra/db"
)

// Strategy overlay resolution (US2). Active immutable strategy versions are
// resolved at agent-bundle build time and captured on the planner/worker so
// in-flight tasks keep the versions they started with; promotion/rollback
// affects subsequent bundle builds. Skill overlays are applied only after the
// visibility/eligibility hard gate, and tool-guidance overlays are appended to
// both agent prompts.

type resolvedStrategyOverlays struct {
	Planner       []agent.StrategyOverlay
	Worker        []agent.StrategyOverlay
	SkillOverlays map[string]agent.StrategyOverlay
}

func (s *Server) resolveStrategyOverlays(ctx context.Context) (resolvedStrategyOverlays, error) {
	out := resolvedStrategyOverlays{SkillOverlays: map[string]agent.StrategyOverlay{}}
	if s == nil || s.m == nil || s.m.pg == nil {
		return out, nil
	}
	versions, err := s.m.pg.ListActiveStrategyVersions(ctx)
	if err != nil {
		return out, err
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i].Target < versions[j].Target })
	for i := range versions {
		v := versions[i]
		text := db.StrategyArtifactText(&v)
		if strings.TrimSpace(text) == "" {
			continue
		}
		ov := agent.StrategyOverlay{Target: v.Target, VersionID: v.ID, ArtifactSHA256: v.ArtifactSHA256, Text: text}
		switch {
		case v.Target == "planner-prompt":
			out.Planner = append(out.Planner, ov)
		case v.Target == "worker-prompt":
			out.Worker = append(out.Worker, ov)
		case strings.HasPrefix(v.Target, "skill:"):
			out.SkillOverlays[strings.TrimPrefix(v.Target, "skill:")] = ov
		case strings.HasPrefix(v.Target, "tool-guidance:"):
			out.Planner = append(out.Planner, ov)
			out.Worker = append(out.Worker, ov)
		}
	}
	return out, nil
}

// wireTaskStrategyOverlays captures active strategy overlays onto a task's
// planner/worker. Resolution failure is logged and leaves builtin behavior in
// place (never silently injecting partial content).
func (s *Server) wireTaskStrategyOverlays(t *Task, wk *agent.Worker, pl *agent.Planner) {
	if s == nil || (wk == nil && pl == nil) {
		return
	}
	overlays, err := s.resolveStrategyOverlays(context.Background())
	if err != nil {
		log.Printf("[rsi] strategy overlay resolution failed; using builtin behavior: %v", err)
		return
	}
	if pl != nil {
		pl.SetStrategyOverlays(overlays.Planner)
	}
	if wk != nil {
		wk.SetStrategyOverlays(overlays.Worker)
		wk.SetStrategySkillOverlays(overlays.SkillOverlays)
	}
}
