# RSI skill routing feedback

Status: **Slice 5 (US5) implemented** — schema v67 (`skill_routing_decisions`, `skill_usage.decision_id`, `skill_feedback` DB/agent helpers). Skill visibility remains a hard pre-filter; existing skill prompts/tools keep their shape.

## Routing decisions

`skill_routing_decisions` records one routing decision per selection pass:

- ids: optional `task_id`, `exploration_id`, `intent_id`; `agent_key` (e.g. `work#1`, `planner`);
- `context_fingerprint`: SHA-256-derived hash (`ctx:<hex>`) of normalized class/summary/route context — **raw context text is never stored**;
- `selected_skills`: JSON `[{"skill","rank","score"}]`; `rejected_skills`: JSON `[{"skill","reason"}]` (bounded sizes);
- `outcome`: `''|improved|neutral|adverse|unknown`; `created_at`/`updated_at`.

`RecordSkillRoutingDecision` validates selected/rejected entries (dedupe, non-empty reasons, bounded lengths, finite scores), writes the decision and — when `RecordUsage=true` — inserts one `skill_usage` row per selected skill with `decision_id` linkage (`found=true`); `LinkSkillUsageToDecision` attaches an existing usage row to a decision. `UpdateSkillRoutingDecisionOutcome` attaches a bounded outcome; `ListSkillRoutingDecisions(task_id, limit, before_id)` pages newest-first.

## Visibility/eligibility hard pre-filter

`agent.RankSkillCandidates(base, visible, feedback, maxSkills)`:

- a skill absent from a non-nil `visible` map is placed in `rejected` with reason `not_visible` and can never be selected, even with a strong feedback boost (nil `visible` keeps legacy unrestricted catalog behavior for callers without a resolver);
- eligible candidates are ranked by `base_score + adjustment`, where `base_score = max(0.05, 1 - 0.15*rank_index)` (spaced so bounded feedback ±0.2 can nudge adjacent ranks) and adjustment is clamped to `[-0.2, 0.2]`; ties fall back to base order then slug;
- candidates beyond `maxSkills` are listed in `rejected` with reason `lower_rank`.

`ToolSet.SelectSkillsForIntentWithFeedback(ctx, vulnClass, summary, maxSkills)` uses the bundle's visibility resolver (`SetVisibleSkills`, wired from `Worker.currentVisibleSkills`), reads bounded feedback adjustments from the DB (`SkillFeedbackAdjustments`), ranks via `RankSkillCandidates`, and records a routing decision when a DB is present. Any DB/feedback error falls back to base ordering (`Fallback=true`) and never blocks routing. `ToolSet` also remembers visibility on the worker tool bundle (`tsx.SetVisibleSkills(w.currentVisibleSkills)`).

## Outcome-adjusted feedback

`SkillFeedbackAdjustments(agentKey)` derives `±0.2` maximum adjustment per skill from decided outcomes (`improved` positive, `adverse` negative, normalized by decisions with outcomes); missing decisions, unknown agents, malformed `selected_skills` JSON, or invalid outcomes are skipped, leaving base relevance (empty map fallback). `SkillEffectivenessForOperator(agentKey, limit)` aggregates every skill from decisions and `skill_usage` calls into `{skill, decisions, selected, rejected, calls, found_calls, outcomes{...}, score}` where `score = (improved - adverse) / decisions_with_outcome` clamped to `[-1, 1]`; rows are ordered by selected desc, calls desc, skill asc.

## Operator API

- `GET /api/rsi/skills/effectiveness?agent_key=&limit=` → `{"skills":[...]}`.
- `GET /api/rsi/skill-routing-decisions?task_id=&limit=&before_id=` → `{"decisions":[...],"has_more":bool}`.
- Auth is the existing `/api` session/bearer layer; both endpoints are read-only; no target traffic or secret material is stored. `context_fingerprint` and bounded skill names/outcome labels are the only routing payload stored.

## Compatibility and scope notes

- Existing `skill_usage` rows remain readable; `decision_id` defaults NULL; `skill_usage` metrics (`SkillCalls`, per-skill call counts, skill-gap backlog, archives) count the same rows as before; new routing-decision `RecordUsage` rows are normal skill usage rows.
- Worker prompt rendering uses the feedback-aware selection helper and records routing decisions (`agent/worker.go`, `agent/skill_feedback.go`), covered by the routing tests. This is not yet a closed learning loop: production code has no writer that assigns decision outcomes or links metered Skill usage, so the outcome-driven adjustments remain empty/inert until that writer is wired.

## Review hardening (slice-5 fixes)

- Caller-provided `ContextFingerprint` must be `ctx:<32 hex>`; raw context text is refused.
- Rejected-skill lists reject duplicates and NUL; selected list rejects duplicates/empty.
- `UpdateSkillRoutingDecisionOutcome` is transactional with `skill_routing.outcome` audit.
- `LinkSkillUsageToDecision` requires matching task/agent context and refuses re-linking to a different decision.
- `ListSkillRoutingDecisionsForAgent` powers `GET /api/rsi/skill-routing-decisions?agent_key=`; the old helper remains for all-agent views.
- `SkillFeedbackAdjustmentsChecked` surfaces read errors; the agent selection helper marks `Fallback=true` and uses base relevance ordering on feedback-read or decision-write failure.
