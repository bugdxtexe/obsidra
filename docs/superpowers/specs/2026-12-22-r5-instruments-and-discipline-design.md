# r5 post-run: instrument fixes and decision discipline (generic, target-agnostic)

Date: 2026-12-22. Root causes verified from task 107 (Gablewrick r5) evidence.

## Root causes

1. Planner round overshoot: `defaultPlannerRoundTimeout` is 5 min and the harness
   checks `MaxDuration` only at turn boundaries, but the wrap-up phase had a
   10-turn budget (`wrapupTurnDefaults["planner"]=10`) with the wall-clock
   deadline lifted (`toolCtx = ctx`). 5/19 rounds ran 8-12.5 min (e.g. 16 turns
   / 11m28s) and ended with no text summary.
2. OOB blind: `settings.oob_public_url` pointed at an external collaborator
   (oast.site). Hits are only recorded by this deployment's own `/oob/{token}`
   callback (`RecordOOBHit` -> `oob_hits`); nothing polls the external host, so
   `oob_hits` was always empty (197 tokens, 0 hits) and an empty result was
   treated as a weak negative.
3. Decision discipline (prompt-only gaps): generic class sweeps were dispatched
   after the ownership matrix already showed the route family was checked
   (11.7k requests, 40% 404); escalation candidates were dispatched for a
   bulk/amplified version of the same demonstrated effect; hypotheses were
   sparse (3 in 2 h) and `needs_source` was never used as a terminal cause.

## Changes

- `agent/wrapup.go`: planner/mainagent wrap-up turn budget 10 -> 3 (worker stays 10).
- `agent/tools_oob.go` + `db/oob.go`: `oob_create` probes the minted URL once
  (user agent `obsidra-oob-selftest`) and reports `verified`; when no hit is
  recorded it adds a warning that an empty `oob_hits` is NOT a negative. The
  self-test hit is filtered from `oob_hits` and from blind-claim proof checks.
- `agent/bug_bounty_harness.go` planner guidance: sweep discipline (after the
  ownership matrix shows a route family checked, at most one generic sweep per
  round and only with a new observation), escalation rule (only for a HIGHER
  impact, not a bulk/amplified version of the same effect), hypothesis per
  active direction with falsifier and `needs_source` terminal cause.

Tests: `agent/wrapup_turns_test.go`, `agent/oob_selftest_test.go`.
