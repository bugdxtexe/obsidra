# Threat-model + assumption ledgers, hypothesis discipline, state & budget rules

Date: 2026-12-22. Status: approved in conversation ("go build").

## Why

A Hard arena lab r4 (task 106, 114 min, 22,196 HTTP requests) produced 1/4 flags (the
pre-earned one) and 4 findings. Postmortem: the planner ran the lab as a
surface to enumerate, not a story to understand.

- `upsert_hypothesis` was bound to the planner and `graph_overview` already
  showed open/closed hypotheses, yet task 106 wrote **0 hypotheses** and the
  planner prompt never mentioned the tool.
- The only gap ledger used (flag-gap ledger, since removed) had flat
  confirmed/killed states: 18 of 26 gaps were killed on failed guesses
  ("killed = never re-dispatch"), foreclosing the estate/authority path.
- 8 workers mutated one shared instance: seed state destroyed mid-run.
- 61% of 22,196 requests were 404s; 38% went to the estate host; 10,882 URL
  templates. One intent per real lead.
- Spill files carried other tasks' proof tokens into the task dir; the driver
  submitted two foreign-lab flags (rejected, harmless).

## Decisions (from the brainstorm)

1. **Storage**: fact-subtype nodes (`threat_model`, `assumption`) + upsert
   tools + `graph_overview` injection (the pattern the flag-gap ledger used).
2. **Threat model shape**: flat keyed rows `section ∈ {actor, asset, boundary,
   flow, trigger}` with statement, evidence, status (assumed|verified), refs,
   reopen_on. `model_gaps` = keys no intent has cited.
3. **Assumption ledger separate from hypotheses**: `claim, status ∈ {assumed,
   verified, refuted, needs_source}, provenance, falsifier, evidence, reopen_on`.
   `needs_source` = value-gated, not killed; read returns `reopen_candidates`
   when a newer fact matches `reopen_on`.
4. **Enforcement (soft)**: `add_intent` gains `model_ref` and `kind ∈ {recon,
   matrix, exploit, followup}` (recorded on the payload); planner prompt
   requires citing the model row and reading the ledgers each round.
5. **Kill semantics**: `hypotheses.terminal_cause` gains `needs_source`
   (schema v74): closes as `blocked` (coordinates NOT marked tested), and the
   variant guard skips it, so value-gated directions stay open for variants.
   `clean_negative` remains the only refuted cause.
6. **State hygiene / budget**: prompt rules (snapshot before mutating, one
   mutating intent at a time on other-owner objects, before/after diff;
   enumeration ≤ ~20% of requests, stop at the 404 plateau).
7. **Small fixes**: `find_finding_candidates` scrubs proof-token-shaped strings
   from other tasks' findings; the bench driver persists hashes of flags Arena
   called foreign and skips them; cold-reader budgets raised to 3600 → 8192
   because task 106 reviewer records showed the Fireworks model still burns
   its budget with Thinking disabled.

## Tools added (planner + worker)

- `threat_model` (read), `record_threat_model` (upsert by key)
- `assumption_ledger` (read), `record_assumption` (upsert by claim)

## Tests

agent/threat_model_test.go, db/needs_source_test.go,
server/flag_token_scrub_test.go, bench/blackboxarena_eval_test.py
(ForeignFlagFilterTests), plus schemaVersion-pinned db tests bumped to 74.
