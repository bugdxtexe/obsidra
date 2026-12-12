# bb-mindsets → Obsidra brain integration (2026-12-12)

Source pack: `~/Desktop/bb-mindsets` (11 podcast episodes distilled into
7 methodologies, 6 workflows, 6 templates, 9 skills). This note records what
was ported into Obsidra's hunter brain, what was deliberately not, and where
each piece lives. Companion: `docs/sapper-v2-gap-analysis.md` (the other
external comparison; its P1 KB is the substrate the seeds below ride on).

## Ported

### Skills (7 of 9) → `skills/<name>/SKILL.md`, visible by default

`attack-vector-ideation`, `cargo-cult-validation`, `deep-reasoning-loop`,
`developer-psychology-hunting`, `probabilistic-hunt-decisions`,
`micro-agent-and-skill-builder`, `secondary-context-mapper`.

- Frontmatter adapted to Obsidra conventions (`category: methodology`).
  Bodies were subsequently **deepened from transcript extracts to
  execution-grade skills** (2026-12-12): each now merges its methodology +
  workflow + templates + episode specifics into a full procedure with gate
  zero, inline tables/artifacts, worked examples, anti-patterns, and an
  Obsidra tool mapping (199–447 lines each, was 41–50). Deep-reasoning-loop
  is a pure router over the other six (its `depends_on` stays empty: the
  loader only nudges, never auto-loads).
- Visibility (`db/db.go` `builtinSkillVisibility`): attack-vector-ideation
  and developer-psychology-hunting → auto/pentest/worker/planner;
  cargo-cult-validation → worker/planner/reporter/triager;
  deep-reasoning-loop + probabilistic-hunt-decisions → planner/worker;
  micro-agent-and-skill-builder → worker/planner;
  secondary-context-mapper → auto/pentest/worker/planner.
- Total shipped skills: 410 → 417. None of the seven existed before; they are
  *thinking* skills (how to decide/validate/ideate), complementing the 410
  technique skills.

### KB seed entries (6) → `db.DefaultKBEntries()` in `db/kb.go`

1. Nos inventory: boundary differentials over payload invention
2. RBAC matrix: least-privilege-first per endpoint×verb
3. Anti-cargo-cult validation: baseline, one variable, controls, cue sweep
4. Anomaly-first fuzz triage (S/S/W/L/R, unique keys, never self-grade)
5. Pre-register predictions with kill criteria before testing
6. Developer heat map: predict under-investment areas

Retrievable via `kb_search` by planner/workers from first startup; agent
writes and legislation proposals accumulate alongside.

### Prompt doctrine (planner + worker default templates)

- Planner: stuck-session paragraph — manufacture vectors from stated
  prohibitions, differential intents, impact gate per intent, cohort-over-
  anecdote judgment. Reseed flag `planner_prompt_3layer_gist_v2`.
- Worker: evidence-discipline paragraph — baseline→one-variable, negative
  controls, deterministic anomaly grading, “state what the proof does not
  show”, audit the result you hoped for hardest. Reseed flag
  `worker_prompt_3layer_gist_v2`.

## Deliberately not ported

- **`fulltime-hunter-sustainability`** — human career/lifestyle advice
  (runway arithmetic, desk signs). Not an agent-brain asset; left in the pack.
- **`podcast-to-skill-distillation`** — a meta-pipeline for building skills
  from transcripts via Monid tooling that Obsidra does not have. The
  *discipline* it teaches (skill-ify test, RED/GREEN held-out testing,
  sceptical validator) already matches this repo's pass discipline; the
  Monid-specific procedure does not transfer.
- **Workflow 06 (per-target JS-diff watch)** — a real gap worth a future
  scheduler trigger kind (hourly per-target JS extraction diff → alert),
  but it is a feature, not brain content; tracked as a candidate, not docs.
  Obsidra's JS pipeline + traffic discovery cover the static half today.
- **Episode transcripts/sources/docs** — provenance material; stays in the
  pack. Only distilled, validated procedures were ported.

## Already covered (no port needed)

Validator separation (triager ≠ finder), deterministic grading instinct
(evidence-bound gates), incident-named regression tests, untrusted-content
fencing (wire-level guard beats textual fences), and the 3-layer node
contract (P3) all independently exist in Obsidra — the pack converges with
the platform rather than contradicting it.
