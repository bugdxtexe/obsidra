---
name: deep-reasoning-loop
description: Use when a problem is ill-defined or stuck and no specialist skill clearly matches, or when sequencing several specialist skills in one investigation.
category: methodology
depends_on: []
---

# Deep Reasoning Loop (orchestrator — pointers only)

## Fidelity: header (read first)
Analyst-synthesis orchestrator — **not a speaker method**. Every step is a pointer to a specialist skill that owns the actual procedure; do not execute paraphrases of them from this file. Cohort/outcome-over-ego moves derive from Parrish (Modern Wisdom #334; his teach-adjacent move is write-to-expose-ignorance — teach-back itself is Gardner's [65:48]); nos-inventory from Gardner/Day; pre-registration from Duke/Kahneman; controlled testing from Feynman. "Noise audit" as a named Kahneman method is **absent in Lex Fridman #65** — do not cite it there; cohort language here is Parrish's feedback-cohort move.

## When NOT to use
When any specialist trigger clearly matches — load that specialist directly instead of this loop (web target stuck → `attack-vector-ideation`; target mapping → `developer-psychology-hunting`; allocation/quit → `probabilistic-hunt-decisions`; claim validation → `cargo-cult-validation`; agents → `micro-agent-and-skill-builder`; podcasts → `podcast-to-skill-distillation`). This file exists for no-match cases and multi-skill sequencing only.

**Gate zero (security contexts):** confirm scope; owned accounts only — inherited from every specialist above.

## Sequence (entry/exit criteria + owner per step)
1. **Orient in territory** — exit: you can describe the system like its user (purpose, valuable data, journeys). Owner: `attack-vector-ideation` step 1 / human pass. Timebox set per problem; coverage stated, not assumed complete.
2. **Inventory stated claims** — exit: written list of testable "cannot/limit/only" claims with sources. Owner: `attack-vector-ideation` nos-inventory.
3. **Model the builders** — exit: artefact-cited predictions of where stated design diverges from reality. Owner: `developer-psychology-hunting`.
4. **Generate differentials** — exit: candidate list, each a difference between two representations of one boundary. Owner: `attack-vector-ideation` (+ developer skill for seams).
5. **Pre-register** — exit: rubric-bound forecast + proof marker + falsifier/kill signal recorded *before* testing. Owner: `probabilistic-hunt-decisions` (sole owner of this format).
6. **Controlled test** — exit: baseline replicate → one-variable change → negative controls → cue sweep, with validation appendix. Owner: `cargo-cult-validation` (sole owner of validation protocol).
7. **Territory check + cohort update** — exit: primary-source verification done; single anecdote logged only, coherent cohort (Parrish) required to change strategy. Owner: this loop (no specialist owns it).
8. **Prospective decide** — exit: continue/quit/submit executed by pre-committed criteria. Owner: `probabilistic-hunt-decisions`.
9. **Publish both + review** — exit: unfavourable results logged beside favourable; decisions scored by recorded forecasts; teach-back attempted. Owner: `cargo-cult-validation` (publish-both) + `probabilistic-hunt-decisions` (calibration).

## Routing table
| Signal | Load |
|---|---|
| Web app, out of vectors / locked-down surface | `attack-vector-ideation` |
| Mapping target · fuzz triage · era/complexity fit | `developer-psychology-hunting` |
| Allocate time · continue/submit/quit · claim under uncertainty | `probabilistic-hunt-decisions` |
| Validate PoC/finding/scanner/AI claim | `cargo-cult-validation` |
| Build agent/skill/scraper/fuzzer | `micro-agent-and-skill-builder` |
| Podcast/video → skills | `podcast-to-skill-distillation` |
| Career decision: quit job for bounty, lumpy income, no-stop evenings, post-break spiral | `fulltime-hunter-sustainability` (career cadence only) |
| Route may be proxied to internal service; checked-value ≠ used-value suspected | `secondary-context-mapper` (payload depth → `hunt-lfi`/`hunt-ssrf`/`hunt-xss`) |

## Red flags
- Solution-first framing ("how do I hack/optimise this?" before knowing what it is)
- Executing this file's paraphrases instead of loading the owning specialist
- Fluency treated as truth · judging by outcome story instead of timestamped record · defending your own map against cohort evidence · browsing endlessly instead of committing to one testable course

## Output required
Routing decision (which specialists loaded, in what order) + per-step exit artefacts from their owners. 60-second proportionate version (low stakes only): label the pattern-match you used, name the one element absent from that pattern that could change the answer, verify just that element — then stop.

Fallback: if territory contact is impossible (no access), explicitly bound every claim to available representations and mark confidence accordingly. Guide, not straitjacket: if sequencing specialists produces no testable prediction, say so and narrow the problem instead of ritualistically completing steps.
