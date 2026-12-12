---
name: deep-reasoning-loop
description: "Use when a problem is ill-defined or stuck and no specialist skill clearly matches, or when sequencing several specialist skills in one investigation. Do NOT use when one specialist trigger clearly matches — load that specialist directly instead of this loop."
category: methodology
depends_on: []
---

# Deep Reasoning Loop (router — pointers only)

This file sequences other skills; it does not replace them. Every step below
names the specialist Obsidra skill that **owns** the procedure. Do not execute
paraphrases of a specialist from this file — load the owner, follow it, and
collect its exit artefact. If you find yourself reinventing a specialist's
procedure here, stop and load it.

Fidelity: analyst-synthesis orchestrator — **not a speaker method**. The loop
shape (territory → stated claims → builder model → differentials →
pre-registration → controlled test → cohort update → prospective decision →
publish both) is synthesis over the specialist skills. Cohort/outcome-over-ego
moves derive from Parrish (teach-back itself is Gardner's; Parrish's own move
is write-to-expose-ignorance); pre-registration discipline from Duke/Kahneman;
controlled testing from Feynman. "Noise audit" as a named Kahneman method is
absent from the cited source — do not cite it there.

`depends_on` is deliberately `[]`. Verified loader semantics
(`third_party/obsidra-sdk/skill/skill.go`): `depends_on` does **not**
auto-load dependency bodies on invoke — it only appends one line,
"Prerequisites this skill builds on, load them as well: …". Listing all six
specialists would nudge loading all six unconditionally, which is wrong for
a router: specialists load conditionally, per situation and step, below.

**Gate zero (security contexts):** confirm scope and owned accounts only —
inherited from every specialist. No step below waives it.

## When NOT to use

One specialist trigger clearly matches → load that specialist directly:

- Web target, out of vectors / locked-down surface → `attack-vector-ideation`
- New target mapping, fuzz triage, era/complexity fit →
  `developer-psychology-hunting`
- Allocate time; continue / submit / quit; claim under uncertainty →
  `probabilistic-hunt-decisions`
- Validate a PoC, finding, scanner verdict, or agent claim →
  `cargo-cult-validation`
- Route may be proxied to an internal service; checked value ≠ used
  value suspected → `secondary-context-mapper`
- Build or fix an agent, skill, scraper, or fuzzer →
  `micro-agent-and-skill-builder`

This loop exists for no-match cases and multi-skill sequencing only.

## Situation → sequence

Start at the row that matches; enter the step sequence at the bold step and
run forward. Do not run all nine steps ritualistically.

| Situation | Sequence (owners in order) | Entry trigger |
|---|---|---|
| Stuck on a target, out of vectors | 1 → 2 → 3 → 4 → **6** | Days of testing, surface looks locked down |
| New target, first session | 1 → 2 → **3** → 5 | Orientation incomplete; cannot explain the app like a user |
| Choosing targets / allocating time | **5 → 8 → 9** | Several candidate targets or areas, finite hours |
| Validating a finding or claim | **5 → 6 → 9** | PoC, scanner verdict, or AI claim in hand |
| Evaluating a vendor/doc claim | 2 → **5 → 6 → 7** | A stated "cannot/limit" is load-bearing |
| Suspected checked≠used / proxied route | 3 → **4 (secondary-context route)** → 6 | Differential implicates a second context |
| Building agents/automation for the hunt | 3 → 4 → **6 via micro-agent-and-skill-builder** | Repeated manual work; generic agent output |
| Learning a new domain/programme | **1 → 3 → 7** | No usable map of the territory yet |

## Step sequence (entry / exit / owner)

| # | Step | Entry criteria | Exit artefact (owner produces) | Owner |
|---|---|---|---|---|
| 1 | Orient in territory | Problem stated; gate zero passed | System described like its user: purpose, valuable data, journeys walked; coverage stated, not assumed complete | `attack-vector-ideation` (human pass) |
| 2 | Inventory stated claims | Territory contact exists | Written list of testable "cannot / limit / only / masked / disabled" claims, each with its source | `attack-vector-ideation` (nos-inventory) |
| 3 | Model the builders | Claims + fingerprints available | Artefact-cited predictions of where stated design diverges from reality (heat map + 5-line developer model) | `developer-psychology-hunting` |
| 4 | Generate differentials | A boundary is hypothesised | Candidate list; each item is a difference between two representations of one boundary (A vs B, UI vs API, free vs paid, current vs archived, checked vs used) | `attack-vector-ideation`; `secondary-context-mapper` when the differential crosses into a proxied/internal context |
| 5 | Pre-register | ≥1 candidate differential or decision fork | Rubric-bound forecast + proof marker + falsifier/kill signal recorded **before** testing. Sole owner of this format | `probabilistic-hunt-decisions` |
| 6 | Controlled test | Pre-registration exists (or step 5 explicitly waived for pure exploration, recorded) | Baseline replicate → one-variable change → negative controls → cue sweep, with validation appendix. Sole owner of the protocol | `cargo-cult-validation` |
| 7 | Territory check + cohort update | A result or map claim exists | Primary-source verification done; single anecdote logged only — a coherent cohort is required to change strategy. No specialist owns this step; this loop does | this loop |
| 8 | Prospective decide | Step 5 kill criteria on record | Continue / quit / submit executed by the pre-committed criteria, not by sunk cost or outcome story | `probabilistic-hunt-decisions` |
| 9 | Publish both + review | Any completed test or decision | Unfavourable results logged beside favourable; decisions scored by recorded forecasts, component by component; teach-back attempted | `cargo-cult-validation` (publish-both) + `probabilistic-hunt-decisions` (calibration) |

Notes on single steps:

- Step 4's secondary-context route: when a differential is "value checked in
  context X, used in context Y" (frontend→proxy→internal, signed→fetched),
  hand off to `secondary-context-mapper` and follow its pointers for payload
  depth; do not improvise the payload work here.
- Step 6 when the "test" is automation: the controlled-test discipline still
  applies, but the build itself is owned by `micro-agent-and-skill-builder`
  (narrow task, deterministic grader, golden cases). Sequence: build via that
  skill → validate its output via step 6.
- Step 7 is the only step with no specialist owner. Its discipline: touch the
  primary source (replay it yourself, read the raw response), log lone
  anecdotes as noise, and change your map only on a coherent cohort. Changing
  a map you authored is success, not defeat.

## When to stop

- **Kill signal fires** (step 5's pre-committed falsifier): stop that line.
  Do not renegotiate criteria mid-test; a new hypothesis is a new
  pre-registration.
- **Step 6 cannot be run** (no access, no owned account, scope forbids the
  test): bound every claim to available representations, mark confidence,
  and record the missing access as the blocker. Do not substitute fluency
  for the missing test.
- **No testable prediction emerges** after steps 1–4: say so explicitly and
  narrow the problem (smaller territory, one boundary, one claim) instead
  of ritualistically completing steps.
- **Proportionate small case:** low stakes, one clear pattern-match — use
  the 60-second version below and stop. The full loop is not mandatory
  ceremony for every question.

## When to escalate (switch owner, don't push through)

| Signal mid-loop | Escalate to |
|---|---|
| A candidate becomes a submittable finding | `cargo-cult-validation` sign-off, then `probabilistic-hunt-decisions` for submit/chain |
| Time allocation across targets becomes the real question | `probabilistic-hunt-decisions` (stop sequencing, decide) |
| Repetition/automation is needed to test at volume | `micro-agent-and-skill-builder` |
| Differential crosses into a different internal service/auth context | `secondary-context-mapper` |
| New target needs orientation before any testing | `developer-psychology-hunting` steps 1–4, then re-enter at step 4 |
| Output looks perfect but nothing landed (200, screenshot, no effect) | `cargo-cult-validation` immediately — suspect cargo-cult form |

## 60-second proportionate version (low stakes only)

1. Label the pattern-match you used.
2. Name the one element absent from that pattern that could change the
   answer.
3. Verify just that element.
4. Stop. If the element doesn't verify, escalate to the full sequence or a
   specialist — don't improvise a longer ceremony.

## Red flags

- Solution-first framing ("how do I hack/optimise this?" before knowing what
  it is) — step 1 skipped.
- Executing this file's paraphrases instead of loading the owning specialist.
- Fluency treated as truth; the fluent reason offered after the answer is a
  story, not a cause.
- Judging a decision by its outcome story instead of its timestamped
  forecast (resulting); defending your own map against cohort evidence.
- Browsing/collecting endlessly instead of committing to one testable course.
- Renegotiating kill criteria after results arrive.

## Output required

1. **Routing decision:** which specialists were loaded, in what order, and
   at which loop step each entered.
2. **Per-step exit artefacts** from their owners (step table above).
3. **Step 7 record:** primary-source check done; anecdote-vs-cohort call.
4. **Step 8 record:** the prospective decision and the pre-committed
   criterion that fired.

If territory contact is impossible (no access), explicitly bound every claim
to available representations and mark confidence accordingly — that bound is
the output, not a failure to hide.

Fallback: guide, not straitjacket. If sequencing specialists produces no
testable prediction, narrow the problem (see "When to stop") rather than
completing steps for their own sake.

## Worked sequencing traces (routing only — procedures stay with owners)

Trace A — "web app, three days in, nothing found, surface looks locked
down by roles and a paywall":

1. Enter at step 1 via `attack-vector-ideation`: re-walk the app like a
   user across both owned privilege levels; exit artefact is the journey
   map, including the settings/API areas never visited.
2. Step 2 (same owner): harvest every stated "cannot" — disabled paid
   features, masked fields, role-gate claims — with sources.
3. Step 4: turn gated features into differentials (free-session call to a
   paid-tier function; UI-disabled vs directly-called). If a differential
   implies the frontend proxies to a differently-authed internal service,
   escalate that one candidate to `secondary-context-mapper` and continue
   the rest here.
4. Step 5 via `probabilistic-hunt-decisions`: pre-register one forecast,
   proof marker, and kill signal per surviving differential — before
   firing anything.
5. Step 6 via `cargo-cult-validation`; step 8 decide by the recorded kill
   criteria; step 9 publish both outcomes. Stop condition: every
   differential either validated or killed by its own criterion.

Trace B — "scanner reports a critical; advisor is enthusiastic":

1. Enter directly at step 5 (`probabilistic-hunt-decisions`): write the
   forecast and falsifier before looking at the scanner's evidence again.
2. Step 6 (`cargo-cult-validation`): baseline replicate in owned accounts,
   one-variable change, negative controls, cue sweep. A perfect-looking
   200 with no second-party effect is cargo-cult form — escalate
   nothing, kill it.
3. Step 7 (this loop): verify at the primary source yourself; a single
   scanner anecdote is noise until your own replay cohort agrees.
4. Step 9: log the unfavourable control runs beside any favourable one;
   score the original enthusiasm against the recorded forecast.

Both traces end when their owners' exit artefacts exist — not when the
loop "feels complete".
