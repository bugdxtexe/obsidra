---
name: cargo-cult-validation
description: Use when validating a finding, PoC, scanner verdict, or AI-agent claim before submitting or acting on it, or when results look perfect but nothing actually landed.
category: methodology
depends_on: []
---

# Cargo-Cult Validation

## Overview
Perfect form, no landing = cargo cult. Judge by outcome movement, not procedural theatre: whose data/action changed, in whose session, observed where? You are the easiest person to fool — audit favoured-direction results hardest.
Fidelity: Feynman-inspired analyst adaptation (*Cargo Cult Science*, 1974) to PoC/finding validation; steps are transfers operationalising his integrity protocol, not quotations.

## When NOT to use
Generating attack vectors (→ `attack-vector-ideation`), allocating time/targets (→ `probabilistic-hunt-decisions`), or orienting on a new target (→ `developer-psychology-hunting`). This skill gates *claims*; it does not hunt.

## Protocol (in order)
1. **Plane check.** One line: victim-side effect + session + observation point. Own-account reads/screenshots alone don't land.
2. **Replicate X, then vary Y.** Reproduce the normal owner flow in your apparatus first; then change exactly one variable. Cross-environment comparisons (their screenshot vs your curl, staging vs prod) isolate nothing *on their own* — legitimate supporting evidence, never sole proof.
3. **Negative controls attached.** Same-owner baseline · wrong-owner denial · logged-out denial · cache-busted repeat — logged next to the positive, not implied.
4. **Young corridor sweep** (eliminate incidental cues — cache, session, cookies, client hints — one by one until only the intended path works). Stop rule: two independent cue-eliminations + negative controls attached, or effect vanishes (then it's an artefact — log which cue *was* the bug).
5. **Millikan check.** Re-audit the run closest to your hoped-for value hardest: own cookie? cache? own resource? sticky session?
6. **Novel-success demand (cross-user claims only).** The claim must make something *else* come out right beyond the trigger that suggested it (second account, second context, chained consequence). Not demanded of own-account-only claims — bound those explicitly instead.
7. **Publish both kinds.** Kill result pre-committed before testing; if it occurred, it's in the log/report. Answer-dependent submission is prohibited.
8. **Implication audit — Wesson line:** the sentence stating what the proof does *not* show. Literally-true-but-misleading framing (own-data ≠ cross-user; header absence ≠ exploitable) destroys triage trust.

## Shrinking-effect alarm
If each tightening (fresh browser, second account, owned victim-role account in a realistic session) shrinks impact toward zero, you're watching an artefact vanish (Rhine pattern). Downgrade and stop — never cherry-pick only sessions that "work".

## Red flags — STOP and re-validate
- 200 OK / reflection / scanner "critical" label treated as proof
- Only the lucky run survives in notes (publication probability depends on the answer)
- Auditing far-from-expected results hard, near-expected results not at all
- Selecting accounts/tests/sessions by whether they produce the desired result
- Inventing applications/impact to keep support flowing

## Output required
Validation appendix: baseline shape, one-variable diff, four controls, cue-sweep table, kill-result log, plane-check line, Wesson line. Pack templates: `templates/young-corridor-sweep.md`, `templates/pre-register-and-kill-criteria.md` — if unavailable outside the pack workspace, create both inline with exactly those fields (cue | eliminated-how | result-after | load-bearing?; claim | prediction | proof marker | falsifier→action | baseline | single variable | controls | timebox). **Validator sign-off is owned here** (isolated sceptical validator, not briefed by the finder); `micro-agent-and-skill-builder` owns only the validator *brief* format. Human reads final accuracy.

Fallback: if a control is impossible (no second owned account), state that limitation in the claim itself and downgrade confidence explicitly — a bounded claim survives triage; an unbounded one doesn't. Creativity/proportionality exception: for own-account-only claims state the bound and run steps 1–3 only; judgement beyond the protocol is allowed if the deviation is logged (depart explicitly, never silently).
