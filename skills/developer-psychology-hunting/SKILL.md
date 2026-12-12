---
name: developer-psychology-hunting
description: Use when mapping a new target, triaging fuzz or scanner output by response anomalies, predicting where a team likely got protections wrong, or assessing era and complexity fit before testing.
category: methodology
depends_on: []
---

# Developer-Psychology Hunting

## Overview
Model the humans and constraints that built the system; measure responses instead of eyeballing them. Protections fail predictably: unaudited legacy, APIs without role-segregation frameworks, tier gates retrofitted on built features, shadow infra from blocked paved roads, regex fixes under pressure.
Fidelity: faithful core = Haddix Ep.12/102 heat-map/dev-model/auth-matrix, Curry seams/intuition-in-stable-environments, Gardner complexity arbitrage; deterministic grading machinery is owned by `micro-agent-and-skill-builder` [transfer pointer].

**Gate zero:** confirm host + action in scope; owned accounts only; record program rules on fuzzing/automation rates before volume testing.

## When NOT to use
Not for continue/quit/submit allocation after orientation — that is `probabilistic-hunt-decisions`. Not for validating a specific finding — that is `cargo-cult-validation`. Not for single-host scopes (recon machinery invalidated there) or CISO programme design (Ep.12's second half — methodology only, out of scope here). This skill ends at heat-map + developer model + anomaly triage setup.

## Heat-map (do before class testing)
Dump dynamic inputs (proxy dynamic-URL analysis or JS/API traffic for SPAs). Bucket by input type and route classes per bucket:
- URL/path → parser/traversal/redirect classes · Reflected text → output-context classes · Upload → upload-parser classes · JSON/XML → API/web-service mode.
Then graduate: stack → likely parser/library → that parser's known bypass research. Checklists are the on-ramp, not the destination.

## Developer-model prompts (answer per target; cite an observed artefact — header, JS, error, doc — or mark unknown; never hallucinate org charts)
Era/stack fit? (legacy→old classes/wordlists pay; cloud-first→tech-targeted lists; "extinct" usually means extinct in *your* stacks) · Team constraints visible? · Acquired/demo surface still live? · Complex area everyone (incl. prior pentesters) skipped? → priority, not avoidance (complexity arbitrage). · Where trust changes hands (frontend→proxy→internal, dev→prod, signed→fetched)?

## Anomaly triage — S/S/W/L/R with tolerance
For every fuzz response compare to baseline: **S**tatus, **S**ize, **W**ords, **L**ines, **R**eturn-time. Deviation = same-request replay differs **beyond volatile fields** (timestamps, CSRF tokens, ads — list them per target); return-time deviation = order-of-magnitude change, not milliseconds. Any true deviation: stop, reproduce that single case, learn the cause before more volume. Every fuzz request carries a unique key. Grading machinery (deterministic oracles, generator≠grader) is owned by `micro-agent-and-skill-builder`; this skill owns only the triage queue.

## Target-choice rules
Recon generates at-bats (more apps), it does not find bugs — measure it that way; single-host scope kills recon methods. Prefer choke points (single failure, cascading impact) over prestige; size ≠ security. Depth on a dense core beats fringe-host sprawl; recon orients architecture, then attack the core. Auth first question: "what is making me me?" — build the cross-account matrix and spend concentrated time there.

## Session-generation sub-procedures (Haddix Ep.12 residue, merged per episodes validator)
- **Recursive keyword recon to closure** [93:13]: scope by company keyword (not domain), spider → select surfaced cross-links → spider again until no new sites; then content-discover orphans (blank/abbreviated domains often hide forgotten systems). Gate: confirm surfaced domains are in program scope before testing beyond enumeration.
- **COTS/demo replay** [85:05][89:10]: identify off-the-shelf/acquired software with a demo or your own installable instance; map it authenticated in your proxy, export routes, replay **unauthenticated** on the target instance (scope/rules for vendor artifacts and Docker-pulled source confirmed first). Acquired-company demos are the usual yield.

## Intuition discipline
Trust pattern recognition only inside an environment where your predictions were repeatedly recorded and scored; outside it, intuition is a story — re-verify. (No day-count threshold is claimed; immersion anecdotes in sources are illustrative, not a rule.)

## Red flags
- "Scanner/recon found bugs" conflation; template-hit expectations
- Generic payload lists applied uniformly regardless of input type/stack
- Eyeballing bodies instead of diffing S/S/W/L/R; halting on volatile-field jitter
- Avoiding complex scope *because* it looks hard
- Developer-model answers with no cited artefact

## Output required
Heat map (inputs→classes→parser research, every cell artefact-cited or marked unknown), 5-line developer model, anomaly log rows for every true deviation. Pack template: `templates/anomaly-log.md` — if unavailable outside the pack workspace, log inline with columns: time | request | unique-key payload | Status/Size/Words/Lines/Time Δ vs baseline | verdict | reproduced? cause learned?

Fallback: if stack is unidentifiable, fingerprint from errors/headers/JS and proceed with input-type routing alone. Guide, not straitjacket: if the prompts produce no testable prediction, say so and probe creatively rather than filling five lines mechanically — never stall orientation waiting for perfect attribution.
