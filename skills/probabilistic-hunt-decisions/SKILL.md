---
name: probabilistic-hunt-decisions
description: "Use when allocating time across targets, deciding whether to continue, chain, or quit a hunt, evaluating a claim under uncertainty, or reviewing past decisions. Do NOT use when orienting on a new target or validating whether a specific PoC actually landed."
category: methodology
depends_on: [cargo-cult-validation]
---

# Probabilistic Hunt Decisions

## Overview

Decisions are bets under uncertainty, luck, and hidden information. Judge the **decision**, never the outcome — inferring a good decision from a good result is "resulting," and it corrupts both. Intuition is sometimes right and sometimes wrong, and indistinguishable from inside unless made explicit *before* results arrive. Make the implicit explicit, shorten every feedback loop with a necessary intermediate, and quit by criteria committed in advance — not by sunk cost.

Fidelity (read this before citing anyone): the faithful Duke core is explicit criteria with shared definitions, independent discovery before discussion, component ratings with explicit probability forecasts, premortem-with-kill-criteria, prospective quitting, and seeking disconfirmation structurally. The faithful Kahneman guards are: reasons arrive after judgments (check records made before the outcome), the remembering self compresses episodes and drops duration (keep timestamped logs — time is the currency), the focusing illusion (what you are picturing looks more important than it is), and the within- vs between-subjects gap (you see both conditions; the target lives in one — replicate in situ before generalising severity).

Absent-as-named concepts — do not attribute these to the Duke or Kahneman episodes, and label every use [transfer]: expected-value arithmetic/formula, Bayesian updating as a named method, decision journals as a term (the decision record below is an analyst-built functional equivalent), base-rate/reference-class procedure, WYSIATI, substitution, noise audits, and formal expert-intuition conditions. Also analyst-built [transfer], wherever used below: the five bounty rubric components (Duke's example components were market/team/product), probability *ranges* in place of point forecasts, proxy validation (the Duke episode does not teach it), any review cadence including a weekly default, and the personal-base-rate substitute in Fallbacks. The ledger format itself is analyst-built; probability + recorded components + kill criteria are the faithful core it carries.

## Gate zero — scope, owned accounts, decision ownership

Do not place a deep-testing bet until every item is recorded. A bet you cannot record at decision time is a hope, not a bet.

- [ ] **Scope:** the surface is in scope for this task/program and testable
  without touching third-party accounts or data. A proof path that needs an out-of-scope asset is a premortem kill signal (Step 5), never a plan.
- [ ] **Owned accounts:** the roles the proof marker needs exist as owned test
  accounts (or their absence is scored honestly in proof-cost/authz-surface and entered as a kill signal). In Obsidra, confirm via `obsidra_test_account` `list`, and lease distinct accounts (`lease`/`lease_status`) for the hunt duration.
- [ ] **Named decision owner:** one named person/agent (record who) owns the
  "nevertheless" decision and the kill criteria. Unowned bets default to whoever argues loudest later.
- [ ] **Rubric pinned:** rubric version/date recorded on the bet; component
  definitions are the shared ones in Step 1, fixed before scoring. No per-bet component invention — calibration is meaningless without fixed definitions.
- [ ] **Independence channel declared:** independent ratings/forecasts will be
  collected privately/async before any discussion or senior opinion. If anchoring already happened, log it now, freeze the anchor, and re-elicit privately before deciding (Step 2 rescue).
- [ ] **Log opened:** timestamped attempts-log destination declared from
  minute zero (lived time, not story time — Step 4), and the decision record (Inline artifact A) created at decision time.

Gate-zero exit: owner named, rubric version pinned, proof marker feasible on owned accounts in scope, independence channel and log declared. Otherwise record the limitation as a scored component or a kill signal — or do not bet.

## When NOT to use

- Orientation / mapping a new target, predicting where a team got protections
  wrong → `developer-psychology-hunting`. This skill allocates and judges bets; it does not map surfaces.
- Validating whether a specific PoC actually landed, or whether a claim is
  submittable → `cargo-cult-validation`. Its threshold governs submission — this skill's ~70% start rule (Step 6) never does.
- Generating the next attack vector when stuck → `attack-vector-ideation`.
  A forecast can tell you a direction is dead; it cannot invent a new one.
- Writing reports or negotiating severity after a proof lands. Allocation
  *after* a forecast exists is this skill; the proof itself is cargo-cult's.

## Procedure

Run in order for every bet. Each step states entry and exit criteria. Gut is used *after* structure, never before — the recorded structure is what makes the gut checkable later.

### Step 1 — Rubric before gut (fixed components, shared definitions)

- Entry: Gate zero passed; options/surfaces listed; owned accounts known.
- Do: score each fixed component 1 (weak) – 7 (strong), same set on every bet,
  with a one-line evidence note per component. Definitions below are the shared definitions for this skill — score against them as written, or revise them in writing at review (Step 8), never silently mid-bet.

  | # | Component | Shared definition | 7 = strong | 1 = weak |
  |---|---|---|---|---|
  | 1 | data-value | Sensitivity/blast radius of reachable data or action | Cross-user/cross-tenant impact plausible | Only public/trivial data reachable |
  | 2 | authz-surface | Role/object boundaries actually exercised by your owned accounts | Rich multi-role/multi-tenant surface you can fully drive | Single role; nothing beyond your own object drivable |
  | 3 | complexity-moat | Difficulty that deters other hunters / prior testers | Complex-feeling core workflow likely skipped | Obvious checklist surface, heavily tested |
  | 4 | dupe-risk | Crowding / duplicate likelihood — note the inversion: 7 is GOOD (low risk) | Quiet surface, few recent disclosures | Famous surface, freshly disclosed twins |
  | 5 | proof-cost | Cost to a reproducible cross-account proof — note the inversion: 7 means CHEAP | Two owned roles today, clean request/response diff | Gated / KYC / partner proof path |

All scores run 7 = stronger bet *as defined*; do not flip components 4–5 because their names sound like costs. Loud confidence factors ("table-pounding") get scored like everything else — at review, factors that did not predict get dropped or down-weighted (Step 8).
- Exit: five ratings + evidence lines + rubric version/date recorded. If a
  component cannot be scored from available information, score it low and note the missing information — do not leave it blank for gut to fill.

### Step 2 — Independent before discussion

- Entry: Step 1 definitions fixed (before any ratings are voiced).
- Do:
  1. **Discover independently.** Collect component ratings and the Step-3
  forecast independently, async and private (separate sessions/contexts), before any meeting, planner pass, or senior opinion can anchor the room. Record every vote verbatim with attribution; aggregate by median and keep the full distribution.
  2. **Discuss disagreement only.** The discussion exists to clarify and
  reflect back disagreement — not to restate agreement, persuade, or let seniority settle it. ("Three months" said first means "four weeks" is never voiced; the loudest/most confident voice winning is the named failure mode.)
  3. **Decide nevertheless.** One named owner (Gate zero) closes: private vote
  outcome or owner's call, stated anyway after hearing dissent. The owner owns the kill criteria from Step 4.
  4. **Rescue if anchoring already happened:** stop the discussion, log and
  freeze the anchor, and re-elicit privately on paper before deciding — mid-meeting independence rescue is part of the protocol, not rudeness.
- Solo adaptation [transfer]: write your ratings and forecast, dated, *before*
  reading scanner output, agent summaries, peer opinions, or prior reports on this surface. Independence from yourself-later is still independence.
- Exit: independent votes preserved verbatim, disagreement discussed, named
  owner's decision recorded. A consensus reached aloud with no prior independent record does not satisfy this step.

### Step 3 — Shorten the loop: necessary intermediate + proxy validation

- Entry: Step 2 votes exist (each judge forecasts the intermediate, below).
- Do: payouts take months, so forecast and score a **necessary intermediate**
  instead — reproducible cross-account proof, impact artefact, or triager-accepted class precedent. There is no long feedback loop if you honestly track a necessary, sooner signal; a bad proxy creates false precision, so validate yours [transfer — proxy validation is not taught in the Duke episode]: check your past *recorded, resolved* bets and confirm the intermediate was actually necessary (present on bets that resolved payable/valid, absent on those that did not). Record the count.
- Exit: intermediate + date + validation status written: "validated on N
  resolved bets" or "unvalidated — forecast labelled speculative." An unvalidated proxy shortens the timebox (Step 4); it never gets silently treated as validated.

### Step 4 — Pre-register against yourself

- Entry: owner decision (Step 2) + proxy status (Step 3).
- Do: before deep testing, write these five dated fields into the decision
  record (full fillable form: Inline artifact B):
  1. **Prediction** — the proof marker that will occur.
  2. **Proof marker** — reproducible artefact on owned accounts (e.g. the same
  cross-account result repeated in situ; a single anecdotal success does not meet it). Whose session, observed where — the cargo-cult plane check defines landing; this skill only schedules the forecast of it.
  3. **Falsifier → action** — the observation that kills it, and the
  stop / pivot / downgrade it triggers, committed now.
  4. **Timebox + intermediate date** — when the intermediate resolves and the
  prospective quit test (Step 6) is re-asked.
  5. **Proxy + validation status** — from Step 3.
  Plus three mandatory labels: (a) the System-1 pattern matched (what pattern your gut matched, and what was absent from it — auth context? tenant model? second account?); (b) a focusing-illusion discount if the scenario is vivid ("Critical because I can picture it" is not evidence); (c) the within/between check — you imagine attacker+victim (both conditions) and will overestimate the real single-condition effect, so pilot in situ at adequate repetition across accounts/contexts before generalising severity. Keep the timestamped attempts log from minute zero: the remembering self drops duration, and time is the currency this bet spends.
- Exit: dated record complete before deep testing. Any blank field means the
  bet has not started — you are still imagining both worlds.

### Step 5 — Premortem with teeth

- Entry: Step 4 draft exists.
- Do: imagine the bet failed (6 months out in the source framing; use your
  timebox horizon). List early signals, then attach an **action to each signal**. Premortems alone rarely change plans; without attached actions this step is theatre — do not run it decoratively. Hunter signals and attached actions (decide yours now, in advance):
  - Auth gate you cannot obtain (role/KYC/partner proof path) → pivot surface
  or kill by the intermediate date; rescore authz-surface/proof-cost.
  - Consistent WAF/block with no bypass path found → chain-or-drop decision
  at timebox, not indefinite siege.
  - Likely-duplicate class (fresh disclosure twins) → drop or chain to a
  distinct impact before spending proof effort.
  - Proof needs an out-of-scope asset/account → stop. No exceptions written
  in advance are honoured in sunk cost.
- Exit: every signal has a dated signal→action commitment. A signal with no
  action attached sends you back to rewrite, not forward to testing.

### Step 6 — Prospective quit test (and the 70% start rule)

- Entry: timebox/intermediate date reached, a kill signal fires, or any
  continuation is proposed.
- Do: ask, dated, in the record: *"Would I start this today, with today's
  information?"* If no, continuing is the waste — opportunity cost counts, sunk cost does not. Sunk cost, endowment ("we built the harness/battery, can't drop it"), and identity are the named delays; they guarantee exit only at a "no choice" event. Rule of thumb: if you are thinking about quitting, assume you are already late. Conversely, *starting* a hunt/sub-hunt: act at ~70% information (the Bezos rule as cited by Duke) rather than demanding certainty. That rule governs starting only — never submitting; the submission threshold is `cargo-cult-validation`'s.
- Exit: continue only on a recorded prospective "yes" with today's
  information. "No" executes the Step 4/5 attached action the same day.

### Step 7 — Seek disconfirmation structurally

- Entry: bet is active, or a severity/impact claim is forming.
- Do: find a disagree-er and co-design the decisive test together
  (adversarial collaboration, as in the Kahneman portrait Duke retells) — agree in advance what result would change the forecast, then run it. This is distinct from cargo-cult validation of whether a PoC landed: here you are attacking your *assumptions and forecast*, there the evidence. Note also that committed minds rarely move by evidence-stacking; plan belief updates (team call, triage rebuttal) through trusted messengers/stories where that is the real channel [Kahneman core; application is transfer].
- Exit: decisive test and its outcome recorded in a *new* dated record
  section. The Step 4 record is never overwritten — revisions append, so pre-outcome reasoning stays auditable.

### Step 8 — Calibration review at each resolved intermediate

- Entry: intermediate resolved, kill signal fired, timebox expired, or bet
  otherwise closed. Cadence: at each resolved intermediate — a weekly default is an analyst choice [transfer], and weekly reviews on months-later payouts yield empty samples; review when something actually resolved.
- Do (30–45 min; from records only):
  1. **Score decisions, not outcomes (resulting check).** Was the recorded
  forecast/proof-marker/kill-signal well-formed *at decision time*? A payout does not validate a sloppy bet; an N/A does not invalidate a sound one.
  2. **Component calibration.** Forecast vs outcome per component (data-value,
  authz-surface, complexity-moat, dupe-risk, proof-cost — and, once you have repetitions, your own skill components such as recon accuracy or report quality). Which confidence factors actually predicted? Drop or down-weight non-predictive ones.
  3. **Loop check.** Did the necessary intermediate exist, get forecast, and
  get scored? If "we'll know in months" is the honest state, define the intermediate before the next bet.
  4. **Kill-criteria audit.** Continued past a triggered signal? Quit before
  any signal (identity/sunk-cost fear in reverse)? Log both.
  5. **Territory contact + cohort check.** One hand re-run of a load-bearing
  claim taken from a dashboard/scanner/agent summary; and: single anomaly or repeated signal since last review (count it)?
  6. **Update the rubric in writing.** Shared definitions/weights edited now,
  versioned and dated; next bets score against the new version. "No change" is also recorded explicitly.
  7. **Teach-back (5 min).** Explain the best/worst decision to a peer or
  agent from records only. Gaps in the explanation are gaps in understanding to fix before scaling effort.

  Monthly add-on: premortem (Step 5) for next month's primary target, then portfolio allocation by recorded component accuracy × your bounty bars — set the bars in writing as your own labelled prior, not as a rule.
- Exit: every closed bet scored on decision quality, rubric change applied
  in writing or explicitly none, next bets scored against the new version.

### Decision rules

- IF confidence is loud but unrecorded THEN discount it until tracked against outcomes.
- IF a kill signal fires THEN execute the attached action (pivot / chain-or-drop / stop) — renegotiating criteria mid-sunk-cost is the failure mode.
- IF the outcome was good but the forecast was sloppy THEN log it as lucky, not validated. Reverse for sound bets that came back N/A.
- IF a senior voice speaks first THEN stop, collect independent paper estimates, and only then discuss.
- IF starting a hunt/sub-hunt THEN act at ~70% information. Never apply 70% to submitting — `cargo-cult-validation` governs that threshold.
- IF you are thinking about quitting THEN assume you are already late; run the prospective test today.

### Fallbacks

- No personal track record? [transfer — base-rate/reference-class procedure is
  absent as a named method in both episodes] Use a wide probability range, label it a prior, and shorten the timebox until the first intermediate resolves. Uncertainty argues for smaller bets, not gut escalation.
- Proxy unvalidated (Step 3)? Label the forecast speculative, shrink the
  timebox or the bet size, and treat the first resolved intermediate as the proxy-validation sample.
- The rubric is a floor for explicitness, not a straitjacket: log any
  departure and its reason in the record. An unlogged departure voids the calibration value of that bet.

## Obsidra execution mapping

Tool names are the real Obsidra agent tools. The decision record lives in the exploration graph; a bet never exists only in chat.

| Tool | Job in this protocol |
|---|---|
| `obsidra_test_account` | Gate zero: confirm owned roles exist (`list`/`get`), lease them for the bet (`lease`/`lease_status`/`release_lease`). Component scores for authz-surface/proof-cost must reflect accounts actually leased, not accounts hoped for. |
| `record_fact` | Steps 4, 6, 8: persist the decision-time record (`summary` = hypothesis + forecast in one sentence; `detail` = full Inline artifact A; `evidence` = the decisive line, e.g. proof-marker definition; `confidence` = `inferred` for forecasts — they are unobserved by definition). Reviews append *new* facts; the decision-time fact is never edited, so pre-outcome reasoning stays auditable (Step 7). |
| `set_goals` | Steps 3–4: encode the necessary intermediate as a goal — `text` = independently verifiable proof marker, `success_criteria` (required) = the observable condition, `proof_required` = evidence bar (e.g. "two-account cross-tenant repro"), `target` = host/path, `budget_max_intents` = intent budget for the timebox. Hours live in the attempts log; intents live here — record both. |
| `list_goals` / `prove_goal` | Step 8: read goals back at review; `prove_goal(goal_id, evidence_id, reason)` only when a finding/fact node actually proves the intermediate — never on payout hope. `exhausted=true` only for a class goal exhaustively tested across scope with a negative-summary fact. |
| `hunt_memory` | Steps 1, 3, 8: before scoring, recall prior host outcomes (`host`/`root_domain`, optional `vuln_class`, `only_worked`/`only_dead_ends`; read cluster totals of attempts/successes/failures). Memory is guidance, not proof — a failed direction can work after the target changed. Using these counts as a base-rate substitute is [transfer]. |
| `kb_search` / `kb_show` | Steps 3, 8: check accepted-class precedent and technique track record for the intermediate/proxy (query the mechanism, not the host; briefs first, then `kb_show`). A precedent found here supports proxy plausibility; it does not validate your proxy — Step 3 validation uses your resolved bets. |
| `list_facts` / `list_findings` / `node_detail` / `graph_overview` | Step 8: retrieve prior decision records, resolved intermediates, and outcomes from the graph — scoring and teach-back work from these records only, never from memory of the hunt. |
| `traffic_search` / `traffic_get` (via `cargo-cult-validation`) | Step 8 outcome check: confirm whether the proof marker actually occurred by its date, in bound baseline/proof traffic terms (`get_finding_traffic` for bound refs). This skill scores the forecast; it does not lower the landing threshold. |
| `set_surface_verdict` | Steps 6, 8 surface closure where that is the decision: `not_confirmed` / `blocked` / `out_of_budget` with a note naming the kill signal that fired and the action taken. |

Independence in Obsidra terms: votes are collected in separate sessions/contexts and recorded verbatim as attributed facts *before* the named owner decides — the finder/planner session that will execute the bet does not anchor the judges, and its context is not shown to them pre-vote.

## Inline fillable artifacts

Copy these into the record per bet. Inline by design — no external template file is required. Sections are filled at the times stated; a section filled late is marked late with its real date.

### Artifact A — Decision record / bet ledger: `<target/program>`

Rubric version/date: ______ (shared component definitions live in Step 1, not here)

**At decision time (fill BEFORE results)**

- Hypothesis / surface: ______
- Component ratings (1–7, shared definitions; bounty components are analyst-built [transfer]): data-value __ · authz-surface __ · complexity-moat __ · dupe-risk __ · proof-cost __
- Forecast: P(proof marker by intermediate date) = ____% (range ____–____) · Basis (my past base rate [transfer — absent as named method in Duke/Kahneman episodes] — label as mine): ______
- Independent votes (verbatim, attributed): ______ · Median: ______ · Dissent discussed: ______
- Decision owner (named): ______ · Decision ("nevertheless" call): ______
- Proof marker (what landing looks like, whose session): ______
- Necessary intermediate (short-loop signal): ______ · forecast by (date): ______
- Proxy validation: validated on N resolved bets ☐ / unvalidated–speculative ☐
- Timebox: ______ · **Kill signal → action:** ______ → ______
- Premortem early signals: ______ → attached actions: ______
- "Would I start this today?" (re-ask at each continuation): ______

**During**

- Attempts log (timestamped — lived time, not story time): ______
- Cohort check: single anomaly ☐ / repeated across controlled tries ☐ (count: __)
- Territory contact: hand re-run done ☐ date: ______

**At outcome (score the decision, not the result)**

- Outcome: ______ · Intermediate resolved? Y/N by date: ______
- Decision quality (under rubric at the time): good / flawed / lucky / unlucky: ______
- Resulting check: outcome attributable to luck/timing/dupe-window? ______
- Component calibration update: ______ · Rubric change proposed: ______
- Quit/continue call + prospective test answer: ______

> Fidelity: probability + recorded components + kill criteria are the
> Duke/Kahneman-faithful core; the ledger format and bounty components are
> analyst-built [transfer].

### Artifact B — Pre-register five fields (fill BEFORE deep testing)

- **Prediction:** proof marker that will occur: ______
- **Proof marker:** reproducible artefact on owned accounts (whose session,
  observed where; single anecdote does not count): ______
- **Falsifier → action:** observation that kills it: ______ → stop ☐ /
  pivot ☐ / downgrade ☐ / chain-or-drop ☐
- **Timebox + intermediate date:** ______ at ______ → prospective test
  re-asked then: ______
- **Proxy + validation status:** ______ (validated on N / speculative)

Labels: pattern matched (System 1) + what was absent: ______ · vividness/focusing-illusion discount noted ☐ · within/between replication plan ☐ · timestamped attempts log opened ☐

## Worked example

Bet: multi-tenant workspace API (owner/admin/member roles on owned accounts).

- Rubric: data-value 6 (cross-tenant read plausible) · authz-surface 6
  (three owned roles drivable) · complexity-moat 4 · dupe-risk 3 (two recent disclosures in this class) · proof-cost 6 (two roles today, clean diff).
- Independent votes on P(reproducible cross-account proof by day 10):
  45 / 60 / 30 → median 45. Discussion focused on the dupe-risk spread; named owner proceeded ("nevertheless") with a shortened timebox.
- Proxy: "cross-account proof precedes any payable outcome" — validated on
  the last 5 resolved bets in the records (present in all 4 valid, absent in the N/A). Forecast scored on day-10 proof, not on payout.
- Premortem: member-role provisioning blocked by email-domain rule → pivot
  to owner/admin-only and rescore authz-surface; consistent 403 on cross-tenant export with no bypass by day 5 → chain-or-drop at day 10.
- Day 5 prospective test: "yes" (new evidence: export endpoint reachable
  with member token). Day 8: proof lands on the second tenant (novel success predicted in the record). Report filed; program returns N/A — duplicate of a disclosure the dupe-risk score of 3 had already priced.
- Review: intermediate hit on time, dupe materialised as scored → decision
  **sound, outcome unlucky**; not a failed bet. Rubric change proposed: "recent same-class disclosure within 90 days caps dupe-risk at 3" — written into the shared definitions, version bumped.

Source analogue (Duke, retold): Butterfield's *Glitch* — an explicit forecast showed break-even only under an implausible assumption, so it was shut down before any forcing event; the throwaway comms tool became Slack. The moral carried into hunting: continuing's cost includes invisible opportunity cost.

## Anti-patterns

- **Resulting / outcome bias:** "it paid, so the hunt was right" (and its
  reverse: a sound bet N/A'd, so the bet was wrong). Luck, timing, and the dupe window are hidden inside outcomes; only the pre-registered record separates decision quality from result.
- **Sunk-cost continuation:** "we built the harness/battery, can't drop it,"
  identity protection, and effort already spent treated as reasons to continue. Prospective waste is the only waste that counts.
- **Long-loop shelter:** "feedback takes months/years" used to avoid learning
  you were wrong now. Name the necessary intermediate or admit the bet is unscored.
- **Alignment theatre / cross-influence:** meetings that discover and decide
  aloud; seniority anchoring ("three months" first); loudest-and-most-confident wins; agreement demanded instead of disagreement clarified.
- **Premortem theatre:** risks listed, no signal→action attached, nothing
  changes. A premortem without pre-commitment is hope with extra steps.
- **Certainty demand at start / 70% misapplied:** refusing to start below
  certainty — or, worse, importing the 70% start rule into submission, which `cargo-cult-validation` governs.
- **Knowing–doing gap:** consuming decision frameworks without building
  records. The rubric gain exists only if you actually record and review.
- **Vote-only records:** keeping who said yes/no but no components, no
  forecast, no kill criteria — uncalibratable by construction.
- **Focusing-illusion severity:** "Critical because I can picture it."
  Vividness inflates importance and imagined effect size; replicate between-subjects (in situ, across accounts) before generalising.
- **Story-time accounting:** judging a hunt by its peak moment while the
  remembering self drops total hours. Allocate by the timestamped log.
- **Bad-proxy precision:** a confident forecast built on an unvalidated
  intermediate. Unvalidated means labelled speculative and timeboxed small.

## Output artifact spec

Per bet, one **decision record** (Inline artifact A) with exactly:

- *At decision time:* hypothesis/surface, rubric version/date, five component
  scores with evidence, independent votes verbatim + median, named owner and decision, forecast (event = proof marker by intermediate date, probability or labelled-prior range, basis), proof marker, necessary intermediate + date + proxy validation status, timebox, kill signal→action, premortem signals→actions, prospective-test answer.
- *During:* timestamped attempts log (lived time), cohort check with count,
  territory-contact hand re-run date.
- *At outcome:* outcome, intermediate resolved Y/N by date, decision-quality
  verdict (good/flawed/lucky/unlucky), resulting check, component-calibration update, rubric change proposed, quit/continue call with prospective answer.

Review at each resolved intermediate (Step 8); revise rubric definitions in writing with version/date so calibration stays attributable. Filed in Obsidra as `record_fact` nodes (decision-time record immutable, reviews appended), the intermediate encoded via `set_goals`, closed bets scored from `list_facts`/`node_detail` retrieval. Exit states are exactly three: **pre-registered bet executed** under its kill criteria, **killed bet** whose criteria fired and whose attached action was taken, or **continued bet** with a dated prospective "yes." A bet continued by inertia has no exit — it is scored at review as a kill-criteria violation.
