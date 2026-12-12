---
name: probabilistic-hunt-decisions
description: Use when allocating time across targets, deciding whether to continue, submit, chain, or quit a hunt, evaluating a scanner or AI claim under uncertainty, or reviewing past decisions.
category: methodology
depends_on: []
---

# Probabilistic Hunt Decisions

## Overview
Judge decisions by their recorded forecasts, never by outcomes ("resulting"). Make the implicit explicit before results arrive, shorten every feedback loop with a necessary intermediate, and quit by pre-committed criteria — not sunk cost.
Fidelity: faithful core = Duke (explicit criteria, independent discovery, component forecasts, premortem-with-kill-criteria, prospective quit) + Kahneman guards (pre-register, focusing illusion, within/between). Items marked [transfer] are analyst adaptations absent as named methods in those episodes (see pack methodology 04).

## When NOT to use
Orientation/mapping a new target → `developer-psychology-hunting`. Validating whether a specific PoC actually landed → `cargo-cult-validation` (its threshold governs submission, not this skill's). Allocation after a forecast exists → this skill.

## Core moves
1. **Rubric before gut.** Score these fixed bounty components (1=weak … 7=strong; same set every bet, do not invent per-bet sets — calibration is meaningless without fixed definitions; fill-in form: `templates/decision-record.md` if available, otherwise create the record inline with exactly these fields):
   - *data-value* — sensitivity/blast radius of reachable data or action (7 = cross-user/cross-tenant impact plausible).
   - *authz-surface* — role/object boundaries actually exercised by your owned accounts (7 = rich multi-role/multi-tenant surface you can fully drive).
   - *complexity-moat* — difficulty that deters other hunters/prior testers (7 = complex-feeling core workflow likely skipped).
   - *dupe-risk* — crowding/duplicate likelihood (7 = quiet surface, few recent disclosures; 1 = famous, freshly disclosed twins).
   - *proof-cost* — cost to obtain a reproducible cross-account proof (7 = two owned roles today, clean request/response diff; 1 = gated/KYC/partner proof path).
   Record a probability forecast **of the proof marker occurring by the intermediate date** (not of payout) + proof marker + timebox + kill signal *before* deep testing. Gut after structure, never before. Probability *ranges* [transfer adaptation of Duke's explicit point forecasts] are permitted when no track record exists — label them priors.
2. **Independent before discussion.** Collect forecasts/votes independently (async, private) before any meeting or senior opinion anchors the room; record every vote verbatim with attribution and aggregate by median. Discuss disagreement only; one **named** owner (record who) decides "nevertheless" and owns the kill criteria. If anchoring already happened, log it, freeze the anchor, and re-elicit privately before deciding.
3. **Shorten the loop — with proxy validation.** Payouts take months — forecast and score a necessary intermediate instead (reproducible cross-account proof, impact artefact, accepted-class precedent). Validate the proxy: check it was necessary on past resolved bets you recorded; an unvalidated proxy means the forecast is labelled speculative [transfer — proxy validation is not taught in the Duke episode].
4. **Premortem with teeth.** Failure in 6 months → early signals listed → **action attached to each signal**. A premortem without signal→action commitments changes nothing; don't run it decoratively.
5. **Prospective quit test.** "Would I start this today with today's information?" If no, continuing is the waste — opportunity cost counts, sunk cost doesn't. If you're thinking about quitting, assume you're already late.
6. **Pre-register against yourself (owned artifact — format inline here; `templates/pre-register-and-kill-criteria.md` is the fill-in copy).** Before testing, write five dated fields: (1) *Prediction* — proof marker that will occur; (2) *Proof marker* — reproducible artefact on owned accounts (e.g. same cross-account result repeated in situ; single anecdotal success does not meet it); (3) *Falsifier → action* — the observation that kills it and the stop/pivot it triggers; (4) *Timebox + intermediate date*; (5) *Proxy + validation status*. Written-before-testing counters post-hoc reasons-as-story and the focusing illusion ("Critical because I can picture it"). You, imagining attacker+victim worlds, will overestimate real (single-condition) effects — replicate before generalising severity (power/pilot residue, Kahneman episode: pilot in situ at adequate repetition before claiming an effect; restore lived time/cost from the timestamped attempts log in your decision record — the remembering self drops duration, and time is the currency).

## Decision rules
- IF confidence is loud but unrecorded THEN discount it until tracked against outcomes.
- IF a kill signal fires THEN execute the attached action (pivot/chain-or-drop/stop) — renegotiating criteria mid-sunk-cost is the failure mode.
- IF outcome was good but forecast was sloppy THEN log as lucky, not validated. Reverse for sound bets that N/A'd.
- IF starting a *hunt/sub-hunt* THEN act at ~70% information (Bezos rule as cited by Duke) rather than demanding certainty. **Never submitting** — the submission threshold is `cargo-cult-validation`'s, not 70%.

## Red flags
- Resulting ("it paid, so the hunt was right") · long-loop shelter ("feedback takes a decade") · alignment theatre in team decisions · premortem theatre (risks listed, nothing attached) · endowment ("we built the harness/battery, can't drop it")

## Output required
A decision record per bet with these fields inline (fill-in copy: `templates/decision-record.md` if available; if unavailable, create the record with exactly these sections): *At decision time* — hypothesis, 5 component scores, forecast event + probability/range + basis, proof marker, necessary intermediate + date, timebox, kill signal→action, premortem signals→actions, prospective-test answer; *During* — timestamped attempts log, cohort check, territory-contact re-run; *At outcome* — outcome, decision-quality verdict, resulting check, component-calibration update, rubric change proposed, quit/continue call. **Review at each resolved intermediate** (cadence is analyst choice [transfer], not Duke's — weekly reviews on months-later payouts yield empty samples); revise rubric definitions in writing.

Fallback [transfer — base-rate/reference-class procedure is absent as a named method in both Duke and Kahneman episodes; see methodology 04 fidelity]: no personal track record? Use a wide probability range, label it a prior, and shorten the timebox until the first intermediate resolves — uncertainty argues for smaller bets, not gut escalation. Rubric is a floor for explicitness, not a straitjacket: log any departure and its reason in the record.
