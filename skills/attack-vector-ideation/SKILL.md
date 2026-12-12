---
name: attack-vector-ideation
description: Use when hunting a web app and stuck with no attack vectors, after days of testing with nothing found, or when a surface looks locked down by UI, roles, or paywalls.
category: methodology
depends_on: []
---

# Attack-Vector Ideation

## Overview
When out of vectors, stop inventing payloads. Inventory the app's stated **"nos"** and test each differentially — privileged/unprivileged, UI/API, disabled/enabled, free/paid, current/archived. Bugs live in the gap between a boundary as displayed and as enforced.
Fidelity: faithful core = Gardner Ep.41 six moves + Douglas Day nos/RBAC precursor (watched primary), extended by Haddix auth-matrix and Curry seams; pre-registration format is Kahneman/Duke machinery [transfer — see `probabilistic-hunt-decisions`].

**Gate zero:** confirm host + action in scope for this program; use only accounts you own/control (including any paid tier you buy); record program rules on paid-feature testing before steps 3/5/6.

## When NOT to use
First hour on a brand-new target (orient first, see `deep-reasoning-loop`), or when you already have a reproduced finding (validate it: `cargo-cult-validation`).

## The six differentials — in order
1. **Human pass (timeboxed, coverage-noted).** Proxy recording but minimized. Configure the app like a user; exhaust journeys/lists within the timebox and record coverage ("journeys traversed / total seen in sitemap") — completeness cannot be proven, coverage can be stated. Interesting settings hide further down lists.
2. **Cannot-statement sweep.** Read all docs, forums, FAQs, GitHub issues, wikis. Harvest "X cannot…", stated limits, masks, and odd behaviour dismissed as "just a bug" (then forcibly recreate it). Search issues: `security|disclosure|leak`. Doc-vs-behaviour contradictions are report leverage.
3. **Greyed-out areas.** Re-enable disabled/hidden UI *in the browser* (bookmarklet/match-and-replace), walk the flow like a human, look for skippable steps.
4. **API-not-in-UI.** Diff API fields vs rendered UI. Extra fields = other-surface bundle, legacy removed feature (check archived JS), or mutable-field hint. Masked data (last-4 SSN, first-char email) leaking full in API breaks an intentional concealment decision.
5. **Cross-account diffs + RBAC matrix.** Chart as admin, save requests, build role×action matrix incl. unauthenticated (treat each custom permission as a role/row); attack richer surface as poorer user, **least-privilege first** and **per endpoint×verb** (guarded GET/modify, missed DELETE is classic); report each violating cell separately. Find the client-side staff signal and replicate it on your own account instead of reading minified JS. Launch-pressure exception (first ~30 min, dupe race): sprint user-management/invites — pending-invite cross-org name exposure, no-acceptance auto-join → email-change → password-reset chain, iterable/modifiable invite IDs, non-expiring invites still usable after removal/rejoin, client-controlled invite role in request, HTML injection in invite email (Douglas Day [16:15–24:24], merged per episodes validator).
6. **Pay the paywall.** Paid account A entitled; free account B attempts the same premium features. Tier gates are often frontend-only over built backend functionality.

**Impact gate (mandatory, testable):** for each broken "no" answer — whose data/action changes? own account only or another user's? provable artefact (not just a changed response)? A discrepancy with no consequence is a curiosity; drop it.

## Seams (probe those the nos-inventory implicates — not all twelve by default)
IDs in requests · reflections into JS contexts · URL parsers · signed tokens (break syntax) · structured/XML parsers · cross-service auth transitions · postMessage · import/webhook URL fields · checked-value ≠ used-value splits (parsed vs raw, GET vs POST) · front-end→proxy→internal-service context changes · suspended-user credential reuse · scoped-key out-of-scope use.

## Red flags — STOP generating payloads
- "Try more endpoints / fuzz harder" as the plan
- Testing only the first options in a list/journey
- Assuming a disabled button, mask, or paywall is a backend control
- Submitting a broken "no" with no impact analysis

## Output required
A nos-inventory table — mandatory artifact (claims, sources, differential test, impact verdict per row). Use `templates/nos-inventory.md` if available; if not, create the same table inline. Each surviving candidate gets a pre-registered prediction + proof marker before testing (format owned by `probabilistic-hunt-decisions`).

Fallback: if a differential is blocked (no second tier obtainable), record it, move to the next differential — never stop at one blocked path. Use your judgement beyond this checklist; it is a generator, not a straitjacket — depart explicitly when you do and log the deviation in the nos-inventory.
