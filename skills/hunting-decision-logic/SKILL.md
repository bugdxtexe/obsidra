---
name: hunting-decision-logic
category: methodology
description: "Hunting decision logic: every observation becomes a graded hypothesis, every hypothesis buys the cheapest experiment that can falsify it, a primitive becomes evidence for an impact chain only when each hop is observed, and a direction that looks dead forces an explicit decision on what to test next, so pivot, park or stop follow evidence and duplicate risk."
aliases: ["hunting-decision", "decision-logic", "hypothesis-register", "dead-route", "next-test-decision"]
depends_on: [chain-building, proof-of-impact, prerequisite-validation, coverage-and-stops, duplicate-convergence, research-provenance, program-intelligence, research-pivots, report-deconstruction, disclosure-to-variant]
---

# Hunting Decision Logic

Hunting is a sequence of falsifications under a budget. Ranking inputs for which asset and class to
spend the budget on are owned by **asset-prioritization**; this skill arbitrates when the two disagree. Progress is not a request, a finding or a chain:
it is a hypothesis whose status changed because something was observed.
Three things are decided explicitly: what is worth testing next, what the last observation licenses, and
whether to keep, chain, pivot, park or stop. Every claim is graded, every route has a cost and an exit,
every chain is an argument from a primitive to an impact with a postcondition at each hop. This is the
decision layer of the methodology library: it arbitrates when skills disagree
(`references/decision-rules.md`) and names the owner for what it does not own. A plan that cannot name
what would change its mind is not a plan.

## When to Use

- Start of a target or round: pick the first intents from the frontier, not a checklist.
- One observation, several hypotheses, budget for one.
- Before spending on a chain: is the next hop a next step or a hope?
- A candidate looks reportable: chain, variant, split, or one report.
- A route stalls, a defence appears, a duplicate signal arrives, a write-up tempts a test.

Not here: report shape and submit verdict (`finding-report-writing`, `independent-triage-gate`,
`triage-validity`); class tests and state machines (`state-machine-traversal`, `invariant-extraction`);
coverage and checkable stops (`coverage-and-stops`); payout parsing (`program-intelligence`).

## The Engine

```
observation -> hypothesis (surface + assumption + falsifying observation)
  -> cheapest falsifying experiment (disproof written first)
    -> grade (observed | inferred | causal)
      -> decision (pursue | pivot | park | stop | chain | variant | report) -> write-back
```

Three artefacts, all platform state. The hypothesis register is intents plus the facts they produced,
joined by `parent_ids`. The route portfolio is the frontier: `add_intent` with an honest `likelihood`,
`cost_units` in rounds, `expected_payout_usd` only from the program's row. The chain evidence graph is
findings and facts linked by `parent_ids`, read with `get_task_graph`.

Write-back survives a context reset: a hypothesis becomes an intent only with a decidable observation
and a stated disproof; a result becomes a fact with summary, detail, one line of evidence and confidence
`observed` or `inferred`; a proven hop becomes a finding whose `parent_ids` points at the hop it consumes.
`hunt_memory` first on a host already hunted.

## Step 1 - Observation to Hypothesis

Hypotheses come from artefacts, not checklists: traffic (`traffic_search` by host, then `traffic_get`,
`traffic_blob`) for shapes, keys, field names, refusals and the app's own state readings; the bundle
(`js_pipeline`) for the intended rule: predicates, entitlement checks, price maths, error strings;
errors for the field the server expects; docs and specs for the invariant in words, graded with
`research-provenance` first because a doc generates a hypothesis and is never proof; `list_facts` and
`hunt_memory` for what is already decided.

```
H: for <actor> on <surface>, <assumption> should hold;
   if not, I will observe <falsifying observation>;
   if it holds, I will observe <disproof>.
```

A hypothesis is refutable or it is a wish. Write the disproof before sending: if you cannot name the
observation that would kill it, you can only browse. The assumption ledger is first-class: source,
enforcing component, cheapest disproof, status, evidence pointer. `assumption-ledger` owns the shape;
this skill owns the rule that no state-mutating experiment starts without a row whose cheapest disproof
is written.

Three questions beat payloads: where the state is stored (DB row, session, client token, cache), whether
you are editing a record or appending one, and what key the operation is on.

| Artifact | Hypothesis | Cheapest falsifier |
|---|---|---|
| Object differs on web and mobile | mobile skips a check web enforces | the mobile request, one field changed, clean session read |
| List dedupes by key, create allows duplicates | a hidden duplicate becomes the privileged copy | low-priv and privileged duplicates, revoke the visible one |
| A deleted object still resolves by id | deleted is not inaccessible on every read path | replay read, update and export with the old id |

## Step 2 - Falsification Economics

Order by cost to falsify, not class prestige or payload cleverness, and buy the control first: a crossing
without a negative control is a coincidence waiting to be deduped.

| Grade | Definition | Supports |
|---|---|---|
| observed | seen and reproducible from the same request and state | a fact, a report sentence, a hop |
| inferred | read from symptoms, prediction not run | the next experiment, a lead |
| causal | mechanism stated, a new prediction confirmed | the next hop, "and then" |

`research-provenance` grades a claim's source, A to D; these grades say what your own experiment
licenses. At write time the first two are `record_fact`'s confidence values; causal is recorded as
observed once confirmed.

| Rung | Cost | Experiment | Stop if |
|---|---|---|---|
| 0 | free | read the server-computed value | it is re-read from a second path |
| 1 | 1 request | removed, negative, zero, huge, wrong-type, duplicate parameter | hard validation on a server-authoritative field |
| 2 | 2 requests | reorder or replay two steps | the second step is independently gated |
| 3 | 2 identities | swap the identifier across identities | bound to the subject and re-checked |
| 4 | 1 packet | the concurrent pair, after a benchmark | no deviation and no second-order change |
| 5 | minutes | two conflicting writes separated by time | nothing second-order after the window |
| 6 | source | read the implementation or vendor build | mechanism stated, behaviour explained |

Sequential before concurrent: baseline the
side-effect count, or the deviation is unreadable. Two-request reduction: a finding you cannot state in
two requests is not understood. Benchmark before believing: a 200 is not a result until a random-path
control is diffed and anonymity is proven through the who-am-I route. Reproducible before report: two
successful fires, the maker's and an independent checker's on restored state.

## Step 3 - The Decision Loop

Four decisions: pursue (spend once more, because the last observation changed something), pivot (change
one axis: surface, actor, key, storage, ordering, transport), park (real but blocked; record the exact
unblocker), stop (end the route, surface or round, leaving a decision fact).

| Situation | Signal | Decision and why |
|---|---|---|
| New mechanism | a prediction from a stated cause came true | pursue, open a child hypothesis: causal licenses "and then" |
| Contradicted assumption | the control denies where allow was predicted | pivot the axis, not the payload |
| Blocked path | identity, scope or policy missing | park with the unblocker: never substitute a real user |
| Two rounds, no new artefact | no new fact, shape or mechanism | pivot or park: information gain is the budget unit |
| Defended surface | defense covers the class, no bypass held | record it, skip or test the bypass per `variant-hunting` |
| Duplicate signal | root cause already paid, published or fixed | stop, attach as evidence, split only if the control differs |
| Budget threshold | the round's cost units spent | stop the round with the frontier written |
| Goal reached | asked-for impact observed and evidenced | stop hunting: more requests risk evidence held |
| Safety or policy | 429, unpermitted load, forbidden class | stop the host window, record blocked |
| Unprovable hop | the last step needs a capability not held | report the proven prefix, park the hop |

When `diff_responses` returns a kill-shaped `semantic_verdict`, carry its
`kill_signature` into the decision fact instead of writing a free-text dead end:
`authorization_holds` pivots API version/parser/role/tenant, `empty_response` and
`spa_shell` pivot API version/property/parser and skip the same shape, `masked_data`
pivots API version/role/property, `own_data_echo` pivots object type/property/role,
and `same_response` pivots object type/tenant/role/API version. `CROSSED_CANDIDATE`
is not a kill: it still owes owner baselines, a crossing and negative controls.

A round is a fixed spend of cost units, not minutes; a route earns its next round only by returning
a new artefact. Worked traversal: round 1, the invite read and its accept twin disagree, `inferred`,
pursue; round 2, the accepted role is the pre-edit role, `observed`, predict a stale token survives
re-creation; round 3, re-creation still binds the old role, `causal`, chain; round 4, the consumer
re-checks membership and denies it, `observed`, park the hop.

Stop rules, once: **one budget authority**, the round budget in facts and cost units; no clock is an
authority, so the timers in `exploit-maturity`, `research-pivots` and
`black-box-dynamic-orchestration` survive only as reminders, and `coverage-and-stops` owns the
checkable form of a stop. **No "try once more" without a mechanism change**. **Parked is not reported**:
a tentative reading and an unblocker, never a conditional. **A surface is dry on distinct mechanisms,
not attempts**, with six distinct killed hypotheses as the floor. **The variant cap is one
number**, owned by `disclosure-to-variant`.

## Step 4 - Chain Synthesis

A chain is state changes where each step leaves a durable postcondition that is exactly the next step's
precondition: Qn is Pn+1. Write the postcondition as a sentence about the target, not about you: "the
victim's browser fetches this URL on every login, authenticated and without interaction" is a
postcondition; "I have script execution" is a primitive. The finding-type map is `chain-building`'s;
depth, gadget thinking and the failure taxonomy are in `references/chain-synthesis.md`.

The six layers each leave a different postcondition: client, an authenticated browser making a request
you choose; auth, a token another component accepts; data, a value you can later read or cause to be
consumed; server, reach into what the client cannot touch; infra, requests arriving where you control;
business, a ledger value the rules do not allow.

Five failure shapes force a decision: an unverified intermediate (observe it); a stateless precondition,
a personal fact or delivery you cannot carry (park); a second stage that needs a capability the
engagement will never hold (report the prefix); evidence you cannot produce from a server-authoritative
surface (re-route the proof); a first link already known or reported (the chain inherits the duplicate).
Reportable only when the final postcondition is the impact the program pays for, every hop has its own
evidence, and every prerequisite is `held`. A longer chain is not a more severe chain; one root cause
fixed by one change is one report however many hops.

## Step 5 - Variant Derivation

Seven axes, each a different re-check: another endpoint of the same object (legacy, export, preview,
mobile, admin, support), another role one step down, another tenant on an endpoint keyed by an object
id, another protocol (REST, GraphQL, WebSocket, mobile SDK), another version, another sibling service
with its own backend app id, and the fix-bypass retest.

Sibling-first: replay every id you hold against every other endpoint of that type before inventing a
payload. Cap: five variants per source finding, owned by `disclosure-to-variant`; the three-variant
mining step in `disclosure-research` is the first tranche of that budget. A variant failing the same
control with the same fix is evidence in the original; a different control or fix is a report.

## Step 6 - Economic and Duplicate Logic

Work the top of the frontier with defensible inputs: payout only from the program's row and capped by
its `max_severity`, with `likelihood` and `cost_units` in rounds. With no payout row, order by cost and
evidence quality and say so; expected value orders routes, it does not forecast, so name the assumption
that would flip the order. Class yield has two axes: new surface and patch-adjacent surface are
different bets, so a saturated class means variants and sibling surface, not abandonment. Identity is
the control failure plus the fix, never the URL, title or severity. Disclosed checks run on the
candidate: `NO-DISCLOSED-DUP` means unknown risk, not novel.

## Step 7 - Write-up to Technique

The pipeline belongs to `disclosure-research` (mining, grading), `report-deconstruction` (the mechanism
in its fields) and `disclosure-to-variant` (transfer, evidence bar, cap). This step adds whether a test
is worth deriving, and what must be true here for the mechanism to apply.

Four passes over a report: mechanism (what failed, at which enforcement point); preconditions
(what the attacker held and how the reporter reached it, as held, acquirable or not held); discovery path
(which artefact said look there, the setup being the real skill); evidence (what it showed, what it only
claimed, and what its retest says).

Before any request, name the target property the mechanism needs and verify it exists here: keyed
operation, second consumer, parser differential, trust relationship, state store, transition edge. If the
property is absent, the mechanism is interesting and the finding is not yours.

```
PROPERTY:   <what this target must have for the mechanism to apply>
AXIS:       <one change: identity | ordering | concurrency | storage | value domain | transport>
PREDICTION: <the observation true only if the invariant is broken on THIS target>
DISPROOF:   <the observation that closes it>
STOP:       <the cost or condition at which the test ends>
```

A derived test is falsifiable here and does not restate the write-up: it predicts an observation not
already seen, changes at least one axis, can fail, and does not depend on the source target existing.
Worked derivation: a reported notification bug where the recipient was an argument and the body re-read
from mutable state. Property needed here: a templated notification whose destination is a parameter and
whose body comes from stored state. Test: two owned accounts, request it for one while changing the
address to the other, then check which address gets which token body. Disproof: the body matches the
supplied address.

## Step 8 - Evidence Discipline

A reviewer re-runs your request, not your thinking. Answer in order: is the data the victim's own, or
the caller's, public or seeded; does the control actually deny (run it); is the 200 real, or a soft 404,
SPA shell, cache or gateway echo; is the reference obtainable or public; does it reproduce from a fresh
session with a fresh token; is the impact observed or inferred; and for a write, did a clean session, a
second token and not a refresh, return it?

Write the disproof before sending. Independence is structural: the maker's re-run is not the checker,
the checker uses fresh state, and disagreement defaults to refuted. Status, size, timing, headers and
scanner labels are leads only. A duplicate 200 is not a finding; a duplicate state change is. Read state
from the server, not the echo, twice through different surfaces.

## Worked Example: Three Routes, One Budget

Target: a B2B SaaS with `app.example` and `api.example` in scope, one free-plan test tenant, a program
that pays for cross-tenant data and authorization state. Seed from `traffic_search` and `js_pipeline`: an invite read
returns a `role`, accept returns a role, the members page reads the membership record.

Route A, falsified cheaply. Hypothesis: a tenant-B member gets nothing from `GET /api/projects/{id}` or
its `/export` for tenant A's project. Cost: 3 requests. Observed: 403 naming the membership check on
both paths, a random-path control at 404 with a different body, own export at 200. Grade `observed`: the
assumption held, a negative result. Decision: park the line with the defense fact, pivot to the invite
seam, no report.

Route B, parked with a reason. Hypothesis: the bundle gates share-link creation on
`plan === 'enterprise'` while the create body carries `plan`. Blocker: the consumer surface renders only
for enterprise tenants, the program grants a free-plan tenant, and inviting a real user is forbidden.
Grade `inferred`: create returns 200 with `plan` echoed, and an echo is not a stuck value. Decision: park
blocked with the unblocker, no conditional report.

Route C, chained from two primitives. Primitive 1: acceptance binds the pre-edit role. Evidence: create
a viewer invite, edit the record to editor, accept from the second account, read membership from a fresh
session as viewer; the prediction that delete and re-create still binds the old role confirmed it. Grade
`causal`, postcondition: an accepted member's effective role can differ from the role the invite record
shows. Primitive 2: the export authorizes on membership role and returns billing columns viewers never
see; a viewer gets 403 or a reduced column set, the stale-editor membership gets 200 with them.
Postcondition: data beyond the intended grant is readable through an ordinary operation. Chain: Q1 is
exactly P2, each hop carries baseline, crossing, control and read-back, and the final postcondition is
the impact class the program pays for. One report, because one control failure explains both hops.

| Round | Route | Bought | Grade | Decision | Written back |
|---|---|---|---|---|---|
| 1 | A | 3 requests, a control | observed | park, pivot | check held on both read paths |
| 2 | B | 1 write, a read-back | inferred | park blocked | echo not persistence |
| 3 | C | 5 requests, a prediction | causal | chain | two facts, one intent |
| 4 | C | two reads, different surfaces | observed | report | one finding, `parent_ids` on both |

## Handoff

Owners, by artefact: `state-machine-traversal` (state machine), `invariant-extraction` and
`blackbox-invariant-discovery`, `assumption-ledger` (assumption record), the class skill reached by
`chain-building` then `Skill`, `race-conditions` and `invariant-fuzzing`,
`prerequisite-validation` (`held`, `blocked`), `proof-of-impact` (harm), `chain-building` (the
finding-type map), `duplicate-convergence` (identity), `research-provenance` (source grading),
`program-intelligence` (payout, `max_severity`), `research-pivots` and `coverage-and-stops` (pivots,
stops, coverage), and `finding-report-writing`, `independent-triage-gate`, `triage-validity`,
`kill-signals`.

## Related

- `references/decision-rules.md` - decision table, evidence grading, pivot and stop rules, duplicate and
  economics rules, and contradictions.
- `references/chain-synthesis.md` - primitive to impact, postcondition handoff, gadget thinking by layer,
  the paid-chain gate and the evidence DAG.
