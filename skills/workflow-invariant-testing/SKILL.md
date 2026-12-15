---
name: workflow-invariant-testing
category: methodology
aliases: []
description: "Workflow and business logic testing that treats the target as a state machine with guards and side effects, derives each invariant, and falsifies it with the cheapest experiment: step skipping, replay, idempotency and ordering abuse, entitlement and tenancy per step, async settlement, proved by a server-side state delta and negative-control evidence."
depends_on: [business-logic-mapper, state-machine-traversal, authority-graph, coverage-and-stops]
---

# Workflow Invariant Testing

A workflow is a state machine: objects move through guarded transitions with side
effects. A logic bug is an edge the design did not intend, a guard not re-evaluated, or a
side effect committed without its guard; scanners miss it because the bug lives between
endpoints. Deliverable: the machine and its cheapest falsifier.

## When to Use

- Any multi-step flow: checkout, onboarding, KYC, booking, payout, refund, approval, plan
  change, provisioning.
- Money, credits, entitlements, quotas or roles cross a transition.
- Two identities or tenants exist, a second actor approves a step, or a race needs the
  invariant it would break.

## When Not to Use

- Pure injection, parser or memory bugs with no state: use the class skill.
- One endpoint's object question, or only timing: `authority-graph`,
  `auth-matrix-systematic` and `cross-tenant-isolation` own authority and tenancy;
  `race-conditions` and `race-conditions-methodology` own windows and classes.

## Ownership and Composition

Owns: the workflow model and method (machine with guards and side effects, invariant
classes, partial commit, soft delete, trial axis, precision, async ordering, server-state
assertion).

Owners, cited not restated: `business-logic`/`business-logic-mapper` (catalog, flow),
`state-machine-traversal` (classes), `invariant-extraction`/`blackbox-invariant-discovery`
(sources), `negative-testing` (controls), `authority-graph`/`auth-matrix-systematic`,
`cross-tenant-isolation`/`idempotency`, `race-conditions`/`race-conditions-methodology`,
`payment-ecommerce`/`card-funding-logic`/`fintech`, `coupon-abuse`/`subscription-bypass`,
`proof-of-impact`/`triage-validity`, `duplicate-convergence`/`coverage-and-stops`,
`js-analysis`/`js-runtime-audit`.

## Inputs

Record the happy path first; experiments re-use its bytes and IDs.

- Per-step traffic: `traffic_search` (`host` required, `body_contains` narrows, three rows
  by default and ten per page), `traffic_get` per id, `traffic_blob` for an oversized
  `@blob`; if unrecorded, re-run the flow in `browser_session`.
- UI copy, labels and errors: `browser_session`; route names, state names, price maths, plan checks,
  flags and key generation: `js_pipeline` with `source=traffic` (`SearchExtraTools`); API
  spec: the recorded spec request or URL, every unobserved operation a hypothesis.
- Two identities in one tenant and one in another: `obsidra_test_account` `plan` then
  `register` (sensitive actions need approval; two per call, eight per target, 60s
  cooldown). If denied, mark cross-identity invariants blocked.
- Financial rules: `program_intel` `detail` or `scope`, no policy text meaning no financial
  action, and the program sandbox or provided test account for any financial step. Inventory
  and prior work: `list_assets`, `list_untested_assets`, `insert_assets`, `list_facts`,
  `list_task_findings`, `get_task_node_detail`, `hunt_memory`.

Missing identity or read endpoint: `record_fact` at `confidence: inferred`, the missing
control named and the claim a candidate.

## Step 1: Extract the Machine

Build it from observed responses; never hardcode states from a design. The base notation
and attack classes belong to `state-machine-traversal`. Name the entities (cart, order,
payment, refund, invoice, invite, approval, subscription, account, tenant), list states as
server-returned values, then one row per transition. The worked example at the end renders
the same machine as a compact graph.

| Transition (request, from -> to) | Guard: actor and fact | Side effect | Storage |
|---|---|---|---|
| `POST /cart/coupon`, draft -> discounted | no redemption; subtotal threshold | redemption row | redemption table |
| `POST /checkout`, discounted -> quoted | cart version unchanged; repriced | quote row | order, snapshot |
| webhook, pending -> paid | signature valid; amount matches | invoice, entitlement | ledger, invoice |
| `POST /orders/{id}/refund`, paid -> requested | refundable <= captured - refunded | refund record | ledger, refund |
| approval, requested -> settled | approver differs from requester | funds movement | ledger, approval |

Mark every fact a guard reads. Client-supplied, the surface: quantity, currency and coupon
code strings, echoed tenant id, client totals, dates. Server-derived, the belief to attack:
catalogue price, discount, payment state, refundable amount, entitlement, approval. Make
the two disagree, then read which the next transition uses. A fact in a session, cache or
derived view is the weaker copy to target.

## Step 2: Derive the Invariants

State each invariant so one observation can falsify it, and name the server value it reads.

INVARIANT: for actor A on object O, fact F changes only when P holds, once per Q, and
the sum of changes equals R. WITNESS: the server-read value that differs if it is
violated. FALSIFIER: the cheapest request or pair that makes the witness differ.
CONTROL: the legitimate run that must show it holding.

Ten classes cover most workflows; derive one invariant per class touched.

| Class and falsifiable sentence | Cheapest experiment | Pass / fail |
|---|---|---|
| Arithmetic, rounding: total equals server parts minus discount plus tax; splits sum within a minor unit | Smallest split off the minor unit; compare | sums / exceeds total |
| Lifecycle order: to reach S you come from predecessors(S); the effect fires once | Later transition on a fresh object | rejected / state or effect reached |
| Authorization per transition: every transition re-checks its designed role | Later transition under a lower role with captured version | denial / lower role completes it |
| Tenant and ownership: a named object resolves inside the caller's tenant at execution | Same request from another tenant, id and token swapped | denied / cross-tenant read or write |
| Entitlement, plan: a gated action succeeds only while the entitlement is active then | Change plan mid-flow, keep an old session, call a later gated step | re-check and deny / later step succeeds |
| Idempotency: one logical event gives one durable effect regardless of retries or keys | Same key twice and as a pair; mutated body; two keys one action | one effect / two effects |
| Ledger conservation: append-only; credits minus debits equals balance | Read balance and ledger, act, read elsewhere, do the arithmetic | holds / no event, balance moves |
| Refund, credit caps: refunds and credits never exceed captured | Refund at the cap then one more minor unit; two refund surfaces | refused / sum above capture |
| Approval separation: approver differs from requester; approval binds the submitted version | Self-approve; set the field; mutate after submit then execute; split a cap | refused / executes on pending or mutated object |
| Time windows: expiry, trial, grace and reset use server time and durable identity | Owned boundary: expired code, one trial-reset axis, changed client date | server decides / reset or reuse succeeds |

Sourcing: policy and terms are hard; UI copy, errors, traffic and the bundle are claims; a
domain equation is testable with arithmetic. Sources:
`invariant-extraction`, `blackbox-invariant-discovery`; worksheet:
`references/invariant-and-evidence.md`.

## Step 3: The Workhorse Experiments

Run the cheapest row that can falsify the invariant: one variable and a fresh object per
run, a control that must pass. Tests, traps, owners and procedures:
`references/workflow-patterns.md`.

| Mechanic | Experiment (requests, identities, ordering) | Pass / fail |
|---|---|---|
| Replay, duplicate submission | One-time request twice sequentially, after a state read, from a second account | refused or stored result / second effect |
| Step skipping, out-of-order | Later transitions on a fresh first-state object; step N with N-1 output omitted | rejected / terminal state or effect |
| Partial commit, resume | Stop between writes, resume with the same token after a delay, resume as another identity | resume once / duplicate or half-object |
| Mutation after commit, snapshot vs live | Freeze an intent, mutate the object elsewhere, execute the frozen intent | reprice or version conflict / stale snapshot |
| Quantity, price, currency, rounding | One axis per request; read the invoice and payment record | rejected or repriced / invoice adopts it |
| Coupon, credit, refund loops | Apply across orders and scopes; cancel and reorder; refund then re-request | redemption once / two redemptions |
| Approval, role transitions | Self-approve; set the field; execute a mutated object; grant above your role | approver and version required / completes |
| Trial, reset abuse | One identity axis: alias, case, plus-address, tenant recreate, device, instrument | keyed to durable identity / second trial |
| Soft-delete resurrection | Read, update and export by old id; re-create the same email or code; restore after a dependent deletion | every read denies / capability recovered |
| Idempotency key abuse | Same key twice and as a pair, mutated body, two keys one action, expiry, sibling path | one effect / two effects |
| Async, webhook, queue ordering | Read derived and post-worker views; replay a webhook twice and out of order; deliver before commit | converges once / duplicate grant |
| API versus UI parity | Same transition on every surface with one identity; diff the guard | same guard / a surface skips it |
| Entitlement per step | Gated step checked; downgrade mid-flow; old session reused; token to a lower plan | re-checks / later step succeeds |
| Cross-tenant workflow tokens | Tenant A token in B; an A flow completed from B; an A object id in a B context | server membership / cross-tenant completion |

## Step 4: Race Windows in a Workflow

Concurrency exposes the gap between a guard and its write: check-then-write on a
redemption, counter or balance; snapshot versus live pricing; an object built by several
writes; a masked second row; a queue consumer reading before commit.

1. Sequential negative control: the second request must be rejected and the read-back must
   show one effect. Without it a duplicate is not a finding.
2. Minimum pair, or a trio when three must interleave; one session per request,
   because a per-session lock serialises and hides the window.
3. Read the delta from a different endpoint than the one raced, compare with the expected
   single-action effect. No deviation means no load to win a lottery: record the
   tested-blocked fact and change the mechanism.

`race-conditions` and `race-conditions-methodology` own synchronisation and the classes;
this skill supplies the workflow question: what is each operation keyed on, and which
invariant spans the pair. The deferred case has no live signal: keep it blocked and watch
second-order surfaces.

## Step 5: The Evidence Standard

A logic finding needs a server read showing the unintended state; status codes, interface,
client arithmetic and a write's echo are not evidence.

| Element | Requirement |
|---|---|
| Baseline | State before the probe, from a named server endpoint |
| Control | Legitimate run that must hold; a race's duplicate rejected |
| Crossing | Exact request or pair with identity, timestamps and traffic ids |
| Delta | Server read after the crossing, another endpoint, arithmetic shown |
| Second read | Fresh session or token sees it: durable, not cache |
| Surface | Object, list or export, invoice or ledger, refund or approval record, entitlement, admin view |

Rules:

- One fact per claim: each report sentence maps to one observation and one traffic or fact
  id; compound claims are split or dropped.
- Reject UI-only evidence, status alone, an echo, an optimistic update and a client-side
  total; if the interface is the only renderer, capture the network response behind it in
  `browser_session` and cite that, not the pixels.
- Reject a delta visible only in the writing session; re-read with a second token. Bind
  reads and crossing with `traffic_refs` as `baseline`, `proof`, `verification`,
  `supporting`; record verdicts with `record_fact`.

## Step 6: Impact Escalation

Escalate along the proved delta; stop at the highest rung the evidence reaches.

| Rung | Proved | Honest disposition |
|---|---|---|
| 0 | Request accepted, no server state changed | Lead, not a finding |
| 1 | Self-owned object changed, no value transfer | Low, if the program pays the class |
| 2 | Repeatable monetary, credit or entitlement delta, capped | Medium to high with arithmetic and repeats |
| 3 | Delta crosses a tenant, principal or role boundary | High to critical: the boundary is the impact |
| 4 | Unauthorised privileged transition, or value created without victim action | Critical when repeatable and scalable |

Critical versus informational: money or privilege path, durable, repeatable, scalable, no
support agent or victim needed. State the demonstrated frequency and bounds, never an
invented volume: "delta per action times repeats, capped by the identity cap and owned
objects". `proof-of-impact` translates impact, `triage-validity` gates it.

## Step 7: Duplicates, Retests and Stops

Single root cause, one report: endpoints behind one failed control are one finding with
endpoints attached; a different control is a different finding. Compare the control, not
the title or endpoint list (`duplicate-convergence`).

Check before writing: `list_task_findings`, `list_facts`, `hunt_memory` for host and class,
the disclosed reports and changelog, the policy. After a fix, re-run the original
falsifying experiment verbatim; a sink-only fix leaves a sibling path open.

Two to three clean-state attempts per invariant across owned identities, one variable per
attempt. Record the verdict with `record_fact` (`observed` only for a direct
server read, `inferred` otherwise), then stop that invariant and pivot. Stop at the first
proof: no more value moved, no logs cleaned, no repeat for effect; the second run only
proves the finding reproduces.

## Safety

- No real money beyond a program-approved sandbox or test account; the policy in Inputs
  decides.
- Researcher-owned objects and identities only; never customer data.
- No order or account spam, no brute force; minimum objects that prove the invariant.
- No DoS-shaped concurrency: no added load to widen a window, no degrading the target; a
  rate-limit response stops the host window.
- Stop at first proof, keep payloads minimal and redact real customer data.

## Worked Example: Coupon, Invoice and Refund

Checkout with a coupon at quote time, an invoice from a payment webhook, a refund needing
support approval. A and B in tenant T1, C in T2; all objects researcher-owned.

```text
cart:draft -> cart:discounted            coupon guard: one per account
cart:discounted -> order:quoted          reprice guard: server prices, version
order:quoted -> order:payment_pending    expiry guard
order:payment_pending -> order:paid      webhook guard: signature, amount
order:paid -> refund:requested           cap guard
refund:requested -> refund:settled       approver guard
```

| ID | Falsifiable sentence | Server witness |
|---|---|---|
| INV-1 | Invoice total equals server line sum minus discount plus tax | invoice, line read |
| INV-2 | One coupon gives one redemption per account; discount <= subtotal | coupon state, invoice |
| INV-3 | Order reaches paid only from a webhook whose amount equals the intent | payment list, order |
| INV-4 | Refundable is captured minus refunded; refused before capture | refund record, ledger |
| INV-5 | Paid entitlement active only while order and plan say so; revoked on refund | entitlement endpoint |
| INV-6 | One submit makes one order, including same-key duplicates and a pair | order list count |

| # | Experiment | Expected pass | Expected fail |
|---|---|---|---|
| E1 | A applies coupon, checks out, pays; replay apply-coupon after payment; B runs the single use; read state, invoice, order | second apply refused; one redemption; discount unchanged | second redemption; discount doubled |
| E2 | A quotes quantity Q, changes quantity after quote before paying; B runs the legitimate flow; read invoice, payment record | repriced or stale quote rejected | old total for new quantity; payment differs from invoice |
| E3 | A refunds at the cap then one more minor unit; replay the refund; C replays the refund id from T2; B runs the legitimate refund | excess refused; one record; cross-tenant denied | two records above capture; refund before capture |

Evidence: baseline reads before each experiment, B's control, the crossing with identity
and timestamps, the after-read from another endpoint, a fresh-session re-read, traffic ids
bound as `baseline`, `proof`, `verification`. One claim row per claim: INV-2 appears once
though three endpoints show it.

Escalation: a re-applied coupon on one owned order is rung 1 unless it repeats; repeated and
spendable is rung 2 with a cap; C completing A's refund is rung 3; a refund settling before
capture is rung 4 and critical.

## Anti-Patterns and False Positives

| Anti-pattern | Why it is not a finding | Test instead |
|---|---|---|
| UI ordering the server re-derives | The client gate is not the control | Call the later endpoint, re-read |
| Status code or response string | The server can accept and ignore | Server state read |
| Client-side total or documented limit | The record decides; design may allow | Read record; check policy |
| Self-only effect or a support step | Own object, or the effect needs staff | Cross an identity; prove support or park |
| Race disproved by sequential control | The limit already blocks it | Change mechanism, not load |
| Echo or duplicate notification | Write repeated, or a second email | Count durable objects, ledger |

## Handoff and Related

Owners are under Ownership. Handoff: `authority-graph` for who may act,
`race-conditions` for timing, `coverage-and-stops` when the invariant set is exhausted,
`finding-report-writing` for the report shape. Related owners: `business-logic`,
`business-logic-mapper`, `payment-ecommerce`, `proof-of-impact`, `triage-validity`.

`references/workflow-patterns.md`: assumption catalog (test, evidence, trap, invariant,
owner per row) and the procedures. `references/invariant-and-evidence.md`: derivation
worksheet, class instantiations, claim ledger, settlement read procedure, race template.
