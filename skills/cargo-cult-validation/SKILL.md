---
name: cargo-cult-validation
description: "Use when validating a finding, PoC, scanner verdict, or AI-agent claim before submitting or acting on it, or when results look perfect but nothing actually landed. Do NOT use when generating attack vectors, allocating hunt time or targets, or orienting on a new target."
category: methodology
depends_on: []
---

# Cargo-Cult Validation

## Overview

Perfect form, no landing = cargo cult. A runway, signal fires, and a controller's hut with headphones still do not make planes land; a scanner verdict, a 200-status screenshot, and a reflected payload still do not make a finding land. Judge by outcome movement, not procedural theatre: whose data or action changed, in whose session, observed where? If the outcome does not move, investigate the missing essence before copying more form.

You are the easiest person to fool. Audit results closest to the value you hoped for hardest (Step 6), because those are the results your own machinery waves through. This skill gates *claims*; it does not hunt.

Fidelity: Feynman-inspired analyst adaptation of *Cargo Cult Science* (Caltech, 1974) to findings, PoCs, scanner output, and AI-agent claims. The steps are [transfer] operationalisations of Feynman's integrity protocol, not quotations. Modern security vocabulary — second owned accounts, cache/CDN/sticky-session cues, owned victim-role accounts — is analyst transfer; Feynman 1974 uses none of it. The historical anecdotes (Millikan, Young, Rhine, NAL/Cornell) are told in a commencement address without in-talk citations: verify details before scholarly use, and do not cite the address as verified history for those cases. Integrity is necessary, not sufficient — some subjects resist the standard method. The protocol also assumes at least some freedom to publish unfavourable results; institutional or financial pressure to suppress them is a context condition, not a personal failing to willpower away.

## Gate zero — scope, owned accounts, validator independence

Do not run any test until every box is ticked or its limitation is written into the claim itself. A blank gate-zero item means testing has not started.

**Scope and mission inputs**

- [ ] Program/policy URL loaded; in-scope assets listed; out-of-scope assets listed.
- [ ] Business purpose of the feature stated; known parsers/libraries named;
      prior reports on this target checked.
- [ ] My accounts named (owned, safe to test destructively); third-party
      accounts/data marked never-touch.
- [ ] Constraints confirmed: no destructive action except on my own accounts.
- [ ] Notes destination declared from minute zero. Always note: tried /
      succeeded / failed. The notes are part of the deliverable, not scratch.
- [ ] Mission inputs given explicitly: credential/cookie *references* only
      (local env/vault paths a local runner resolves — never secret values in prompts or skills); crown jewels excluded from agent access (email, password manager, other: ______).

**Owned accounts and apparatus**

- [ ] At least two owned accounts available: author account A and victim-role
      account B (or a recorded single-account limitation — see Fallbacks).
- [ ] Fresh browser/profile available for the baseline and the final repeat.
- [ ] Obsidra: accounts are held via `obsidra_test_account` (`list`/`get` to
      confirm A and B exist; `lease` a distinct lease per account, `lease_status` to check, `release_lease` when done). Never substitute a real user's account for B. If B cannot be obtained, record that now, not after a positive result.

**Pre-registration (before running)**

- [ ] The pre-register-and-kill-criteria record (Inline artifacts A) is filled
      in full: claim, prediction, proof marker, falsifier→action, baseline, single variable, controls, timebox, publish-both commitment.
- [ ] The kill result is written down *now*. If publication would depend on
      which way the answer comes out, you can always make the argument look good.

**Validator independence (Obsidra terms)**

- [ ] Validator sign-off is owned by this skill protocol, executed as a
      **separate triager/reporter pass — not the finder session**. The person or agent who produced the claim does not validate it, does not brief the validator with enthusiasm, and does not select which runs the validator sees.
- [ ] Validator brief issued separately, containing only: the claim as written,
      the bound traffic/evidence, the known false-positive classes for this bug class, golden examples per severity band, and the exact report fields required. Posture: sceptical by default — "PoC or GTFO"; *might be vulnerable* is not a finding.
- [ ] Validator checks, in order: plane landed (whose session)? negative
      controls attached? baseline before variable? cue sweep done? Wesson line present? impact beyond the discrepancy?
- [ ] Validator verdict recorded separately from the finder claim; a human
      reads final accuracy before submit.

Gate-zero exit: scope + accounts + pre-registration + independence all recorded, or the limitation is written into the claim and confidence is explicitly downgraded. Otherwise STOP — do not generate a positive result first and rationalise the gates afterwards.

## When NOT to use

- Generating attack vectors → `attack-vector-ideation`. This skill validates a
  claim that already exists; it does not invent the next payload.
- Allocating time, choosing targets, or deciding continue/quit → 
  `probabilistic-hunt-decisions`. Its forecast governs whether to test; this skill governs whether the result is real.
- Orienting on a new target, mapping a surface, triaging scanner anomalies for
  shape → `developer-psychology-hunting`.
- Writing report prose or negotiating severity. Validation produces the
  appendix; writing is a later, separate job. Do not use validation runs to shop for a better-sounding impact sentence.
- Forcing a landing: if the effect will not reproduce under controlled
  conditions, the answer is a kill or a bounded claim (Step 10), never a new session, account, or tool selected because it produces the desired result.

## Procedure

Run in order. Each step states its entry and exit criteria; do not skip ahead to collect a positive and backfill the earlier steps. Attach every control and kill result next to the positive, in the same notes/record — implied is absent.

### Step 1 — Plane check

- Entry: Gate zero passed; pre-register record exists.
- Do: state in one line — victim-side effect + whose session + observation
  point. Example shape: "B's invoice body returned in A's session, observed in the response body of exchange <id>."
- Exit: the line names a victim-side effect on a victim-role (B) resource.
  If the honest answer is "my own account / my own browser / a screenshot of a response," there is no finding yet — return to setup or reclassify as an own-account claim with its bound stated (Fallbacks).

### Step 2 — Baseline replicate X (same apparatus)

- Entry: Step 1 line written.
- Do: reproduce the normal owner flow in *your* apparatus first (your accounts,
  your sessions): A reads A's own object; logging-in user gets the legitimate response. Record the legitimate response shape verbatim (status, fields, ownership markers).
- Exit: baseline shape recorded from your own runs. Cross-apparatus comparisons
  (their screenshot vs your curl; staging baseline vs prod claim) isolate nothing *on their own* — legitimate supporting evidence, never sole proof.

### Step 3 — One-variable change Y

- Entry: baseline reproduced (Step 2 exit).
- Do: change exactly one variable from the baseline — owner ID, role, token,
  content-type, or account — holding apparatus, session conditions, and request shape otherwise identical. Log the single variable by name.
- Exit: one-variable diff recorded (baseline exchange vs changed exchange).
  If two things changed, the comparison proves nothing; redo it with one change.

### Step 4 — Four negative controls, attached

- Entry: Steps 2–3 exchanges exist.
- Do: run and log all four next to the positive, not in a separate note:
  1. Same-owner baseline/allowed — owner flow succeeds, shape as Step 2.
  2. Wrong-owner denial — B's object requested in a context that must deny
     (or, for the claim path: the changed request against a resource the attacker legitimately cannot reach by design).
  3. Logged-out denial — same request unauthenticated must deny.
  4. Cache-busted repeat — positive repeated with cache-busting / fresh
     profile; result must persist unchanged.
- Exit: all four logged with exchange IDs or recorded as impossible-by-design
  with the claim bound accordingly (Fallbacks). A positive with implied-only controls has not passed this step.

### Step 5 — Young corridor sweep

- Entry: positive survives Steps 1–4.
- Do: eliminate unintended cues one by one until only the intended server-side
  path works. Young's rats ran to the previously baited door until texture, smell, sight, and finally floor-sound were removed one by one; the sweep discovers the cues actually used, not the assumed ones. Security cues are [transfer] from that design: browser/CDN cache, sticky session, shared test
  account, Referer/Origin regularity, client-side validation/state, timing regularity, plus proxy/agent artefacts. Use the inline table (also copied fillable as Inline artifact B):

  | # | Cue eliminated | How (tool/session) | Result after elimination | Cue was load-bearing? |
  |---|---|---|---|---|
  | 1 | Browser cache / CDN edge | fresh profile, cache-bust, alternate edge | | |
  | 2 | Sticky session / shared cookie jar | new browser profile, re-auth as B | | |
  | 3 | Client-side state (localStorage, JS flags, disabled attrs) | fresh client, API-only replay | | |
  | 4 | Referer/Origin/User-Agent regularity | varied headers, direct requests | | |
  | 5 | Timing regularity / connection reuse | new connection, delayed/parallel variants | | |
  | 6 | Shared test account / own-resource confusion (Millikan) | victim-owned second account, fresh object | | |
  | 7 | Proxy/agent artifact (own injection, replay cache) | raw request path, second tool | | |
  | 8 | Scanner/agent's own follow-up requests | disable auto-follow, manual trigger | | |

  After each elimination record: still works / changed / gone.
- Exit: effect still lands after at least **two independent cue-eliminations**
  with negative controls attached → proceed, and keep the sweep table in the appendix permanently. The researcher who ignores Young's criteria is the cautionary tale here. If the effect vanishes during the sweep, it is an artefact: log which cue *was* the bug, downgrade, and go to Step 10.

### Step 6 — Millikan re-audit

- Entry: a favoured-direction result exists (any run matching the hoped-for
  outcome).
- Do: re-audit the run *closest to your hoped-for value* hardest — that is the
  run the machinery waves through. Explicitly check: own cookie in the jar? cached response? own resource (A reading A, mislabelled as B)? sticky session bound to the wrong account? Re-run that closest run under maximum-suspicion conditions (fresh profile, B-owned fresh object, unambiguous session).
- Exit: the re-audited run is recorded with the checks named. Results far from
  expected usually get scrutinised automatically; this step exists because near-expected results do not.

### Step 7 — Novel-success demand (cross-user claims only)

- Entry: claim asserts cross-user / cross-tenant effect.
- Do: require the claim to make something *else* come out right beyond the
  trigger that suggested it: a second victim-owned account, a second context (a different object type, tenant, or downstream consequence), or a chained consequence predicted in the pre-register record before it was run.
- Exit: the novel success is logged, or the claim is narrowed to what was
  actually shown. Not demanded of own-account-only claims — bound those explicitly instead (Fallbacks); do not inflate them into cross-user claims.

### Step 8 — Publish both kinds; report everything that could invalidate you

- Entry: testing has produced any result, favourable or not.
- Do: attach the kill-condition result if it occurred at any point during
  testing. List rival causes, alternatives eliminated **and how** (in reproducible detail), and every detail that could throw doubt on your interpretation — next to the supporting evidence, so a reader can verify the eliminations themselves. Give the reader the whole judgement surface, not the slice that steers one way.
- Exit: kill-result log complete (occurred Y/N, action taken), rival-cause list
  present. Answer-dependent reporting — only the lucky run submitted — is prohibited by construction. If publication probability depends on the answer, you are making an argument, not reporting a result.

### Step 9 — Impact gate + Wesson line

- Entry: Steps 1–8 passed or limitations recorded.
- Do: (a) Impact gate: evaluate the security impact of the broken "no" beyond
  the discrepancy itself. A wrong-object response is a discrepancy; what data, action, or boundary crossing it actually buys is the impact. State both, separately. (b) Wesson line: one sentence stating what this proof does *not* show — the omitted condition under which the claim fails. Literally true but materially misleading framing destroys triage trust (own-data read ≠ cross-user read; header absence ≠ exploitable framing; read leak ≠ write).
- Exit: impact sentence and Wesson line both written. If you cannot write the
  Wesson line, you do not yet know what you proved.

### Step 10 — Shrinking-effect alarm (continuous check)

- Entry: any tightening step (4–6) has been run.
- Do: compare impact across tightenings — fresh browser, cleared cache,
  second account, owned victim-role account in a realistic session. If each tightening shrinks the effect toward zero, you are watching an artefact vanish (the Rhine pattern: effects that shrink as controls tighten were the uncontrolled cues, not a shy phenomenon). Calling repeatability an "irrelevant demand," or selecting only sessions/accounts/trainees that "work," is the stop signal — that is teaching result-getting, not integrity.
- Exit: effect is stable under tightening → claim stands at its bounded
  strength. Effect shrinks toward zero → downgrade and stop; log which cue or tightening killed it. Never cherry-pick only favourable sessions.

### Step 11 — Independent validator sign-off

- Entry: appendix drafted (Output artifact spec) with Steps 1–10 artefacts.
- Do: hand the claim + bound evidence to the separate triager/reporter pass
  (Gate zero). The validator re-checks from the evidence, not from your narrative: plane landed in whose session? controls attached? baseline before variable? cue sweep recorded? Wesson line? impact beyond discrepancy? The finder does not brief the validator's judgement, supply only favourable runs, or sit in the validation session as interpreter.
- Exit: validator verdict recorded *separately* from the finder claim
  (lands / killed-with-reason / bounded-downgrade), and a human has read final accuracy. Validator sign-off is owned here; the brief format is inline at Gate zero. A same-session self-sign-off does not satisfy this step.

### Fallbacks and proportionality

- If a control is impossible (no second owned account, no logged-out context
  the program permits), state that limitation *in the claim itself* and downgrade confidence explicitly. A bounded claim survives triage; an unbounded one does not.
- Own-account-only claims: state the bound in the claim ("proven only for the
  owner's own session") and run Steps 1–3 plus any controls the setup allows. Steps 5–7 apply at reduced force; the bound, not the missing cross-user proof, is the honest claim.
- Judgement beyond this protocol is allowed only if the deviation is logged
  with its reason (depart explicitly, never silently). An unlogged deviation is treated at review as a skipped step.

### 30-second pre-submit check

- [ ] Did a plane land? Whose data/action changed, in whose session, observed where?
- [ ] Negative controls attached (same-owner, wrong-owner, logged-out, cache-busted)?
- [ ] Baseline reproduced in my apparatus before the one-variable change?
- [ ] Unintended cues swept (cache/CDN/session/client hints)?
- [ ] Favoured-direction result re-audited (Millikan)?
- [ ] Kill result pre-committed — and reported if it occurred?
- [ ] Wesson line written: what this proof does not show?

## Obsidra execution mapping

Tool names below are the real Obsidra agent tools; use them in this order and do not invent IDs, exchanges, or bindings.

| Tool | Job in this protocol |
|---|---|
| `obsidra_test_account` | Gate zero / Steps 2–5: hold owned A and victim-role B accounts. Actions `list`/`get` confirm existence, `lease`/`lease_status`/`renew_lease`/`release_lease` manage distinct per-account leases, `save_session` records a verified session. Credential values are revealed only under the tool's explicit rules — plans and notes carry references, never secrets. |
| `traffic_search` | Steps 2–6: locate baseline, proof, and control exchanges. Requires a host; returns lightweight index entries (id/method/url/status/resp_len). Use `body_contains` (≥3 chars) for full-text search. Host + timestamp only narrow candidates — they never prove attribution. |
| `traffic_get` | Steps 2–9: open each candidate exchange and confirm the request/response really supports the conclusion, one by one. Oversized bodies appear as `@blob sha256:<hash>`; page through with `traffic_blob`. Quote the decisive lines in the appendix. |
| `oob_create` / `oob_hits` | Blind claims only (Steps 1, 7): where the victim-side effect is a server-side callback, mint a token with `oob_create`, embed its URL/host in the payload, then check `oob_hits`. No hit means not landed — a delivered payload is not proof. |
| `kb_search` / `kb_show` | Gate zero / Step 11 brief: look up known false-positive classes and proof discipline for this bug class before validating. `kb_search` returns briefs only (name the mechanism in the query, not the host); `kb_show` fetches the full entry by id. |
| `list_findings` / `list_facts` / `graph_overview` | Steps 1, 11: read the claim and its evidence compactly (finding/fact ids, class, severity, state) before opening detail. Exploration-node ids and asset ids are different id spaces — assets go through `list_assets`. |
| `node_detail` | Steps 8, 11: fetch the full content of the claim node and the execution record behind it, for the validator handoff. Do not validate from the compact gist alone. |
| `record_fact` | Steps 8, 10, 11: persist the kill log, control results, sweep outcome, and validator verdict as exploration facts (`summary` one sentence; `detail` the full artefact; `evidence` the one decisive line; `confidence` `observed` only when seen directly and truly exhausted, else `inferred`). Write negative conclusions honestly — a killed claim is a fact, not a deletion. |
| `add_hint` | Step 11 handoff: pass the claim to the separate triager/reporter pass with `traffic_refs` preserved (traffic id + role + note, in reproduction order). Never hand off text alone and drop existing traffic references. |
| `report_finding` | Only after Steps 1–11 pass. Bind verified traffic as `traffic_refs` with roles `baseline` / `proof` / `verification` / `supporting`. Omit or pass `[]` for TCP/no-packet cases and say why; never guess IDs, never re-probe merely to fill in traffic. |
| `get_finding_traffic` / `bind_finding_traffic` | Post-registration verification: `get_finding_traffic` reads the bound list and version for the standalone `finding_id` (not the exploration node id); `bind_finding_traffic` links confirmed refs in reproduction order with role + purpose note. Re-read after binding and pass the version actually read as `evidence_version` when writing the report. Do not re-create the finding to fix its evidence. |
| `set_surface_verdict` | Surface closure where that is the decision: record `verified` / `not_confirmed` / `out_of_budget` / `blocked` with a short evidence note (e.g. "effect vanished after cue 2 — shared cookie jar"). A kill landed here is a completed validation, not a failure to report. |

Validator independence in Obsidra terms: the finder worker writes the claim, binds/orders its traffic refs, and records its facts; the validator is a separate triager/reporter pass in a different session that re-reads the bound traffic with `traffic_search`/`traffic_get`, checks the appendix against Steps 1–10, and records its own verdict fact. The finder session's context, enthusiasm, and run selection are not inputs to that pass.

## Inline fillable artifacts

Copy these into your notes/record per claim. They are inline by design — no external template file is required. A section left blank means that part of the protocol has not been done.

### Artifact A — Pre-register & kill criteria (fill BEFORE running)

- **Claim/hypothesis:** ______
- **Pattern matched (System 1 label):** what pattern, what was absent from the
  pattern (auth context? tenant model? second account?): ______
- **Prediction:** if true, I will observe ______ in ______ session.
- **Proof marker:** whose data/action changes, observed where: ______
- **Falsifier / kill result:** ______ → action: stop ☐ / downgrade ☐ /
  pivot surface ☐ / escalate test ☐
- **Baseline (replicate X):** normal owner flow reproduced ☐ shape: ______
- **Single variable (vary Y):** ______ (everything else held)
- **Negative controls planned:** wrong-owner ☐ · logged-out ☐ · same-owner ☐ ·
  cache-busted repeat ☐
- **Timebox & decision point:** ______ at ______ → continue / quit by
  prospective test ("would I start today?"): ______
- **Publish-both commitment:** unfavourable result will be logged/submitted as: ______

Post-run: kill result occurred? Y/N → action taken: ______ · Favoured-direction result re-audited (Millikan)? ☐

### Artifact B — Young corridor sweep record (copy per finding)

Claim: ______ · Intended server-side path: ______

Eliminate one cue at a time; after each, record: still works? changed? gone?

| # | Cue eliminated | How (tool/session) | Result after elimination | Cue was load-bearing? |
|---|---|---|---|---|
| 1 | Browser cache / CDN edge | fresh profile, cache-bust, alternate edge | | |
| 2 | Sticky session / shared cookie jar | new browser profile, re-auth as B | | |
| 3 | Client-side state (localStorage, JS flags, disabled attrs) | fresh client, API-only replay | | |
| 4 | Referer/Origin/User-Agent regularity | varied headers, direct requests | | |
| 5 | Timing regularity / connection reuse | new connection, delayed/parallel variants | | |
| 6 | Shared test account / own-resource confusion (Millikan) | victim-owned second account, fresh object | | |
| 7 | Proxy/agent artifact (own injection, replay cache) | raw request path, second tool | | |
| 8 | Scanner/agent's own follow-up requests | disable auto-follow, manual trigger | | |

Exit: bug still lands after two independent cue-eliminations with negative controls attached ☐ → keep this sweep table in the appendix permanently. If effect shrank to zero during sweep: artefact — log which cue *was* the bug, downgrade, move on.

### Artifact C — Scope & validator brief (fill per target/run)

Finder brief (load before any testing):

- Program/policy URL loaded ☐ · In-scope assets: ______ · Out-of-scope: ______
- My accounts (owned, safe to test destructively): ______ · Never touch:
  third-party accounts/data
- Constraints: no destructive actions except on my own accounts ☐ · notes
  destination declared: ______ (always note tried / succeeded / failed)
- Mission inputs: credential references only (never secret values) ☐ ·
  business purpose ☐ · known parsers/libraries ☐ · prior reports on target ☐
- Crown jewels excluded from agent access: email ☐ · password manager ☐ ·
  other: ______

Validator brief (separate isolated pass; NOT briefed by the finder's enthusiasm):

- Posture: sceptical by default; "PoC or GTFO" — *might be vulnerable* is not
  a finding.
- Known FP classes for this bug class: ______ (e.g. CORS often FP; WAF-bypass
  alone ≠ finding; blind XSS needs actual trigger output)
- Golden examples per severity band attached ☐ · Exact report fields: ______
- Validator checks: plane landed (whose session)? · negative controls? ·
  baseline-before-variable? · cue sweep? · Wesson line? · impact beyond discrepancy?
- Validator verdict recorded separately from finder claim: ______ ·
  Human accuracy-read before submit ☐

## Worked example

Claim (scanner verdict): "IDOR — invoice leak." Pre-register: proof marker = B-owned invoice body returned in A's session, observed in the response of a bound exchange, and repeated for a second fresh B invoice (novel success, predicted before running). Kill result: same request with a fresh profile denies — then the claim dies.

- Plane: B's invoice data in A's session, observed in `traffic_get` response.
- Baseline X: A reads A's own invoice (200, A's marker fields) — shape recorded.
- Vary Y: change only the invoice ID to B's fresh invoice. Response returns
  B's fields in A's session.
- Controls: same-owner allowed (baseline); wrong-owner context denies an
  out-of-tenant ID; logged-out request denies; cache-busted repeat still leaks.
- Young sweep: CDN cache-bust (still leaks), fresh profile re-auth as A
  (still leaks), API-only replay (still leaks) — intended path only.
- Millikan: the first "leak" run shared A's cookie jar with the session that
  created B's invoice; re-audited fresh — own-cookie confusion ruled out.
- Wesson line: "Proves A-session read of B invoices created in this test
  tenant; does not show write/delete, other tenants, or invoices the attacker could not name an ID for."

Had the fresh-profile repeat denied, the honest artefact would read: "effect was the shared cookie jar (cue 2) — artefact, killed, claim withdrawn." That kill is logged with the same care as the leak would have been.

## Anti-patterns

- **Cargo-cult theatre:** perfect form (200 OK, reflection, scanner "critical"
  label, polished screenshot) treated as proof while no plane lands. The runway is not the landing.
- **Severity massage / implication laundering:** literally-true framing that
  conveys an unproven implication (own-data read sold as cross-user; header absence sold as exploitable), severity inflated by picturing the worst victim, or applications/impact invented to keep support flowing. State the Wesson line instead.
- **Favoured-direction leniency (Millikan creep):** auditing far-from-expected
  results hard and near-expected results not at all; accepting the run you hoped for because it matches.
- **Answer-dependent publication:** only the lucky run survives in notes;
  kill results, denials, and vanished effects quietly dropped.
- **Cross-apparatus proof:** their screenshot vs your curl, or staging baseline
  vs prod claim, presented as isolating your variable.
- **Selection by desired outcome:** choosing accounts, sessions, tests, or
  trainees because they produce the result; dismissing repeatability as an irrelevant demand when effects shrink.
- **Validator theatre:** the finder session validating itself, briefing its
  own validator, or supplying only favourable runs. Independence is structural (separate pass, bound evidence), not a signature.
- **Ignoring Young:** running the sweep once, finding the cues, then not
  keeping the criteria for the next test. Keep the table; future-you inherits it.
- **Resulting shortcut:** "it was accepted/paid once, so the validation was
  sound." Acceptance validates the report that was submitted, not the runs that were never attached.

## Output artifact spec

Every validated, killed, or downgraded claim produces a **validation appendix** containing exactly:

- Plane-check line (Step 1): victim-side effect + session + observation point.
- Baseline shape (Step 2) and one-variable diff (Step 3), with exchange IDs.
- Four negative controls attached (Step 4): same-owner, wrong-owner,
  logged-out, cache-busted repeat — each with its exchange ID or its recorded impossibility + claim bound.
- Young corridor sweep table (Step 5 / Artifact B), kept permanently.
- Millikan re-audit note (Step 6): what was checked on the favoured run.
- Novel-success result (Step 7) for cross-user claims, or the explicit
  own-account bound.
- Kill-result log (Step 8): occurred Y/N, action taken; rival causes and how
  each was eliminated.
- Impact beyond the discrepancy (Step 9a) and the Wesson line (Step 9b).
- Shrinking-effect verdict (Step 10): stable, or shrank → cue that was the bug.
- Validator verdict recorded separately (Step 11) + human accuracy-read ☐.
- Limitations and deviations, stated in the claim itself.

Filed in Obsidra as: appendix detail on the finding/fact record (`record_fact` detail / `report_finding` evidence), traffic bound in reproduction order with roles baseline/proof/verification/supporting via `report_finding` traffic_refs or `bind_finding_traffic`, read back with `get_finding_traffic`. Exit states are exactly three: **landed** on a victim-role account, **killed** with reason logged, or **downgraded** to an explicitly bounded claim. Never "submitted anyway."
