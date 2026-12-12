---
name: attack-vector-ideation
description: Use when hunting a web app and stuck with no attack vectors, after days of testing with nothing found, or when a surface looks locked down by UI, roles, or paywalls and you need boundary differentials instead of more payloads. Do NOT use when you already have a reproduced finding to validate, or in the first hour of orientation on a brand-new target.
category: methodology
depends_on:
  - probabilistic-hunt-decisions
---

# Attack-Vector Ideation

## Overview

When vectors run out, stop inventing payloads. Inventory the application's
stated **"nos"** — things it says a user cannot do, cannot see, or cannot
reach from this role, tier, or UI state — then test each one
differentially: human vs hacker, documented vs actual, disabled vs
enabled, UI-rendered vs API-returned, account vs account, free vs paid.
Bugs live in the gap between a boundary as displayed and a boundary as
enforced. A "no" is a lead, not a bug: it becomes a candidate only after
the impact gate (below) passes.

Fidelity: core = Gardner's six differentials with Douglas Day's "nos" +
RBAC-matrix precursor; extensions = Haddix heat-map/auth-matrix/COTS
replay and Curry secondary-context seams. Items marked
`[synthesis]` are connective tissue added for Obsidra execution, not
source techniques. Pre-registration format is owned by
`probabilistic-hunt-decisions` (declared dependency); the five fields
are inlined in Step 9 so this skill still runs standalone.

## Gate zero — before any differential

Do not skip. Any unchecked box downgrades the affected differential to
BLOCKED, recorded — never guessed into existence.

- [ ] **Scope:** exact host + action confirmed in written programme scope
  for this task (`graph_overview` task_scope). Out-of-scope host found
  during mapping = record as out-of-scope fact, do not probe it.
- [ ] **Owned accounts only:** list every account/tier/role you actually
  hold and control (free-A, paid-B bought by you, second user in your
  own org, logged-out). Name the role model from observed behaviour
  first — actors may be different types (patient ≠ clinic), not tiers
  of one role. A paid tier you have not bought does not exist for
  Step 7; mark BLOCKED.
- [ ] **Programme rules read** on: paid-feature testing, multiple test
  accounts, invites/user-management, automation/rate limits. Record the
  answer before Steps 5–7. Creating extra free accounts is allowed only
  if rules permit it — check, record, never assume.
- [ ] **Synthetic markers only:** test objects named `TEST-PROBE-<n>`;
  clean up your own objects where reversible; courtesy rate.
- [ ] **Stop rules:** stop on any third-party data, any action affecting
  an account you do not own, any scope doubt (ask programme in writing
  or park it). Stop generating a candidate when its kill signal fires.
- [ ] **Prior work ingested:** `graph_overview`, `list_facts`,
  `list_findings`, `hunt_memory` (host + root_domain; read
  `only_dead_ends` and `only_worked`), `recall_learnings`. Do not
  re-walk recorded journeys; mark reused rows as prior evidence.

Exit criterion: an account inventory line per role/tier actually held,
programme-rule answers recorded, BLOCKED columns known by name.

## When NOT to use

- **First hour on a brand-new target:** orient first (human pass +
  docs pass in Steps 1–2 *are* the orientation; do not fuzz). If you
  cannot yet explain what the app is for, you are not stuck — you are
  new. Use the timed blocks in Step 10 only after orientation exists.
- **You already have a reproduced finding:** validate/report it
  (`cargo-cult-validation`); do not generate new vectors around it
  unless chaining is the explicit goal.
- **You have a concrete candidate with a proof marker already fired:**
  completing that proof is execution, not ideation. Return here only
  if it dies and you need a new direction.
- **No second account/tier obtainable and no docs to harvest:** run the
  degraded single-account mode (below), do not invent a comparator.

## Procedure

Default order is the taught order 1–6 (Steps 1, 2, 4, 5, 6, 7 below).
Least-privilege-first *within* RBAC testing (Step 6). The invite sprint
(Step 6, launch-pressure exception) overrides completeness ordering
only on a fresh SaaS launch racing duplicates.

### Step 1 — Human pass, proxy minimized (timeboxed)

Actions:
1. Enumerate the denominator first: nav/sitemap via `browser_session`
   (`open`/`profile_slot=account-a`, then `navigate`), `traffic_search`
   (host required), `canonical_surface_matrix`.
2. Close the traffic view; recorder on, unopened. Walk every journey
   like a user; configure filled/linked states with `TEST-PROBE-<n>`.
   Exhaust dropdowns/lists to the bottom in the timebox — interesting
   settings hide further down (source: full-read SSRF in special
   settings further down a device list).
3. Flag complex features `URL + why complex` — priority candidates.

Exit criterion: coverage `traversed / enumerated-at-start` (coverage
can be stated; completeness cannot) + surfaces seen. `record_fact`.

### Step 2 — Cannot-statement sweep

Actions:
1. Read *all* vendor prose discoverable from the app: docs, help/FAQ,
   forums, wikis, GitHub issues. No public repo → record + skip; never
   invent sources.
2. Harvest §A: `"X cannot…"`, limits, `"only available to…"`, masks,
   hidden features, odd behaviour dismissed as "just a bug"
   (`recreate forcibly?`).
3. Search issues: `security`/`disclosure`/`leak` + product terms from
   the docs. Obsidra: `browser_session`/`browser_snapshot` to read;
   `traffic_search` `body_contains` per term (≥3 chars) for captured.
4. Doc-vs-behaviour contradiction = report leverage (vendor violated
   its own standard). Quote verbatim (claim + source), no paraphrase.

Exit criterion: every claim has source + exact quote + differential.
Zero rows after a real sweep = recorded negative, not a payload cue.

### Step 3 — Heat-map + "what is making me me?" (setup, before firing)

Actions:
1. Dump dynamic inputs (`traffic_search`, prior days included), bucket:
   URL/path → parser/traversal/redirect · reflected → output-context ·
   upload → upload parser · JSON/XML → API mode. Table: endpoint |
   bucket | classes | evidence (traffic id).
2. Fingerprint stack (headers/JS/errors) first if unknown; only then
   stack→parser research (`kb_search` by mechanism → `kb_show`).
3. Own Cookie/`Authorization` via `traffic_get` (login exchange):
   classify UUID/session/email/numeric; entropy, expiry, JWT claims
   if token-shaped; re-login, compare. Haddix: "what is making me me?"

Exit criterion: heat-map written; identity in one line (type +
entropy/expiry + changes-on-relogin yes/no).

### Step 4 — Disabled vs enabled (greyed-out UI)

Actions:
1. Inventory greyed/non-editable/hidden elements into §B.
2. Re-enable *in the UI first* (`browser_evaluate` removes
   `disabled`/`hidden` — bookmarklet equivalent), walk like a human,
   hunt skippable steps. Walking teaches request format without
   fighting minified JS; "specifically disabled, and I used it" is
   report leverage.
3. Fallback only if that fails: `traffic_get` the suppressed shape,
   replay one variable via `http_request`/`http_session` (no
   match-and-replace tool exists — see mapping).

Exit criterion: per element flow-walked + skippable steps + request
in traffic. Backend-rejected = enforced "no": negative, move on.

### Step 5 — UI-rendered vs API-returned

Actions:
1. For the same object/account, diff `traffic_get` response fields
   against what `browser_snapshot` actually renders.
2. Classify every extra field: (a) data bundled for other surfaces,
   (b) legacy removed feature — check archived JS (`js_inventory` for
   current bundles; archived bundles via browser navigation to the
   archive), (c) hint for mutable fields / what objects store.
3. Special case — masked data: if UI shows last-4 SSN, first-char
   email, or similar intentional concealment, hunt the full value in
   the API. Leaking it defeats an explicit threat-model decision and
   is submittable without account takeover.

Exit criterion: §C rows complete per object (field, legacy?
archived-JS checked?, unmasked value obtainable?, impact gate).

### Step 6 — Cross-account diffs + RBAC matrix

Actions:
1. Chart as the highest-privilege account you own (typically your own
   org admin): browse every functionality; requests are already saved
   in recorded traffic — do not re-save by hand.
2. Build the matrix (template below): rows = roles incl.
   unauthenticated, each custom permission treated as its own role;
   columns = action/object per endpoint × verb. Fill *intended*
   allowed/denied before testing anything.
3. Staff-signal shortcut: find the client-side signal that identifies
   staff/support (JS constants, storage keys, token claims such as
   `role`/`tenant`/`isAdmin` — inspect via `browser_evaluate` and your
   own auth `traffic_get`) and replicate that signal on your *own*
   account (storage-set tools / replayed header via `http_session`)
   instead of reverse-engineering minified JS. Never apply a staff
   signal to anyone else's account.
4. Attack the richer surface as the poorer user, **least-privilege
   first, upward**, **per endpoint × verb**: guarded GET/modify with a
   missed DELETE is the classic cell. Use separate
   `browser_session` profile slots (`account-a`, `account-b`, `unauth`)
   and `audit_identity` to prove which identity each lease holds.
5. Report each violating cell as its own candidate (unauthenticated
   can read reports; manager can delete users = two findings).

Exit criterion: every cell has intended verdict + tested verdict or
BLOCKED; violating cells each have a Step-9 pre-registration.

**Launch-pressure exception — invite sprint (first ~30 min on a fresh
SaaS launch, dupe race only):** skip docs/full matrix initially; sprint
user-management → invites, in this order: (a) invite an existing user
of another org by known email — does pending-invite UI/API expose
their full name before acceptance? (own/controlled second org only);
(b) acceptance required? no-acceptance auto-join → (as your org admin)
email-change → password-reset chain; (c) iterable/modifiable invite
IDs on accept; (d) non-expiring invites still usable after
removal/rejoin; (e) client-controlled invite role field escalating
above the inviter's own role; (f) HTML injection via controllable name
field into the invite email template. Each check still passes the
impact gate; (a) and (f) alone are typically low. Outside a launch
dupe race, completeness beats speed — do not use this exception to
skip the matrix.

### Step 7 — Free vs paid (paywall differential)

Actions: paid A entitled; attempt same premium features as free B
(both owned, rules at Gate zero). Tier gates are commonly retrofitted
frontend exposure over built backend functionality — test backend
enforcement, not UI hiding. Record per feature (§E): A result, B
result, enforced yes/no.

Exit criterion: both tiers tested per feature, or BLOCKED labelled —
free-vs-logged-out is never a paid-vs-free diff.

### Step 8 — No-inversion moves + COTS replay (when the matrix implicates them)

- **Suspended-user reuse:** suspend your own second user; do their
  issued keys/credentials still authenticate?
- **Scoped-key escape:** own narrow key (search-only etc.) against
  endpoints/objects it was denied.
- **Hidden-datum elsewhere:** distinctive synthetic value in the hidden
  field of your controlled instance → `traffic_search` `body_contains`
  for an obscure endpoint leaking it.
- **No-inversion ≠ bug:** usability-only bypass (min-length) fails
  impact gate; drop (`no-impact — dropped`).
- **COTS/demo replay:** map your *own* demo/instance of same software,
  export routes, replay unauthenticated on in-scope target only
  (acquired firms keep old demos live).

Exit criterion: each inversion outcome recorded (works/rejected/
BLOCKED) in §A/§D.

### Step 9 — Pre-register, then fire one variable at a time

For every surviving candidate, *before* firing, record (format owned
by `probabilistic-hunt-decisions`; fields inlined here):

| Field | Write exactly |
|---|---|
| Prediction | proof marker that will occur (whose data/action changes, in which session) |
| Proof marker | reproducible artefact on owned accounts — not just a changed response |
| Falsifier → action | observation that kills it, and the stop/pivot it triggers |
| Baseline | unchanged own-object request replayed 2–3× first; exclude volatile fields (timestamps/CSRF/ads) from diffs |
| Single variable | the one thing changed vs baseline |
| Controls | second account/session contrast expected if real |
| Timebox | minutes/hours, then kill/park decision |

Then: baseline, vary one thing, compare. Fuzzing only here + only if
permitted: unique key/request, compare Status/Size/Words/Lines/Time
vs baseline (time: order-of-magnitude). Else manual replay only.
Survivor → `add_intent` (prediction + marker + kill in text); dead →
`record_fact` negative (`hunt_memory` learns it).

Exit criterion: nothing fired unwritten; each candidate ends
reproduced / killed-by-falsifier / parked-with-reason.

### Step 10 — Decide by criteria + impact gate, not sunk cost

Impact gate (mandatory, per broken "no", answer all three):
1. Whose data/action changes — own account only, or another user's?
2. Provable artefact beyond a changed response (object state, second
   session seeing it, extracted value)?
3. Security property actually defeated (confidentiality/integrity/
   trust), or usability guidance bypassed?
No consequence → curiosity: drop, record, do not submit hoping.

Decision: strongest reproduced anomaly → `report_finding`. Nothing
reproduced → park inventories (reusable via `record_fact`/
`node_detail`); record "would I start this today?" + reason
(thinking about quitting ≈ already late). `[synthesis]` pacing:
0:00–0:15 human · 0:15–0:30 docs · 0:30–0:50 heat-map · 0:50–1:20
differentials · 1:20–1:45 pre-registered · 1:45–2:00 decide.
New-target orientation = Steps 1–3 + top-10 "nos" listed.

## Degraded single-account mode

Use when Gate-zero inventory shows one owned account, no paid tier:
- Columns: **A** (you) · **A2** (same account, second fresh session —
  proves session behaviour, *not* cross-user authz) · **logged-out**.
  Column B (different user) = BLOCKED in every artifact.
- Paid differential degrades to free-A / logged-out attempts measured
  against docs/pricing claims and JS bundle strings — an
  access-control observation, never a paid-vs-free diff.
- Decision gate degrades to: anomaly reproduced in A **and** A2 with
  logged-out contrast recorded. Candidates needing a second user park
  as `single-account-unproven`, limitation written down.
- BLOCKED ≠ tested. Never write "enforced" for a column you could
  not run.

## Inline tables

### Nos-inventory schema (mandatory artifact — create inline per target)

Owner account: ______ · Privileged/paid account: ______ · Date: ______

§A Cannot statements & stated limits (docs/forums/issues/wikis)

| # | Source (URL/doc) | Exact claim ("X cannot…/limit is…") | Differential test | Impact if broken? | Result |
|---|---|---|---|---|---|
| 1 | | | | | |

Search terms used: security · disclosure · leak · \<product terms\>.
Odd behaviour dismissed as "just a bug" (recreate forcibly?): ______

§B Disabled/hidden UI: | Element (page) | Disabled/hidden how |
Re-enabled via | Flow walked? Skippable steps? | Result |

§C API-not-in-UI & masked data: | Object/endpoint | Field in API,
absent/masked in UI | Legacy? (archived JS checked) | Unmasked value
obtainable? | Impact gate |

§D RBAC matrix — see worked mini-example below.
§E Paywall pairs: | Premium feature | Paid A result | Free B result |
Backend-enforced? |
§F Human-pass coverage: journeys/config states walked: ______ ·
device/feature types skipped initially, later exhausted: ______

### RBAC matrix — worked mini-example (illustrative shape)

Intended = what the role *should* be able to do; fill before testing.
✓ allowed · ✗ denied · cell verdict appended after testing.

| Action/object | Admin (own org) | Manager | Paid user | Free user | Other-user B | Logged-out |
|---|---|---|---|---|---|---|
| List org members (GET) | ✓ | ✓ | ✓ own org | ✓ own org | ✗ | ✗ |
| Invite member (POST) | ✓ | ✓ | ✓ own org | ✗ | ✗ | ✗ |
| Set invite role=admin | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| Delete member (DELETE) | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| Export reports (GET) | ✓ | ✓ | ✓ paid | ✗ | ✗ | ✗ |
| Read report by ID (GET) | ✓ | ✓ own | ✓ own | ✓ own | ✗ | ✗ |

Worked verdicts (shape only): `Free user / Export reports` tested →
200 + own-org file = intended ✗ violated → candidate, report
separately. `Manager / Delete member` DELETE → 403 = enforced,
negative recorded. `Logged-out / Read report by ID` never tested
(no B) → BLOCKED, not "enforced". Least-privilege-first order:
logged-out → free → other-user B → paid → manager → admin.

### Seams checklist — probe only those the inventory implicates

Not all by default. One manipulation + proof marker per seam; payload
depth hands off to the class skill (`ssrf`, `xss`, `path-traversal-lfi-rfi`).

- [ ] Any ID appearing in a request (substitute own second object)
- [ ] Reflection into a JS context (output-context check)
- [ ] URL parsers (host/path splitting differentials)
- [ ] Signed tokens/values — break their syntax, observe parse path
- [ ] Structured/XML parsers (field/type confusion)
- [ ] SDK-to-backend / cross-service auth transitions
- [ ] `postMessage` handlers (origin + message trust)
- [ ] † Import-from-URL / webhook URL fields (server fetches your URL —
  own host first; proof via `oob_create`/`oob_hits`)
- [ ] † Checked-value ≠ used-value splits (parsed vs raw; GET vs POST
  placement) — full ownership: `secondary-context-mapper`
- [ ] † Front-end → proxy → internal-service context change
- [ ] Suspended/removed user's credentials still valid (Step 8)
- [ ] Scoped key used outside its scope (Step 8)
- [ ] Request-origin tracing: from one live request, find the JS that
  issued it (`js_inventory` + `traffic_get`), pattern-search the JS
  corpus for *every* request-sending path incl. commented-out code —
  then test server-side reachability; never presume commented = live

† = Curry-derived seams (secondary contexts); the rest follow
Gardner's seam list. `[synthesis]` grouping into one checklist.

## Worked example (composite of source shapes — SaaS invite sprint)

1. Gate zero: free trial in scope; own orgs Org-A (admin), Org-B
   (second owned user); multiple accounts permitted — recorded.
2. Human pass 0:15: invite flow walked; coverage 14/16 journeys.
3. Docs §A row 4: "Invitations expire in 7 days and can be revoked."
4. RBAC §D: Manager intended ✗ set invite role; Free intended ✗ invite.
5. Sprint check (e): as Free user in own org, invite request edited —
   `role:"member"` → `role:"admin"` — one variable vs baseline.
6. Baseline (own-org member invite) replayed ×3; volatile excluded.
7. Pre-registered prediction: invited second owned account joins
   Org-A with admin role; falsifier: 403 or role clamped to member.
8. Result: joins as admin → proof artefact = Org-B session shows
   admin UI + member list of Org-A. Impact gate: another user's
   (owned) organisation boundary crossed — pass.
9. Per-cell candidates filed separately: role-escalation cell;
   then check (d) revoked invite reuse as its own Step-9 cycle.
10. Negative recorded: check (a) pending name exposed only own org —
    enforced, `record_fact` negative for `hunt_memory` to learn.

## Obsidra execution mapping

Verified tool names in this deployment (`agent/tools*.go`, server
browser/http workbenches, subprobe allowlist):

| Ideation move | Obsidra execution |
|---|---|
| Proxy history / sitemap | `traffic_search` (host required; raise `limit`; `body_contains` ≥3 chars) → `traffic_get(id)` → `traffic_blob(hash)` for oversized bodies |
| Human pass | `browser_session` `open` (`profile_slot=account-a`, capture-proxy) → `navigate`; `browser_snapshot` for rendered state; `audit_identity` proves lease identity |
| Bookmarklet un-disable | `browser_evaluate` removing `disabled`/`hidden`, then walk UI. No match-and-replace tool exists — request-level fallback = `traffic_get` shape + one-variable `http_request`/`http_session` replay `[synthesis translation, technique preserved]` |
| Burp history Ctrl-F for hidden datum | `traffic_search` with `body_contains="<synthetic value>"` |
| Analyse-Target dynamic list | `traffic_search` enumeration + buckets (Step 3); `canonical_surface_matrix` for endpoint×verb grid; `map_surface` for surface registration |
| JS corpus / archived JS | `js_inventory`; archived bundles via browser navigation (read-only research) |
| Prior days / memory | `graph_overview`, `list_facts`, `list_findings`, `node_detail(id)`, `hunt_memory`, `recall_learnings` |
| Technique lookup | `kb_search` (mechanism keywords) → `kb_show(id)`; persist reusable wins with `kb_add` |
| Blind-sink proof | `oob_create` token in payload → `oob_hits`; cite token + remote_addr |
| Write-back | `record_fact` (one merged fact per intent default), `add_intent` per surviving candidate, `insert_assets` for new in-scope assets, `report_finding` only on reproduced proof, `record_chain_checkpoint` for multi-hop chains |

Planner use: surviving rows become `add_intent` texts (prediction +
marker + kill); workers run one cell; no approval without
pre-registration.

## Anti-patterns / failure modes

- "Fuzz harder" as plan; hack-first tunnel vision (traffic/JS before
  understanding app); testing only first list options.
- Assuming disabled button/mask/paywall = backend control (all are
  frontend presentations until Steps 4/5/7 prove enforcement).
- "No" = bug automatically (usability bypasses fail impact gate);
  RBAC tested only from privileged account; authz uniform across
  verbs (guarded GET, missed DELETE).
- Fighting minified JS instead of UI re-enable; refusing a cheap
  owned tier that unlocks the paywall diff (rules permitting).
- Guessing missing roles/tiers; writing BLOCKED as "enforced";
  firing before pre-registration; stopping at one blocked diff.

## Output artifact spec

Per target, persisted in the task graph (not chat):

1. **Nos inventory (§A–§F above)** — one `record_fact` per intent
   (summary = one line; full tables in detail), superseded rows
   updated by new facts, retrievable via `list_facts`/`node_detail`.
   Each row: claim + source quote | differential | impact verdict |
   result (candidate / enforced-negative / BLOCKED / dropped-no-impact).
2. **Heat map** (endpoint | bucket | classes | evidence traffic id).
3. **RBAC matrix** (intended vs tested per cell, BLOCKED explicit).
4. **Pre-registration per surviving candidate** (Step 9 fields) —
   carried in its `add_intent` text; reproduced proof → `report_finding`
   with bound traffic; killed → negative fact.
5. **Coverage statement** (journeys traversed / enumerated) and
   **decision record** (continue / park / quit + reason; degraded-mode
   candidates labelled `single-account-unproven`).
6. **Deviations log** — departures stated in inventory detail with
   reason (generator, not straitjacket; unlogged departure fails).

No inventory, no completion claim for a stuck-session rescue.
