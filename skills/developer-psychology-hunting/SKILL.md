---
name: developer-psychology-hunting
description: "Use when mapping a new target, triaging fuzz or scanner output by response anomalies, predicting where a team likely got protections wrong, or assessing era and complexity fit before testing. Do NOT use when deciding whether to continue, quit, or submit (use probabilistic-hunt-decisions), validating a specific finding (use cargo-cult-validation), or on a single-host scope where recon machinery does not apply."
category: methodology
depends_on: []
---

# Developer-Psychology Hunting

Model the humans and constraints that built the system; measure responses
instead of eyeballing them. Protections fail predictably: unaudited legacy,
APIs without role-segregation frameworks, tier gates retrofitted on built
features, shadow infra from blocked paved roads, regex fixes under pressure.

Fidelity: faithful core = Haddix Ep.12/102 heat-map, developer model, and
auth matrix; Curry on seams and intuition only in stable environments;
Gardner on complexity arbitrage. Deterministic grading machinery (oracles,
unique keys, generator≠grader) is owned by `micro-agent-and-skill-builder`;
this skill owns the heat map, the developer model, and the anomaly triage
queue. Everything labelled [transfer] or [pack rule] is analyst synthesis,
not a speaker claim.

## Gate zero (before any testing, every target)

1. Confirm the exact host **and action** are in scope. Enumeration of an
   out-of-scope lookalike is not testing of it.
2. Use owned accounts only. In Obsidra, owned test accounts go through
   `obsidra_test_account` (engagement-authorised; the human approves reveal
   actions). Never test against a third party's account, session, or data.
3. Record the program's rules on fuzzing and automation rates **before**
   volume testing: allowed rate, concurrency, tool bans, retest permission
   after a fix. Write them down next to the heat map; a rate guessed from
   habit is a scope violation waiting to happen.
4. If any of 1–3 is unknown, stop and resolve it. Orientation is read-only
   until gate zero passes.

## When NOT to use

- Continue / quit / submit / allocate-time decisions after orientation —
  `probabilistic-hunt-decisions`.
- Validating one specific finding, PoC, scanner verdict, or agent claim —
  `cargo-cult-validation`.
- Single-host scopes: the recon machinery below (recursive keyword recon,
  surface generation) is invalidated when there is only one host. Use the
  heat map and auth model only.
- Designing a whole security programme (the CISO half of Haddix Ep.12).
  Out of scope here; this skill ends at heat map + developer model +
  anomaly triage setup.

## Inputs you need before step 1

- In-scope target with owned accounts (ideally two privilege levels plus a
  logged-out baseline).
- Traffic already captured, or a pass through the app as a real user to
  capture it. In Obsidra: `traffic_search` / `traffic_get` return captured
  requests — check captured traffic before re-firing the same URL by hand.
- Stack fingerprints (headers, JS, error pages) or an honest "unknown".
- The program rules from gate zero step 3.

If traffic capture is impossible (no access), bound every claim below to
the representations you do have and mark confidence accordingly.

## Step 1 — Walk the app like a user first (prerequisite, <1h)

Fuzzing blind before the user walkthrough is the ordering anti-pattern this
skill exists to prevent.

1. Configure everything: linked services, imported data, all device/feature
   types, every journey to the bottom of every list. The interesting
   setting is usually further down the list than the second entry.
2. Execute every function available to each role, including post-login
   settings/configuration and API integrations — the deep areas, not only
   the landing page.
3. Write down: purpose of the app, valuable data, core functionality, and
   the fringe features (dev APIs, webhooks, exports) that touch the core.
4. Record odd behaviour verbatim. Odd reports you later force-recreate are
   leads; odd behaviour you eyeball and forget is nothing.

Exit: you can explain the app like a user. If you cannot, you are not
oriented yet — do not fuzz.

## Step 2 — Heat map: inputs → bug classes → parser research

Do this before class testing. Checklists are the on-ramp, not the
destination.

### 2a. Dump every dynamic input

- From captured traffic (`traffic_search`), list every dynamic parameter
  and what was actually passed to it. POST data counts; so do GETs with
  large payloads/URLs and REST path parameters.
- Obsidra equivalent of a proxy dynamic-URL analysis:
  `canonical_surface_matrix` is the authoritative route/input inventory
  (untested object-ID and json_path/form inputs first). Use it as the dump
  when bound in your session; fall back to the traffic log.
- SPA limit (stated by Haddix himself): single-page apps do not yield to
  site-tree dynamic-URL analysis the same way. For SPAs, dump inputs from
  JS/API traffic instead (`js_inventory` for first-party bundles, then the
  API calls they make).

### 2b. Bucket inputs by type and route classes per bucket

| Input type observed | Bug classes to prioritise there | First research move |
|---|---|---|
| URL / path (incl. REST path params, redirect targets) | Parser differentials, path traversal, open redirect, SSRF-shaped fetch behaviour | Identify the URL/path parser; read its known bypass literature |
| Reflected text (search, profile fields, error echoes) | Output-context classes: XSS family appropriate to the exact context (HTML, attribute, JS, URL) | Pin the reflection context per location before choosing payloads |
| File upload (avatar, import, attachment) | Upload-parser classes: extension/content-type handling, archive extraction, stored-content rendering | Identify the upload handler chain (store → process → serve) |
| JSON / XML body or response | API / web-service mode: object- and function-level authorisation, type confusion, parser differentials between layers | Switch to API testing mode; map schema from traffic |
| Header / cookie influenced value (host, forwarded headers, language) | Routing/context classes where the value picks an upstream, a tenant, or an auth context | Trace where the value is consumed, not only where it is reflected |

Rules:

- One bucket cell = one input location × its classes. A generic payload
  list applied uniformly regardless of input type and stack is a red flag,
  not a method.
- Every cell carries an artefact citation (traffic id, header, JS file,
  error text) or is marked `unknown`. An uncited cell is a guess wearing a
  table's clothes.

### 2c. Graduate from checklist to parser research (three levels)

1. **Level 1 — checklist:** "URL parsed here → these classes can live
   here." Necessary, not sufficient.
2. **Level 2 — data-flow sense:** internalised feel for where the sketchy
   handling happens, earned from the step-1 walkthrough.
3. **Level 3 — technology specialist:** name the language/hosting/stack,
   infer the specific parser/library most likely handling that input, and
   pre-load prior bypass research for that parser. Hours per app are
   limited, so Level 3 knowledge must be loaded before the session, not
   discovered mid-fuzz.

Exit: every dynamic input bucketed, every bucket routed to classes, every
stack-identified bucket routed to named parser research — or explicitly
marked unknown with the fingerprint attempt recorded.

## Step 3 — Developer model (5 lines, artefact-cited)

Answer per target. Cite an observed artefact — header, JS bundle, error
page, doc, disclosed report — or mark the line `unknown`. Never hallucinate
org charts; predict behaviour from visible constraints and incentives.

Format (exactly five lines, recorded as a task fact in Obsidra via
`record_fact` where available):

```
1 Era/stack: <generation + evidence> → <which playbook era pays here>
2 Constraints: <legacy? acquired? blocked paved road? evidence>
3 Trust seams: <where trust changes hands: frontend→proxy→internal,
   dev→prod, signed→fetched; evidence>
4 Skipped complexity: <complex area prior testers likely avoided → priority>
5 Bet: <the one predicted weakness this model most strongly implies,
   stated testably>
```

Generational fit cuts both ways: "SQLi is extinct" usually means extinct
*in the cloud-first stacks you frequent*. Match your era of knowledge to
the target era — legacy wordlists and old classes for legacy estates,
tech-targeted lists for modern stacks.

### Situation → predicted weakness (use to fill lines 2–5)

| Situation | Predicted weakness | Where to look first |
|---|---|---|
| Legacy, closed-source, unaudited for years | Old vuln classes persist (SQLi/LFI-era bugs) | Old playbooks; legacy wordlists; error-based class discovery |
| API built by devs without a role-segregation framework | Missing object/function-level authorisation in APIs | Cross-account matrix (step 4) against every API function |
| Bureaucracy blocks the paved road (no modern CI/CD) | Rogue shadow infra on personal domains, public Jenkins/source | Recursive keyword recon (below); orphan domains |
| Acquisition rebranded, old systems left running | Live demos/portals with weaker lockdown than the flagship | COTS/demo replay (below); acquired-brand hostnames |
| Fix pressure, fastest patch wins | Regex/WAF string-block instead of structural fix | Pre-built bypass family; replay on "resolved" where permitted |
| Tier/paywall retrofitted after features built | Frontend-only gating over a working backend | Call paid-tier functions directly as free user |
| 40-hour pentest (or any prior hunter) already visited | Complex-looking areas were skipped by *everyone* — hunt there (complexity arbitrage) | The densest, scariest workflow; prior reports' negative space |
| Front-end proxies to internal services | Secondary-context traversal; leaked internal calls/keys in errors | `secondary-context-mapper` (payload depth stays with the specialists it names) |

If the five lines produce no testable prediction, say so in line 5
(`Bet: none — model too thin`) and probe creatively. Never stall
orientation waiting for perfect attribution, and never fill five lines
mechanically to look complete.

## Step 4 — Auth model: "what is making me me?"

1. Identify exactly how the app references the user: UUID vs session-token
   only vs email-as-identity vs randomised token — and how random. New
   features often add a second, weaker reference beside the strong one;
   that weaker reference is a prime suspect.
2. Build the cross-account matrix skeleton:
   - Rows: every dynamic function reachable in Account A.
   - Columns: repeat as Account B, logged out, and other-user session.
3. Create the second owned account and capture logged-out baselines now,
   before you need them mid-fuzz.
4. Spend a concentrated substitution block on it (Haddix's telling: ≈2h —
   swap numeric IDs, tamper UUIDs, try other users' sessions/areas, call
   admin functions directly as low user and unauthenticated). This class
   declined on classic config panels but shifted to APIs, where it ships
   widely wherever no framework enforces role segregation.

Exit: identity mechanism named with evidence, matrix skeleton exists,
both owned accounts captured. Hand the matrix rows to fuzzing as intents
(`add_intent`) in Obsidra rather than re-deriving them per session.

## Step 5 — Anomaly triage: S/S/W/L/R with tolerance

For every fuzz response, compare against a baseline (same request, benign
input, same session) on five axes: **S**tatus, **S**ize, **W**ords,
**L**ines, **R**eturn-time. Measure; do not eyeball bodies.

### Deviation definition [transfer operationalisation]

- A deviation is: the same request replayed differs from baseline
  **beyond volatile fields**. List volatile fields per target before
  fuzzing (timestamps, CSRF tokens, ads, request ids — whatever jitters).
  Jitter inside listed volatile fields is not a deviation; do not halt on
  it.
- Return-time deviation = order-of-magnitude change, not milliseconds.
  A parser visibly struggling (time blow-out) is a signal for
  parser-DoS and time-sensitive classes.
- Non-standard status → over-index. Size/words/lines jumps → possible
  error pages dumping internals. (Haddix's LFI chain started from a
  word-count anomaly on a minifier parameter.)

### Stop-and-reproduce rule

Any true deviation: **stop the fuzz run**, reproduce that single case,
learn which payload caused which deviation, only then resume volume.
Volume before cause is how the one real signal drowns in ten thousand
200s.

### Unique keys and deterministic grading

- Every fuzz request carries a unique key/hash, so "request 72 worked"
  maps back to the exact string. No key, no triage.
- Grade deterministically first: status/regex diff, or generated
  boolean-checker code ("true/false — is this the WAF page?"). Never let
  the generating model grade its own homework unchecked; full-body LLM
  judging is the last resort. The grading machinery itself is owned by
  `micro-agent-and-skill-builder`; this skill owns only the triage queue
  it feeds.
- Escape-diff pairs (send special char → resend escaped → diff;
  Backslash-Powered-Scanner style) are logged together with a
  pre-declared diff signature: 404? WAF page? slow? error shape?

### Anomaly log (inline — one row per deviation)

| Time | Request (method/page/param) | Payload/marker (unique key) | Status Δ | Size Δ | Words Δ | Lines Δ | Return-time Δ | Verdict: artefact / lead / finding | Reproduced? Cause learned? |
|---|---|---|---|---|---|---|---|---|---|---|

Rules:

- Shrinking effect under tighter controls → artefact suspect; log the
  tightening that shrank it.
- A row is closed only when reproduced with cause learned, or parked as
  artefact with the volatile-field/control evidence recorded.
- In Obsidra, record closed leads as facts (`record_fact`) and confirmed
  issues only via `report_finding` after `cargo-cult-validation` passes.
  This skill never promotes a log row to a finding by itself.

Exit: every true deviation reproduced or parked with cause learned.

## Step 6 — Target-choice rules

- **Recon generates at-bats, it does not find bugs.** Measure recon by
  surface generated (more apps), hacking by findings. Genuine template
  hits are rare and anecdotal ("once every six months" in Haddix's
  telling — a prior from one career, not a base rate). "Scanner/recon
  found bugs" is a conflation; refuse it in your own notes.
- **Single-host scope kills recon methods.** Do not run surface-generation
  machinery at a one-host program.
- **Prefer choke points over prestige.** A single failure with cascading
  impact beats a famous logo; size ≠ security (a robot coffee machine can
  be softer than an airline).
- **Depth on a dense core beats fringe-host sprawl.** Recon orients you
  in the architecture; then attack the core where valuable data and core
  functionality sit, and map which fringe features touch it.
- **Complexity arbitrage:** go where everyone else — including prior
  pentesters with a 40-hour budget — avoided because it looked hard.
  Avoiding complex scope *because* it looks hard is the exact inversion
  of this rule.
- **Gadget ledger:** log partial-access "gadgets" (a traversal that lands
  on pages but cannot yet leak code) as recognised payoffs and future
  chain links. This counters the 0-or-100 outcome spiral and keeps
  near-misses usable as chain links later.

## Sub-procedure A — Recursive keyword recon to closure

Use only when scope is multi-host and gate zero passes for enumeration.

1. Scope by **company keyword**, not by domain: allow-list the keyword.
2. Spider/browsing surface everything cross-linked to that keyword.
3. Select everything that surfaced; spider again.
4. Repeat until closure: a full pass with no new sites.
5. Content-discover the orphans: blank/abbreviated domains often hide
   forgotten systems (the yield is sibling domains never in any scope
   list).

Gate: confirm every surfaced domain is in program scope **before testing
beyond enumeration**. Surfacing a domain is recon; touching it is testing.

Worked shape: keyword spider → closure → orphan domain → forgotten system
(e.g. a self-bought CI server with public source, where the "paved road"
was blocked by process — the situation table above predicts exactly this).

## Sub-procedure B — COTS / demo replay

1. Identify off-the-shelf or acquired software the target runs, where a
   vendor demo exists or you can install your own instance (open-source,
   demo-available, SaaS, or purchasable).
2. Map it **authenticated in your own instance**: every URL/parameter,
   exported as a route list. Variants: read the source you bought
   (keyword grep), or pull vendor-uploaded Docker images of installed
   paid software to extract source locally even though a licence key is
   needed to run it.
3. Swap the domain to the target's instance and replay **unauthenticated**.
4. Confirm scope/rules for vendor artefacts and Docker-pulled source
   **first** — the source material presents this as technique, not legal
   advice.

Acquired-company demos still running under new branding are the usual
yield: weaker lockdown than the flagship product. When a chain lands
(e.g. portal takeover), over-prove impact exhaustively in the write-up —
under-proving is its own failure mode.

## Intuition discipline

- Trust pattern recognition only inside an environment where your
  predictions were repeatedly recorded and scored. Outside it, intuition
  is a story — re-verify.
- The sources relay a "five-day hump" anecdote (days of immersion in one
  target's idiosyncrasies sharpen recognition). Treat immersion stories
  as illustrative, not as a threshold: this skill claims **no day-count
  rule**. What is claimed: intuition is cached experience; outside its
  training distribution it misfires confidently.
- When behaviour starts drifting from your model, re-verify at the primary
  source (replay the request yourself) instead of defending the model.

## Red flags

- "Recon/scanner found bugs" conflation; template-hit expectations.
- Generic payload lists applied uniformly regardless of input type/stack.
- Eyeballing bodies instead of diffing S/S/W/L/R; halting on
  volatile-field jitter (or never halting at all).
- Avoiding complex scope *because* it looks hard.
- Developer-model lines with no cited artefact, or invented org charts.
- Fuzzing before the user walkthrough; volume before cause.
- Testing a surfaced domain that scope confirmation never covered.

## Output required

1. **Heat map:** input buckets → candidate classes → parser research,
   every cell artefact-cited or marked unknown.
2. **Developer model:** the 5-line artefact-cited block from step 3.
3. **Auth matrix skeleton:** identity mechanism + Account A rows ×
   B / logged-out / other-user columns.
4. **Anomaly log rows:** one per true deviation, closed per step 5 rules.
5. **Gate-zero record:** scope confirmation + fuzzing/automation rules.

No artefact, no "oriented". A target you cannot heat-map, model, and
matrix is a target you have not finished orienting on — say which output
is missing instead of proceeding on vibes.

## Fallbacks

- **Stack unidentifiable:** fingerprint from errors/headers/JS as far as
  you can, then proceed with input-type routing alone (step 2b without
  2c-Level 3). Input-type routing still pays; parser research is the
  upgrade, not the entry fee.
- **No testable prediction from the developer model:** record `Bet: none`
  and probe creatively at the seams (step 3, line 3). Guide, not
  straitjacket — the model serves testing, never the reverse.
- **Sole host/no recon surface:** run steps 1–5, drop sub-procedure A
  entirely.
