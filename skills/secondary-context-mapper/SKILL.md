---
name: secondary-context-mapper
description: Use when an in-scope app's route may be reverse-proxied to a different internal service/auth context, a response leaks an internal call or key, or authorisation may check one parsed value while another is used — with owned accounts on both sides. Do NOT use for plain SSRF payload depth (ssrf), plain file-read/traversal payload depth (path-traversal-lfi-rfi), script-execution proof (xss), or any out-of-scope/unowned system.
category: methodology
depends_on: []
---

# Secondary-Context Mapper

> **Legal banner (mandatory, survives every step below):** Legal risk
> is real and unresolved; **good faith is not a guaranteed shield and
> not a legal safe harbour**; laws differ by jurisdiction. Nothing
> here is legal advice or an instruction to test out-of-scope
> systems. In-scope, owned accounts only.

## Overview

Split-service apps authorise you in one context and answer you from
another: front-end route → reverse-proxy hop → internal service →
answering auth context. "Secondary-context" bugs live at the hops
where that context changes — a traversal that lands in a different
service, an internal call/key leaking into your response, or an
authoriser checking a parsed value while a second request uses the
raw one. Map the hops first, reproduce the trusted flow, then test
one seam at a time with your own data.

Fidelity: core = Curry's secondary-context method (split services
behind proxies; leaked internal calls; not-self-call verification;
checked-vs-used differentials; encoding enumeration; gadget ledger).
This skill owns only the context-mapping entry moves. Payload depth
hands off: server-fetch/OOB proof → `ssrf`; traversal/file-read
tables → `path-traversal-lfi-rfi`; script execution → `xss`.
`[synthesis]` marks connective/pacing material added for Obsidra
execution; `[reported heuristic]` marks episode claims carried as
reported, not endorsed thresholds.

## Gate zero — legal + scope, before step 1

Any unchecked box = do not proceed on that asset.

- [ ] **Written scope:** exact hosts/apps/features in programme policy.
  Dev/non-prod included **only if explicitly listed** — recon colour
  about dev vs prod hosts is orientation, not permission.
- [ ] **Owned accounts:** at least two accounts you own/control for
  differentials, plus your own API keys for documented-flow
  reproduction. No victim accounts, no third-party credentials, never
  use a leaked third party's key (own/org-internal material only).
- [ ] **Stop rules recorded:** on any unlimited-balance/money-movement
  signal → stop at minimum proof on your own account, never withdraw,
  report immediately and keep communicating. On any scope suspicion →
  stop, ask programme in writing, wait.
- [ ] **Automation permission:** guessing/brute-force/enumeration only
  where programme explicitly permits it. A target that discouraged
  brute force in an episode anecdote is reported history, not a
  recommendation. "Good intent" never overrides a written rule.
- [ ] **Legal banner acknowledged** (top of this skill): good faith is
  not a safe harbour; laws differ by jurisdiction; this is not legal
  advice.
- [ ] **Notes destination ready:** searchable gadget ledger (Obsidra:
  `record_fact` detail + `kb_add`, Step 10) and a named owner route
  for specific-question blockers.

Exit criterion: Gate-zero sheet exists (scope lines, own-account hash
names A/B never credentials, stop rules, automation yes/no) as the
header of the context-map fact.

## When NOT to use

- Out-of-scope/unowned assets, dev/non-prod not explicitly listed, or
  any test needing a third-party account — hard stop; ask in writing
  or walk away.
- Programme forbids the probe class (e.g. brute force discouraged):
  do not use this skill to rationalise it.
- No seam evidence (no proxy/service split indicated anywhere):
  there is no second context to map; go to `attack-vector-ideation`
  to manufacture one, or pick another surface.
- Plain payload depth already confirmed (you *know* it fetches a URL /
  reads a file / executes script): hand off to `ssrf` /
  `path-traversal-lfi-rfi` / `xss` for proof tables; this skill's job
  (which context answered?) is done.
- Money-movement primitive found: this skill continues only to
  minimum proof on your own account, then disclose (Step 10). Never
  withdraw, never exercise someone else's balance.

## Procedure

### Step 1 — Orientation recon, in-scope only

Map dev/prod hosts, Swagger-visible domains, core vs fringe surfaces
from `traffic_search`, `js_inventory`, `graph_overview`,
`hunt_memory` (host + root_domain). Use recon only for the
architecture picture; aim effort at the densest *in-scope core*
functionality, not fringe hosts. Target-choice heuristics from the
source, `[reported heuristic]`: prefer choke points (single point of
failure cascading to many users; widely embedded third-party widgets;
image-optimiser endpoints present on many sites); ignore company
prestige/size as a security signal.

Exit criterion: candidate core routes listed, each tagged
in-scope-confirmed / out-of-scope (never probed).

### Step 2 — Build the context map

For each core route record one row of the context-map table
(below): front-end route → proxy hop → internal service
(HTTP/gRPC/Kafka as documented/observed) → answering auth context.
Mark candidate seams (every forwarding hop is a new authorisation
context). Seed name guesses from the front-end's own conventions —
`account` vs `account ID`, camelCase vs snake_case, `v1`/`v2` —
observed in `js_inventory`/`traffic_get`, never invented from a
wordlist first.

Obsidra execution: `traffic_search` per route (`traffic_get(id)` for
raw exchanges), `browser_session` `audit_identity` per profile slot
to prove which identity a lease holds, `insert_assets` for each new
in-scope hop/service, map persisted in one merged `record_fact`
detail (update it as hops are confirmed; summary stays one line).

Exit criterion: every core route has a hop chain with evidence links
(traffic id / JS artefact / doc line), or is marked `hop unknown —
probe in Step 5`.

### Step 3 — Reproduce the documented flow until you know the trusted input

Use the product as intended with your own account/keys until you can
state what the developer must be reading: which IDs, fetched JSON,
signed URLs. Sources: developer docs/documented API, Swagger if in
scope, and your own recorded traffic. Write the trust inputs down.
Identify the *single* trusted input the back-end takes from
front-end/developer on faith.

Exit criterion: documented-flow note names the trusted input(s) and
the baseline artefact (own-object response shape) for contrast.

### Step 4 — Replace one trusted input with your own test data

Substitute exactly that one input with yours (your JSON, your URL,
your IDs — synthetic markers). Observe whether the app acts on it
with its own authority. Order: **own host first, supplied URL
second** (source shape: a screenshot feature signed/screenshot a
supplied URL after the tester first proved behaviour against his
own host; never start by pointing it at anyone else's asset).
One variable vs Step-3 baseline; second owned session as control.

Exit criterion: verdict per input — acted-with-own-authority (seam
candidate → Step 5/6), ignored/enforced (negative logged), BLOCKED
(feature needs unowned input — park, do not improvise a victim).

### Step 5 — Probe the seam: plain first

On authorised endpoints with own accounts only. Plain probes first
(`../`, `..\\`, `%2e%2e%2f`-style shapes; payload tables owned by
`path-traversal-lfi-rfi`/`ssrf` — this skill decides *where*, they
decide *with what*). Seed path/segment guesses from Step-2 naming
conventions before any wordlist. Watch every response for a leaked
internal call (hostnames, internal paths, `APIkey=`-shaped params,
stack traces naming internal services): a leak changes your context
(one user → a global service key in the source's host example) —
record the leaked shape as evidence; never *use* a third party's
key. Enumeration/guessing volume only where Gate zero permits
automation; otherwise hand-probe the few convention-seeded
candidates.

Exit criterion: probe log rows (request shape, session A/B/logged-out,
response verdict) or an honest "no seam response" negative.

### Step 6 — Verify not-self-call (mandatory before celebrating)

Prove the response is **not your own normal API request condensed
back**. Compare against your Step-3 baseline via `traffic_get` on
both exchanges: different service/context, different data source, or
different authority must be visible, not assumed. If it is your own
endpoint echoed back, log gadget/negative and move on — skipping
this check is the artefact risk. A claimed context switch that does
not survive this step is a kill decision, written down.

Exit criterion: not-self-call verdict with the two traffic ids cited
(baseline vs probe), or context claim withdrawn.

### Step 7 — Encoding enumeration (only if plain fails, only if permitted)

Ladder, recording every byte tried *at this seam* in the probe log:
plain → whitespace/tab (`%09` sometimes worked on .NET-style stacks
`[reported, uncertain detail]`) → `%00`–`%FF` before the slash
(a character may be stripped when transacted to the next API, then
collapse the traversal — that collapse *is* a checked-vs-used seam)
→ separator interleavings (source shape: spaced/interleaved
segments evaded a WAF blocking repeated separators; exact payload
ASR-garbled `[uncertain]`) → Unicode look-alike normalisation
variants (borrow a normalisation table mapping standard chars to
look-alikes; same class as a Turkish-dotless-i email-confusion bug
cited by the hosts). In Obsidra: single-variable `http_request` /
`http_session` probes per candidate (no bulk-intruder tool is
claimed — volume discipline is `[synthesis]`); `oob_create`/
`oob_hits` when the primitive turns out server-fetch (`ssrf` handoff).

Exit criterion: ladder logged with per-byte negatives; stop at
programme rate/automation limits — a logged negative ladder is a
valid outcome, an unlogged fuzz is not.

### Step 8 — Checked-vs-used differentials (own A/B accounts)

Test from the catalogue below; log checked value beside used value
for every row (columns in catalogue). Standing probe: *provide both
values, see which wins* — put your ID in one parameter source and
the test value in the other; modern frameworks unifying GET/POST
sources make the split itself the signal. All values synthetic or
your own A/B objects; cross-account reads only between accounts you
own (A reads B's *own test object* to prove the boundary, then stop).

Exit criterion: differential table complete — each row winner known
(checked / used / neither-enforced) or marked not-applicable with
reason.

### Step 9 — Blind seam? Build the conditional mind-map

When no leaked responses arrive (common): build a per-target map of
conditionals from differential behavioural probing — vary one input
character/placement at a time, record response *shape* changes, and
infer which parser/context handled it. Log negatives as map edges
("`$` inert here, `&` splits there" — shape from source anecdote of
six hours stuck on exactly this). `[synthesis pacing]` timebox the
map-building; intuition guesses are trusted only where predictions
were recorded and scored against this target's stable behaviour.
The source's "five-day hump" (Curry relaying Justin quoting Frans
Rosen: push past ~5 days on one target and its habits become
readable) is a `[reported heuristic]`, not a threshold — and any
intuition is re-verified the moment target behaviour changes.

Exit criterion: mind-map fact written (conditionals + negatives), or
seam declared blind-and-parked with the probing log attached.

### Step 10 — Gadget ledger, specific-question routing, disclose/kill

- Log every partial gadget (route/JS fragment/traversal shape/
  leaked-call shape, why-it-matters) to the ledger same-session:
  `record_fact` detail section + reusable technique via `kb_add`;
  dead ends enter `hunt_memory` automatically via negative facts.
  No gadget ledger, no completion claim.
- Blocker outside your skill: send **one specific question** to its
  owner (in Obsidra: an `add_intent` naming the sub-problem for the
  planner/worker route, or a fact handoff) instead of grinding;
  absorb the skill after; credit contributors in the report.
- Decide on evidence: context switch proven → `report_finding` with
  Step-6 traffic pair bound as proof (multi-hop → also
  `record_chain_checkpoint`). Not proven → written kill decision in
  the ledger. Disclose immediately through the programme contact
  with fix guidance; money-movement: minimum proof, never withdraw,
  keep communicating until fixed.

Exit criterion: disclosure sent same day as verification, or kill
decision logged; ledger updated; Gate zero re-verified at exit.

## Inline tables

### Context-map table (one row per route)

| Front-end route | Proxy hop (evidence) | Internal service | Answering auth context | Seam / trust change | Evidence (traffic id · JS · doc) | Account used |
|---|---|---|---|---|---|---|
| `/shot?account=…` | none observed | screenshot svc (HTTP) | signed master token | route trusts `url` param; signer = service authority | traffic #… · js_inventory · docs §… | A (own) |
| | | | | | | |

Rules: `hop unknown` is a legal cell value — guessing a hop is not.
Every `auth context` entry must be earned by Step-3/4 evidence
(whoami response, signed artefact, distinct data source), not by
route naming.

### Checked-vs-used differential catalogue

Log per row: checked value · used value · source placement ·
winner · artefact. Test only rows the context map implicates.

| # | Differential | Shape (own A/B only) | What "winner = used" proves |
|---|---|---|---|
| 1 | Parsed-prefix vs raw | Authoriser parses integer prefix (`123abc` → `123`); second request uses raw string — probe `ownID%2f%2fownSecondObject` shape with owned objects | Check and use read different values; boundary crossed between them |
| 2 | GET vs POST source split | Own ID in GET, test value in POST (and reverse) — PHP-style `$_REQUEST` indifference vs single-source app logic `[source shape]` | Framework unification hides which source the authoriser read |
| 3 | Signed vs fetched URL | Feature signs/fetches a URL taken from supplied JSON; supply your own JSON document first (Step 4 order) | Trusted signer/fetcher acts on attacker-controlled document |
| 4 | Stripped-char collapse | `%00`–`%FF` byte before slash stripped at next API, traversal collapses only in second context | Two contexts parse the same segment differently |
| 5 | Normalisation mismatch | Unicode look-alike / dotless-i style variant accepted by one side, normalised by the other | Identity/path equality differs per context |
| 6 | Dev→prod mapping | Token/account minted in one environment presented to the other — **only if both environments are in written scope and both accounts are yours** | Shared secret/context across environments |

Row verdicts: enforced (checked = used, boundary holds — negative
logged) / split (used wins — candidate, needs Step 6 + impact) /
not-applicable (stack does not parse this way — say how you know).

### Module: flawed-regex allowlist audit (bbv037)

Merged from bbv037 (Sadeghipour/Langley workshop) `[fidelity: shapes
only — slide patterns not spoken; re-derive every pattern in the
target's regex engine]`. This module is catalogue row 1/5 made
mechanical: when the *checker* is a regex over a substring and the
*consumer* uses the whole value, a substring pass is a full bypass.

Inventory first: every regex that gates trust (postMessage `origin`
listeners, CORS origin checks, redirect/URL allowlists, SSRF URL
validators, email/domain validators, front-end JS validators) from
JS bundles, lawfully-held source, or observed behaviour — transcribe
each pattern **verbatim**, pin the engine (JS, Python, PHP/PCRE, Go
RE2 differ in anchoring/features), then audit slip-by-slip:

| # | Slip | Effect | Fix shape |
|---|---|---|---|
| 1 | Missing `^` | Trusted string may sit anywhere in the value (mid-URL, query string); the real host lives elsewhere | Anchor start |
| 2 | Missing `$` | Trusted prefix passes with attacker suffix glued on (`trusted.com.evil.com`; `…/path` glue when no `/` after host is required) | Anchor end; require `/`+path after host |
| 3 | Unescaped `.` | Any single character stands where a dot should — buy the one-char-substituted lookalike domain | Escape literal dots (`\.`) |
| 4 | Unbounded class/quantifier | `.*.` subdomain / `{16,}`-style counts admit QA/dev subdomains and shapes the author never meant | Name allowed subdomains/values explicitly; bound quantifiers |

Substring-pass = full-bypass pattern: the checker sees a regex pass;
the consumer uses the whole attacker value — origin header reflected
credentialed (CORS), URL fetched (SSRF) or redirected to, message
data sunk at the postMessage handler. Price what runs/reads/
redirects/fetches with the full value before claiming impact:
script executing in the trusted origin, `/api/me`-class theft,
SSRF to localhost via DNS or an on-site redirect hop. One minimal
controlled candidate per slip (suffix-glued host, one-char-substituted
dot host, embedded-in-query value, lookalike subdomain); register
only domains you control for browser proofs. Downstream proof depth
hands off: CORS credentialed read → `cors-misconfiguration`;
SSRF fetch craft → `ssrf`; redirect mechanics → `open-redirect`;
postMessage sink execution → `xs-leaks-client-side` / `xss`.
A substring pass the consumer never exploits is a negative, not a
finding — log it per pattern and move on.

Recon legs (passive, provenance recorded per artefact — URL/commit
or dump source; shaped secrets stay leads, liveness only inside the
issuing programme):

- **GitHub keyword-anchored search** (`<api|dev|…>.<domain>`): finds
  hosts behind wildcard certs enum tools cannot see, and returns
  leaking code as context (routes, username recipes, internal
  instance URLs).
- **GitHub domain-anchored content search** (`<domain>` + `/api`,
  version segments, GraphQL term, stack term): surfaces API routes
  and paths no OpenAPI/brute-force reaches.
- **Dump/code shape extraction**: regex by *value shape* over
  lawfully-held dumps (`=`-terminated params, `==` Base64 tails,
  `eyJ…` JWT prefix, AWS-key shapes, cookie/bearer values) — not
  keyword grep (`password` drowns); in code, sink-by-shape greps
  (`echo` + superglobal, `system` + user input) plus an inventory
  of **every regex in the codebase**, each then audited with the
  four slips above.

### Encoding ladder (Step 7 log format)

| Rung | Tried at seam (route + session) | Responses (verdict per shape) |
|---|---|---|
| Plain (`../`, `..\\`, `%2e%2e%2f`) | | |
| Whitespace/tab (`%09`, `%20`) | | |
| `%00`–`%FF` before slash | byte range: … | |
| Separator interleavings | | |
| Unicode look-alikes | table source: … | |

## Worked example (source shape — documented-flow replacement)

1. Gate zero: screenshot feature in scope; own account + own host;
   automation: manual probes only — recorded.
2. Context map: `/screenshot` → internal screenshot service; answers
   with service-signed URL (auth context = service, not user).
3. Documented flow reproduced: account site ID → server fetches site
   JSON → signs + screenshots URL inside the JSON. Trusted input
   identified: the fetched JSON / URL field.
4. Baseline: own site JSON, own host URL — signed screenshot forced.
5. Replace one input: own JSON hosted on own domain pointing at own
   second URL → behaviour confirmed with own data only.
6. Supplied-URL second: feature now screenshots the URL in *my*
   document — server authority applied to my input (seam).
7. Not-self-call: baseline (my direct API screenshot of own site)
   vs probe (server-signed fetch of document-supplied URL) —
   different traffic ids, different authority — survives.
8. Differential row 3 logged; gadget filed; handoff decision:
   server-fetch proof depth → `ssrf` if OOB proof needed.
9. Disclosure: route, JS artefact, why-it-matters, fix guidance
   (validate fetched-document URL ownership before signing).
10. Negative logged same session: direct ID traversal on account
    param re-called own endpoint — artefact, killed at Step 6.

## Obsidra execution mapping

Verified tool names in this deployment (`agent/tools*.go`, server
browser/http workbenches, subprobe allowlist):

| Mapper move | Obsidra execution |
|---|---|
| Route/hop discovery | `traffic_search` (host required; `body_contains` for internal-host/key shapes) → `traffic_get(id)`; `js_inventory` for naming conventions + request-origin JS |
| Identity per context | `browser_session` `open` (`profile_slot=account-a/account-b/unauth`) → `audit_identity`; `browser_snapshot`/`browser_evaluate` for rendered vs returned state |
| Baseline vs probe compare | paired `traffic_get` reads (Step-6 pair); volatile fields excluded from diff |
| Single-variable probes | `http_request` / `http_session` per shape; `browser_session` `navigate` when the seam needs a real browser flow |
| Surface registration | `insert_assets` per in-scope hop; `canonical_surface_matrix` endpoint×verb; `map_surface` |
| Prior seam attempts | `hunt_memory` (host, `only_dead_ends`/`only_worked`), `graph_overview`, `list_facts`, `node_detail(id)` |
| Technique lookup / reuse | `kb_search` by mechanism ("checked vs used", "parseInt prefix") → `kb_show(id)`; gadget techniques persisted with `kb_add` |
| Server-fetch proof | mint with `oob_create`, confirm with `oob_hits`, cite token + remote_addr — then `ssrf` owns depth |
| Write-back | one merged `record_fact` (context map + ledger in detail), `add_intent` per next hop/blocker, `report_finding` only with Step-6 pair bound, `record_chain_checkpoint` for multi-hop |

No Intruder-style bulk tool is named here because none was verified
in the toolset — enumeration (Step 7) is looped single-variable
probes within programme limits `[synthesis]`. Human
bookmarklet/match-and-replace moves translate to `browser_evaluate`
UI-state edits + `http_request` replay, as in `attack-vector-ideation`.

## Anti-patterns / failure modes

- Celebrating a traversal that merely re-calls your own endpoint
  (skipping Step 6 = artefact risk).
- Treating a leaked key/call as a finding without proving the
  context switch it enables — and *using* a third party's leaked key
  at all (hard stop; own material only).
- Testing dev→prod mapping where only one environment is in scope.
- "Good intent" invoked as permission; guessing/brute-forcing
  against an explicit programme rule; out-of-programme targets
  dressed up as research.
- Exercising a money-movement primitive past minimum proof
  (withdraw, transfer, spend) instead of stop-and-disclose.
- Exploiting past proof / testing found credentials (source
  cautionary tale: testing a scammer's leaked key drew a border
  detention — investigation actions can be misread; legal banner).
- Wordlist-first guessing before Step-2 naming conventions; bulk
  enumeration with no per-seam log.
- Trusting seam intuition in an unstable target, or treating the
  five-day hump as a threshold that licenses sloppy verification.
- Closing the session with findings in chat but no ledger entry —
  unsearchable notes guarantee the next session re-pays the cost.

## Output artifact spec

Persisted in the task graph, per target/route:

1. **Gate-zero sheet** — scope lines, own accounts A/B, stop rules,
   automation permission, legal banner acknowledged.
2. **Context map** — table above, evidence-linked per hop;
   `hop unknown` cells explicit. One merged `record_fact`, updated
   as hops confirm.
3. **Documented-flow note** — trusted input(s) named; Step-4
   replacement verdict per input (own data only).
4. **Probe log** — plain probes + encoding ladder (Step-7 table),
   per-request verdicts, negatives included.
5. **Not-self-call verification** — baseline vs probe traffic ids,
   verdict, or honest withdrawal of the context claim.
6. **Differential table** — catalogue rows tested: checked vs used,
   GET vs POST winner, per-row verdict.
7. **Blind-seam mind-map** (when Step 9 ran) — conditionals +
   logged negatives.
8. **Gadget ledger + collaboration log** — partial gadgets as
   chain links/payoffs; specific question → owner → answer →
   skill absorbed → credit line.
9. **Disclosure pack or kill decision** — report with fix guidance
   sent same day as verification, or written kill with reasons in
   the ledger. Gate zero re-verified at exit (everything tested
   was in written scope with owned accounts).

No context map and no gadget ledger, no completion claim. Departures
from this procedure are permitted only inside Gate zero + legal
banner, stated explicitly and logged in the ledger.
