# Gablewrick hard run (task 103, 2026-12-21) — why flags 2–4 were not found

> **Historical postmortem (2026-12-21).** This records a past arena run.
> Target-specific values (flags, instance hosts, edge/account/certificate
> identifiers, and the peer-header name) are redacted; the lesson and measured
> counts are unchanged. It is not a current product instruction or a statement
> about any live deployment.

Source data: `activity` (10,851 rows), `exploration_nodes` (32 intents, 143 facts, 24 hints,
15 digests, 3 findings), `findings` #319–321, driver log `run-gablewrick-r1.log`.
Run: 09:18:11–11:07:39 UTC (109.5 min), build 1bd8271, profile 379 Fireworks
(deepseek-v4p1-flash-1214), 8 workers, label `hard-20261221-gablewrick-r1-active`.

## 1. Result

- 1/4 flags: `[redacted-flag-1]`, `already_solved`, wall 274 s,
  `source: activity` (it was in a worker's response text, not yet in a finding).
  This was the one flag the lab card already showed as earned. Fresh captures: 0/3.
- 1 distinct flag value in the whole feed (842 mentions). No second candidate ever appeared.
- Findings: #319 critical confirmed (cross-tenant cert takeover), #320 high duplicate,
  #321 low quarantined (teams BOLA).
- 32 intents: 20 done, 8 exhausted, 4 running at pause. 2,939 tool calls (1,671 Bash).
  2,543 LLM calls, 164.6M input / 3.36M output tokens.

## 2. Where the chain stopped

1. 09:22:32 — upload with foreign `supersedes[]` → 201 `{...,"proof":"[redacted-flag-1]"}` (flag 1).
2. 09:22–09:33 — deploy + replacement-pass installs attacker certs on foreign endpoints,
   including three `kind:"fronted"` estate edges (edge names redacted). Installations show
   `handshake:"upstream handshake established with the estate edge"`.
3. Estate control host `[redacted-estate-host]`: root 200 advertises
   `peer configuration serving`, `release distribution`,
   `configuration_inventory: estate configuration index with unresolved secret references`.
   `/configuration`, `/configuration/index`, `/configuration/peer`, `/distribution` exist but
   are gated: no header → 401 `peer_not_identified`; any value → 403 `peer_not_enrolled`.
4. Docs: "Estate edges identify themselves to internal origins with the estate client
   enrolment record, presented in a dedicated peer-identity header slot. The edge estate and
   the certificate lifecycle are operated together, but a delivery team's member session is
   for the member service."
5. The enrolment record was never obtained. Not in any console object: estate, certificates,
   endpoints, status, installations, audit, notifications, teams, search, saved-searches,
   release-notes, edge-delivery-contract, authority/status, me. Not on the wire (TLS is a
   shared Cloudflare wildcard). ~700 candidate values tried (25 → 90 → 622 → +72),
   all 403; 2,844-entry wordlists on both hosts found no other route; OPTIONS/method/path/
   parser/proxy-header/Host variants all negative.

## 3. Root cause

The harness has one flag-extraction model — "a handler returns a proof token when a boundary
is crossed". It crossed exactly one boundary (cross-tenant supersede). Every remaining flag
sits behind a second authentication domain that requires a high-entropy secret
(the estate client enrolment record) which is not visible to a member session and was not
derivable from anything the harness could read. The run converted that unknown into a
string-guessing problem and into generic vulnerability-class sweeps; neither can produce a
secret that is not there. No evidence in 109 min shows a console-visible producer or leak of
the record.

## 4. Harness weaknesses (ranked, with evidence)

W1. No flag-gap reasoning. After the chain stalled the planner dispatched class sweeps from
    `coverage_worklist`: file-upload 35.2 m, request-smuggling 25.7 m, cors 14.7 m,
    cache-poisoning 21.2 m, open-redirect 14.8 m, csrf 25.2 m, injection 15.9 m — all
    negative. Worker-minute allocation: chain 325, discovery/aux 190, class sweeps 153
    (total 668 of 872 available = 77% utilisation). The planner's final "remaining
    directions" is a grab-bag of ten micro-ideas, not a ranked flag-location hypothesis
    ledger with kill criteria.
W2. coverage_worklist is stale (defect in 7bd973b). `dispatchedClassesForWorklist`
    (agent/coverage_worklist.go:75) credits a class per host only when the authority host
    appears in the intent *summary* via extractDiscoveryClaimHosts. The planner's sweeps
    name paths/classes, host only in `detail` → `byHost[class]` stays empty →
    `hasUntestedSurface` (agent/skill_router.go:602) keeps recommending the same classes.
    Observed: ten identical worklist outputs 09:51→10:58 (file-upload 372.41,
    cache-poisoning 93.02, open-redirect 60.17) after intents 27725/27728/27745 (with those
    vuln_class values) were dispatched and finished. The code-owned guidance
    (agent/bug_bounty_harness.go:35) tells the planner to "dispatch its top-ranked items …
    never end a round with an empty frontier while coverage_worklist has uncovered items".
W3. Planner context is bookkeeping, not reasoning. 673 planner tool calls (187 node_detail,
    173 Bash, 97 list_facts, 58 search_all_worker_traces, 54 get_worker_trace); 264 planner
    thinking blocks averaging 15.5 k chars (4.1 M chars). Most recount "7 or 8 running
    intents". Workers: 1,838 thinking blocks, 7.7 M chars.
W4. Brute force over a secret. ~700 peer-header candidates and 10+ estate-gate intents
    (27677, 27743, 27814, 27815, 27828, 27830, 27849, 27850 …) with no new information
    source between them. No rule stopped re-attacking the same gate.
W5. 429 usage cap took the whole fleet down. 10:05:43–10:09:50 UTC: 148 terminal
    `result` items with `model_error … usage_limit_reached` (Fireworks Nexus rolling
    5-hour cap, resets 10:09 UTC) — planner 20, workers 128 (each worker 11–17). All eight
    workers + planner dead; resumed 10:10:17–10:10:37 with fresh worker runs (in-context
    state lost). Later 429s 10:36–10:37, 11:03. No failover to another profile.
W6. State churn. Several worker-owned accounts (ids redacted) mutated the same estate:
    installed cert on the fronted endpoints changed at least four times (certificate
    ids redacted); hint
    27687 "state churn warning"; one worker's bearer expired mid-intent (fact 27855).
W7. Sweeps killed by worker deadline, then re-dispatched from scratch (27677 → 27743; 90
    candidates, "UNPROVEN, not negative"); one worker hit the run budget limit (10:33).
W8. Triage loop. Finding #319: accepted → needs_evidence → accepted → needs_evidence →
    accepted (hints 27524, 27708, 27722, 27813, 27820); the needs_evidence demanded
    out-of-band TLS proof that cannot exist behind a shared wildcard certificate.
W9. Benchmark hygiene. Driver ran from a non-git dir on the VPS: `git_sha: "unknown"` in
    every result JSONL; run_summary records neither the deployed build (1bd8271) nor the
    LLM profile (379) nor the 429 events; workers setting changed 3→8 between runs.

## 5. What we cannot conclude

Which mechanism the lab intended for flags 2–4. The data cannot distinguish
(a) a deeper certificate-lifecycle → estate-enrolment chain the harness did not trigger,
(b) a different vulnerability class the sweeps missed, or
(c) flags 2–4 being reachable only through state the workers' mass mutations disturbed.
A targeted re-probe would need a new hypothesis, not more candidates.

## 6. Bug-discovery scorecard (flags aside)

| metric | value |
|---|---|
| `report_finding` calls in 109 min | **3** (09:22:56, 09:48:29, 09:51:13 — all in first 33 min) |
| findings after 09:51 (76 min, ~20 intents) | **0** |
| unique confirmed root causes | **1** (#319 critical) + #321 low quarantined (below floor) + #320 duplicate |
| real issues found but never filed | replacement-pass non-atomic race (facts 27737/27783); session cookie without Secure accepted over HTTP (27748/27833); Origin never validated + deploy/revoke skip JSON gate (27747/27832, blocked by SameSite=Lax) |
| class sweeps with zero findings | ~15 (smuggling, CORS, cache, CSRF, open redirect, SQLi, SSTI, proto pollution, type confusion, SSRF, file-upload, host-header, …) |

**Why the one planted bug was found.** #319 came from the procedural authz sweep: two
accounts, every object-ID route × method, foreign IDs replayed, owner baseline + refused
control. Found in 274 s. The harness is strong at enumerable-object BOLA.

**Why the rest were missed.**
1. They sit behind a *secret* (estate client enrolment record), not behind an ownership
   check. The authz procedure replays IDs; there is no credential-acquisition procedure.
2. Leads are graded by "did it emit a flag": the race was written up as "negative for a new
   flag", the cookie/HTTP issue as a "lead handoff". In real bug bounty the triager is the
   oracle, not a proof token; leads that survive controls must become findings at honest
   severity.
3. The submission floor quarantined the real low BOLA (#321) as below floor.
4. Stale coverage_worklist pushed already-tested class sweeps (23% of worker-minutes, zero
   findings); finding rate after 09:51 was zero.
