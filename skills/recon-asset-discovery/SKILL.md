---
name: recon-asset-discovery
category: reconnaissance
description: "Use when an engagement needs the whole external reconnaissance asset discovery pass, not one lane: derive every asset class the scope can yield (organisation, attack surface, apex, subdomain, ASN prefix, certificate, IP, cloud, API) from the pivot each result opens, then close at a fixed point with a completeness ledger so the inventory handed to attack-surface-analysis is proved, not just a finished tool list."
aliases: [asset-discovery, derivation-graph, asset-closure]
depends_on: [recon-plan, recon-subdomains, recon-passive-intel, recon-asn-network-mapping, surface-mapping, mosaic-recon]
---

# Recon Asset Discovery

The unit of discovery is a derivation, not a tool run: certificate to
host to IP to ASN to organisation to apex. The pass ends at a fixed point
of that set plus a ledger where every cell has an outcome, never at the
end of a tool list. Each phase names the owning lane skill.

## When to Use

- Scope is an organisation, wildcard apex, portfolio or "all it owns".
- Enumeration has plateaued and the next move is not obvious.
- You must show the inventory is not just the sources you ran.
- A scope change arrived, or an attack-surface model is about to be built
  on the asset graph.

## When Not to Use

| Situation | Use instead |
|---|---|
| One asset, already mapped | `surface-mapping` |
| The model of the surface, not its discovery | `attack-surface-analysis` |
| Planner budget, gates, contract | `recon-plan` |
| One lane (CT, buckets, ports, vhosts) | That lane's skill |

## Inputs and Preconditions

| Input | Source | Gate |
|---|---|---|
| Scope, exclusions | `program_intel` `detail` then `scope` | Locked before probing |
| Assets, facts, untested | `list_assets`, `list_facts`, `list_untested_assets` | Dedup |
| Attribution | `add_company_scope` with `reason` | Evidence, not a logo |
| Budget, keys, listener | `recon-plan` Step 2; instance settings; `oob_create` | Missing is not-run |
| Archive history | `recon_run` wayback, commoncrawl, urlscan | urlscan needs the key |

- No provider key reaches the agent shell: queries go through
  `service_intel`, which reaches shodan, virustotal, securitytrails,
  urlscan, leakix, netlas and fofa only, returns clipped `sample` rows and
  cannot paginate. Narrow the query.
- Censys, ZoomEye, Quake, GitHub, Chaos and other archives are not
  reachable there: manual via `playwright-cli` or an operator export, and
  not-run when neither exists. `browser_session` cannot click or type.
- `recon_run` takes one exact host per call, excluding subdomains. It
  returns counts, not URL rows, persists `endpoint` observations, never
  promotes them, and enforces no scope check or budget, so the caps below
  are the only guard. `service_intel`, `js_pipeline` and `program_intel`
  are deferred too: use `SearchExtraTools` when absent.
- Authorization is per technique: active probing, port scans, brute
  force, fuzzing and cloud-range sweeps each need permission. Ungranted
  means a not-run cell, never a negative.

## The Derivation Rule

A derivation is `(node, pivot, yields)`. The pass closes when every
pivot in the node table has an outcome for every node: hit with a count,
negative with evidence, or not-run with a reason.

1. The pivot follows the node class it consumes, not its novelty.
2. A negative counts only when the means were exhausted and the method
   is known to work on that class of target.
3. Nothing registers without an identity key and a live observation.

## Node Types and Their Pivots

| Node | Derived from | Derives |
|---|---|---|
| Organisation, acquisition | registry, LEI, SEC, reverse WHOIS | apexes, ASN |
| Brand, legal entity | trademark, footer, filings | apexes, certs |
| Apex domain | org graph, reverse WHOIS, tracker, DMARC | subdomains, certs, NS |
| Subdomain | CT, passive DNS, brute, permute, vhost | IP, app, bucket |
| IP | A/AAAA, history, PTR, origin sweep | ASN, service, SAN, rev-IP |
| ASN, prefix | RDAP, BGP view, org normalise | IPs, PTR names, cert org |
| Service, port | port pass, banner, TLS | app, product, class |
| Web app | probe, screenshot, vhost, store | contract, repo, SaaS |
| API contract | JS, spec, Postman, mobile, traffic | endpoints, auth, MCP |
| Cloud resource, bucket | URL/JS harvest, CNAME, names | artefacts, account, org |
| SaaS tenant | CNAME, header, JS vendor | subdomains, identities, MCP |
| Repository, artefact | org, employee, code index | hosts, keys, specs |
| Document, spec | portals, forges, archives, JS | contract, contacts |
| Certificate | CT, handshake, SAN harvest | subdomains, org, ASN |
| Tracker ID | HTML, JS, pixels | apexes, sibling sites |
| Favicon | live probe | infra peers, origin |
| Screenshot cluster | capture, hash, title | app families, panels |
| Contact, identity | whois, leaks, mail, social | apexes, login surface |
| Mobile app | store, APK, deep links | contract, hosts, keys |
| AI/MCP endpoint | label, header, JSON-RPC | tools, backends, org |
```mermaid
flowchart LR
  ORG[organisation] --> AX[apex domain]
  AX --> SUB[subdomain]
  AX --> CERT[certificate]
  AX --> TRK[tracker ID]
  CERT --> SUB
  SUB --> IP[IP]
  SUB --> APP[web app]
  APP --> API[API contract]
  APP --> MCP[AI/MCP endpoint]
  APP --> SAAS[SaaS tenant]
```
## Phases
Entry, exit, budget share of `PLAN_WALL_CLOCK_MIN`, commands, owner,
evidence and next derivation; registration happens in the phase.

### Phase 0 - Scope, authorization, budget, readiness (5%)

Entry: task created with the program linked. Exit: scope, exclusions,
budget, readiness and authorized techniques recorded as facts.
Owner: `recon-plan`.
```
program_intel {"action":"scope","handle":"<program>","limit":200}
list_untested_assets {"type":"subdomain","page":1,"page_size":50}
```
Evidence: providers answering, urlscan key, oob presence, refusals. Derives: seeds, CIDRs.

### Phase 1 - Organisation and acquisition graph (8%)

Entry: one apex plus one legal entity name. Exit: each new entity is a
registered apex, an exclusion with a reason, or an out-of-scope fact.
Owner: this skill; `recon-asn-network-mapping` for normalisation.
```
curl -s "https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]=$ORG" | jq -r '.data[].attributes.entity.legalName'
curl -s "https://rdap.org/domain/$D" | jq '{registrar:.entities[0].vcardArray,ns:.nameservers}'
```
Session sources via `playwright-cli`; PD associated-domains needs a key
the platform lacks. Derives: apexes, ASNs.

### Phase 2 - Domain family (15%)

Entry: apex list from Phase 1. Exit: fixed point, no pivot yields an
apex or host absent from the inventory.
Owner: `recon-subdomains` (CT, WHOIS); `recon-passive-intel` (syntax).
```
curl -s "https://crt.sh/?q=%25.$D&output=json" | jq -r '.[].name_value' | sed 's/\*\.//' | sort -u
dig +short _dmarc.$D TXT; dig +short MX $D; dig +short NS $D
service_intel {"provider":"fofa","target":"icon_hash=\"<mmh3>\"","limit":50}
```
Pivots: CT SAN and cert-time clustering, reverse-WHOIS recursion,
trackers, CSP, reverse DMARC, copyright, favicon mmh3; Censys and Netlas
cert search are manual. Derives: subdomains.

### Phase 3 - Subdomains (20%)

Entry: apex set plus cert names. Exit: per-source ladder outcome, brute
and permutation under the new-name threshold, wildcard proven.
Owner: `recon-subdomains`; `recon-vhost-fuzzing` for vhost and CORS.
```
subfinder -d "$D" -all -silent | anew subs.txt
gau --subs "$D" | unfurl -u domains | anew subs.txt
dnsx -l subs.txt -a -resp-only -wd "$D" | anew ips.txt
alterx -l subs.txt -patterns patterns.txt -silent | puredns resolve -r resolvers.txt --write learned.txt
ffuf -u "https://$H/" -H "Origin: https://FUZZ.$D" -w tier1.txt -mr "Access-Control-Allow-Origin" -ignore-body -s
```
Tiers: passive including inactive and historical names, engine and
archive hosts, validated-resolver brute, `alterx` patterns, vhost,
CORS-oracle and bucket mutations, wildcard-safe validated. Derives: IPs.

### Phase 4 - IP and ASN (14%)

Entry: one IP or an accepted org name. Exit: accept or reject reason per
ASN, PTR sweep inside the sample budget, PTR names forward-confirmed.
Owner: `recon-asn-network-mapping`; ports only after it closes.
```
curl -s "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$ASN" | jq -r '.data.prefixes[].prefix'
dnsx -l ips.txt -ptr -resp-only | anew ptr_names.txt
```
Owned versus rented is the decision: a transit ASN in a tool's output is
not ownership. Classify each host as CDN, cloud or owned before any scan.
Derives: services, hosts, origins.

### Phase 5 - Web, API and app inventory (15%)

Entry: resolved names or IPs. Exit: every live endpoint has status,
title, tech, favicon and JARM, near-duplicates collapsed.
Owner: `surface-mapping`; `api-recon` (contracts); `js-analysis`.
```
httpx -l hosts.txt -sc -title -td -favicon -jarm -json -o live.jsonl
httpx -l hosts.txt -vhost -json -o vhosts.jsonl
service_intel {"provider":"urlscan","target":"page.domain:\"$D\" AND page.domainAgeDays:<7","limit":50}
```
False-positive control is the phase: collapse error and near-duplicate
pages, require title and body agreement before calling two hosts one app,
treat shared favicon or JARM as correlation. MCP endpoints are their own
class: `mcp.` label, streamable JSON, JSON-RPC handshake. Derives: contracts.

### Phase 6 - Cloud and SaaS (6%)

Entry: harvested URLs, JS and CNAMEs. Exit: every referenced bucket or
tenant classified; no generated name probed before referenced names.
Owner: `recon-cloud-storage`; this skill for tenants.
```
curl -s "https://$BUCKET.s3.amazonaws.com/?list-type=2" | head -c 2000
curl -s "https://$PROJECT.supabase.co/rest/v1/" | head -c 2000
curl -s "https://$DB.firebaseio.com/<known_path>.json"
```
Cover workers.dev and pages.dev names, PostgREST schema, Firebase child
paths, Cognito pools, Aura and ServiceNow; a denied Firebase parent does
not clear its children. Derives: artefacts, account ids.

### Phase 7 - Code, leaks and artifacts (8%)

Entry: org names, apexes, product strings. Exit: org, domain and pattern
axes recorded, refusal path included.
Owner: `recon-code-leaks`; `api-recon` (specs); `js-analysis` (maps).
```
git -C "$R" fetch origin '+refs/pull/*/head:refs/remotes/origin/pr/*'
git -C "$R" log --all -p -G 'AKIA|gh[pousr]_|AIza|BEGIN [A-Z ]+PRIVATE KEY|internal[.-]' | head -200
```
GitHub code search needs a token the platform lacks: UI via
`playwright-cli`, clone-and-scan by default. Derives: hosts, contracts.

### Phase 8 - Identity and email, policy-gated (2%)

Entry: policy permits identity discovery. Exit: contacts recorded as
facts, never contacted.
Owner: this skill; no lane owns social engineering.
```
curl -s "https://$D/.well-known/security.txt"
dig +short TXT $D | grep -i spf
```
Discovery only: address, role, source, date. No login validation, spray,
phishing or breach lookup unless policy names it. Derives: apexes, logins.

### Phase 9 - Continuous recon and diffing (2%, standing)

Entry: a closed pass exists. Exit: a diff artefact plus a standing
intent.
Owner: this skill with `coverage-and-stops`.
```
comm -13 <(sort pass1.txt) <(sort pass2.txt)
service_intel {"provider":"urlscan","target":"page.domain:\"$D\" AND page.tlsAgeDays:<3","limit":50}
```
Diff hosts, services, endpoints and certs between passes; alert on deltas.
CT is issuance, not liveness: dedupe by SAN set, not event.

### Phase 10 - Closure: fixed point and ledger (5%)

Entry: Phases 1 to 9 have outcomes. Exit: closure test passes, no blank
ledger cell.
Owner: this skill.

Per node class: every pivot has an outcome, a full pass added no node,
every node is registered, rejected with a reason, or listed untested.
Drain `list_untested_assets`, record the count, then hand off the graph,
the input seed, the untested list and the ledger for
`attack-surface-analysis` to model and `coverage-and-stops` to turn into intents.

### Phase 11 - Registration and handoff

`root_domain` and `subdomain` need `domain`; `ip` a literal address;
HTTP `service` needs `url`; non-HTTP `service` `service_name` and `port`;
`app` needs `app_name`; `endpoint` needs `url` and `method`. Inserting a
host widens task scope, so an out-of-scope host is never inserted.
Certificates, trackers, screenshot clusters, orgs, tenants and MCP servers
have no asset type: facts on the assets they explain.

## Lane Ownership

| Lane | Owning skill |
|---|---|
| Budget, gates, stop checklist, intents | `recon-plan` |
| Engine and dork syntax, banner indexes | `recon-passive-intel` |
| Passive ladder, canonicalisation, wildcards, permutations | `recon-subdomains` |
| CDX and archive history, `recon_run` semantics | `recon-archive-intel` |
| Org, ASN, prefix, PTR, cert pivot, Host diff | `recon-asn-network-mapping` |
| Port passes, UDP, service identity | `recon-port-service-analysis` |
| Vhost matrix, differential sweep, SNI variants | `recon-vhost-fuzzing` |
| Paths, calibrated fuzzing, parameters, methods | `recon-content-discovery` |
| Disclosure catalogue, verification | `recon-information-disclosure` |
| Bucket name space, provider probes, access classes | `recon-cloud-storage` |
| Forges, pastes, Postman, credential triage | `recon-code-leaks` |
| APK and IPA acquisition, static strings | `recon-mobile-apps` |
| First-contact cheap screen | `fast-recon` |
| API classification, specs, auth gates, parameters | `api-recon` |
| JS collection, bundler and source maps, endpoints | `js-analysis` |
| Consolidation, registration fields, normalisation | `surface-mapping` |

## Frontier Pivots

Per-row command, edge, false positive: `references/frontier-pivots.md`.

| Pivot | Yields | Edge, false positive |
|---|---|---|
| `git fetch '+refs/pull/*/head:...'`, `log --all -p` | deleted commits, keys | clone never fetches refs |
| `alterx -l subs.txt -patterns p.txt` | uncertified names | overfits seed set |
| `ffuf -H "Origin: https://FUZZ.$D" -mr ACAO` | reflected subdomains | reflects any origin |
| `curl --resolve`, SAN and body hash | real origin | kills catch-all FP |
| AWS `ip-ranges.json`, Host sweep | origin, no DNS history | approval; huge volume |
| S3 `?list-type=2`, `s3:ResourceAccount` | owner account id | 403 clears no known key |
| `httpx -vhost`, `ffuf -H "Host: FUZZ"` | panels on shared IPs | default vhost matches all |
| ASN table with host counts | owned versus rented | transit ASNs look owned |
| inactive and historical DNS names | live backends | dead names; probe IP |
| TLS mismatch probe on CDN edges | origin hostname | shared-edge vhosts |
| cert `not_before` clustering | sibling domains | CA batches |
| tracker, reverse DMARC, CSP | apexes with no cert | agency IDs, `p=none` |
| urlscan `domainAgeDays:<7`, `tlsAgeDays:<3` | newest assets | off-domain redirects |
| MCP `initialize` then `tools/list` | AI gateway surface | honeypots |
| Postman workspace `dependencies` | replayable requests | search misses them |

## Provider Caveats

Query syntax per provider: `references/pivot-cookbook.md`.

| Source | Misses | Health and gating |
|---|---|---|
| shodan | CDN-fronted, SNI-routed, domain-only | keyed, inflated counts |
| securitytrails | live-only without inactive tier | history is paid |
| urlscan | never-crawled hosts | keyed; age fields are the value |
| virustotal, leakix | non-resolving names; hosts that never leaked | keyed |
| netlas | cert and WHOIS on free tier | keyed; per-cycle indexes |
| fofa | non-indexed ports | keyed `email:key` |
| censys, zoomeye, quake, github, chaos | unreachable here | manual or operator export |

## Evidence Bar

An asset needs an identity key (normalised host, URL or address), a live
observation, a date and a method; traffic in `traffic_search`, read with
`traffic_get` and paged with `traffic_blob`, is the best observation.

Everything else is a lead: archived URL, provider sample row, CT entry,
screenshot, model output, spec page, third-party mention. Leads get
`record_fact` with `confidence=inferred`, source and date, plus an
untested row, never an asset row. A favicon hash, JARM hash, cert serial
or simhash is an attribute, not an identity: two hosts are one app only
when a second signal agrees. Negatives state the observation, one line of
evidence, and whether the means were exhausted.

## Completeness and the Coverage Ledger

One ledger row per node class and pivot: outcome, count, date, confidence.
A blank cell means untested: skip is untested, not clean.
- Silence of a documented stub, decoy or metadata-only responder is not
  a negative. `recon_run` returns counts, not rows: a zero means page with
  `resume`, not an empty history.
- A missing key is not-run for that provider only; a 429 stops that host,
  not the run. Denominator: assets plus untested rows.

## Budget, Order and Stop Rules

Least invasive first: local artefacts, provider queries that touch no
target, archives, passive DNS and CT, active resolution, active probing,
brute force and fuzzing, port scans, cloud-range sweeps last; no brute
force before the passive ladder. Since `recon_run` and `service_intel`
enforce no budget the per-phase cap is the only stop. Low concurrency, a
per-host ceiling set first, a zone cache for a day, no repeated query.

| Condition | Decision |
|---|---|
| Last full pass added a node class | Continue one more iteration |
| No new node in a pass, no blank cell | Close and hand off |
| Blank cells in a tested class | Continue only those cells |
| First 429 on a host | Stop that host, not-run, cooldown |
| Provider key missing | Not-run with reason, fallback |
| Budget gone mid-phase | Close phase, rest to untested |
| Out-of-scope node found | Fact, no probe, escalate |

## Related

Lanes: `recon-plan`, `recon-passive-intel`, `recon-subdomains`,
`recon-archive-intel`, `recon-asn-network-mapping`,
`recon-port-service-analysis`, `recon-vhost-fuzzing`,
`recon-content-discovery`, `recon-information-disclosure`,
`recon-cloud-storage`, `recon-code-leaks`, `recon-mobile-apps`,
`fast-recon`, `api-recon`, `js-analysis`, `surface-mapping`. Provider
syntax: `references/pivot-cookbook.md`; frontier rows, commands and
false positives: `references/frontier-pivots.md`.

