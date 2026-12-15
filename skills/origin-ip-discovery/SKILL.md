---
name: origin-ip-discovery
category: reconnaissance
description: "Find the real origin IP behind Cloudflare, Akamai, Fastly or any CDN or WAF: historical DNS, DNS-only siblings, certificate and inventory pivots generate candidates, a Host-and-SNI triad confirms one, and a scoped edge-versus-origin differential proves the bypass."
aliases: ["origin-ip", "origin-unmasking", "cdn-origin-discovery", "real-ip-discovery"]
depends_on: [recon-subdomains, recon-passive-intel, waf-bypass-hunter]
---

# Origin IP Discovery

A CDN or WAF in front of a target is an architectural claim: the vendor terminates TLS, filters by hostname, applies Access and bot policy, rate limits, caches, and sometimes requires mTLS to the origin. Every one of those controls lives at the edge unless the origin is configured to require it, and many origins still answer a direct request that carries the production Host name.

An origin IP is not a finding. The finding is a differential the edge was supposed to prevent: the same scoped request blocked at the edge succeeding at the origin, which proves the control was hostname-scoped and the origin is unwatched. A report titled "origin IP exposure" without the control that disappeared is triaged as informational, because the address alone changes nothing an attacker could not already reach.

This skill owns candidate generation, validation and the differential proof. The platform catalogs (`cloudflare`, `akamai`, `fastly`) and block evasion (`waf-bypass`) begin where it stops.

## When to Use

- An in-scope hostname resolves into CDN/WAF space or answers with provider markers: `cf-ray`, `server: AkamaiGHost`, `x-served-by`, `x-amz-cf-id`, `x-azure-ref`.
- A request matters and the edge is the only thing stopping it; an application bug exists and the WAF blocks its exploitation.
- A DNS history row, a certificate SAN, or an inventory join named an address that plausibly serves the production app.
- The program permits direct-to-origin requests, or is silent and the interpretation is recorded before the first packet.

Not for: a target with no CDN or WAF in front; a CDN that is the origin (Workers, Pages, Tunnel-only, managed hosting); a policy that forbids direct-to-origin or off-hostname traffic; edge evasion on its own, which is `waf-bypass`.

## Inputs

| Input | Source | Required |
|---|---|---|
| Exact in-scope hostnames, not a wildcard guess | `program_intel`, `list_assets` | yes |
| Front-door verdict per hostname: proxied or DNS-only | Phase 1 | yes |
| Provider keys for shodan, securitytrails, fofa, netlas, urlscan, virustotal, leakix, held in instance settings and never in the shell | `service_intel` (deferred) | decides which source runs |
| Historical sources: certificate history, provider first-seen windows, historical DNS UI | `recon-passive-intel` | strongly preferred |
| Authorization for direct-to-origin traffic, separately for cloud range scans | policy, lead | required by those lanes |
| Budget: candidates per source, total, wall clock, provider quota | `recon-plan` | yes |
| Tooling: `dig`, `openssl`, `curl`, `jq`, `python3`, `dnsx`, `httpx`, `subfinder`, `masscan`, `playwright-cli` are baked into the image; `tlsx`, `prips` and `hakoriginfinder` are optional CLI | image | decides which recipe is runnable |

Check `hunt_memory` for the root domain before starting: a previous task may have found the origin, or already exhausted a source. The deferred host tools this skill calls (`service_intel`, `recon_run`, `js_pipeline`, `browser_session`) are discovered with `SearchExtraTools` and executed through `ExecuteExtraTool`; a tool that is not bound to the agent is unavailable, not optional.

## Authorization and safety

1. Direct-to-origin traffic is a scope question. Read the policy; if it is silent, keep to a read-only GET of paths the edge already serves, record the clause you read it from, and escalate before broadening. The request set is read-only: no state-changing method, no fuzzing, no destructive or load test against an origin you just found. An origin `403` is an answer, not an obstacle to route around.
2. Cloud range sweeps need explicit written authorization naming the prefixes. A full-provider sweep is hostile volume, runs for hours, and is out of scope in nearly every program, whatever the public write-ups show. A silent policy is not authorization for a sweep.
3. Never sweep a transit or hosting ASN. A provider listing the target beside a carrier prefix (Level3, Cogent, Amazon, a regional ISP) is adjacency, not ownership; count-of-hits, not CIDR size, is the signal.
4. Bound the traffic: validate one candidate at a time; an authorized range pass stays at 10-20 requests per second; stop on the first `429` or block, and never retry with another tool after a block.
5. Never authenticate at a candidate origin. A lockout turns recon into an incident.
6. A shared address is somebody else's. An unrelated tenant's application ends the test.
7. Run `honeypot_check` on port, banner, title, body snippet, certificate subject and issuer before trusting a too-easy win; tarpits are a real false-positive source.
8. Origin addresses stay in the authorized report and the platform store, never in public scanners, chat, or another program. Delete every temporary proxy, record or Worker the moment the proof is captured.

## Pipeline at a glance

| Phase | Question | Gate |
|---|---|---|
| 1. Front door | Which hostnames are actually fronted, which records are DNS-only? | Proxied and non-proxied sets recorded |
| 2. Candidates | Which source produces candidates, in what order? | Ranked list, one source per row, deduped |
| 3. Validation | Is this candidate the origin or a stranger? | Triad passes, edge markers absent, catch-all control passes |
| 4. Differential | Which control disappears at the origin? | Same request captured at edge and origin, control named |
| 5. Platform bypass | Does the origin accept traffic laundered through the CDN? | One proof request, authorization recorded |
| 6. Alternate hostnames | Is there a CDN-owned name that skips hostname-scoped rules? | Behaviour differs from the vanity domain |
| 7. Register and hand off | What enters the graph, where does work continue? | Assets, facts, finding written; dead ends recorded |

## Phase 1 - Front door

Goal: separate "resolves into the CDN" from "can be an origin", per hostname.

```bash
# Provider markers per in-scope hostname, one row per name
while read -r h; do printf '%-40s %s\n' "$h" "$(curl -sS -o /dev/null -D - --max-time 8 "https://$h/" \
  | grep -iE '^(server|cf-ray|cf-cache-status|x-akamai|x-served-by|x-fastly|x-amz-cf|x-azure-ref|via):' | tr '\n' ' ')"; done \
  < hosts_in_scope.txt | tee front_door.tsv

# An address inside a CDN range cannot be the origin
python3 -c 'import ipaddress
r=[ipaddress.ip_network(l.strip()) for l in open("cdn_ranges.txt") if l.strip()]
for n,i in (l.split() for l in open("resolved.tsv")):
  print("FRONT" if any(ipaddress.ip_address(i) in x for x in r) else "non-front", n, i)'
```

Range sources: provider lists (Cloudflare `ips-v4`/`ips-v6`, Fastly `public-ip-list`, AWS `ip-ranges.json`, Azure service tags) or a combined CDN feed. A provider header is the stronger signal; the range file answers for hosts you cannot request yet.

Gate: every hostname classified with the marker or range membership that decided it; anything else is unclassified, not a candidate. A WAF-only front still fronts the application, a CNAME does not prove proxying, and a non-front address on a shared hoster is not an origin until Phase 3 says so.

## Phase 2 - Candidate generation, ranked by yield

| Rank | Source | Best at | The false positive that kills it |
|---|---|---|---|
| 1 | DNS-only siblings (A, AAAA, CNAME, MX, TXT, boring names) | Highest yield: one unproxied record leaks the box | A sibling on other infrastructure, a parked page, a recycled IP |
| 2 | Historical DNS and certificate history | The origin from before the CDN, or from outside it | Stale records recycled to a new tenant; shared and wildcard certificates |
| 3 | Inventory correlation across the estate | Large programmes where another hostname resolves straight to the origin | Shared hosting joins two unrelated apps into a fake match |
| 4 | `tlsx -mismatched` | Cheapest unmasking: the wrong certificate names the real backend | Default vhosts on shared edges mismatch benignly |
| 5 | Provider index pivots (certificate, favicon, unique string) | Hosts that present the target identity but never appear in its DNS | Certificate, favicon and template-string collisions |
| 6 | Cloud range plus Host header sweep | Last resort when the indexed layers are empty | Every open port answers; you find a server, not the origin |

### Rank 1 - DNS-only siblings

```bash
APEX=target.com
dig +short "nx-$(date +%s).$APEX" A            # wildcard? then every resolution below is fiction
for r in A AAAA CNAME MX NS TXT; do printf '%s\t%s\n' "$r" "$(dig +short "$APEX" "$r" | tr '\n' ' ')"; done
for n in direct origin backend real real-ip api admin cpanel webmail autodiscover mail mx smtp \
         staging dev test uat portal vpn git ci; do
  ips=$( { dig +short "$n.$APEX" A; dig +short "$n.$APEX" AAAA; } | tr '\n' ' ')
  [ -n "$ips" ] && printf '%s\t%s\n' "$n.$APEX" "$ips"
done
dig +short TXT "$APEX" | tr ' ' '\n' | grep -E '^(include:|ip4:|ip6:)'
dig +short TXT "_dmarc.$APEX"; dig +short MX "$APEX"
```

The boring names pay because whoever ran the mail or hosting migration, not the CDN migration, administers them, so they keep the old A record; `autodiscover.` and `mail.` usually share a box with the web app. An AAAA-only name is the easiest record to miss: the CDN may proxy IPv4 and leave the host's direct AAAA alone, and an A-only loop never sees it. SPF `include:` is normally mail SaaS and a dead end, but an `ip4:` or `ip6:` literal and the `rua`/`ruf` domains in `_dmarc` describe the mail estate, where a self-hosted MX target is a candidate. Mail headers are authorized when you use your own account: request a reset or signup mail to an address you control, read `Received:`, and take the address that is not the CDN.

False positives: a sibling on different infrastructure (mail-only host, SaaS, separate stack), a parked page, or a recycled address now serving another customer. Kill any candidate whose bare-IP response is a provider default page.

### Rank 2 - Historical DNS and certificate history

```bash
# Certificate history (keyless, public, rate-limited: cache the response)
curl -s "https://crt.sh/?q=%25.$APEX&output=json" | jq -r '.[].name_value' | sort -u

# Attribute a historical address by the certificate it presents today
openssl s_client -connect "$IP:443" -servername "$APEX" </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -ext subjectAltName
```

Historical DNS is the one candidate source with no `service_intel` provider: the securitytrails adapter returns the apex and its current subdomains, not A-record history, and no adapter exposes an A-history endpoint. Do not curl a provider API with a shell variable; the keys are instance settings and are stripped from the Bash environment. The in-platform substitutes are the certificate history above, FOFA first-seen windows through `service_intel` (`after="2023-01-01"` splits the host set by when FOFA first saw it), and Shodan's historical certificate records. A public history UI is passive data: open it with `browser_session` and read the table with `playwright-cli`, recording the URL and read time as the source.

crt.sh returns names whether or not they still resolve; that is the point. A candidate certificate naming the in-scope hostname or the target organisation is the strongest attribution this phase can produce.

False positives: historical A records are often recycled, so the box now answers for another customer, and certificate history is full of shared-hosting and wildcard names. Reject any historical candidate whose current certificate names a different organisation.

### Rank 3 - Inventory correlation

The manual replica of an EASM origin-exposure finding: the origin is found because a *different* hostname resolves straight to it, not by any per-target guess.

1. Pull the inventory: `list_assets`, `list_untested_assets`, and `list_facts` from earlier recon.
2. Resolve every hostname and classify it fronted or non-fronted (Phase 1).
3. For each non-fronted IP, read its presented certificate and its PTR.
4. Join: a non-fronted address whose certificate SAN, PTR, or page identity names the in-scope apex or a sibling is an origin candidate for the fronted hostnames.
5. Feed the pair into Phase 3, never straight into a report.

```bash
tlsx -l non_fronted.txt -san -cn -silent | tee non_fronted_certs.tsv   # then intersect SAN/CN with the in-scope apex set
```

False positives: two hostnames on the same shared hoster, website builder, or parking service produce a perfect-looking join and no origin. The certificate organisation and the page identity must agree with the target; an IP shared by two unrelated in-scope brands is a hosting artefact until content says otherwise.

### Rank 4 - `tlsx -mismatched`

```bash
cat all_hosts.txt | tlsx -mismatched -cn -san -silent
```

A CDN edge presenting a certificate that names a different host usually holds that certificate for the backend behind it, which exposes the real hostname. It is the cheapest unmasking step here: no provider key, one pass over names you already have. A mismatch is a hostname lead, not an IP; resolve and validate the name that appeared.

False positives: default vhosts on shared edges mismatch benignly, and a provider wildcard mismatches everything. Keep only mismatched names whose certificate organisation or SAN family matches the target, or which resolve into the programme inventory.

### Rank 5 - Provider index pivots

```text
shodan   ssl:"Target Org"   ssl.cert.subject.CN:"target.com"   http.favicon.hash:<mmh3>   http.html:"page string"
censys   parsed.subject_dn:"O=Target Inc"   names:"%.target.com"
fofa     cert="target.com" && port="443"   icon_hash="<mmh3>"
netlas   cert.subject:"target.com"
```

Certificate pivots find hosts presenting the target's identity outside its DNS; recurse on the organisation string, not just the hostname. Content pivots find hosts with no shared DNS name: the favicon mmh3 hash (`httpx -favicon`), a distinctive body string, a copyright line. Censys stores the SHA-256 of the raw favicon bytes, not the mmh3 value the other engines use, and its API entitlements differ per tier; read what your credential can do and record the provider unavailable rather than assuming a query endpoint exists.

False positives: a wildcard certificate names every host in the zone, template copyright strings are everywhere, and every deployment of one product shares a favicon. Require a second independent signal, such as matching title, body hash, or an identical API response.

### Rank 6 - Cloud range and Host header, hard-gated

```bash
# Written authorization for these exact prefixes only; one prefix at a time
curl -s https://ip-ranges.amazonaws.com/ip-ranges.json \
  | jq -r '.prefixes[] | select(.service=="EC2") | .ip_prefix' > ec2_prefixes.txt
prips 203.0.113.0/24 | hakoriginfinder -h "https://$TARGET/" | tee hits.tsv
```

The masscan plus `httpx -H "Host: $TARGET"` variant in public write-ups is the same method with more noise. The gate is written, not implied: authorization naming the prefix, bounded rate, stop at the first block, and the authorization recorded in the fact. Prefer the indexed layers first, because a certificate query returns the same class of candidate with no traffic to third-party addresses.

False positives: every open port answers, so response matching is the whole method; a `200` with different content is another tenant on a shared address. A TLS handshake with your SNI proves a listener, not an origin.

## Phase 3 - Validation triad

Goal: turn a candidate into a confirmed origin, or reject it with a reason. The triad is Host plus SNI plus content; one leg alone proves nothing.

```bash
TARGET=www.target.com; IP=203.0.113.10

# 1. Same request, real Host and SNI, sent to the candidate address
curl -sk --resolve "$TARGET:443:$IP" "https://$TARGET/" -D /tmp/h_origin -o /tmp/b_origin \
  -w 'origin %{http_code} %{size_download}\n'

# 2. The edge response, same path, same cache-buster
curl -sk "https://$TARGET/?cb=$RANDOM" -D /tmp/h_edge -o /tmp/b_edge -w 'edge %{http_code} %{size_download}\n'

# 3. The certificate the candidate presents for that SNI
openssl s_client -connect "$IP:443" -servername "$TARGET" </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -ext subjectAltName

# 4. Content identity: body hash, title, favicon
python3 -c 'import hashlib
for p in ("/tmp/b_origin","/tmp/b_edge"):
  b=open(p,"rb").read(); print(p,len(b),hashlib.sha256(b).hexdigest()[:16])'
```

Compare in this order: status code, title, body hash, favicon hash, headers, error-page body (request a missing path on both), certificate SANs, and JA3/JARM as a shared-hosting discriminator. Then confirm the edge markers are absent: no `cf-ray`, `cf-cache-status` or `/cdn-cgi/trace`; no `x-akamai-transformed` or `server: AkamaiGHost`; no `x-served-by`, `x-fastly-request-id` or `via: 1.1 varnish`; no `x-amz-cf-id` or `x-amz-cf-pop`; no `x-azure-ref`.

| Sign at the candidate | Reading |
|---|---|
| Same body hash, title and favicon; certificate names the hostname; no edge markers | Origin confirmed |
| Same page, generic title, for-sale or placeholder copy | Parked or default page; reject |
| Unrelated application, other certificate organisation, hosting PTR | Shared host; reject and record co-tenancy |
| Identical `404` or `403` body for every Host, including a bogus name | Default vhost or catch-all; the strongest single false positive |
| Edge markers still present | The address is the edge, not an origin |
| Redirects to the CDN hostname | App is configured for the CDN; it still served the body, so validate content before trusting |
| Body matches, certificate is another name, JA3 differs | Two applications on one box; the match is coincidence |

Additional controls: cache-bust both legs so a stale edge cache is not compared with a live origin; compare the error page of a missing path, since a custom error page is strong identity; when the edge serves a JS challenge, render the same path with `browser_session` and compare the DOM. Discard any candidate that answers a bogus Host identically, however good the body match looks. Repeat the triad per address when a history produced several.

Gate: confirmed means all three legs agree and the catch-all control passed. A partial match is recorded as `inferred`, never as confirmed.

## Phase 4 - The differential that makes it a finding

Write the differential down before the hunt: which request is blocked at the edge, and what its success at the origin would mean. If no such request exists, the address is a fact, not a finding.

1. Capture the edge side: send the scoped request normally and record the control firing, a `403` with a rule or ray identifier, a `302` to `/cdn-cgi/access/login`, a geo block, a `429`, a cache `HIT`, or a bot challenge.
2. Capture the origin side: the identical method, path, headers and body with `--resolve` to the validated address.
3. Name the control that disappeared and nothing else: the rule, the login gate, the rate limit, the cache rule, the mTLS requirement.
4. State the business impact of that control being absent, in the target's terms.

Differentials that carry a finding: a `403` at the edge versus a `200` with the same injection payload at the origin (hand the payload class to `waf-bypass` or the class skill); an Access login redirect versus the admin page at the origin; a rate limit that no longer exists; a personalized page cached at the edge but `no-store` at the origin; a geo or IP restriction the direct request does not get; a client the origin accepts although only Cloudflare was supposed to.

Evidence discipline: find the captured edge exchange with `traffic_search`, read it with `traffic_get` and `traffic_blob`, then report with `report_finding`, binding the pair as traffic refs - role `baseline` for the edge request that shows the control firing, role `proof` for the origin request that bypasses it. If the finding was raised before the differential was captured, add the evidence with `update_finding_report`. When the differential is itself a second vulnerability, report that class and use origin access as the reproduction path.

The rule in three lines, which the report must satisfy: the finding is the control that disappeared, not the address. The same request is captured twice, controlled at the edge and uncontrolled at the origin. The report names the control, the request and the impact, because an origin IP with no differential is not a finding.

## Phase 5 - Bypass through the CDN itself

When the origin accepts only traffic that looks like it came from the CDN, become the CDN:

- **Global Authenticated Origin Pulls.** Global AOP uses a Cloudflare-provided client certificate shared across all Cloudflare accounts, so it proves the connection came from the Cloudflare network, not from the victim's zone. If the origin trusts it, a request sent from your own zone to the victim's origin is accepted as a Cloudflare request.
- **Cloudflare IP allowlisting.** If the origin's firewall allows Cloudflare ranges, a request proxied through your own zone arrives from a valid Cloudflare address while the victim's hostname-scoped WAF, bot, Access and rate-limit rules never see it.

```bash
curl -sk --resolve "$TARGET:443:$ORIGIN" "https://$TARGET/" -o /dev/null -w 'direct %{http_code}\n'
curl -sk "https://$OWN_ZONE/" -H "Host: $TARGET" -o /dev/null -w 'via-cdn %{http_code}\n'
```

Compare edge, direct and laundered answers, and keep the one that isolates the control. A laundered `200` where the direct request was refused proves the "is this Cloudflare" check is the only gate; a laundered `403` where the direct request was also refused proves the origin checks the zone or hostname, and that closes the lane.

Caveats: this sends traffic to the victim origin from infrastructure you control, so it needs the same authorization as direct work. It defeats only the global-certificate and IP-allowlist configurations, never zone-level AOP that verifies the victim's own certificate. The origin SNI is your zone's, so per-hostname vhost routing can fail the test for unrelated reasons. Delete the temporary record, route or Worker as soon as the proof is captured.

## Phase 6 - CDN-managed alternate hostnames

When the origin is never found, the hostname-scoped rules can still be bypassable because the platform publishes the same app under a name the target forgot: `<worker>.<account>.workers.dev`, the Workers preview URL, `<project>.pages.dev`. These reveal no IP and stay behind the CDN, but WAF, Access, cache and rate-limit rules tuned for the vanity domain do not follow the name.

Find them where build and browser artefacts leak: JavaScript bundles and source maps (`js_pipeline`, `sourcesContent`), CSP headers and allowlists, CI logs and badges, screenshots and error pages, public repositories, and archived URLs (`recon-archive-intel`; `recon_run` returns run metadata only, so URL rows come from the archive API itself).

Compare behaviour name by name: same API responses, same cookies, same data, no challenge and no rate limit. A preview build serving different content is another environment, not a bypass. When the alternate hostname fronts the real API the finding is the control that does not follow the name; when it only serves a static preview, the lead dies.

## Dead ends and stop rules

Record the reason and pivot:

- **Cloudflare Tunnel.** Connections originate from the daemon; there is no stable origin address and the tunnel endpoint is not the application.
- **Originless Workers or Pages.** The platform is the origin; alternate hostnames and application bugs are the lane.
- **Anycast edges.** One address serves many customers, so a direct hit describes the CDN.
- **Load balancers with rotating addresses.** The address validated today is one of many, and the origin is a target group you cannot reach directly.
- **Serverless origins.** No single origin address exists.
- **Transit or hosting ASN space.** Never sweep it; adjacency is not ownership.

Stop and write which rule fired:

- Candidate cap spent: 50 per source, 200 per target, and the untried remainder is recorded.
- Wall clock spent: default 45 minutes for candidates plus validation, 90 for the whole skill.
- Two consecutive candidate passes add no new attributable candidate.
- One query per provider per target has run; quota is a hard stop, not a retry prompt.
- The first differential is proven: report, hand off, stop. Enumerating the origin estate afterwards is a different task with different authorization.
- A hard blocker: no authorization, policy denial, or the origin refuses every route.

Do not stop because one source was empty. Do not re-mine a source already mined; keep the tried list and move to the next rank.

## Evidence bar

- **Candidate list with sources.** Each row names the record, certificate, pivot query or join that produced it, and why it was or was not validated.
- **Validation table.** Per candidate: triad result, comparison fields, edge-marker check, verdict.
- **Both sides of the differential.** The edge exchange showing the control, the origin exchange bypassing it, bound as traffic with roles.
- **The named control.** Which rule, login gate, rate limit, cache rule or restriction disappeared.
- **Confidence, honestly.** `observed` for a triad that agrees with content identity and no edge markers; `inferred` for a body match without identity, a certificate-only attribution, or a join that rests on a shared address.
- **What not to claim:** that the address is the finding; that an alternate hostname is a bypass without a behavioural difference; that a certificate naming the target proves the origin.

```json
{
  "summary": "www.target.com origin is 203.0.113.10; the Cloudflare WAF rule on /api/search is absent at the origin",
  "detail": "Candidates: DNS-only sibling direct.target.com (rank 1) and a historical A from passive DNS, both 203.0.113.10. Triad: 200/200, body sha16 equal, favicon mmh3 equal, no cf-ray or cf-cache-status, certificate SAN www.target.com. Differential: edge GET /api/search?q=... -> 403 with cf-ray; origin, same request via --resolve -> 200 with a database error page. 3 candidates validated, 22 rejected as catch-all, no range sweep run (no authorization).",
  "evidence": "curl -sk --resolve www.target.com:443:203.0.113.10 https://www.target.com/api/search?q=... -> 200; edge same URL -> 403 cf-ray",
  "confidence": "observed"
}
```

## Handoff

| Once this is true | Continue in |
|---|---|
| The differential is proven and the payload class matters | `waf-bypass`, then the class skill for the bug behind the block |
| The front is identified and its own quirks matter | `cloudflare`, `akamai`, `fastly` platform catalogs |
| The origin exposes non-HTTP services or an unusual TLS posture | `recon-port-service-analysis` |
| The address needs ownership and range attribution | `recon-asn-network-mapping` |
| Host and SNI differential mechanics on a shared balancer | `recon-vhost-fuzzing` |
| The origin hostname must become an asset with a note | `surface-mapping` (`insert_assets`: `ip` with `bound_domains`, then `service`) |
| A candidate failed validation and a rerun must not repeat it | `record_fact` with the rejection reason |
| The mounted chain needs its next step | `chain-building`; `skill_search` if the platform has no loaded skill |

Register with `insert_assets` only the confirmed origin, write one `record_fact` per phase with sources and rejected candidates, and raise `report_finding` only when the differential exists. Hand the follow-up to the planner with `add_hint`. A candidate that failed belongs in a fact, not in the asset store.

## Related

- `cloudflare`, `akamai`, `fastly`: platform attack surface, origin shielding gaps, Access and AOP behaviour.
- `waf-bypass`: payload and encoding catalogs once the origin differential is proven.
- `recon-subdomains`, `recon-passive-intel`: the hostname corpus and provider grammar the candidate ranks draw on.
- `recon-asn-network-mapping`: owned versus rented space, cloud ranges, the transit-ASN trap.
- `recon-vhost-fuzzing`, `recon-port-service-analysis`: Host/SNI differential mechanics and the origin's non-web surface.
- `surface-mapping`: the asset-and-fact contract for the confirmed origin.
- `cache-poisoning`, `host-header-injection`: when the differential is really an edge cache or host-routing flaw.

## Exit criteria

1. Every fronted hostname has a front-door verdict, and every non-fronted address has a validation verdict or a recorded reason it was not validated.
2. Every candidate names its source; every rejection names the false positive that killed it, in a fact.
3. A confirmed origin has the full triad, the edge-marker check and the catch-all control, not a body match alone.
4. A finding exists only with the differential: the captured edge request showing the control, the captured origin request bypassing it, and the named control.
5. Budget, provider quota and the stop rule that fired are stated; untried candidates and unrun sources are recorded rather than dropped.
6. No origin address left the authorized report and platform store, and no temporary proxy or record from the run is still live.
7. Handoffs are named per confirmed differential so the next skill starts from evidence instead of repeating the hunt.
