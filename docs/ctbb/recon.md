# CTBB Recon Playbook

*Distilled from the Critical Thinking Bug Bounty Podcast note corpus, R1–R8 (episodes 1–203, ~122k words; also read `R5_closing.md` and `R7_message.md`). `R2_work/`, `R6.raw.md`, and raw transcripts were excluded per scope. Only reconnaissance-relevant material is kept: target/attack-surface mapping, asset discovery, JS/API mining, auth/session surfaces, hidden/legacy/cloud assets, prioritisation, rate-limit/OPSEC hygiene, and stop conditions. Generic "harness matters" / "don't use playbooks" commentary is omitted.*

**Attribution.** Each rule ends with `(Ep N — guest/host; Rk §section)`, where `Rk` is the slice note file (`R1` = eps 1–47, `R2` = 48–67, `R3` = 68–96, `R4` = 97–127, `R5` = 128–151, `R6` = 152–176, `R7` = 177–193, `R8` = 194–203 + P2P special). `P2P` = the Prompt2Pwn live special in R8. Citations are episode-section level, not timestamps. Notes are secondary digests of auto-transcripts; guest claims are attributed as claims, and a few speaker labels are uncertain (e.g. BruteCat diarised as "Arvin Shivram" in R7).

**Default order of operations (compose the rules, don't run them as a checklist):** (1) normalise scope + ownership triage → (2) map JS/API surface and auth surface → (3) read docs/changelogs + archive/hidden surfaces → (4) enable gated features/roles/tiers and test the auth/third-party/cloud edges → (5) stop recon, hack the highest-impact part, keep monitoring running.

---

## 1. Recon rules

### A. Surface discovery (rules 1–11)

1. **Enumerate DNS, TLS, and ASN before brute-forcing.** Pull passive DNS, CT certs (including self-signed origins), and org-owned ASN ranges; then resolve every hostname and test each one on IPs it did *not* resolve to (old IPs, LB IPs, `0.0.0.0`/localhost via DNS rebinding). Use `ffuf` auto-calibration for vhost discovery and read ingress headers (Kong/Istio/Envoy, "backend not found") for routing clues. — *(Ep 48 Sam Erb, Ep 21 Corben/Justin, Ep 65 Sam Curry; R1 §3.2, R2 §2)*

2. **Run the reverse-infrastructure pivots.** Reverse-DNS over ASN PTR, reverse-nameserver (hosts using the target's NS), reverse-DMARC (`dmarc.live`), and reverse-CSP (`csprecon`); then eyeball naming conventions, because manual semantic review beats blind automation here (6–8k hosts → 12 new apex domains was the payoff). — *(Ep 63 JHaddix; R2 §2)*

3. **Pivot on nameservers and verify ownership before testing.** Traceroute the target to learn its nameservers, then pull passive DNS for other domains using those nameservers; custom NS frequently reveals acquisitions or other TLDs. Verify brand-named assets are really owned — scam/parked domains and domains for sale collide with brand names, and "owned by the company" needs evidence before you burn a day. — *(Ep 109 Haddix tip, Ep 198, Ep 23; R4 C2, R8 B2, R1 §3.2)*

4. **Break wordlist-only subdomain enumeration.** Use ENT/empty-non-terminal queries to skip dead branches, NSEC zone walking plus offline NSEC3 cracking (`nsec3map`), and ICANN CZDS whole-TLD zone files for obscure TLDs; huge wildcard scopes often hide assets no wordlist or naming grep covers. — *(Ep 150; R5 §2)*

5. **Mine software artifacts for new assets and secrets.** Index target org repos (GitHub code search/Sourcegraph), scan GitHub Archive for force-pushed or deleted "Oops Commits", and inspect Docker Hub/container images and source maps for hostnames/keys. Turn any unique infrastructure string from JS or error messages into a GitHub search. On web roots, a readable `.gitignore` lists ignored paths worth probing (logs, uploads, config, CI files), and "one layer deeper" means running scans/templates under first-layer paths from GAU/Wayback rather than only spraying `.git` everywhere. — *(Ep 26, Ep 70 Ben, Ep 74 Lupin, Ep 109, Ep 121 Sharon, Ep 131; R1/R3/R4/R5)*

6. **Hunt references, not just names.** Search URLScan and quoted Google/GitHub for pages whose JS/HTML references the target — cloud resources often exist only as JS references; keep a one-click launcher across Google, GitHub, Wayback, Shodan, SecurityTrails, crt.sh, Censys and ChatGPT. — *(Ep 109 Nagli/JO, Ep 121 Rez0; R4/R5)*

7. **Use LLM priors to find invisible subsidiaries.** Ask models for acquisitions and subsidiaries too small for Crunchbase; LLM training data surfaced a fully-owned insurer that paid a bounty. Small acquired/legacy subsidiaries are lower-competition scope. — *(Ep 102 Jason Haddix; R4)*

8. **Treat mobile apps, SDKs, and browser/IDE extensions as alternate routes to the same backend.** Decompile APK (JADX) and enumerate exported components, deep links, JS bridges, WebViews and content providers; test Android hypotheses on the iOS counterpart; inspect extension manifests (`matches`, `permissions`, `web_accessible_resources`, `externally_connectable`). Private employee extensions may be public on the Firefox store. — *(Ep 36, Ep 38 Baggy Pro, Ep 95 Matan, Ep 143; R1/R3/R5)*

9. **Map third-party trust and cross-consumer hosting.** Support/chat widgets, docs, uploads, ticketing, CDNs, and agency assets linked from T&C/support pages are weaker than the core app; look for places where users can host SVG/HTML/JS under the target's domain, and check `relatedwebsitesets.json` for domains authorised to share cookies. — *(Ep 94, Ep 109, Ep 119, Ep 131, Ep 161, Ep 167; R3/R4/R5/R6)*

10. **Generate target-specific wordlists from the target's own language.** Scrape docs and the site, POS-tag nouns/verbs into camelCase or verb-noun endpoint names, and correlate URL path segments with HTML class/form IDs; use target-specific subdomain wordlists (SubReconGPT) and real-request analytics (Assetnote BigQuery) instead of generic lists. — *(Ep 39 Justin, Ep 20, Ep 150, Ep 30; R1/R5)*

11. **Keep recon polite, attributable, and OPSEC-safe.** When VPS ASNs are blocked use residential/in-country IPs with low concurrency, matching UA/TLS fingerprint (`curl-cffi`, Burp bot-detection BApp) and a rotating attribution header (`X-Bounty`); avoid 28k-thread fuzzers (they took down a target's login), object-creating Burp Spider, and probing third-party telemetry (alerts reach the customer). Inspect tools before running them (an "XSS" script secretly ran SQLi), never leave real credentials in an agent's proxy/browser, and redact target data with a local model before sending it to cloud AI. — *(Ep 63 JHaddix, Ep 135, Ep 134, Ep 146, Ep 102/121, Ep 107, Ep 185; R2/R4/R5/R7)*

### B. JS/API mining (rules 12–20)

12. **Make JS files, source maps, and lazy chunks the first recon artifact.** "Your number one job is to get the JS files, the JS maps, the lazy loaded stuff": download every bundle and chunk (webpack runtime maps like `123:hash:name.js`; admin modules never load in a normal session), try `<file>.js.map` even when unreferenced and force it via match/replace to read TypeScript. Use JSWeasel/JXScout/jsluice/parallel-prettier as the toolchain. — *(Ep 182 Justin, Ep 37 Lupin, Ep 28 Joel, Ep 26, Ep 114, Ep 145, Ep 147; R1/R4/R5/R7)*

13. **Extract endpoints and RPCs with AST plus AI, not regex alone.** Use jsluice for URLs/paths/secrets; for opaque RPC/protobuf JS, ask a frontier model (Cursor, Claude Code, Gemini) iteratively "which function context do you need next?" until the request is reconstructed — this cut 6–7h of review to ~2h for Lupin's Google RPC work. — *(Ep 26, Ep 37 Lupin, Ep 128; R1/R5)*

14. **Reconstruct the client route and query-param map.** Ctrl+Shift+F JS for route definitions (`path: "/users/:id"`), every router hook, every `URLSearchParams`/query-parse site and `hashchange` handler; visit each route manually in a browser (not Intruder) and fill IDs to discover unlinked pages. — *(Ep 114, Ep 151; R4/R5)*

15. **Read initial-load config and feature gates as recon.** Inspect `/me`, `/config` and `/features` on hard refresh for feature flags, roles/entitlements, user IDs and privilege markers; enable gates via match/replace, localStorage or JS patch, and test gated features — they are the least-tested code. — *(Ep 114, Ep 41 Justin, Ep 178; R1/R4/R7)*

16. **Diff JS and metadata continuously.** Monitor function-level hashes, endpoint declarations, permissions/flags, new password-reset/recovery endpoints, WebSocket/GraphQL routes, client sinks and service workers; diff JS maps, changelogs, release notes and docs so you get first touch on new versions. — *(Ep 58 Youssef, Ep 98 Sharon, Ep 109, Ep 145 Brandyn; R2/R4/R5)*

17. **Pull every API spec and discovery doc.** Prefer raw Swagger/OpenAPI and discovery docs (converting to Swagger loses comments/enums); mine JS-embedded GraphQL strings → Clairvoyance → Voyager, GraphQL introspection, Google discovery docs (`generic stubby type task` is RPC/RCE-class), and protobuf definitions. Also check `/wp-json/`, `?rest_route=/`, `/_api`, `/actuator`, `/swagger`. — *(Ep 37, Ep 39, Ep 48, Ep 55, Ep 108, Ep 177/178; R1/R2/R4/R7)*

18. **Decode binary/RPC API parameters.** Treat base64 blobs and protobuf fields as first-class: reverse field numbers/wire types from JS and requests, rebuild `.proto` for Burp decoding, and map RPC IDs from JS (e.g. `batchexecute`) to human-readable paths with a passive workflow. ProtoJSON error shapes (`application/json+protobuf`) also leak field names. — *(Ep 37, Ep 39, Ep 138 Justin, Ep 165/170, Ep 177; R1/R5/R6/R7)*

19. **Brute API paths only at observed prefixes, and read app-level 404s.** SPA static hosts return wildcard 200, so don't brute the root; fuzz under prefixes seen in JS (`/management/api/v1/`) for hidden paths, distinguish HTTP-level from application-level 404, ask AI for likely paths from the observed structure, rotate UUIDs by 1, avoid DELETE, and use `ffuf -request` for post-auth API fuzzing. — *(Ep 114, Ep 147; R4/R5)*

20. **For server-rendered or legacy apps, enumerate from docs and DOM naming, and read errors/headers as sensors.** POS-tag docs words into endpoint wordlists and infer naming schemes (`/save` GET vs POST, ASPX extension/slash tricks); pull login pages via GAU/Wayback and content-discover files that leak keys (`login1.php`). 500s/errors leak internal service and path names, unique headers and 401/403 schemes flag non-standard APIs, and vendor-specific misleading errors (`method not found` = missing visibility label) should be normalised in tooling so they don't dead-end. — *(Ep 32, Ep 39 Justin, Ep 65 Sam Curry, Ep 178 BruteCat; R1/R2/R7)*

### C. Auth/session surfaces (rules 21–28)

21. **Enumerate every auth mechanism and login method first.** List all login options, token formats, OAuth/SSO/IdP flows, magic links, 2FA/OTP and deep-link schemes; more login mechanisms means more chaos, and when several methods issue the same token format, replay the weakest method's token into the stronger flow. — *(Ep 39, Ep 44, Ep 125 Justin; R1/R4)*

22. **Map the whole auth flow before testing authorisation.** Trace token creation, refresh, logout, session cookies and every file the flow touches; step backwards request by request, test `password: null`/wrong types, draw the auth diagram, and minimise requests to auth-relevant fields. Automate auth as infrastructure — agents burn most of their tokens on login loops. — *(Ep 32, Ep 36, Ep 110, Ep 181, Ep 199; R1/R4/R7/R8)*

23. **Audit every cookie, not just auth cookies.** Never bulk-delete non-auth cookies (the Zoom ATO lived in `_svpt`); log cookie names/values/attributes/path/domain/SameSite, and treat an unexpected `Set-Cookie` as a code-path signal; replay requests with different cookie subsets to see which cookies matter. — *(Ep 76 Joel, Ep 114, Ep 182; R3/R4/R7)*

24. **Hunt partial/guest auth explicitly.** Page loads often mint guest tokens/users that legacy or API routes still accept; SSO to a staff-only app can return 403 while still setting cookies — replay those cookies against API endpoints. Tell recon/agents to "get some form of auth"; it is an untapped scope-unlock. — *(Ep 182, P2P; R7/R8)*

25. **Correlate OAuth clients, redirect URIs and scopes.** Monitor API keys/client IDs/secrets, redirect URIs, token scopes and issuer; chain Google API key → project number (leaked by any API error) → Cloud Marketplace endpoint gives the domain (filter customer keys) → client ID → redirect URI; diff token scopes over time, and test `response_type`/OOB/device-flow redirect variants. Enumerate every integration, not a sample (Vitor tested 2 of 8 OAuth integrations, nearly quit, and the last one had the bug). — *(Ep 107, Ep 110, Ep 116, Ep 178, Ep 202; R4/R7/R8)*

26. **Inspect JWT claims, signing context and IdP metadata.** Determine what the app keys on (`sub` vs `email`), alg handling, issuer/audience validation, and whether staging/prod/other apps share a signing key; register with a victim email in the weak environment and replay the token. For SAML, grab the tenant's WS-Federation signed metadata / IdP metadata, build your own org/tenant, and mutate signed assertions to test where fields are trusted. — *(Ep 39, Ep 44, Ep 65, Ep 110, Ep 114, Ep 116, Ep 149; R1/R2/R4/R5)*

27. **Build the roles/tiers/entitlements matrix.** Run Douglas Day's 30-minute first look: count user types and custom roles, map the permission matrix and invite flow, then map subscription tiers; complexity of RBAC predicts bugs, and most criticals live in invite/org flows. Walk the app with two accounts, and catalogue which object properties are visible in each state (invited, active, deleted, revoked, banned). — *(Ep 35 Douglas Day, Ep 36, Ep 41 Justin, Ep 91 Brandyn; R1/R3)*

28. **Enumerate MFA/reset/passwordless/account-state surfaces and email/support channels.** Check MFA device IDs, OTP/reset flows, magic links minted before an escalation, email-change without re-auth, unverified-email IdP claims, passkey registration, and helpdesk/ticket accounts tied to victim email addresses. Email remains a high-yield recon surface because it bypasses app security logic (2FA, resets, exports). — *(Ep 33, Ep 44, Ep 110, Ep 149, Ep 185; R1/R4/R5/R7)*

### D. Hidden/legacy/cloud (rules 29–38)

29. **Mine archives for removed surfaces.** Pull Wayback old JS bundles, old signup pages, legacy domains, archived API specs and docs; grep snapshots for historical parameters (e.g. `cdncgi`) and diff old JS against current to recover removed features/endpoints. — *(Ep 28, Ep 32, Ep 41, Ep 68, Ep 109, Ep 114, Ep 183; R1/R3/R4/R7)*

30. **Hunt legacy/deprecated-but-live APIs and old consoles.** "Legacy is where the gold is; half the stuff is deprecated but not even disabled": old Aura/Power Pages/ServiceNow widgets, v1/v2/beta paths, features removed from the UI but still reachable, and signup routes reachable when the link is merely hidden. Public multi-tenant/admin consoles with self-signup are gold — read their JS and reconstruct the admin API calls. — *(Ep 32, Ep 108 Aaron Costello, Ep 41 Justin; R1/R4)*

31. **Read every page of the developer portal and product docs, plus changelogs, forums, wikis and GitHub issues.** Docs "cannot" statements and limits, architecture diagrams, release notes and support KBs predict where trust boundaries leak; missing dev-doc pages cost crits, and a product's own docs often list endpoints not visible in the UI. Engineering blogs are under-read architecture gold. — *(Ep 36, Ep 41, Ep 67, Ep 98, Ep 145; R1/R2/R4/R5)*

32. **Mine hidden parameters, headers and routes.** Look for parameters not in JS (Dr. Bouman), Rails `_json`, `alt=proto`, `x-goog-field-mask`, Google's `?d=1` module dump, persisted-query headers in deep JS, undocumented MCP routes, and debug/dev params (`debug`, `dev`, `window.name="dev"`). Also test custom auth headers that take a customer ID (UUID, username, number, email formats) — one researcher found 7–8 auth-bypass header bugs in a month. — *(Ep 93, Ep 103, Ep 114, Ep 178, Ep 195, Ep 203; R3/R4/R7/R8)*

33. **Become a platform expert inside SaaS tenants.** Sign up for free developer tenants/trials, read platform docs and pull JS, then walk every schema table, object, widget and API from the inside: Salesforce Aura objects, custom Apex (`without sharing`, SOQL), named-credential labels, ServiceNow tables/widgets, Power Pages `_api` (underscore = unauthenticated) vs `/api`, Workday pre-auth config. Deploy your own template site to learn signup URLs and schemas, then force-browse signup on targets. — *(Ep 108 Aaron Costello, Ep 149, Ep 109; R4/R5)*

34. **Harvest pre-auth config endpoints and internal-only surfaces.** Zscaler/NetScaler-style `/…/org/<org-key>` pre-auth config endpoints leak routes, internal/external hosts and sometimes keys; multi-tenant SaaS pre-auth config leaks exist too (Workday at AppOmni). Internal employees' DNS may resolve straight to origin (no WAF), and private employee browser extensions can be public on the Firefox store with an auth header to internal apps. — *(Ep 149, Ep 143; R5)*

35. **Cloud recon goes inside-out.** Start from a deployed instance/tenant you own: map data plane vs control plane, enumerate identities/binaries consuming IAM roles (read the raw JSON policies), inspect sandbox contents and binaries, and list shared services reachable from the data plane (IMDS, K8s, S3/registries, logging). Custom glue routes on cloud-deployed instances are high-signal; S3 content-type overrides via signed query params and cross-tenant buckets are the high-value targets. If cache/edge behaviour won't reproduce, check PoP/edge locality and gradual rollout. — *(Ep 200 Nick Copi, Ep 183, Ep 177; R7/R8)*

36. **Mine stale static/backup and git-internals artifacts.** Hunt `web.zip`/backups/directory listings and stale nodes reached by re-rolling load-balanced paths (one target served `web.zip` 1 in 12 requests); inspect `.pyc`/binary/SQL files and git internals/dangling blobs (GitHub keeps unlinked deleted objects ~2 weeks); Common Crawl secret scans and Docker images fit here too. Enable out-of-scope logging and all MIME types so checkout/finalisation requests aren't dropped. — *(Ep 49 Nagli, Ep 107, Ep 121 Sharon, Ep 131, Ep 146, Ep 114, Ep 109; R2/R4/R5)*

37. **Treat shared hosting, "app-in-a-bucket" and local surfaces as targets.** Shared-domain SaaS content hosting (AEM RUM proxied to an npm package host → upload HTML to npm → XSS on every AEM cloud site), app proxies, bucket content-type overrides, service workers, DNS rebinding to localhost services/MCP/AI apps, and macOS/desktop apps are all recon surfaces. For local services, check `ss -lnt` for 127.0.0.1 listeners; for MCP, fingerprint non-standard ports and inspect tool notes/introspection. — *(Ep 107, Ep 131, Ep 121, Ep 148, Ep 175, Ep 193, Ep 200; R4/R5/R6/R7/R8)*

38. **When scope includes source, binaries, SDKs or mobile, map that surface separately.** Extract Electron/CEF source, treat binaries as "not binary" (Electron/Node bundles and Java/.NET decompile; Go binaries need different tooling), feed SDK source to an AI to find user IDs in REST paths and path traversal, and remember mobile-only APIs can differ from web (removing the MD5/ID from `/api/scheduling/<md5>` returned all patients). Also cover EPP/TLD registries and firmware "transition versions" (last unencrypted/first encrypted version often carries keys). — *(Ep 31, Ep 120 SpaceRaccoon, Ep 170, Ep 198, Ep 23, Ep 98 Sharon; R1/R4/R6/R8)*

### E. Prioritization within recon (rules 39–43)

39. **Recon exits into hacking; depth beats breadth once an app is chosen.** "Do your recon until you found an interesting app to hack and then just hack that app instead of doing recon eternally" (JHaddix via Justin). The 100-hour rule and 40–60-hour rule both exist for a reason — go after the part of the app with the most functionality, not the shiniest asset. — *(Ep 20, Ep 144 Vitor, Ep 202 Vitor/Justin, Ep 65 Sam Curry; R1/R2/R5/R8)*

40. **Pick tier-0-value / tier-1-hacker-interest scope where friction deters others.** Obscure business portals, protobuf/gRPC, ICS/IoT, hardware, mobile, desktop/local apps, enterprise SaaS tenants, AI support/chat features and paywalled/regional surfaces are moats. Score with Attack Vector Value = Impact × Viability ÷ Friction, and at least once a day step back and rank open leads by probability × impact instead of falling into the nearest rabbit hole. — *(Ep 103 Douglas Day, Ep 106, Ep 125 Justin, Ep 127 JO, Ep 202 Vitor; R4/R5/R8)*

41. **Aim at what hackbots avoid.** Agents dislike login/logout, payments, account creation, SSO/OAuth connectors, Google Drive/file-connection flows, bot-protected flows and business logic — Vitor got 8–9 manual bugs in a week targeting exactly that. When using an agent, point it at one service to map every file and input-validation point in the auth flow and as a sparring partner to confirm hypotheses, not just "find all vulns". — *(Ep 202 Vitor, Ep 199 JD; R8)*

42. **Build and keep the target model plus the evidence trail.** Per-target notes should hold stack, threat model/risk, auth mechanisms, roles/tiers/flags, high-signal greps, error oracles, gadgets/chains, tested-vs-untested endpoints and open questions; write notes in-app as you go (not at end of day). Keep *all* proxy traffic (in- and out-of-scope, all MIME) as a queryable database — "storage is cheap, and you know what is not cheap? Not having the piece of information that you need" — and capture evidence at discovery, because impact can outlive the asset. — *(Ep 145 Brandyn, Ep 39, Ep 107, Ep 109, Ep 104, Ep 167; R1/R4/R5/R6)*

43. **Select and normalise targets on mechanics; invest in access; monitor in the background.** Normalise wildcard/description/asset scope formats into one DB (top hackers lost 2+ days to scope normalisation); rank programs by payout/triage speed, API/CLI-provisionable surfaces and ecosystem cross-pollination; use HackerOne maturity/BBMF signals and look for responsive humans. Buy access (paywall, tenant, residential proxies) when it unlocks unique scope, batch heavy recon off-stream, and keep JS/changelog/new-asset monitoring pipelines running — seed AI with your old reports so new bypasses surface. — *(Ep 32, Ep 49, Ep 167, Ep 180, Ep 190, Ep 103, Ep 158, Ep 109, Ep 195, Ep 203; R1/R2/R4/R5/R6/R7/R8)*

### F. Stop conditions (rules 44–49)

44. **Enforce a no-bug limit and a loop counter.** Douglas Day's limit is 3 hours per target area; Joel/Justin move on after ~5–10 loops that reach the same conclusion, and Sam Erb knows he's too deep when he starts brute-forcing every character in Burp's hex editor. "I've never once found the bug in that pressure" (Sam Curry) — if you're forcing it, step back or switch. — *(Ep 21/35 Douglas Day, Ep 22, Ep 48 Sam Erb, Ep 65 Sam Curry; R1/R2)*

45. **Kill gadget-only threads; require delivery and impact.** Gadget fixation before testing the full chain is the classic waste — "until you try to use it in exploitation scenario, you're like oh, oh." At a private invite Joseph's direction was "go figure out delivery; go find delivery"; before solving a hard link, simulate it with match/replace and confirm the rest still yields impact. — *(Ep 128 Justin, Ep 150 Joseph, Ep 156 Justin, Ep 195 Frans; R5/R6/R8)*

46. **Apply the four rabbit-hole tests and an impact pre-mortem.** Does it expand scope, match the app's threat model, have a deterministic path to payoff, and is it a destination rather than a bottomless hole? Ask what the impact would be if you succeeded — if the answer is "a medium at most", move on; if the exploit needs a pop-under, question whether that's where hack time goes. — *(Ep 20 Justin, Ep 114, Ep 156 Joseph, Ep 159; R1/R4/R6)*

47. **Cap depth and check scope before spending a day.** Give a new target 2–3 days of real attention (longer for a known-paying program), at an LHE allow one switch and then stay ~3× normal time, and spend the first ~2 hours on high-impact semi-obvious chains. Check the scope page before investing — one team spent a day on an out-of-scope target; re-read the page before writing. — *(Ep 125 Justin, Ep 76, R2 §1; R2/R3/R4)*

48. **Cut losses on bad programs and revisit deliberately.** Don't burn months on slow triage, repeated downgrades, no-fix programs or private-program power asymmetry; schedule revisits instead of forcing closure (So/Ryota revisit concepts 2–3 months later; Tommy DeVoss retested 3-year-old SSRF reports and filed 18 new ones). Old research and payloads don't expire, so keep a note file for "learn later" and re-run forgotten knowledge (NGINX off-by-slash, UUIDv1, IIS shortnames). If a payload works too easily, get worried and verify you're on the real in-scope instance. — *(Ep 76, Ep 92, Ep 164 Tommy DeVoss, Ep 40, Ep 78, Ep 139, Ep 81; R1/R3/R5/R6)*

49. **Stop when the claim depends on out-of-scope, already-pwned, or theoretical-only ground.** Agents happily follow in-scope references out of scope; an out-of-scope asset may be where the bug lives but is often not payable, and "out-of-scope asset proving impact on an in-scope asset should pay" is a program asymmetry, not a rule. Skip $50 "victim is already compromised" reports, theoretical library/open-source bugs with no real instance, and anything that doesn't fit the program's declared threat model. — *(Ep 181, Ep 194, Ep 198, Ep 200; R7/R8)*

---

## 2. Top 10 highest-leverage recon moves

1. **Pull all the JS first** — bundles, source maps, lazy chunks, routes and every parsed query parameter — before touching the app. *(Ep 182 Justin, Ep 37 Lupin, Ep 114, Ep 151; R1/R4/R5/R7)*
2. **Map auth before authorisation** — login methods, cookies, OAuth clients/redirects, guest/partial tokens, roles/tiers, MFA/reset flows. *(Ep 39, Ep 44, Ep 182, Ep 35; R1/R7)*
3. **Recover removed/hidden surface from archives and docs** — Wayback old JS/domains, developer portal/product docs, changelogs and GitHub issues. *(Ep 28, Ep 32, Ep 36, Ep 41, Ep 108, Ep 145; R1/R4/R5)*
4. **Run reverse-infrastructure pivots** — reverse NS/DMARC/CSP/ASN-PTR/TLS, ENT/NSEC3/CZDS — then test non-resolved IPs and vhosts. *(Ep 63, Ep 109, Ep 150, Ep 48, Ep 21; R1/R2/R4/R5)*
5. **Turn on gated features and roles** from `/me`, `/config`, `/features` and test the least-tested code paths. *(Ep 114, Ep 41, Ep 178; R1/R4/R7)*
6. **Enumerate APIs from raw specs, discovery docs, GraphQL strings, RPC IDs and protobuf** — not just what the UI calls. *(Ep 177/178, Ep 37, Ep 39; R1/R7)*
7. **Get inside a tenant and walk platform internals** — Salesforce Aura/Apex, ServiceNow widgets, Power Pages `_api`, Workday pre-auth config. *(Ep 108, Ep 149, Ep 109; R4/R5)*
8. **Map third-party trust and on-domain hosting** — support/chat, docs, uploads, partner content, RWS, AEM→npm, app proxies. *(Ep 94, Ep 109, Ep 119, Ep 131, Ep 161; R3/R4/R5/R6)*
9. **Generate target-language wordlists and API probes** — docs POS-tagging, HTML class/form IDs, sitemap+AI paths, observed API prefixes, `ffuf -request`. *(Ep 39, Ep 150, Ep 114, Ep 147; R1/R4/R5)*
10. **Keep all traffic/evidence and run change monitoring** — JS function hashes, changelogs, new endpoints/assets; seed AI with old reports to find bypasses. *(Ep 58, Ep 98, Ep 107, Ep 145, Ep 195, Ep 203; R2/R4/R5/R8)*

## 3. Top 5 common recon time sinks

1. **Eternal recon, tool-building and tutorial hell.** Endless subdomain harvest, JS-monitor maintenance and "learning more first" instead of hacking an app; "recon doesn't find bugs, it defines stuff to hack". *(Ep 20 JHaddix, Ep 104, Ep 156, Ep 63; R1/R2/R4/R6)*
2. **Generic brute force against the wrong surface.** Brute-forcing SPA roots (wildcard 200) or doing DNS-only asset harvesting while ignoring JS, docs and observed API prefixes; localhost-only or wordlist-only thinking. *(Ep 114, Ep 178, Ep 65, Ep 30; R1/R2/R4/R7)*
3. **Gadget fixation and blind payload spraying without delivery/impact.** Chains that need 47 clicks or a pop-under, one-endpoint grinding past diminishing returns, and never pre-checking the full chain. *(Ep 128, Ep 150, Ep 156, Ep 114, Ep 31; R1/R4/R5/R6)*
4. **Scope/ownership drift.** Testing brand-named scam/parked domains or out-of-scope assets, checking scope after a day, following in-scope references out of scope, and reporting theoretical/already-pwned findings. *(Ep 198, Ep 76, Ep 181, Ep 200, Ep 194; R3/R7/R8)*
5. **Auth loops, agent slop and recency bias.** 80% of agent tokens burned on login/CAPTCHA loops, "just point Claude Code at it", unvalidated auto-submissions, and ignoring old research or skipping the last integration because 2 of 8 were clean. *(Ep 181, Ep 191, Ep 194, Ep 202, Ep 139; R7/R8)*

## 4. What generic recon playbooks may miss

Generic recon skills usually cover subfinder→httpx→katana→ffuf→wayback/LinkFinder/SecretFinder and monitoring. The CTBB corpus adds the following, which are worth encoding as explicit steps:

- **Reverse-infrastructure and DNS-edge recon.** Reverse nameserver/DMARC/CSP/ASN-PTR/TLS pivots, nameserver→passive-DNS pivots, ENT/NSEC3/CZDS, vhost/IP probing beyond resolved IPs — "lossy" sources that yield the last 10% greenfield assets. *(Ep 63, Ep 109, Ep 150, Ep 48, Ep 21)*
- **JS depth and differentials.** Lazy-loaded webpack chunks, source-map forcing via match/replace, function-level JS diffing, Google `?d=1` module dumps, RPC-ID↔path passive mapping, third-party/source-map leaks. *(Ep 37, Ep 58, Ep 138, Ep 145, Ep 178)*
- **Front-end config and gating as recon.** `/me`, `/config`, `/features`, role arrays/entitlements, feature flags/A-B tests, match-replace gating; old JS bundles for removed features. *(Ep 114, Ep 41, Ep 178)*
- **Partial-auth/guest-token class and cookie-diff auditing.** Cookies beyond the auth cookie, odd `Set-Cookie` as a signal, guest tokens that still mutate objects, SSO 403-but-cookies. *(Ep 182, Ep 76, P2P)*
- **OAuth client/redirect/scope correlation.** API key→project→client→redirect chains, scope-diff monitoring, token-to-token, registerable IdP domains, WS-Fed metadata, cross-tenant SAML, nOAuth email claims. *(Ep 107, Ep 110, Ep 116, Ep 149, Ep 178)*
- **SaaS platform inside-out recon.** Self-signup dev tenants, schema/table/widget walking, Power Pages `_api` vs `/api`, pre-auth config endpoints, signup force-browsing. Generic skills treat the customer-facing page as the surface. *(Ep 108, Ep 149, Ep 109)*
- **Cross-consumer/on-domain hosting and third-party trust.** Hosted SVG/HTML/JS under the target's domain, partner content apps, Chrome Related Website Sets, app proxies, AEM→npm; T&C/support links into agencies. *(Ep 131, Ep 161, Ep 109, Ep 119, Ep 167)*
- **Cloud inside-out.** Data plane vs control plane, sandbox binaries/config, custom glue routes, IAM raw JSON, S3 content-type override, shared buckets, PoP/edge locality. *(Ep 200, Ep 183)*
- **Artifact/history mining.** GitHub Archive deleted commits, git internals/dangling blobs, Docker images, Common Crawl secrets, `web.zip`/backups, `.pyc`/binary files, source maps shipped in packages. *(Ep 131, Ep 121, Ep 109, Ep 114, Ep 146, Ep 172)*
- **Hackbot-avoidance prioritisation and friction-as-moat.** Auth, payments, SSO/OAuth connectors, Google Drive flows, bot-protected flows and business logic are where manual depth still wins; 40–60h/100h depth rules and tier-0-value/tier-1-interest scope selection. *(Ep 202, Ep 125, Ep 103, Ep 144)*
- **AI/agent recon and AI-feature discovery.** LLM priors for acquisitions/subsidiaries, computer-use agents for dorking, AI reverse-engineering of JS/RPC, old reports as seed corpus; AI features hide in support/contact chat widgets, beta invites and `site:`/"powered by AI" dorks, with system-prompt leak → tool names → traditional bugs; test markdown rendering/unfurling and RAG sources/sinks. *(Ep 102, Ep 109, Ep 117, Ep 203, Ep 195)*
- **Recon evidence and OPSEC discipline.** Keep all traffic/out-of-scope/MIME, capture evidence at discovery, bind claims to operation IDs, per-target notes/tracker, treat auth as infrastructure, never leave real credentials in an agent's proxy, redact before cloud AI. *(Ep 107, Ep 167, Ep 178, Ep 145, Ep 181, Ep 185)*
- **Local/desktop/mobile/extensions as scopes.** Localhost services and MCP via DNS rebinding, macOS local apps, APK/SDK/mobile-only endpoints, Firefox-store employee extension exposing an auth header, VS Code extensions. *(Ep 193, Ep 175, Ep 121, Ep 148, Ep 143, Ep 170, Ep 188)*
