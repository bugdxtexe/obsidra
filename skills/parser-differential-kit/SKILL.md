---
name: parser-differential-kit
category: methodology
aliases: ["parser-differential", "parser-confusion", "canonicalization-differential"]
description: Turn two components reading the same bytes differently into a proven, single-variable parser differential - the component-pair matrix from browser, CDN, WAF and proxy to app server, framework, ORM, email, XML and archive parsers, duplicate-name and duplicate-key primitives, nine normalization families, same-bytes test design, and the evidence gate that separates a server-side effect from a parser error.
depends_on: [http-desync-and-cache, boundary-spec-violation]
---

# Parser Differential Kit

A parser differential is not "two parsers differ"; every implementation differs from every other
somewhere. It is: **a security decision is computed over one representation of the bytes while the
effect is computed over another**. The validator sees a safe value and the sink sees a dangerous one;
the cache keys one path and the origin routes to another; the signature covers one element and the
consumer reads its twin. Both halves are required, and the half that turns a curiosity into a
finding is always the second one.

This skill owns the reusable half: naming the decision and the effect, choosing the pair worth
probing, emitting one variable, and proving a differential rather than a parser error or a different
backend. Mechanisms are cited, not restated: framing `http-request-smuggling` and
`http-desync-and-cache`, precedence `http-parameter-pollution`, URL parsing `url-parser-confusion`,
cache keys `web-cache-deception`, re-parse `mutation-xss`, XML entities `xxe`, canonicalization
`saml-security`, type maps `insecure-deserialization`, boundaries `boundary-spec-violation`.

## When to Use

Use when at least two hold:

- Two implementations demonstrably touch the request: edge plus origin banners, a `Via` chain, two cache headers, a WAF block page plus an application error.
- A string- or pattern-based control exists: allowlist, deny list, signature, extension check, domain check, regex route, cache rule, sanitizer, template escaper.
- One request has more than one spelling a human would call "the same": duplicate keys, encoded delimiters, case variants, extra whitespace, a trailing dot.
- A decision and a side effect are separable: a verdict observable alone, and a later read, write, delivery, cache entry or outbound request observable from a second position.
- A non-canonical path exists: a parameter the decider ignores, an endpoint the cache does not key, a stored field re-parsed later.

Do not start when one implementation touches the bytes and nothing re-parses them (one parser cannot
disagree with itself); when the only observer is the response carrying the mutation (a reflection is
not a parse); when the test needs state you cannot revert; or when the program forbids the required
third-party effect. Record blocked, with the pair you would test.

## Inputs

| Input | Source | Decides |
|---|---|---|
| Component banners and headers | `service_intel`, `recon_run`, `list_assets` | Which pair is plausible; which hop decides |
| Captured baseline bytes | `traffic_search`, `traffic_get`, `traffic_blob` | The exact request a mutation is compared to |
| Route, schema, param inventory | `js_pipeline`, `list_untested_assets` | Where values are re-parsed: exports, imports, shares, previews |
| Identity boundary | `obsidra_test_account`, program rules | Whether effect proof needs a second principal |
| OOB surface | `oob_create`, `oob_hits` | Mail routing, outbound fetches, timing oracles |
| Prior knowledge | `list_facts`, `hunt_memory`, `skill_search` | Whether this pair was already fingerprinted here |

Write the hypothesis before sending anything, one line: decider, actor, suspected axis, the single
observation that would falsify it.

## Step 1: Name the Decision and the Effect

- **Decider.** The component that asks a security question over the bytes and returns a verdict: allowed, blocked, cacheable, authorized, well-formed, trusted, in-scope.
- **Actor.** The component that computes the effect: executes, routes, stores, renders, mails, fetches, joins, signs, extracts, deserializes, truncates.

The pair is exploitable when the decider's representation and the actor's representation differ on an
axis the decider's rule is sensitive to. Ask of the same bytes: what does the decider think this
value is, what does the actor think it is, and which one reaches the capability.

Classify the hypothesis at one of five positions; the position decides which owner supplies the
payload grammar:

| Position | The question answered differently | Precedent |
|---|---|---|
| Framing | Where does this message end, and what follows | `http-desync-and-cache` |
| Routing | Which host, path, tenant, rule or backend does this address | vendor-021, vendor-001 |
| Identity | Which principal, scope, signature or assertion is this | vendor-012, vendor-002, vendor-011 |
| Content | What value does this field hold | synack-057, vendor-015 |
| Capability | What may this value do, and with what type or authority | vendor-027, vendor-023, vendor-032 |

A finding usually crosses two positions: a routing differential that yields an identity decision, or a
content differential that yields a capability. Say which two.

## Step 2: Pick the Pair from the Component Matrix

`references/component-pair-matrix.md` holds ten component classes - browser, CDN and edge, WAF, reverse
proxy, app server, framework, ORM and driver, email parser, XML parser, archive parser - with the
pairs between them, each with the one thing they disagree about, the probe, and the observable.

Rules for choosing the first pair:

1. **Prefer pairs you can see both sides of.** Two independent header or banner sources beat a guess; a pair you cannot fingerprint is a pair you cannot attribute a result to.
2. **Prefer the cheapest safe probe.** A delimiter probe on a static path costs one GET; a desync costs a connection and can hurt strangers.
3. **Prefer a decider that is a string comparison.** Substring host checks (given-011), extension checks, prefix rules and regex routes fail by construction on spellings the author did not enumerate.
4. **Prefer an actor where the value is re-parsed.** A decider can be perfect and still lose if the value is stored once and parsed again later by something weaker (synack-020, synack-004).

If two pairs are plausible, probe the one that shares a character class with the other, so a single
result sharpens both hypotheses.

## Step 3: Emit Exactly One Variable

A differential probe is a tuple: carrier, variable, invariant, observer. Get any of the four wrong and
the result is unattributable.

- **Carrier:** the exact baseline bytes captured from traffic, not reconstructed. Same method, host, headers, body length where the grammar allows.
- **Variable:** one representation choice. Duplicate one name, or encode one delimiter, or flip one case bit - never two in a round.
- **Invariant:** everything a peer could use to explain a different response: path, identity, session, connection, backend, cache state. Keep a marker in a position the cache does not key.
- **Observer:** where the difference will be read. Five exist: response semantics, a second response by another identity, a stored value read back, an outbound request or mail, and a parser fingerprint inside error text.

Minimum experiment, five requests:

| Request | Purpose | Must be true |
|---|---|---|
| R0 | Canonical baseline | Semantics S, and not a stale cached copy |
| R1 | Differential variant | Same intent, one representation changed |
| R2 | Mirror variant | The two values swapped in position or order |
| R3 | Inert control | Mutation present, both sides read the same value, no effect expected |
| R4 | Second observer | Another identity, cache refetch, store read-back or OOB hit |

R1 without R2 proves a difference but not that you can choose the losing representation; R1 without R3
leaves the mutation itself as the explanation; R1 without R4 leaves the effect inside one response.
Report only what all four jointly support.

Attribute layers before building payloads. When a variant is blocked, split it into per-layer
satisfiers and send each alone - scheme only, trusted token only, payload only, then pairs - so you can
name which layer blocked. "Something rejected it" is not a result; "the WAF normalizes `%3C` before
matching and the app decodes after" is (given-012, synack-069, synack-024).

## Step 4: Duplicate Names and Duplicate Keys

The strongest primitive in this kit, because it manufactures two representations inside one request:
the decider reads one occurrence and the actor reads another. No encoding, no desync, no second request.

| Slot | Where the two picks can differ |
|---|---|
| Query or form field name | WAF rule, edge cache rule, body parser, CSRF check, framework binder, ORM filter |
| JSON object key | Schema or signature check, cache key, ORM mapper, log pipeline |
| Header name | Proxy, WAF, app server, framework (`X-Forwarded-*`, `Content-Type`, `Host`, `Cookie`) |
| Cookie name | Browser jar ordering, edge rule, session middleware, auth check |
| Multipart part name | Upload validator, scanner, storage writer, preview renderer |
| XML element or ID | Signature verifier, schema validator, consumer (`getElementsByTagName[0]`) |
| Path segment or extension | Router, static handler, extension allowlist, filesystem, URL-join sinks (vendor-025) |
| Archive entry name | Signature scanner, extractor, package loader, updater (synack-030) |

Procedure per slot:

1. Send the same name twice with inert sentinels A and B, observe which surfaces, and record one of five outcomes: first wins, last wins, joined, rejected, array. Swap A and B: the entry must follow the position, not the value. If the winner changes with the value you are watching validation, not ordering.
2. Make one sentinel safe and the other effective. Where the decider takes the first and the actor the last, put the safe copy first and the effect last.
3. Test the join outcome explicitly. A layer that concatenates duplicates creates a value neither copy contained, so it was never validated as a unit even when both sides agree afterwards.
4. Test type shape. A scalar and an array (`name[]=x`, `name[0]=x`, `{"name":[]}`, `{"name":{"x":1}}`) coerce differently in PHP, Rails, Express, ASP.NET and every ORM; a decider that tests the scalar while the actor iterates the array survives value-only sanitizers (vendor-015).

For JSON the ordering is implementation-defined, so the ledger is the answer. For XML, duplicate
attributes are not well-formed and a conforming parser must reject them, so use duplicate elements and
duplicate IDs - the signature-wrapping shape owned by `saml-security` (vendor-012). Leave
`Content-Length` and `Transfer-Encoding` to `http-desync-and-cache`.

## Step 5: Normalization Families

Nine families carry most real-world differentials: case, Unicode, percent, dot segments, semicolon,
backslash, trailing dot, whitespace, and NUL. Parser and semantic ambiguity is the dominant modern
class, and normalization is still a live technique inside it (vendor-004, vendor-005). Exact byte sets,
the parser that folds each, and the probe per family are in `references/normalization-families.md`. The
transferable rules:

- **Depth beats family.** Once on one side and twice on the other is the bug: single versus double percent decode, one Unicode fold versus two, one dot-segment pass before the router and another after it.
- **Order beats family.** Case before versus after percent decode; fold before versus after a length check; dot-segment collapse before versus after the cache key. Components applying the same families in a different order disagree on the composite, and the composite is where payloads live.
- **Residue rule.** Whatever the decoder leaves behind but the actor still treats as a terminator is a free delimiter. Find the spelling the decider does not recognize: `..::` where `..` and `/` are stripped (vendor-018), `;` where the cache ends the path and the origin does not (vendor-001), `%2F..%2F` where the CDN does not decode and the origin does (vendor-009), a depth or encoding the server resolves and the filter does not (synack-010).
- **A blocklist is a list of families it enumerated.** Never test the payload; test the class member and the context the rule forgot (synack-024, synack-038).

## Step 6: Same Bytes, Two Observers

Choose the configuration before designing the probe; each proves something different.

- **In band.** One request is judged and acted on in the same response cycle: WAF versus app, cache rule versus router, validator versus renderer, including validate-then-serialize paths where the serializer emits what the validator approved (vendor-028). The verdict is usually inferred from a block page, a status code or a normalized value, so this configuration needs the inert control most.
- **Split.** Request A exercises only the decider and request B delivers identical bytes only to the actor, by a route the decider does not guard. Cleanest attribution, how a routing shadow becomes a finding (vendor-021), and how a blind primitive is made observable when nothing reflects (synack-005).
- **Replay.** Request A stores through parser A; request B reads back through parser B. The storage between them makes it second-order: an XML filter at the front door and an unhardened retrieval parser (synack-020), metadata decoded at render time (synack-004), a mail field validated structurally and rendered unencoded (synack-057).

Same-bytes discipline: the mutation must be the only difference a peer could point at. Keep body lengths
equal where the grammar allows, otherwise assert the difference and say why it is unavoidable; keep the
parameter, part and header counts equal; use fresh connections unless the hypothesis is about connection
state, so per-request state cannot explain the result.

## Step 7: Prove a Differential, Not an Error

Evidence grades. Report at E4 or above; use E2 and E3 only to support the mechanism.

| Grade | Observation | What it is |
|---|---|---|
| E0 | Different status only | Two requests happened; nothing about parsing |
| E1 | Mutation echoed in the response | Reflection. No parse occurred |
| E2 | Error text or edge behaviour names a parser | Parser fingerprint: topology, not a finding |
| E3 | One request yields two semantic values | A real divergence, still inside one response |
| E4 | Effect visible from a second position (identity, cache, store, OOB) | Server-side effect; reportable |
| E5 | Effect crosses an authority or trust boundary | The impact statement |

Three proofs, each killing a specific alternative:

1. **Decision proof.** The decider accepted, rejected or keyed the exact bytes you can reproduce, and you can name the rule it applied. If you cannot state the rule, you have a vibe.
2. **Effect proof.** The actor acted on the other representation, observed outside the pair: a second identity's read succeeds, an inbox you control receives the message (vendor-002), a fresh session renders the stored value (synack-004), an unauthenticated fetch returns the cached body (vendor-009, vendor-001), an OOB interaction arrives (given-019).
3. **Control proof.** Remove the differential and the effect disappears with everything else held constant: the inert mutation is accepted and does nothing, the canonical form is rejected, the mirror order reverses the outcome.

False signals, by name. Each has produced a retracted report somewhere:

- Reflection mistaken for a parse; distinct error strings read as a differential (they are parser fingerprints); a 200 change from compression, nonce or locale rather than semantics.
- Your own cached request read back as the actor's effect; timing that is a cache hit, a rate limiter or a fixed timeout rather than parsing; two backends behind a load balancer attributed to parsing. Pin the backend with a marker header or response value before concluding anything.
- A reject treated as a failure: validation runs before the verdict, so a rejected payload may already have executed, parsed or been logged (given-004, given-019, synack-056). An accept treated as execution: a value can pass every check and still be inert (given-012).
- A sanitizer's parse treated as the consumer's parse (vendor-006); decode-after-store treated as one parse, when escaped on write and decoded on read is second-order (synack-004, synack-020).
- A patched decider assumed to fix the pair; fixes add the one delimiter the reporter used and the class survives (vendor-018, vendor-012).

## Step 8: Safety and Stop Rules

- Never mutate a canonical cache key. Put the marker where the cache does not key and verify that assumption with a no-op refetch before the real probe (vendor-001).
- Never deliver mail, change a stored record, or reach a third party. Use an inbox you control and a test account (vendor-002).
- Never desync on a connection shared with real users; `http-desync-and-cache` owns that envelope. The split and replay configurations here do not need it.
- Cap blast radius: one host, one path, one variable, one repeat. A differential that needs thousands of requests is an oracle problem, which belongs to `blind-oracle-harness`.
- Revert what you changed: delete created records, let your cache entry expire or purge it, close sessions you created. Stop and record blocked when the effect needs another user's data, a forbidden state change, or an excluded component - even when the hypothesis is strong.

## Step 9: Evidence and Handoff

Record per confirmed pair: exact bytes (escaped or hex for invisible characters), component identities
and versions you can support, the ledger row for the primitive (slot, outcome, order), the divergence
named by axis, the R0 to R4 table with timestamps, the second observer's request and output, and the
cleanup performed.

Tool sequence: `traffic_search` then `traffic_get` or `traffic_blob` for baseline bytes; `oob_create`
before any routing or outbound probe and `oob_hits` after; `record_fact` per fingerprint and ledger row;
`bind_finding_traffic` to attach the exact pair; `report_finding` then `update_finding_report` once the
second observer confirms; `add_intent` before a state-changing probe and `add_hint` for the pair that
worked, so the next round starts from the fingerprint.

Handoff: the mechanism and payload grammar for the position you found belong to the owner skill named in
Step 1. Load it and continue there, keeping this kit's evidence standard as the gate.

## Probe Library

The reusable probes, in the order that usually pays. Each is one variable; all of them are safe on a
static or non-canonical path unless the row says otherwise.

| Probe | One variable | Read at |
|---|---|---|
| DP-1 duplicate-slot swap | occurrence order of two sentinels | response value plus a second identity |
| DP-2 delimiter elimination | append one candidate terminator and a marker to a cached path | body and cache headers against R0 |
| DP-3 dot-segment re-encode ladder | one spelling of `..` per round (`..;`, `..%2f`, `%2e%2e/`, `..::`) | status, body, cache state |
| DP-4 decode depth | encode one delimiter once, then twice | which value the actor receives |
| DP-5 case fold | case of one path segment, method, header name or identifier | route, lookup result, collation match |
| DP-6 trailing dot | one trailing dot on a host, cookie domain, path segment or filename | allowlist verdict, cookie scope, extension check |
| DP-7 whitespace pad | one space, tab, `+`, NBSP or zero-width before or after the value | trim asymmetry, padded comparison |
| DP-8 NUL or truncation | `%00` or a multibyte encoding of it inside the value | which consumer truncates, which rejects |
| DP-9 Unicode fold | one codepoint that normalizes or truncates to the target byte | the byte the actor acts on |
| DP-10 split observer | same bytes, decider-only request then actor-only request | verdict in A, effect in B |
| DP-11 replay | store through one parser, read through another | stored value at render, export or mail |
| DP-12 type shape | scalar versus array versus nested object for one field | which layer coerces and what it becomes |

## Worked Shape

A JSON authz endpoint, duplicate objects. Not a target; the shape is the point.

```
R0  {"id": "<mine>"}                     -> 200, my object
R1  {"id": "<mine>", "id": "<victim>"}   -> if 200 with victim data: last wins on the actor
R2  {"id": "<victim>", "id": "<mine>"}   -> if 403: first wins on the decider
R3  {"id": "<mine>", "id": "<mine>"}     -> must be 200; duplicates alone are not the cause
R4  second identity reads the object     -> effect proof, outside the first response
```

R1 plus R2 plus R3 is the proof: decider and actor resolved the same key differently, the mutation alone
does nothing, and a second identity observes the effect. If R1 and R2 both succeed the actor iterates
rather than selects - a type-shape differential, and DP-12 applies.

## Anti-Patterns

- Changing two representations in one round, then guessing which one mattered.
- Testing the payload rather than the class member and the context.
- Comparing responses across two backends, sessions or cache states without pinning them.
- Treating a blocklist rejection as proof the sink is unreachable.
- Using duplicate XML attributes as a differential; that document is not well-formed.
- Reporting a reflection, a status change or an error string as a parser differential.
- Assuming the pair is fixed because one component was patched and the other was not.
- Restating `http-parameter-pollution` precedence or `url-parser-confusion` payloads here instead of loading them; this kit owns probe design, not the grammar inventory.

## Corpus basis

Each claim above is traceable to a record and its publisher text. Severity language is omitted.

- vendor-001, https://portswigger.net/research/gotta-cache-em-all : cache key and origin router computed by different URL parsers; delimiter and encoded dot-segment probes; cache-buster trap.
- vendor-002, https://portswigger.net/research/splitting-the-email-atom : app-side email validator versus MTA decoding; encoded-word, quoted local part, codepoint truncation, punycode; prove routing with an inbox you control.
- vendor-004, https://portswigger.net/research/top-10-web-hacking-techniques-of-2024 : parser and semantic ambiguity as the dominant class; charset conversion and framing as pair axes.
- vendor-005, https://portswigger.net/research/top-10-web-hacking-techniques-of-2025 : channel-first test design; unicode normalization and parser differentials named as live classes.
- vendor-006, https://mizu.re/post/exploring-the-dompurify-library-bypasses-and-fixes : sanitizer parse versus consumer re-parse; pin the version before claiming a mutation.
- vendor-009, https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html : CDN not decoding `%2F..%2F` while the origin does; proof by unauthenticated refetch of a unique marker.
- vendor-011, https://snyk.io/articles/hijacking-oauth-flows-via-cookie-tossing : cookie jar ordering as a duplicate-slot primitive; `__Host-` prefix as the control that closes it.
- vendor-012, https://blog.trailofbits.com/2026/09/21/saml-a-fractal-of-bad-design : canonicalization as a second parser; element reordering and comment handling; verified element versus consumed element.
- vendor-015, https://bishopfox.com/blog/cve-2026-27886-unauthenticated-boolean-oracle-exfiltration-of-administrator-secrets-in-strapi : sanitizer passing unknown keys through; type shape and operator semantics reaching the ORM.
- vendor-018, https://labs.watchtowr.com/you-wont-hear-about-these-even-in-myths-atlassian-jira-confluence-and-more-pre-auth-arbitrary-file-read-cve-2026-21589/ : application separator `..::` surviving a strip-list; the patch diff names the delimiter the fix added.
- vendor-021, https://blog.doyensec.com/2026/05/25/cloudsectidbits-elbaph-alb.html : routing shadow; one backend reachable by a weaker rule; split configuration as attribution proof.
- vendor-023, https://blog.doyensec.com/2024/10/02/class-pollution-ruby.html : keys naming methods rather than fields in a recursive merge; behaviour change as the proof.
- vendor-025, https://projectdiscovery.io/blog/how-neo-found-an-ssrf-vulnerability-in-faraday-and-why-it-matters-for-every-team-that-ships-code : `//host` overriding the base authority in URL joining; allowlisting the resolved host as the fix.
- vendor-027, https://www.slcyber.io/research/a-novel-technique-for-sql-injection-in-pdos-prepared-statements : NUL byte in an emulated statement scanner; error transition as parser fingerprint (HY093).
- vendor-028, https://www.slcyber.io/research/cache-me-if-you-can-xss-in-cloudflares-cdn-cgi-image : validate-then-serialize asymmetry; selective cache-header exclusion stripping the control.
- vendor-032, https://cryptocat.me/blog/ctf/monthly/intigriti/hackdonalds : internal framework header trusted from outside; bypass plus second-order parser in an admin feature.
- synack-004, https://www.synack.com/exploits-explained/persistent-xss-via-image-metadata/ : stored metadata decoded after storage; validation focused on pixels, not on metadata text.
- synack-005, https://www.synack.com/exploits-explained/a-deep-dive-into-xxe-injection/ : entity expansion as configured capability; reflected versus blind observation choice.
- synack-010, https://www.synack.com/exploits-explained/path-traversal-paradise/ : encoding depth, case-insensitive path behaviour, anchoring on a filename the app itself used.
- synack-020, https://www.synack.com/exploits-explained/exploits-explained-second-order-xxe-exploitation/ : a filter at one parse site not protecting the retrieval parse site.
- synack-024, https://www.synack.com/exploits-explained/navigating-caches-firewall-bypass-xss/ : filter class members versus payload strings; cache-key confusion; verify from a clean client.
- synack-030, https://www.synack.com/exploits-explained/exploits-explained-zip-embedding-attack-on-google-chrome-extensions/ : archive index ambiguity (EOCD64 before EOCD) inside an unsigned region; signature scope.
- synack-038, https://www.synack.com/exploits-explained/dissecting-stored-xss-in-sap-concur-open-event-handler-bypass-and-regex-evasion-tactics/ : blacklist naming handlers rather than the class; a comment splitting a contiguous signature.
- synack-056, https://www.synack.com/exploits-explained/common-name-command-unauthenticated-root-mitel-micollab/ : rejected verdict after the validator already acted; identity field as parser input.
- synack-057, https://www.synack.com/exploits-explained/stored-xss-email-fields/ : structured-field sub-syntax carrying free text; a server regex checking structure, not content.
- synack-069, https://www.synack.com/exploits-explained/dom-xss-filter-bypass/ : layer isolation, substring host check, terminator the check ignores.
- given-004, https://www.cyberdefensemagazine.com/the-app-was-deprecated-the-endpoint-wasnt/ : validation before verdict, so a rejection is not a negative result.
- given-011, https://www.synack.com/exploits-explained/dom-xss-filter-bypass/ : a containment test confused with a host identity test.
- given-012, https://www.synack.com/exploits-explained/dom-xss-filter-bypass/ : accepted is not executed; isolate layers by varying one property at a time.
- given-019, https://www.synack.com/exploits-explained/common-name-command-unauthenticated-root-mitel-micollab/ : the request carries no injection syntax; attribution by callback and clock comparison; cleanup.

## Exit Criteria

Done for an asset when one of these is recorded: a pair proven at E4 or above with decision, effect and
control proofs bound to traffic; every plausible pair fingerprinted with both sides resolving the slot
identically, probes listed; or the remaining pairs marked out of scope, unsafe or unobservable, each
with the observer that would have been needed.

## See Also

- `references/component-pair-matrix.md`: ten component classes, their pairs and probes.
- `references/normalization-families.md`: nine families, byte sets, depth tests.
- Mechanism owners: `url-parser-confusion`, `http-parameter-pollution`, `http-request-smuggling`, `http-desync-and-cache`, `web-cache-deception`, `mutation-xss`, `saml-security`, `xxe`, `insecure-deserialization`.
