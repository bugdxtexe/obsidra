---
name: blind-oracle-harness
category: methodology
description: "Blind oracle harness: inventory every observable a silent endpoint still leaks (status transition, error text, body length, ETag and header validators, ordering, cache state, out-of-band callback, timing), calibrate the one channel that moves with the input, then run an extraction loop (prefix, ordinal, truncation, error-based) that extracts a recovered secret one bit per request, with false-positive controls, stopping rules and the evidence bar a blind finding must meet."
aliases: ["blind-oracle", "oracle-harness", "boolean-oracle", "blind-extraction"]
depends_on: [blind-evidence-and-exfil, hunting-decision-logic, coverage-and-stops]
---

# Blind Oracle Harness

A blind endpoint is not an endpoint with no output. It is an endpoint whose output is not the body.
An access-control appliance answered HTTP 400 with a fixed thirteen-byte body both to a benign
upload and to a payload that executed a command as root, four minutes apart (given-003). The
corpus conclusion is the harness's premise in both directions: the response is not where that
answer appears, and the flat response is not evidence that no answer exists. The endpoint still
told somebody, something, in that same second: the resolver, the cache, the shell's exit status,
the clock, the ETag. The work is finding which observable moves with the input, proving the
movement is yours, and decoding it into bytes at a cost you can afford.

The 2025 technique review states the shift: side channels became a core exploitation primitive, and
the winning work bolted an exfiltration channel onto an ordinary bug (vendor-005). Its instruction
is this skill's first step: enumerate every observable, status, length, ETag, timing, error text and
cache state, before declaring a blind bug unexploitable.

Blind extraction is a bandwidth problem with a trust problem attached. One bit per request is a
finding when the bit guards a high-value secret (vendor-005); it is a false positive when the bit
is noise you averaged until it agreed with you. Every design decision below trades request cost
against per-bit confidence, and the evidence bar at the end is what separates the two.

## When to Use

- A class owner has established the primitive and the response will not carry the result:
  `sql-injection`, `nosql-injection`, `ldap-injection`, `xpath-injection`, `ssti`,
  `command-injection`, `xxe`, `ssrf`.
- The application redacts a value but keeps a predicate over it: search filters, prefix operators,
  counts, sort order, ETag, response length, membership checks.
- You already hold one bit (exists, matches, is valid) and need the value behind it.
- A prior candidate was downgraded to "blind, needs impact" and the next step is bytes, not more
  payloads.
- An off-the-shelf template for the class stayed silent and the temptation is to read silence as a
  negative (given-006, synack-062).

Not here:

- Output is in band. Use the class skill; the harness is cost with no return.
- The primitive is not established. Prove execution first with `blind-evidence-and-exfil` plus the
  class skill; a decoder with nothing to decode reads noise.
- The collaborator mechanics, token and label format, chunking and shell one-liners are owned by
  `blind-evidence-and-exfil`. This skill decides whether the out-of-band channel is the cheapest
  usable rung; it does not restate how to drive it.
- The oracle is an authentication comparison (login, reset, token compare): `timing-side-channels`
  owns it, and the cross-site client-side, compression and cache-key channels belong to
  `xs-leaks-client-side`, `compression-side-channels`, `cache-poisoning` and `web-cache-deception`.

## Ownership

The harness owns five decisions and cites everything else:

| Decision | Owner |
|---|---|
| Which observable is the channel, and its strength | this skill, `references/oracle-taxonomy.md` |
| Whether a movement is attributable to the input | this skill, calibration below |
| How to decode bits into bytes at acceptable cost | this skill, `references/extraction-loops.md` |
| When to stop the loop | this skill |
| The evidence bar a blind claim must meet | this skill |
| Hypothesis grading, pivot, park and duplicate arbitration | `hunting-decision-logic` |
| Budget and coverage accounting | `coverage-and-stops` |
| OOB collaborator mechanics and payload carriage | `blind-evidence-and-exfil` |

## The Oracle Ladder

Order the search by confidence per request, not by setup cost. A deterministic channel that needs
three probes beats a stochastic channel that needs thirty, and a stochastic channel that needs
thirty beats one that cannot be calibrated at all.

| Rung | Channel | One request gives | Dies when | Corpus |
|---:|---|---|---|---|
| 0 | Persisted state delta | bits and the impact itself | the write is invisible to you | synack-045, synack-067 |
| 1 | Status transition | 1 to 2 bits | every input gets the same class | synack-029, synack-066 |
| 2 | Error text or error class | 1 bit and often a fragment | one generic error page | synack-058, synack-044 |
| 3 | Body length | 1 to 2 bits, ordinal | dynamic content, compression, chunking | synack-040, synack-017 |
| 4 | Validator and framing headers | 1 bit | the edge recomputes or strips it | vendor-005 |
| 5 | Ordering and permutation | 1 to 2 bits | the application sorts before output | vendor-014 |
| 6 | Cache state | 1 bit plus a persistence oracle | no shared cache, cache buster forced | vendor-001, synack-024 |
| 7 | Out-of-band DNS or HTTP | 1 bit, then a data channel | egress closed, no collaborator | given-009, synack-025 |
| 8 | Timing | 1 bit per calibrated measurement | jitter at or above the effect, tarpit | given-006, vendor-003 |

Two rules govern the climb down. First, measure absence, do not assume it: a rung is dead only
after a probe that provably executed produced no movement there, which is what the conditional
payload in given-008 exists to establish. Second, the corpus itself climbed this ladder in one
post: a single delay was suggestive, a doubled delay was proof of execution, a conditional sleep
answered a platform question, and the command output left as a DNS label when no in-band channel
existed (given-006 through given-009, synack-062). At every rung the response body stayed identical.
The out-of-band rung is driven with `oob_create` then `oob_hits`; their contract, token layout and
payload carriage are documented in `blind-evidence-and-exfil`, not restated here.

## Stage 1: Inventory Every Observable

A payload that should flip the predicate is useless without its false twin. Send both, plus three
unmodified baselines, and diff everything, not only the fields you expect.

- Status line and every header by name, including the boring ones: `Content-Length`, `ETag`,
  `Last-Modified`, `Location` (even on a 3xx), `Set-Cookie`, `Vary`, `Age`, `X-Cache`,
  `Content-Encoding`, `Transfer-Encoding`, `Connection`, server and cache vendor headers.
- Body features: byte length, hash, title, word count, JSON key set with values removed, the error
  code field, the first differing byte offset, the redirect target.
- Framing: chunk count and chunk sizes, compression ratio, whether the connection closed early.
- Wall clock per request on the same connection shape, measured from the last request byte to the
  first response byte.
- Persistence: re-read the object through a list, search, export, feed, thumbnail, render or
  notification path. A 302 with `Content-Length` over forty thousand bytes carried the page the
  status said was not there (synack-017); the fetched file appeared only in the video frames
  (synack-023).
- The first observable that differs between the twins is a candidate; the observable that differs
  between the payload and itself across repeats is noise.

A uniform status is a starting point, not a conclusion. A parameter added to an endpoint turned a
generic 500 into a message naming the missing header (synack-044), and the error text was the
channel. Do not downgrade a suspected execution because the response says invalid (given-004).

## Stage 2: Calibration

Calibration answers one question: given this statistic, can a single future request be classified
without guessing? It has six parts and a threshold.

1. Determinism. Send the identical request ten times. Identical responses mean a rule layer and a
   usable channel. Variability means a judgement layer, a cache, or a load balancer: model it with
   distributions, never average it away. The AI-mediated case used this test to decide that the
   non-determinism was a negotiable layer (synack-033).
2. Baseline. N control requests in the same window, connection shape and account. Record median and
   spread (p95 minus p50, or MAD). The baseline is per window: load, neighbours and cache move it.
3. Negative control. The same payload with the predicate inverted must sit at baseline. If the
   false twin also moves, the channel measures something else: the WAF, the cold connection, or a
   cache fill.
4. Amplification. If the margin is not single-shot, make the effect larger rather than sampling
   more: proportional sleeps, a heavier regex, nested entities, a larger batch, a longer string
   compare. The timing research states the rule plainly: amplify, do not add samples (vendor-003).
5. Prediction. Write the expected second measurement before taking it. The door-control proof
   predicted a ten-second response and got 10.256s; a prediction that lands is evidence, a
   post-hoc match is curve fitting (given-007).
6. Replication. A verdict must hold in two separate windows; disagreement is a finding about the
   environment, not an invitation to pick the friendlier block.

| Channel | Samples to calibrate | Decision rule | Reject the channel when |
|---|---|---|---|
| status | 1 baseline plus 3 repeats | class changes for the true twin, not the false twin | the false twin changes too |
| error text | 3 | the text or class differs only for the true twin | malformed input produces the same error |
| length | 3 baseline, 3 payload | delta above max twice the baseline range, and 32 bytes | the delta sits inside dynamic content range |
| headers | 3 | validator differs reproducibly with an identical body | the body moved, so this is rung 3 |
| order | 10 full sets, or 30 pairs | payload set precedes baseline set in the bottom quartile | sets overlap |
| cache | 1 miss, 2 hits, second client | miss then hit, and another client reads the entry | you read your own entry |
| out of band | 1 hit, 2 tokens | hit inside the window, token is yours, egress is not yours | hit predates the payload, or arrives from your own egress |
| timing | 10 to 30 per branch, then amplify | payload median above baseline p95 by max of 3x spread and the floor | distributions overlap |

The floor is channel specific: 10 ms for timing (below that, network and scheduler noise dominate),
32 bytes for length, one class step for status. During extraction you cannot re-measure thirty
times per bit, so the calibrated threshold becomes a fixed rule and the extraction loop records it
once. A bit that needs more than three repeats to classify is not calibrated: amplify the channel
or move down the ladder.

## Stage 3: The Extraction Loop

```
 fix request shape and marker
        |
        v
 length or shape  --->  position loop  --->  candidate loop  ---> classify
                              ^                                      |
                              |                                      v
                        extend known state  <--- confirm one variable
                              |
                              v
                    predict the whole value, verify once, stop
```

1. Fix the request. One unique marker per probe in a field that never reaches the sink, so probes
   are distinguishable in traffic and logs; everything else byte-identical.
2. Establish the shape before the bytes. Binary search the length, row count or field count.
   Extracting positions before knowing the end reads past it, and a read past the end is often
   indistinguishable from a wrong guess.
3. Prefer the ordinal channel. A comparator answering greater than versus less than halves the
   remaining alphabet per request; equality costs half the alphabet per character. When only
   equality exists, use prefix search over a dictionary, batched bisection, or a count trick.
4. Change one variable per confirmation. Each classified probe must extend, shrink or confirm a
   single element of known state; a probe that changes two things cannot be attributed.
5. Decode with the right alphabet and escaping. Identifiers, string values and binary values have
   different character sets, and LIKE, regex, JSON, XML, template and shell contexts each eat
   different characters. Hex is the fallback when the transport mangles bytes.
6. Verify, then stop. Predict the complete value, take one whole-value equality probe, and confirm
   on a second channel or by value swap. Change the expected value to a sibling and require the
   opposite response (synack-029); confirm a reconstructed string with one full equality payload to
   defeat NULL padding (synack-058).

Cost, before you start: total requests are approximately value length times requests per character. With an
ordinal oracle that is 4 requests per hex character and 6 per alphanumeric character; with
equality only it is 8 and 18. Add ten percent for repeats and one verification probe. Multiply by
the per-window budget and check the arithmetic against the rate limit before betting on the loop;
a token prefix oracle whose full recovery needed hundreds of requests is only worth starting if
the host allows them (vendor-015).

Full loop families, escaping rules and per-sink recipes are in `references/extraction-loops.md`.

## Stage 4: From Bytes to Evidence

Name the claim before spending the budget. There are three, and they need different evidence:

- Execution: the input ran. One calibrated bit plus a positive and a negative twin is enough; the
  class skill owns the payload.
- Value: a secret, identifier or record field was recovered. Needs the extraction transcript, the
  verification probe, and a statement of what the recovered value unlocks.
- State: something changed on the server. Needs the before and after read through an ordinary
  endpoint, which is also the impact (synack-067).

The evidence block a blind finding must carry: the channel and why it was chosen; the calibration
table with sample counts, medians and threshold; the probe transcript with markers; the negative
control; the verification probe and its predicted value; a second window or channel that agreed;
and the postcondition, meaning what the recovered bytes prove. Redact to the minimum: a length, a
prefix, one identity line. A full secret or a customer record is never needed to prove the channel.

The platform's blind-class rule applies on top: blind SSRF, blind XXE, blind command injection,
blind template injection and out-of-band SQL injection are quarantined unless the target contacted
your collaborator and the hit is recorded on your token, while an in-band timing or boolean channel
is itself proof (see `blind-evidence-and-exfil`). If both routes fail, record the attempt as a fact
and do not file the blind claim.

## Constraint Layer

Most real targets fight the loop with a budget rather than with a defence.

- Length cap. Bisect payload length before building extraction payloads; a longer but equivalent
  payload returning 302 where the short one returned 200 is a length filter, not a failed payload
  (synack-029). Then compress the vocabulary and count every character.
- Filtered characters. Replace, do not abandon: case alternatives, comment splits, engine
  equivalents, encoding. If the tool cannot enumerate, hand-roll the loop, as synack-029 did.
- Truncation. If input is truncated, the closing syntax must fit in the surviving prefix. If output
  is truncated, the channel is per request and the loop must request one element at a time.
- Encoding inflation. URL encoding is up to three times, JSON and XML escaping add their own, and
  base64 adds a third. Compute the post-encoding budget, then choose a representation that survives
  the sink: hex costs two characters per byte but survives almost everything.
- Collation and padding. Case folding, trailing spaces and NULL semantics make equality lie.
  Whitespace padding and case-insensitive comparison are the two most common causes of a loop that
  converges to a wrong string.

## False-Positive Controls

Minimum set that appears in the finding: same-input determinism (ten repeats), the false twin, a
sink-unreachable control (random path or a parameter that cannot reach the sink), and the
verification probe. These are the additional controls the corpus earned:

- Your own traffic. A callback from your egress, a cache entry you created, or a reflected marker
  read on the second request is not the target (synack-024).
- Direction of the difference. In the XXE port scan over timing, closed ports answered more
  slowly, the inverse of intuition, and single samples meant nothing (synack-005, synack-020).
- Encoding artefacts. DNS 0x20 randomised casing is normal, not corruption (given-009).
- Where the delay lives. A timing difference that vanished when the response was redacted lived in
  the response parser, not the backend (vendor-003).
- WAF shaping. A WAF can manufacture a delay for payload-shaped input; the misspelled-command or
  benign-but-shaped control separates inspection from execution (vendor-003).
- Cache versus oracle. A first response being fast or identical can be a cache hit; run the
  non-cacheable baseline first and confirm from a second client (vendor-001).
- Value swap. Predict a sibling value and require the opposite verdict; this is the cheapest
  disproof of a lucky convergence (synack-029).
- Known-valid branches. When the application only speaks in valid objects, build the oracle from
  two known-valid values so both branches are legitimate responses (synack-033).
- Quantisation. If the statistic is bucketed by caching, timeouts or status collapsing, the usable
  resolution is the bucket, not the raw measurement.
- Degenerate channel. If the true and false branches are indistinguishable, or both branches move,
  the oracle is degenerate; fix the payload or stop, do not lower the threshold.

## Stopping Rules

Stop when any of these is true, and record which one:

- No rung moves after a probe that provably executed. The endpoint is blind with no usable channel
  from this position; `record_fact` with what was sent and what did not move.
- The channel is degenerate after the control pass, or no new element appears in k requests, where
  k is twice the alphabet or ten, whichever is larger.
- A 429 or any rate-limit response: stop the host window, no retry and no rotation.
- The recovered bytes already prove the claim. Extraction is minimum-sufficient, not complete.
- The claim would need an unrecorded callback for a quarantined class.
- The estimated loop cost exceeds the value of the remaining bytes: a token prefix is often enough,
  the full token rarely is.
- The second window disagrees with the first.

## Handoff

1. Before the loop: `hunt_memory` for this host and channel, since clusters such as sqli/time-based
   record what worked or is dead there; `program_intel` for OOB and volume policy; `honeypot_check`.
2. Claim the extraction with `add_intent`, naming the channel and expected byte count, and keep the
   baseline, false twin and verification probe as refs found with `traffic_search` and read with
   `traffic_get`.
3. Record calibration results, recovered values and honest negatives with `record_fact`; confidence
   is observed only for what the transcript shows.
4. Report with `report_finding`, then bind exchanges with `bind_finding_traffic` using the roles
   baseline, proof and verification. When the recovered bytes are one hop in a chain, open
   `chain-building` and hand back to the class owner for exploitation.

## Corpus Basis

Records this skill derives from in WRITEUP-CORPUS.jsonl; ids are the corpus ids.

| Id | Source id | URL | Contributed |
|---|---|---|---|
| given-003 | cdm-03-indistinguishable-response-blind-rce | https://www.cyberdefensemagazine.com/the-app-was-deprecated-the-endpoint-wasnt/ | fixed 400 and thirteen-byte body for benign and exploiting requests; response layer flat by measurement |
| given-004 | cdm-04-rejection-is-not-non-execution | https://www.cyberdefensemagazine.com/the-app-was-deprecated-the-endpoint-wasnt/ | a rejection message can be a success notification; negative verdicts are unproven |
| given-006 | synack-blindrce-01-shell-metachar-in-param | https://www.synack.com/exploits-explained/blind-rce-dns-exfil-door-control-system/ | template silence is not a negative; single delay is not a finding |
| given-007 | synack-blindrce-02-linear-scaling-timing-proof | https://www.synack.com/exploits-explained/blind-rce-dns-exfil-door-control-system/ | proportionality as the timing calibration; prediction before the confirming sample |
| given-008 | synack-blindrce-03-conditional-os-oracle | https://www.synack.com/exploits-explained/blind-rce-dns-exfil-door-control-system/ | conditional payload makes one bit answer a platform question |
| given-009 | synack-blindrce-04-dns-oob-exfil-via-substitution | https://www.synack.com/exploits-explained/blind-rce-dns-exfil-door-control-system/ | command output as a DNS label; latency drop as channel movement; 0x20 casing is not corruption |
| synack-005 | EE-xxe-deep-dive | https://www.synack.com/exploits-explained/a-deep-dive-into-xxe-injection/ | timing as a port oracle, inverted direction, noise limits |
| synack-017 | EE-5-auth-bypass | https://www.synack.com/exploits-explained/exploits-explained-5-unusual-authentication-bypass-techniques/ | Content-Length on a 302 as the observable; status is not the verdict |
| synack-020 | EE-second-order-xxe | https://www.synack.com/exploits-explained/exploits-explained-second-order-xxe-exploitation/ | blind callback is contact, retrieval is impact; timing noise in port scans |
| synack-023 | EE-ffmpeg-hls-ssrf | https://www.synack.com/exploits-explained/exploits-explained-using-apis-to-execute-a-server-side-request-forgery/ | inspect the artifact, not the response, for the exfiltration channel |
| synack-024 | EE-cache-key-xss | https://www.synack.com/exploits-explained/navigating-caches-firewall-bypass-xss/ | unkeyed input as a channel; second-client confirmation; your own cache entry |
| synack-025 | EE-ssrf-service-token-theft | https://www.synack.com/exploits-explained/exploits-explained-escalating-privileges-with-ssrf/ | 403 versus 500 as a verdict oracle; health endpoint as a liveness bit |
| synack-029 | EE-oracle-sqli-120char | https://www.synack.com/exploits-explained/exploits-explained-defeating-length-filters-to-enable-sql-injection/ | length cap bisected to 120 characters; 302 versus 200 as signal; value-swap confirmation; payload budget |
| synack-033 | EE-ai-mediated-sqli | https://www.synack.com/exploits-explained/exploits-explained-tricking-ai-to-enable-sql-injection-attacks/ | ten identical requests as the determinism test; oracle from two known-valid values; tool output saying no data is a channel problem |
| synack-040 | EE-eval-dynamic-routing-rce | https://www.synack.com/exploits-explained/insecure-routing-to-remote-code-execution/ | empty response on the obvious pair; length and status as the oracle |
| synack-044 | EE-osint-to-auth-bypass | https://www.synack.com/exploits-explained/from-osint-to-exploit-uncovering-auth-bypass-and-leaked-credentials/ | error text changing with an added parameter as the channel |
| synack-045 | EE-checkout-price-divergence | https://www.synack.com/exploits-explained/manipulating-the-checkout-a-masterclass-in-business-logic-flaws/ | two representations allowed to diverge; success and reconcile is the proof |
| synack-058 | EE-oracle-decode-oracle | https://www.synack.com/exploits-explained/turning-blind-error-based-sql-injection-into-exploitable-boolean-one-part-4-oracle/ | DECODE type resolution as an error oracle; numeric default kills it; full-value confirmation |
| synack-062 | EE-blind-rce-dns-exfil | https://www.synack.com/exploits-explained/blind-rce-dns-exfil-door-control-system/ | the explicit channel ladder: proportional timing, platform oracle, DNS or HTTP |
| synack-066 | EE-newsequentialid-guid | https://www.synack.com/exploits-explained/newsequentialid-predictable-guid-idor/ | status sort over a candidate band as an enumeration oracle |
| synack-067 | EE-race-paycard-balance | https://www.synack.com/exploits-explained/race-condition-financial-transfer/ | order channel measured as accepted state changes, not latency |
| vendor-001 | V01 | https://portswigger.net/research/gotta-cache-em-all | non-cacheable baseline first; hit versus miss as a channel; second client |
| vendor-003 | V03 | https://portswigger.net/research/listen-to-the-whispers-web-timing-attacks-that-actually-work | jitter removal, response order over absolute time, bottom quartile of thirty, amplify over sampling |
| vendor-005 | V05 | https://portswigger.net/research/top-10-web-hacking-techniques-of-2025 | channel-first design; the observable list; one bit per request can be a finding |
| vendor-014 | V14 | https://googleprojectzero.blogspot.com/2025/09/pointer-leaks-through-pointer-keyed.html | iteration order as a channel; permutation diff; sorting kills it |
| vendor-015 | V15 | https://bishopfox.com/blog/cve-2026-27886-unauthenticated-boolean-oracle-exfiltration-of-administrator-secrets-in-strapi | prefix operator as an oracle; rate-limit feasibility before betting on the loop |

## Related

- `blind-evidence-and-exfil` owns execution proof, collaborator mechanics and OOB carriage.
- `timing-side-channels` owns authentication timing and its distribution statistics.
- `sql-injection`, `nosql-injection`, `ldap-injection`, `xpath-injection`, `ssti`,
  `command-injection`, `xxe`, `ssrf` own the grammar that reaches the sink.
- `race-conditions` owns the concurrency harness behind rung 5 and rung 0 state oracles.
- `hunting-decision-logic` owns keep, pivot, park or stop; `coverage-and-stops` the budget ledger.
- `xs-leaks-client-side`, `compression-side-channels`, `cache-poisoning` and
  `web-cache-deception` own the client-side and cache channels the harness consumes.
