---
name: compression-side-channels
category: vulnerabilities
aliases: ["breach", "crime", "timeless-timing", "tls-compression-leak"]
description: Use when a response reflects a secret alongside attacker-controlled input and is compressed over TLS - length and timing oracles that recover the secret one character at a time
depends_on: [cryptographic-weaknesses]
---

# Compression Side Channels

When a response contains both a secret (session token, CSRF token, PII, an
identifier) and attacker-controlled input (a parameter, a path, a header
value), and the response is compressed before encryption, the compressed
length leaks how much the attacker's input overlaps the secret: matching
bytes compress better. That single bit of information per request, amplified
by adaptive choice, recovers the secret character by character. BREACH made
it famous against response bodies; the family covers CRIME (request
compression), TIMELESS-TIMING (reflection amplification) and every
length/timing observable over a compression boundary.

## The Oracle, Formally

- Choose a guess prefix `g` of the secret.
- Send requests with your controlled field containing `g` and containing a
   same-length control `c` that cannot match.
- Observable O: response size (compressed length, visible even under TLS via
   byte counts on the wire) or response time (compression work / reflection
   interactions).
- If O(request with `g`) < O(request with `c`) by more than jitter, `g`
   matches the secret's prefix: compression found redundancy.

One character typically costs a handful of request pairs; a 32-hex CSRF token
is ~100-300 requests with a good strategy and stable compression (HTTP/2
HPACK interplay can add noise; see discipline below).

## Precondition Scan (all must hold)

| # | Precondition | How to verify |
|---|---|---|
| 1 | Secret and attacker input in the same compressed unit (body, header block) | reflected param + token in one response; HPACK context for header-level |
| 2 | Compression active (gzip/brotli/zstd on the response, or request-header compression at the edge) | `Content-Encoding` header; response size changes with padding |
| 3 | Length or time observable | byte counts per response (works through any proxy that reports sizes); else timing with enough repeats |
| 4 | Stable, repeatable compression | same input twice = same size (no dynamic padding, no chunk randomization); check by differencing |
| 5 | Reflection controlled | your input appears verbatim (same escaping, same position class) — verify with markers |
| 6 | Secret guessable positionally | token location in the response known (from your own account's response shape) |

Any precondition failing is either a kill (no finding) or its own finding
(missing length-hiding is hygiene; *presence* of all preconditions plus a
recovered prefix is the vulnerability).

## Probe Battery

| Probe | Target | Control | What it proves |
| --- | --- | --- | --- |
| Padding sensitivity | append 1-1000 bytes of `A`s; plot response size | no-compression request | Compression active and length observable (slope = per-byte delta) |
| Reflection echo | unique 32-byte marker in param; confirm in body | marker not in param | Precondition 5, escaping style known |
| Self-overlap calibration | param value duplicated in response (`MARKER...MARKER`) vs same-length non-repeating | no duplicate | The oracle works on this response (you just attacked your own content) |
| First-character sweep | try each candidate byte `X` as `g = prefix + X` (prefix empty) | control pair per candidate | First secret byte recovered |
| Position hold | fix recovered prefix, sweep next position | — | Iterative recovery |
| Timing variant | when size hidden, run the pair with N repeats and compare median times | high-jitter control | Timeless-timing oracle strength |

Use your own account's token as the target secret while developing the
oracle; the report needs the recovered prefix of *your* token plus the
enumeration argument for a victim's, never an actual victim's token.

## Attack Discipline

- **Rate**: this is hundreds of identical-shaped requests; keep the platform
  rate ceiling and spread batches; prefer recovering a short prefix (proof)
  over the full secret (impact theater).
- **HTTP/2 HPACK noise**: dynamic-table state changes sizes between requests.
  Force fresh header context (connection coalescing off; use H1.1 when the
  edge allows, or keep request headers constant byte-for-byte).
- **Filters/WAF**: reflection payloads look like garbage strings, which is
  exactly what they are — avoid words that trip rules; padding with
  high-entropy junk, not dictionary words.
- **Secret rotation**: tokens that rotate per response kill long recoveries —
  measure rotation first (two responses, same token?) and target
  per-session-stable secrets.
- **Recovery strategy**: sweep the smallest plausible alphabet first
  (hex charset for tokens: 16 candidates per position, not 256).

## Variants and Where They Apply

| Variant | Compression unit | Classic target |
|---|---|---|
| BREACH | response body (gzip) | CSRF token in reflected-error page |
| CRIME | TLS-level request compression (deflate) | request headers/cookies (modern TLS killed it; test for resurrected middleboxes) |
| TIMELESS | reflected + compressed body measured via timing cross-request | size hidden by padding-length randomization |
| HPACK-context | request header dynamic table | reflected header values vs other header secrets at the edge |
| Path/Host-in-body | server-generated absolute URLs echoing the Host or path | password-reset poisoning responses carrying tokens |

## Proof Minimum

- The precondition scan output: compression on, reflection verbatim, size
  observable, stability shown (two identical requests = identical sizes).
- The calibration probe: self-overlap producing a measurable size delta (the
  oracle demonstrated on your own content).
- The recovered prefix of your own token (>=4 characters for a credible
  oracle; enough positions to show the iteration working) with the request
  transcript and size table.
- The victim argument: why a victim's response satisfies the same
  preconditions (same reflection point, same token placement) — as an
  argument with captures of the victim-shaped response from your second
  account, not by attacking a third party.

## Impact Ceiling

Full recovery of positionally-stable reflected secrets: session/CSRF tokens
(takeover-grade when combined with the reflection's injection point),
identifiers enabling enumeration. Padding/randomization that blocks recovery
downgrades the report to the precondition hygiene set.

## Chains

Per `chain-building` (info-disclosure → auth-bypass): recovered CSRF
token → the injection point that reflected it → state-changing request as
victim. Recovered session id → `auth-bypass`. Recovered identifier →
`bola-systematic-enumeration`.

## False Positives

- Size deltas from dynamic content (timestamps in body): stability check
  must run before any sweep; unstable responses are not oracles.
- Token rotating per response: recovery of position 1 twice with different
  results means rotation — report rotation's absence as the precondition,
  stop the sweep.
- Compression absent (identity encoding): no oracle; not a finding by itself.

## Related Skills

- `cryptographic-weaknesses` (the crypto-boundary family)
- `host-header-injection` (path/host-reflection carriers)
- `request-signing-replay` (tokens recovered here feed replay chains)
- `race-conditions-methodology` (batching the probe pairs within rate
  ceilings)
