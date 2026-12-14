---
name: http2-desync
category: vulnerabilities
aliases: ["h2-desync", "h2c-smuggling", "http2-request-smuggling", "cleartext-h2c"]
description: Use when a target terminates HTTP/2 or HTTP/3 in front of a different back end, or accepts h2c upgrade, and the two parsers disagree about message boundaries - CL.TE and TE.CL reborn over H2, h2c cleartext pivots, and HPACK-cache confusion
depends_on: [http-request-smuggling, http3-stream-smuggling]
---

# HTTP/2 Desync

H2 changes the smuggling algebra: no more duplicate `Content-Length` from the
client (the framing is explicit), but new disagreement surfaces appear — the
edge's H2-to-H1 translation, `h2c` upgrade handling, HPACK dynamic-table
state leaking between requests, and `:authority`/Host resolution differences.
The result is the same class of finding: two parsers disagreeing about where
a request ends, poisonable by you, observable in a victim's request.

Superseded for the general desync decision tree by `http-desync-and-cache`; this
file keeps the H2 disagreement surfaces and the HPACK/h2c deep dives.

## Disagreement Surfaces (H2 edition)

| Surface | Mechanism | Classic shape |
|---|---|---|
| H2→H1 translation at the edge | Edge synthesizes CL or chunked from DATA frames | DATA beyond `:content-length` (or missing) desyncs the origin's H1 parser |
| `h2c` upgrade accepted | Cleartext upgrade to a back end that speaks raw H2 | Full smuggling: the edge does not parse H2 but forwards the upgrade bytes; anything after the upgrade line is H2 the back end happily frames |
| HPACK dynamic table | Shared compression state across requests on one connection | Response/request header *confusion* where a reflected value lands as another header on a later request |
| `:authority` vs `Host` | Two name fields, different parsers choose differently | Routing/auth mismatch: edge routes by one, origin by the other |
| Trailer handling (H2 legal) | Trailers after DATA mapped to nothing in H1 | Trailer fields smuggled as headers on the next message at a lenient origin |
| 0-byte vs absent body | `content-length: 0` vs no CL at all | Edge/origin disagree on body presence → next-request prefix |

## Discovery Signals

| # | Signal | Where to Find | Why Vulnerable |
|---|---|---|---|
| 1 | Edge advertises H2 (`alt-svc h2`, ALPN) with H1 origin behind | TLS/ALPN + varied error bodies | Two-parser topology |
| 2 | `Upgrade: h2c` accepted (101 response) on any cleartext endpoint | raw cleartext socket | h2c pivot |
| 3 | Response headers vary per leg (edge adds vs origin varies) | diff direct-origin (in-scope) vs edge | Translation boundary exists |
| 4 | Reflected headers echoed in later responses | send marker headers, watch subsequent unrelated responses | HPACK/response-cache confusion |
| 5 | Different routing for `:authority` vs `Host` mismatch pair | host/authority different values, observe which wins | Split resolution |

## Probe Battery

Every probe is the two-request pattern: poison + observe, both requests yours.

| Probe | Target | Control | What it proves |
| --- | --- | --- | --- |
| h2c upgrade | cleartext port: `GET / HTTP/1.1` + `Upgrade: h2c` + `HTTP2-Settings`, then raw H2 preface after 101 | same port without upgrade | Back end speaks h2c the edge does not inspect |
| CL-translation desync | H2 request with `content-length: N` then DATA frames summing differently; observe origin timing/next-request prefix | matching DATA | Edge synthesizes framing the origin disagrees with |
| Trailer smuggle | H2 trailers with header-shaped fields after DATA | no trailers | Origin treats trailers as headers on the next message |
| Host/authority split | `:authority: internal.target` + `Host: public.target` (and the reverse) | matching pair | Which parser routes (and whether they disagree) |
| HPACK confusion | send marker `X-Test: MARKER` in request N; inspect response N+1 headers/body for the marker | request without the marker | State leaks across requests |
| 0-body confusion | `content-length: 0` with one DATA frame vs absent-CL with none | consistent pairs | Origin prefixes the next request with your bytes |
| Victim observation | after a confirmed poison, send a second normal request on the same connection; diff behavior (delay, foreign headers in response) | clean connection | The desync affects a subsequent request — the smuggle works |

## Deep Dive: h2c Cleartext Pivot

The most decisive variant because it needs no subtlety: a back end that
accepts `h2c` behind an edge that does not speak H2 on cleartext. The
upgrade request is H1 (the edge inspects it), everything after the 101 is
opaque H2 bytes to the edge. You then speak full H2 — multiple requests in
one "upgraded" stream — while the edge believes there is still one H1
request in flight. Probe: connect to the cleartext port, upgrade, send an H2
SETTINGS + HEADERS for `/admin-marker`, and see whether the origin's response
arrives (edge passing it as response-body/pipeline bytes). Control: the same
request without the upgrade. Report shape: the 101 acceptance plus the H2
response observed = the edge's inspection bypassed entirely.

## Deep Dive: HPACK/Response Confusion

Header compression is stateful per connection. Two confusion families:
(1) *response* HPACK: an edge/CDN that re-uses response headers across
requests can attach headers from your earlier request's response to another
user's response (cache/header injection — probe with two of your own
requests, marker header in one, check the other's response); (2) *request*
translation: the edge re-encodes your H1 headers into HPACK for the origin
with a shared dynamic table — reflected header values can index-collide into
different header names at the origin. Both probes are marker-based and
self-observable; a cross-user claim (headers landing on a third party's
response) is gated on the two-account differential.

## Methodology

1. Map the topology: which ports speak H1/H2/H3 cleartext/TLS (ALPN probes,
   `alt-svc` headers). Write the protocol map before attacking.
2. Test h2c first (highest signal, single connection).
3. Test the translation boundary with mismatch pairs (CL/DATA, trailers,
   0-body), one variable at a time, controls on every shot.
4. Only then run the two-request victim pattern on a confirmed desync —
   never spray mismatch pairs hoping something sticks (noise, bans, and
   false positives).
5. Record everything through the platform's proxy: byte-accurate transcripts
   are the finding's evidence.

## Proof Minimum

- Byte transcripts of the poison pair and the observe request (the platform's
  recording proxy captures these; raw socket work belongs in the task work
  directory with the transcript attached).
- The observable: delayed/foreign response, extra headers, or a request the
  origin answered that the edge never sent — captured.
- The control: the same sequence well-formed behaves normally.
- Topology note: which edge/origin pair and protocols were involved.

## Impact Ceiling

Classic smuggling consequences: cross-user request poisoning (header
injection into victims' requests), cache poisoning, auth-bypass via
`:authority`/Host splits; the h2c variant additionally bypasses the edge's
WAF/inspection for the whole connection.

## Chains

Per `chain-building` (request smuggling): desync → victim request carries
your headers → auth-bypass or cache poisoning. Host/authority split →
internal routing to origin-only paths. HPACK response confusion →
`cache-poisoning`.

## False Positives

- The edge rejecting inconsistent DATA/CL (stream error): correct behavior,
  no desync.
- 101 upgrade responses from the origin where the edge *does* speak H2
  onward (both legs H2): no inspection bypass.
- Timing differences without the second-request differential: not a smuggle.

## Related Skills

- `http-request-smuggling` (fundamentals, CL.TE/TE.CL)
- `http3-stream-smuggling` (the H3 sibling surface)
- `cache-poisoning` (response-side payoff)
- `waf-bypass-hunter` (edge-inspection bypass via h2c)
