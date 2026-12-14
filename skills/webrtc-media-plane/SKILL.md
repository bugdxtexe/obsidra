---
name: webrtc-media-plane
category: vulnerabilities
aliases: ["webrtc-signaling", "ice-stun-turn", "webrtc-data-channel", "screen-share"]
description: Use when an application uses WebRTC signaling, ICE/STUN/TURN, data channels, or screen sharing, and the exposure is in the plane around the media - signaling authorization, ICE candidate injection, TURN abuse, and share-content leakage
depends_on: [webrtc-srtp-identity]
---

# WebRTC Media Plane

WebRTC moves the attack surface off the HTTP path the platform records by
default: signaling sockets, ICE candidate exchange, STUN/TURN relays, SCTP
data channels and captured desktop content all live outside normal proxy
visibility. Findings here are usually about what the application lets the
media plane do — inject candidates, reach TURN from anywhere, move
application data over channels no proxy inspects — rather than the SRTP
crypto itself (`webrtc-srtp-identity` covers that half).

## Surface Map

| Component | Protocol | Exposure |
|---|---|---|
| Signaling | App-defined over WS/REST | Authorization on join/offer/answer/candidate relay; the control point for every other break |
| ICE | STUN + candidate exchange (UDP/TCP) | Candidate injection → misdirected media; internal IP disclosure via `a=candidate` lines |
| STUN | UDP 3478-class | Server-side reflection (internal address leak); unauthenticated STUN as an amplifier |
| TURN | Relayed UDP/TCP | Credential model; relay as attacker pivot when static; allocation limits |
| Data channels | SCTP over DTLS | Application data invisible to HTTP proxy/intercept rules — bypasses egress controls |
| Screen share | getDisplayData / captured frames | Shared content (credentials, other tabs) leaving without watermarks or rate limits |

## Discovery Signals

| # | Signal | Where to Find | Why Vulnerable |
|---|---|---|---|
| 1 | Signaling messages relayed between participants unvalidated | WS message frames in the recording proxy | One participant can feed another's connection arbitrary candidates/SDP fields |
| 2 | ICE candidates accepted from the far side without origin check | candidate `a=candidate` relay in JS and server | Media redirected to attacker-controlled endpoints (exfil channel) |
| 3 | `a=candidate` / `c=` lines include internal addresses | SDP in DevTools or WS frames | Internal topology disclosure for free |
| 4 | TURN config fetched by unauthenticated REST | JS network tab | Open relay for anyone |
| 5 | TURN allocations unbounded | allocate flood on your own credential | Relay resource exhaustion (cost/DoS) |
| 6 | Data channel carries commands/PII | channel.onmessage handlers in JS | Data bypasses every HTTP-side DLP/rate limit |
| 7 | Screen share has no confirmation watermark/blur and no per-frame policy | share settings UI | Oversharing of credentials/secrets on shared screens |

## Probes

| Probe | Target | Control | What it proves |
| --- | --- | --- | --- |
| Candidate injection | send your own crafted `a=candidate` for your far endpoint through signaling | normal candidate flow | Arbitrary media redirection accepted |
| Internal leak | read candidate lines in your session's SDP | public-address-only session | Internal IPs revealed (mapping for later SSRF/lateral) |
| TURN open relay | fetch the TURN config unauthenticated; allocate from an external IP | fetch as authenticated user | Relay authorization is client-side only |
| Allocation flood | request N allocations within your quota policy | single allocation | Missing per-user allocation cap (cost/DoS) |
| Channel DLP bypass | send a marker string over the data channel; check the HTTP proxy history | same string via HTTP POST | The data path bypasses recorded/filtered egress |
| Share scope | share a screen containing a controlled fake credential; observe what the far side receives | share a clean screen | No redaction/watermark: content leaves verbatim |
| STUN reflection | STUN binding from an external vantage to the exposed server | from an internal vantage (if available) | Public STUN endpoint reflecting internal views |

## Deep Dive: Candidate Injection Chain

The classic media-plane break: signaling relays each side's ICE candidates, so
an authorization flaw (or an app that lets any room member send
"on-behalf" messages) turns into media redirection.

1. Join a session between two endpoints you control; capture the candidate
   exchange (client logs or WS frames).
2. Inject a candidate for your own external listener as if from the far peer.
3. If the receiving client tries it, media flows to your listener — proving
   both the injection and an exfiltration primitive (any content the far side
   sends, including their mic/camera on media peers, can be misdirected).
4. The control: the same exchange with the injected candidate removed behaves
   normally; the impact claim stays at "media misdirection", and any
   victim-impact statement is gated on the signaling authorization flaw that
   allowed the injection.

## Deep Dive: Data Channel as Shadow Egress

Data channels are DTLS/SCTP — invisible to HTTP proxies and to most egress
allowlists that only reason about HTTP(S). When the application moves
application data over them (chat, telemetry, file chunks), test: (a) whether
the intercept layer can see it at all (marker probe above), (b) whether
server-side authorization still applies to channel-sent operations (send an
action over the channel that HTTP requires auth for), and (c) whether secrets
can be exfiltrated through it (bind a finding only with a controlled marker
secret, not real user data).

## TURN Hardening Checks

- Credential lifetime: time-scoped HMAC usernames (expiry embedded) vs static
  pairs; replay a fetched credential after its nominal window.
- Allocation caps: per-user concurrent allocations and bandwidth quotas.
- Relay reachability: the TURN server should not relay to arbitrary internal
  addresses (relaying to internal hosts makes it an SSRF pivot — probe with
  your own internal-range listener when the platform's engagement scope
  includes internal testing).
- `TURN` over TLS (TURN/TLS) vs plain: plain TURN still authenticates, but
  metadata and credentials travel visibly on-path.

## Recording and Evidence

WebRTC traffic does not flow through the HTTP recording proxy by default.
Evidence comes from: signaling captures (WS frames — these do cross the proxy
if it handles WS), client-side logs in the task work directory, screenshots
of share/content where relevant, and OOB canary hits for redirect/injection
probes. Bind each finding's proof to one of those artifacts — never to "the
media looked connected".

## Proof Minimum

- The signaling exchange (WS frame or REST body) that carried the injected or
  unauthorized element, captured.
- The observable effect: media/data reaching your controlled endpoint, the
  marker over the channel, or the STUN reflection pair.
- The control: the same flow without the injection/probe behaving normally.
- Scope note: all media endpoints in the proof are yours or the engagement's
  test accounts.

## Impact Ceiling

Media misdirection and exfiltration channel; open TURN pivot (egress
obfuscation, cost DoS, internal relay when misrouted); shadow data egress
bypassing DLP/intercept; internal topology disclosure from candidate lines.

## Chains

Per `chain-building` (ssrf / auth-bypass): TURN open relay → internal
reach; candidate injection → `webrtc-srtp-identity` substitution → full peer
impersonation; data channel shadow egress → `business-logic` action replay
where HTTP auth is bypassed channel-side.

## False Positives

- Candidate lines showing RFC1918 addresses: standard ICE behavior, a
  disclosure only when the values map real internal topology worth reporting
  (most programs treat this as informative).
- Public STUN servers (Google's) referenced by client code: third-party
  infrastructure, not the target's.
- Data channels the app already documents as the transport: the finding is
  what crosses without authorization, not the channel's existence.

## Related Skills

- `webrtc-srtp-identity` (the crypto/identity half)
- `source-secret-detection` (TURN/DTLS static credentials)
- `ssrf` (TURN relay as internal pivot)
- `intercept` rules awareness: which tool calls this testing requires beyond
  plain HTTP
