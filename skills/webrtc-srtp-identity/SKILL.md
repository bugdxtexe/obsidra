---
name: webrtc-srtp-identity
category: vulnerabilities
aliases: ["dtls-srtp-bypass", "webrtc-identity-confusion", "srtp-key-leak", "webrtc-fingerprint-trust"]
description: Use when WebRTC media or data is protected by DTLS-SRTP and the peer identity comes from signaling, not the cryptographic handshake - identity confusion, key material reuse, and fingerprint trust breaks
depends_on: [webrtc-media-plane]
---

# WebRTC SRTP Identity

DTLS-SRTP encrypts the media, but nothing in the handshake says **who** the far
side is: the browser verifies a self-signed fingerprint against the value the
signaling server delivered. If signaling is attacker-influenced — REST-served
SDP, a room-join API that relays another participant's fingerprint, a stored
token carrying an old fingerprint — the entire "secure" media path reduces to
whatever the signaling layer decided. This skill is the crypto/identity half;
`webrtc-media-plane` covers ICE/TURN and the signaling surface.

## Trust Model (what actually gets verified)

| Layer | What binds | Who checks it | Failure shape |
|---|---|---|---|
| DTLS handshake | Self-signed cert ↔ SDP `a=fingerprint` | Browser (exact match) | Mismatch aborts — crypto is fine, identity is not |
| SDP delivery | Fingerprint ↔ the real peer | **The application's signaling** | Nothing checks this: cross-room, replayed, or substituted fingerprints pair a victim's browser with the attacker's DTLS identity |
| Media keys | SRTP keys derived from the DTLS session | Browser | Key reuse across sessions if the stack pins/caches a cert — one leaked master secret decrypts later calls |
| Data channels | Same DTLS session | Browser | Same identity problem, plus ` SCTP` over the channel carrying app data no proxy sees |

The core confusion: participants authenticate *fingerprints delivered by
signaling*, so any signaling-level authorization flaw (IDOR on the join/offer
API, replayed SDP, room-token confusion) is a full media-identity break even
though DTLS itself never fails.

## Discovery Signals

| # | Signal | Where to Find | Why Vulnerable |
|---|---|---|---|
| 1 | SDP offers/answers stored or relayed server-side | join/room APIs returning full SDP blobs | Fingerprint substitution and replay become IDOR-shaped |
| 2 | Peer identity derived from room position rather than a verified identity claim | "remote peer #2" UIs, no per-user certificate pinning | Any peer can present as any seat |
| 3 | Reused DTLS certificate/fingerprint across sessions | Same `a=fingerprint:` value for the same peer across calls | Statically generated identity — replayable, revocation-free |
| 4 | Signaling over unauthenticated WebSocket or REST token with weak binding | `wss://` with room id only, no per-user auth on offer relay | An unauthenticated join can inject an offer into another pair |
| 5 | TURN credentials issued statically to clients | TURN config fetched once, shared secret visible in JS | Impersonation of media relay authorization |
| 6 | `insertable streams` / frame encryption done app-side | custom JS crypto on RTP frames | Key exchange visible in client code; often weaker than SRTP |

## Probes

| Probe | Target | Control | What it proves |
| --- | --- | --- | --- |
| Fingerprint substitution | relay/replace the offer fingerprint for a controlled second peer | unmodified offer call | Signaling is the only identity check (media still "succeeds") |
| Offer replay | capture an offer for session A, present it in session B (your own sessions) | fresh offer for B | No freshness binding; cross-session pairing accepted |
| Cross-room pairing | join two rooms you control, swap the SDP bodies | same rooms, no swap | Authorization lives in the room API, not the media layer |
| Static identity | same account's fingerprint across calls/devices | two accounts | Reused certificate identity (replay/impersonation primitive) |
| Key independence | record two sessions' DTLS handshakes (test build), confirm distinct master keys | single session | Long-lived identity does not imply long-lived keys |
| Data channel auth | send an app-level message over the channel in a substituted-identity session | normal session | App protocol trusts the peer implicitly |

Every probe uses two sessions/accounts you control. Never target a third
party's live call.

## Deep Dive: Substitution Walkthrough

1. Capture the SDP exchange for your own two sessions (A caller, B callee) via
   the platform's recording proxy or client instrumentation.
2. In session A's answer, replace B's `a=fingerprint` with a fingerprint from
   your third endpoint C.
3. Observe: A's browser aborts on mismatch (control) — or accepts when the
   *application* relays the answer after re-signing it (the vulnerable pattern:
   the server treats SDP as data and the fingerprint as the caller's choice).
4. If the app server re-generates or normalizes SDP between parties, test
   which fields it rewrites: any fingerprint passthrough it performs is
   attacker-controllable when the offer source is (join API, REST call, token).
5. Escalate honestly: substituted identity between *your own* endpoints proves
   the break; a real victim impact claim needs the room/join authorization
   flaw as its prerequisite (gate per `prerequisite-validation`).

## TURN Credential Sub-Traction

Static TURN credentials (username/password embedded in the fetched config)
authenticate relay usage but bind nothing about the peer. When they are
shared across users or long-lived, recording them is a finding
(`source-secret-detection` class): the relay becomes an open pivot for any
attacker. Time-scoped HMAC TURN credentials (`turn:` username with expiry)
are the control; test expiry enforcement by replaying yesterday's pair.

## Proof Minimum

- The SDP exchange showing the substituted/replayed fingerprint, captured.
- The session completing (media or data channel traffic) with the substitution
  in place, on endpoints you control.
- The control: the same exchange without substitution completing identically
  (proves the app accepted the swap, not that it ignores SDP entirely).
- For static identity: the same fingerprint value across sessions with the
  capture dates.

## Impact Ceiling

Full media/data impersonation within whatever the signaling layer lets you
reach (cross-room, cross-tenant if the join flaw allows); decryption of
recorded sessions when static key material leaks; TURN relay abuse as an
egress/obfuscation pivot.

## Chains

Per `chain-building` (auth-bypass): join/room IDOR → offer substitution →
impersonated peer in a victim's session. Static credentials → TURN pivot →
`ssrf`-style internal reach from the relay. Key reuse → recorded-traffic
decryption (`cryptographic-weaknesses` for the key-management angle).

## False Positives

- The browser aborting on mismatch: DTLS is doing its job; the finding must be
  the signaling substitution, not the abort.
- Apps that deliberately relay third-party recorded media (playback streams):
  there is no live peer identity to confuse.
- TURN credentials scoped per-minute correctly enforced: hygiene, not a
  finding.

## Related Skills

- `webrtc-media-plane` (ICE/TURN/signaling surface this skill's identity
  breaks ride on)
- `source-secret-detection` (static TURN/DTLS identities)
- `cryptographic-weaknesses` (key derivation and reuse analysis)
- `prerequisite-validation` (gating victim-impact claims on the join flaw)
