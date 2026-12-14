---
name: webtransport-quic
category: vulnerabilities
aliases: ["webtransport", "quic", "http3_security"]
description: WebTransport and QUIC origin, stream, datagram, 0-RTT, and migration security
depends_on: []
---

# WebTransport and QUIC

WebTransport runs over HTTP/3 and QUIC. It gives the browser bidirectional
streams and unreliable datagrams over one UDP connection. The security model
is the web origin model, but the transport is new: 0-RTT replay, connection
migration, stream identifiers, and datagram origin checks are all places
where an implementation can drift.

## When This Applies

Use this file when any of these are true:

- The app uses `new WebTransport(...)` or a WebTransport polyfill.
- A response advertises `alt-svc: h3` or `h3-29`.
- A service listens on UDP 443 or a QUIC port.
- A game, a live stream, or a conferencing app uses QUIC.
- A CDN or a load balancer terminates HTTP/3.
- A custom QUIC server (quinn, aioquic, msquic, quic-go) is exposed.

## Mechanics and Parser Model

QUIC:

- UDP-based, TLS 1.3 handshake.
- Streams: unidirectional and bidirectional, each with a stream ID.
- Datagrams: unreliable, no ordering.
- 0-RTT: early data reuses a previous session; it is replayable by design.
- Connection migration: the client can change its IP without a new handshake.
- Connection IDs route packets to the right connection.

WebTransport:

- A session is an HTTP/3 request with `:method CONNECT` and
  `:protocol webtransport`.
- The server accepts or rejects based on origin and auth.
- `createBidirectionalStream()` returns a stream; the server must authorize
  each stream, not just the session.
- `sendDatagram()` is unreliable; the server must validate the sender and the
  payload.
- `ready` resolves when the session is established; `closed` when it ends.

Trust boundaries:

1. **Origin.** The browser sends `Origin`; the server must check it. A
   non-browser client can omit or forge it.
2. **Session auth.** A token or a cookie authorizes the session.
3. **Stream authz.** Each stream carries a logical resource; the server must
   check ownership.
4. **Datagram authz.** A datagram is just bytes; the server must not trust
   the source or the content.
5. **0-RTT.** Early data may be replayed; do not use it for non-idempotent
   actions.

QUIC packet and handshake notes:

- The initial packet carries a TLS ClientHello; the handshake completes with
  TLS 1.3.
- 0-RTT data is sent before the handshake completes, using a previous
  session ticket. It is replayable.
- Stream IDs encode the initiator and the direction; a server must map the ID
  to the session.
- Datagrams are not retransmitted and have no stream ID; the app must carry
  its own context.
- Connection IDs can change during migration; the server must validate the
  new path.

WebTransport session notes:

- The session is an HTTP/3 CONNECT with `:protocol webtransport`.
- The `Origin` header is sent by browsers; a non-browser client can omit it.
- The server can reject with a status; the client sees `ready` reject.
- Each stream is a separate logical channel; authz is per stream in the app.

Amplification is a transport risk. A QUIC server should limit the response
to an unvalidated address to three times the request; a misconfigured server
can be used as a reflector. The source address is not authenticated until the
handshake completes.

0-RTT details:

- The client stores a session ticket after the first connection.
- On the next connection, it sends early data before the handshake.
- A network attacker can replay the early data.
- The server should reject 0-RTT for non-idempotent methods.
- A replay cache or a nonce is the defense.

HTTP/3 and QUIC are not the same layer. HTTP/3 defines the request and the
WebTransport CONNECT; QUIC defines the streams, datagrams, and migration. A
bug can be in either: an HTTP/3 origin check or a QUIC stream authz.

Threat model: a browser is constrained by the origin model; a native client
is not. If the server relies on the browser to send `Origin`, a native client
skips the check. The token must be the boundary, and the origin a defense in
depth.

A 0-RTT replay is only a finding if the action is non-idempotent. A replayed
read is harmless; a replayed message, purchase, or vote is not.

## Target Signals

- `alt-svc` with `h3` on an HTTPS response.
- `curl --http3` or a QUIC handshake to UDP 443.
- `WebTransport` in the JavaScript bundle.
- A WebSocket-like endpoint that also offers WebTransport.
- A game or a media server with a UDP port.
- A CDN that supports HTTP/3.

## Probes

Use a test client and a test account. Do not flood UDP.

| Probe | Request | Control | What it proves |
| --- | --- | --- | --- |
| Alt-Svc | `curl -I https://target` | no alt-svc | HTTP/3 is advertised |
| QUIC handshake | `curl --http3 -I https://target` | HTTP/1.1 | QUIC is reachable |
| Origin | a WebTransport session with `Origin: https://evil` | same-origin | Origin is checked |
| Session auth | a session with no token | with token | The session requires auth |
| Stream IDOR | open a stream for another user's ID | own ID | Stream authz is missing |
| Datagram spoof | send a datagram with a forged peer ID | valid peer | Datagram authz is missing |
| 0-RTT replay | replay an early-data request | a full handshake | The action is idempotent |
| Migration | change the source IP mid-session | stable IP | The session survives a migration |
| Amplification | a small initial packet | a full handshake | The response is larger than the limit |
| Stream exhaustion | open many streams | one stream | No per-session cap |
| Datagram cap | send many datagrams | one | No per-session cap |
| Alt-svc spoof | a forged `alt-svc` header | none | The client follows an attacker host |

A handshake is not proof. Show the data or the action.

Test plan:

1. Check `alt-svc` and a `curl --http3` request.
2. Find the WebTransport URL in the client.
3. Connect with a browser and a non-browser client.
4. Compare the origin and the token behavior.
5. Test one stream ID and one datagram.
6. Stop at one effect; do not flood UDP.

## Payload Variants

```javascript
const wt = new WebTransport("https://target/rt");
await wt.ready;
const stream = await wt.createBidirectionalStream();
const writer = stream.writable.getWriter();
await writer.write(new TextEncoder().encode("hello"));
```

```javascript
const wt = new WebTransport("https://target/rt", {
  serverCertificateHashes: [],
});
await wt.ready;
const dg = wt.datagrams.writable.getWriter();
await dg.write(new TextEncoder().encode("peer=victim"));
```

```bash
# HTTP/3 check
curl --http3 -I https://target
curl --http3 -v https://target/rt

# aioquic client
python -m aioquic.examples.http3_client https://target
```

```text
# 0-RTT replay: capture an early-data request, replay it in a new connection
# with the same session ticket.
```

## Deployment Matrix

| Stack | Behavior | Practical difference |
| --- | --- | --- |
| Chrome | Origin header on WebTransport | A non-browser client can omit it |
| quinn (Rust) | Stream IDs, datagrams | The app must authz each stream |
| aioquic (Python) | HTTP/3 and WebTransport | Origin check is app code |
| msquic (C) | Raw QUIC | No HTTP origin model |
| quic-go | HTTP/3 | The handler must check origin |
| CDN | HTTP/3 termination | Origin may be rewritten |

## Proof Minimum

A triager accepts this class only with:

1. The client and the protocol version.
2. The exact session or stream request.
3. A control session with a valid token.
4. The data or the action: a stream payload, a datagram effect, a replay.
5. The server implementation and config, if visible.
6. For 0-RTT, the replayed request and the side effect.

A successful handshake is not proof. Show the application effect.

## False-Positive Traps

- **The session is public by design.** A public stream or a game lobby is not
  a leak.
- **The origin is not the auth.** A non-browser client can forge `Origin`;
  the token is the real check.
- **The datagram is unreliable.** A dropped datagram is not a bug.
- **0-RTT is idempotent.** A safe read replayed is not a finding.
- **The server checks the stream.** A missing stream IDOR is the control.
- **The CDN blocks it.** A 403 on the WebTransport path is the defense.

## Impact Ceiling

This class reaches:

- Cross-user stream data.
- Session hijacking through a missing origin or token check.
- Replay of a non-idempotent action.
- Denial of service through amplification or stream exhaustion.
- Connection hijacking through migration.

It does not always reach RCE. The application protocol on the stream decides
the impact.

Severity depends on the stream data and the auth. A public lobby is low; a
cross-user feed is high; a replayed purchase is critical; a UDP flood is a
DoS. A missing origin check without a token is critical. A missing stream authz
is a data leak; a replayed write is a duplicate action.

A datagram with a forged peer ID is a data-integrity bug: the server applies
the payload to the wrong player. A stream IDOR is a read leak; the stream
carries the resource.

A missing origin check is not always exploitable: a non-browser client can
forge the header, so the token is the real boundary. Report both.

## Chains

- **Origin bypass -> session.** A non-browser client connects without the
  browser origin; the server accepts.
- **Stream IDOR -> data.** A stream ID maps to another user's feed.
- **0-RTT replay -> duplicate action.** A purchase or a message is replayed.
- **Migration -> hijack.** A connection ID is reused by another client.
- **Amplification -> DoS.** A small request produces a large response.

## Disclosed Anchors

- CWE-346: Origin Validation Error.
- CWE-294: Authentication Bypass by Capture-replay.
- CWE-400: Uncontrolled Resource Consumption.
- RFC 9000 (QUIC), RFC 9114 (HTTP/3), and the WebTransport specification.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Origin check.** The server rejects a foreign origin.
- **Token.** The session requires a valid token.
- **Stream authz.** The stream ID is bound to the session user.
- **0-RTT disabled.** Early data is rejected.
- **Migration disabled.** A new path requires a new handshake.
- **Rate limit.** UDP floods are filtered.
- **Session binding.** The session is bound to the token and the connection.
- **Stream map.** The stream ID is mapped to the session at creation.
- **Amplification limit.** The server caps the response to an unvalidated
  address.
- **0-RTT replay cache.** A nonce prevents a replay.
- **Datagram cap.** The server limits datagrams per second.
- **Connection ID rotation.** A migration requires a new ID.
- **Alt-svc pinning.** The client ignores a forged alt-svc.
- **Token binding.** The session token is bound to the connection ID.
- **Idempotency key.** A replayed write is deduped.
- **Origin allowlist.** The server accepts only expected origins.
- **Stream cap.** The session has a small stream limit.
- **Datagram auth.** The server checks the datagram context.
- **Migration validation.** A new path requires a new token check.
- **Handshake validation.** The server validates the client certificate.
- **QUIC version.** The server rejects obsolete versions.
- **Token expiry.** The session token expires and the stream closes.
- **Replay cache.** A nonce rejects a replayed 0-RTT request.

## When Not to Use

- The target is HTTP/1.1 or HTTP/2 only.
- The app has no WebTransport or QUIC listener.
- The program excludes UDP or transport testing.
- The only QUIC endpoint is a public CDN edge.
- The test would require flooding a production network.

## Tooling Details

```bash
# Check HTTP/3 support
curl --http3 -I https://target

# Inspect the alt-svc
curl -sI https://target | grep -i alt-svc

# Capture QUIC
tshark -i any -f "udp port 443" -Y quic
```

A browser DevTools network panel shows the WebTransport session and the
streams. A non-browser client is needed to test the origin check.

## Tooling and Lab Setup

```bash
# HTTP/3 client
curl --http3 -I https://target

# aioquic
pip install aioquic
python -m aioquic.examples.http3_client https://target

# quic-go
go install github.com/quic-go/quic-go/... 

# Wireshark
# Filter: quic || http3
```

Use a test server with a self-signed certificate and a browser that trusts
it. A local lab is the place to test 0-RTT and migration.

## Detection Engineering

- A WebTransport session from a non-browser client.
- A stream ID that does not belong to the session.
- A 0-RTT request for a non-idempotent endpoint.
- A connection migration to a new ASN.
- A UDP amplification pattern.
- A WebTransport session without an `Origin` header.
- A stream ID opened for a resource the session does not own.
- A 0-RTT request for a write endpoint.
- A stream opened with a non-sequential ID.
- A datagram with a peer ID that does not match the session.
- A QUIC handshake from a non-browser client with no `Origin`.
- A stream ID that was not created by the session.
- A datagram with a peer ID that does not match the connection.

## Remediation

- Check `Origin` on every WebTransport session.
- Authorize each stream and datagram against the session user.
- Do not use 0-RTT for non-idempotent actions.
- Bind the session to the token and the connection.
- Rate-limit streams and datagrams.
- Use a QUIC library with a maintained security record.
- Reject 0-RTT for writes; use it for idempotent reads only.
- Map stream IDs to the session at creation.
- Validate the datagram context, not the source address.
- Cap streams and datagrams per session.
- Validate the address before a large response.
- Log the origin and the token for every session.
- Use a replay cache for 0-RTT writes.

## Case Shapes

- **Live feed.** A WebTransport stream carries a user's notifications; the
  stream ID is the user ID and is not checked.
- **Game server.** A datagram contains a peer ID; the server trusts it and
  applies the move to another player.
- **Chat.** A 0-RTT message is replayed; the server stores it twice.
- **CDN.** HTTP/3 is terminated at the edge; the origin sees HTTP/1.1 and
  loses the `Origin` header.
- **Load balancer.** A QUIC connection is terminated and re-originated; the
  client IP is lost.
- **Mobile.** A network change migrates the connection; the server treats it
  as a new client.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| Origin check | Non-browser client | The header is optional |
| Token in query | Token in a header | The server may accept both |
| Stream authz | Guess the stream ID | Sequential IDs |
| 0-RTT disabled | Full handshake | Slower but works |
| Migration disabled | New connection | Rate limit may block |

## Operator Checklist

1. Check `alt-svc` and `curl --http3`.
2. Find the WebTransport URL in the bundle.
3. Connect with a non-browser client; test origin.
4. Test a stream ID for another user.
5. Test a datagram with a forged peer.
6. Record the protocol, client, and effect.
7. Check the origin and the token separately.
8. Stop at one stream or datagram.
9. Check the 0-RTT and migration behavior separately.
10. Record the QUIC version and the server library.
11. Check the HTTP/3 and QUIC layers separately.
12. Record the client type (browser or native).
13. Check the 0-RTT and datagram paths.
14. Record the exact stream and payload.
