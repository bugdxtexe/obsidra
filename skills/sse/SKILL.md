---
name: sse
category: vulnerabilities
aliases: ["sse", "server-sent-events", "eventsource"]
description: Server-sent event streams, cross-tenant leaks, replay, event injection, and connection abuse
depends_on: []
---

# Server-Sent Events (SSE)

SSE is a long-lived HTTP response with a small text protocol. It is popular
for notifications, live dashboards, progress feeds, and LLM token streaming.
The browser API (`EventSource`) cannot set custom headers, so applications
often move auth into cookies or query strings. That is where the bugs are.

## When This Applies

Use this file when any of these are true:

- A response has `content-type: text/event-stream`.
- The frontend uses `new EventSource(...)` or a library that wraps it.
- A dashboard, notification bell, job progress, or chat feature streams
  updates.
- An LLM or agent UI streams tokens over SSE.
- A fallback path uses `SockJS`, `EventSourcePolyfill`, or a `fetch` reader
  that parses `data:` lines.

## Mechanics and Parser Model

An SSE response is a sequence of events separated by blank lines:

```text
event: message
id: 42
data: {"type":"notification","user":"alice"}

data: hello

```

Fields:

| Field | Meaning |
| --- | --- |
| `data:` | Payload; multiple lines are joined with newlines |
| `event:` | Event type the client listens for |
| `id:` | Last event ID, sent back on reconnect |
| `retry:` | Reconnect delay in milliseconds |
| `:` | Comment, ignored |

The client reconnects automatically and sends `Last-Event-ID`. If the server
trusts that header to decide where to resume, an attacker can replay or jump
to another tenant's stream. If the stream URL carries a token in the query
string, the token leaks through logs, referrers, and browser history.

Auth models:

1. **Cookie session.** `EventSource` sends cookies for the same origin. A
   cross-origin stream needs `withCredentials` and a CORS allowlist.
2. **Query token.** `?token=...` works without headers but leaks. Test whether
   the token is scoped to one user or one stream.
3. **Custom header via polyfill.** A fetch-based reader can send
   `Authorization`, but the server may accept both header and query paths with
   different checks.
4. **No auth.** The stream is public or protected only by an unguessable URL.

Connection lifecycle:

1. The client sends a GET with `Accept: text/event-stream`.
2. The server responds 200 and flushes the first event; headers are now
   immutable.
3. The connection stays open until the client closes it, the server ends it,
   or a proxy times out.
4. On disconnect the client reconnects with `Last-Event-ID` and the same
   credentials.
5. A proxy may buffer, cache, or cap the connection; the browser sees a hang,
   not an error.

An authorization decision made before the first flush cannot be revised per
event. That is why per-message checks matter.

## Target Signals

- `content-type: text/event-stream` and a response that does not end.
- `new EventSource(` in the JavaScript bundle.
- Query parameters such as `token`, `access_token`, `stream`, `channel`, or
  `topic`.
- Event IDs that are sequential integers, UUIDs, or timestamps.
- A notification feed that shows other users' events in a test account.
- Reverse proxies with buffering disabled for the stream path.

## Probes

Every probe needs a control stream with the caller's own token or object.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| Unauthenticated stream | GET stream URL with no cookie | same with cookie | The stream is public |
| Cross-tenant channel | `?channel=victim` | `?channel=self` | The channel is not bound to the session |
| Event IDOR | open a stream with a victim event id | own id | Events are keyed by a guessable id |
| Last-Event-ID replay | reconnect with `Last-Event-ID: 1` | current id | The server replays another user's history |
| Query token scope | use a token from another account | own token | Tokens are not audience-scoped |
| Cross-origin | `Origin: https://evil.example` | same-origin | CORS allows a hostile origin |
| Event injection | send a message containing HTML/JS | plain text | The client sink executes the data |
| Connection abuse | open many streams | one stream | No per-user or per-IP cap |
| Proxy buffering | request through a CDN | direct | The CDN caches or buffers the stream |

A stream that stays open is not proof. Capture the events and show which
principal they belong to.

## Payload Variants

Browser probes:

```javascript
const es = new EventSource("/api/stream?channel=victim");
es.onmessage = (e) => console.log(e.data);
```

```javascript
const es = new EventSource("/api/stream", { withCredentials: true });
```

Raw HTTP:

```http
GET /api/stream?channel=victim HTTP/1.1
Host: target.example
Accept: text/event-stream
Cookie: session=<self>
```

Reconnect variants:

```text
Last-Event-ID: 0
Last-Event-ID: 1
Last-Event-ID: 999999
Last-Event-ID: ../../other-tenant
Last-Event-ID: <victim-uuid>
```

Injection variants:

```text
data: <img src=x onerror=alert(1)>
data: {"html":"<svg onload=alert(1)>"}
data: {"type":"notification","title":"<script>alert(1)</script>"}
```

Protocol variants:

- Event type confusion: send `event: admin` where the client listens for
  `message`.
- Multi-line data: split the JSON across `data:` lines; the client joins with
  newlines and may parse differently.
- Comment injection: a line starting `:` is ignored by the parser but may be
  rendered by a naive client.
- Retry abuse: a tiny `retry:` value causes a reconnect storm.

## Deployment Matrix

| Stack | Behavior | Practical difference |
| --- | --- | --- |
| Node `res.write` | Manual framing | Missing `\n\n` can merge events |
| Go `http.Flusher` | Manual framing | Proxy buffering can delay events |
| Python `StreamingHttpResponse` | Framework framing | Auth middleware may not run after headers |
| nginx | `proxy_buffering off` required | Buffered streams look like hangs |
| CDN / Cloudflare | May buffer or cache | Test cache headers and `no-transform` |
| HTTP/1.1 | Six-connection limit per origin | Many tabs can exhaust the browser |
| HTTP/2 | Multiplexed streams | Server may cap concurrent streams |
| SockJS fallback | Multiple transports | Auth and CORS can differ per transport |

If the stream is behind a CDN, test the same request with a cache-busting
query. A cached stream can serve one tenant's events to another.

## Proof Minimum

A triager accepts this class only with:

1. The exact stream URL, headers, and cookies.
2. A control stream for the caller's own principal.
3. The event payload showing another principal's data or an admin-only event.
4. For replay, the `Last-Event-ID` value and the replayed events.
5. For injection, the client code path that renders the data unsafely, plus
   the execution evidence in a browser.
6. For DoS, the connection count and the server's limit; keep it small.

A long-lived connection alone is not a finding.

## False-Positive Traps

- **Public feed by design.** A public stock ticker or status page is not a
  leak. The control is a private event.
- **The event is yours.** A notification feed that includes the test account's
  own actions is not cross-tenant.
- **The client sanitizes.** An HTML payload in `data:` is inert if the client
  uses `textContent`. Show the sink.
- **Reconnect replay is scoped.** A replay of your own events is expected.
- **Proxy buffering looks like no auth.** A stream that never emits may be
  buffered, not rejected; use a direct connection.
- **CORS wildcard without credentials.** `Access-Control-Allow-Origin: *`
  cannot be used with cookies; the leak needs a different path.
- **CDN cache.** A cached stream can look like a leak but be a shared public
  feed; check `Cache-Control` and the `Vary` header before claiming tenancy.

## Impact Ceiling

This class reaches:

- Cross-tenant or cross-user event disclosure.
- Replay of historical events, including deleted or expired ones.
- Client-side XSS when the event data reaches an unsafe DOM sink.
- Denial of service through connection exhaustion or reconnect storms.
- Token leakage when the stream auth is in the query string.

It does not reach server code execution by itself. XSS is a chain through the
client sink; report it as the sink's class if the stream only supplies data.

## Chains

- **SSE leak -> account takeover.** A stream carries password-reset tokens or
  session events; use one to take over the victim.
- **SSE injection -> XSS.** The event data is rendered as HTML; the stream is
  the delivery path, the DOM sink is the bug.
- **Last-Event-ID replay -> deleted data.** Replay events the UI no longer
  shows, then prove they belong to another principal.
- **Connection exhaustion -> dashboard outage.** Only with a measured cap and
  a small, authorized burst.

## Disclosed Anchors

- CWE-200: Exposure of Sensitive Information.
- CWE-79: Cross-site Scripting (when the event data reaches a DOM sink).
- CWE-400: Uncontrolled Resource Consumption (connection exhaustion).
- WHATWG HTML Living Standard: Server-sent events, including `Last-Event-ID`.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Auth middleware after the stream starts.** Headers are already sent; a
  late check cannot change the status.
- **Per-message authz.** The stream is authorized once, then carries events
  for many objects. Test each event, not just the connection.
- **Proxy buffering.** The connection appears open but no events arrive; use a
  direct path or a `no-buffer` header.
- **Rate limits.** Many streams can trip a per-IP cap; keep the probe count
  low.
- **Token expiry.** A long-lived stream may outlive the token; test whether
  the server rechecks.
- **CORS preflight.** `EventSource` does not send custom headers, so a
  preflight may never happen; the server may still allow the origin.

## When Not to Use

- The endpoint returns JSON or WebSocket, not `text/event-stream`.
- The stream is public and contains no user-specific data.
- The client renders every event with `textContent` and no HTML sink.
- The program excludes DoS or connection testing.
- The only reachable stream is a static test fixture.

## Detection Engineering

- A stream opened without a cookie or a token.
- A `Last-Event-ID` from a different user.
- An event payload with another tenant's ID.
- A cross-origin `EventSource` request.
- A markdown/HTML sink that renders event data.
- A connection count above the baseline.

## Remediation

- Authorize the stream per user and per channel.
- Bind the event ID to the user; do not trust `Last-Event-ID`.
- Set `SameSite` and a CORS allowlist.
- Escape event data in the client; use `textContent`.
- Cap connections per user and per IP.
- Add a test that opens a stream with another user's token.

## Tooling and Lab

```bash
# Raw stream
curl -N -H "Accept: text/event-stream" https://target/stream

# Browser
# new EventSource("/stream")

# Reconnect
curl -N -H "Last-Event-ID: 1" https://target/stream
```

A local Node or Python server with two users and a canary event is enough.

## Case Shapes

- **Notification feed.** The stream URL takes `channel` from the query; a
  victim's channel is readable.
- **LLM tokens.** The stream carries another session's tokens; the token is
  in the URL.
- **Dashboard.** The event ID is sequential; a reconnect replays another
  user's history.
- **Cross-origin.** A hostile origin opens a stream with the victim's cookie.
- **Injection.** The event data is rendered with `innerHTML`; the stream is
  the delivery.

## Operator Checklist

1. Find the stream URL and the auth.
2. Open it as a low-privilege user.
3. Try another channel or event ID.
4. Try a cross-origin request.
5. Record the events and the owner.
6. Stop at one leak.

## Variant Notes

- **EventSource headers.** The browser API cannot set `Authorization`; the
  app may use a query token.
- **Last-Event-ID.** A replay is scoped only if the server checks the owner.
- **Proxy buffering.** A buffered stream looks like a hang.
- **CDN.** A cached stream can mix tenants.
- **SockJS.** The fallback transport may skip CORS or auth.
- **Connection cap.** Many streams can exhaust the server.

## Evidence to Capture

- The stream URL and headers.
- The first events and the event IDs.
- The control stream for the caller.
- The browser and the CORS headers.
- The victim event.

## Protocol Review

- Is the stream authorized by a cookie, a header, or a query token?
- Is `Last-Event-ID` checked against the user?
- Is the stream per-tenant or global?
- Is CORS allowlisted or `*`?
- Is the client using `EventSource` or a polyfill?
- Is there a connection cap?

## Stream Inventory

```text
/api/stream?channel=notifications
/api/stream?channel=tenant/<id>
/api/stream?token=<jwt>
/api/events?lastEventId=<id>
```

A channel or a token in the URL is a leak path. A numeric event ID is an IDOR
path.

## Evidence Details

- The stream URL and headers.
- The first events and the event IDs.
- The control stream for the caller.
- The browser and the CORS response.
- The victim event and the owner.
- The reconnection behavior.

## Field Notes

- A stream that never emits may be buffered, not rejected.
- A `Last-Event-ID` replay is only a leak if the events belong to another
  user.
- A cross-origin `EventSource` cannot set headers; the auth is a cookie or a
  query token.
- A connection cap is the DoS defense; a per-user cap is the leak defense.
- A client that renders `data:` with `innerHTML` turns a leak into XSS.

## Remediation Examples

```js
// Escape the event data
el.textContent = event.data;
```

```http
Access-Control-Allow-Origin: https://app.example
Access-Control-Allow-Credentials: true
Vary: Origin
```

## Lab Notes

Use a local server with two users and a canary event. Test the stream, the
reconnect, and the cross-origin request.

- A per-user connection cap limits both leak and DoS.
- A stream that survives logout is a session bug.
- A CORS `*` without credentials is not a cross-origin leak.
- A cached stream can mix tenants.
- A leaked stream token is a credential.
- A stream that survives logout is a session bug.
- A CORS `*` without credentials is not a leak.
