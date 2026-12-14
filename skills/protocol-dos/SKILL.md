---
name: protocol-dos
category: vulnerabilities
aliases: ["slowloris", "http2_rapid_reset", "connection_exhaustion"]
description: Slowloris, HTTP/2 Rapid Reset, stream exhaustion, and connection-limit denial of service
depends_on: []
---

# Protocol-Level Denial of Service

Protocol DoS does not need a botnet. A few requests can hold connections,
open streams, or exhaust a worker pool because the server's per-connection
budget is larger than its capacity. The bugs are in timeouts, stream limits,
and the difference between what a proxy counts and what the origin pays for.

## When This Applies

Use this file when any of these are true:

- The target exposes HTTP/1.1, HTTP/2, or HTTP/3 directly or through a proxy.
- A server has a slow header or body timeout that is generous.
- HTTP/2 is enabled and the server does not cap concurrent streams.
- A reverse proxy has a different connection limit than the origin.
- The app has long-lived connections: SSE, WebSocket, gRPC, WebTransport.
- The program allows availability testing.

## Mechanics and Parser Model

HTTP/1.1:

- The server allocates a worker per connection.
- A slow header or body keeps the worker busy until a timeout.
- Slowloris opens many connections and sends a byte every few seconds.
- A large header or a slow body can hold the worker longer.

HTTP/2:

- One TCP connection multiplexes many streams.
- Each stream has a request and a response; the server allocates state.
- A client can open a stream and immediately reset it (`RST_STREAM`).
- Rapid Reset (CVE-2023-44487) opens and resets many streams; the server
  spends CPU on each and may not free the state fast enough.
- HPACK header compression bombs expand a small header block into a large one.
- A server that does not cap concurrent streams is vulnerable to a slow
  stream flood.

HTTP/3 and QUIC:

- Streams and datagrams share a UDP connection.
- A server that allocates per stream without a cap can be exhausted.
- 0-RTT and migration add state.

Proxies:

- A proxy may count one connection while the origin sees many streams.
- A proxy may buffer a slow request and hold the origin connection.
- A CDN may absorb the attack but pass it to the origin on a cache miss.

HTTP/2 details:

- A connection starts with a preface and a SETTINGS frame.
- `SETTINGS_MAX_CONCURRENT_STREAMS` caps active streams; the default is
  unlimited in some servers.
- A stream is opened with HEADERS and closed with END_STREAM or RST_STREAM.
- Rapid Reset opens a stream and resets it before the response; the server
  still does work.
- HPACK compresses headers; a large dynamic table can amplify a small block.
- `GOAWAY` tells the client to stop; a client can ignore it.

HTTP/1.1 details:

- A request line and headers must arrive within the header timeout.
- A body must arrive within the body timeout.
- `Keep-Alive` holds the connection after the response.
- A proxy may buffer the request or stream it.

Proxy behavior is the usual gap. The proxy counts connections, the origin
counts streams. A proxy may buffer a slow request and hold an origin
connection; a CDN may absorb the attack but pass cache misses to the origin.
Test both layers.

Resource budgets to measure:

- Worker processes or threads.
- Goroutines or event-loop handles.
- File descriptors.
- Memory per connection.
- Upstream connection pool.
- Request queue depth.

A server with 10 workers and a 60-second timeout can be held by 10 slow
connections. A server with 100 workers needs 100. The number is the proof.

Attack economics: a slow connection costs the attacker one socket and the
server one worker. The ratio is the finding. If 10 sockets hold 10 workers,
the amplification is 1:1 and the attack is cheap. If 100 sockets are needed
for one worker, the attack is expensive.

## Target Signals

- `server: nginx`, `Apache`, `envoy`, `Caddy`, or a CDN.
- HTTP/2 is enabled (`curl --http2 -I`).
- A long `Keep-Alive` timeout.
- A slow header timeout of 60 seconds or more.
- A stream limit that is not advertised or is very high.
- Long-lived connections for SSE/WebSocket/gRPC.

## Probes

Use a test environment and a small number of connections. Do not exhaust a
production server.

| Probe | Command | Control | What it proves |
| --- | --- | --- | --- |
| Slow headers | `slowloris` with 10 sockets | a normal request | The header timeout is generous |
| Slow body | send 1 byte per second | a normal POST | The body timeout is generous |
| HTTP/2 stream | open 100 streams, hold | one stream | The stream cap is high |
| Rapid reset | open and reset 100 streams | sequential | The reset path is expensive |
| Header bomb | a large HPACK block | normal headers | The header limit is high |
| Connection cap | 50 idle connections | one | The worker pool is small |
| Keep-alive | hold a connection idle | close | The idle timeout is long |
| Header bomb | a large header block | normal | The header limit is high |
| Stream reset | reset 100 streams | sequential | The reset path is expensive |

Stop at the first sign of saturation. A 10% latency increase is enough for a
lab proof; a production outage is not.

Test plan:

1. Identify the server, proxy, and HTTP version.
2. Measure the header and body timeouts.
3. Open a small number of slow connections.
4. Check the stream and connection caps.
5. Record the resource and the recovery.
6. Stop before an outage.
7. Record the connection count and the resource.
8. Check the proxy and the origin separately.
9. Stop at the first saturation signal.
10. Record the timeout, the cap, and the worker count.
11. Check the proxy's absorption and the origin's exposure.
12. Record the victim and the recovery time.

## Payload Variants

```bash
# Slowloris (lab)
slowloris target -s 10 -p 443

# Slow body with curl
curl --limit-rate 1 -X POST --data-binary @big.txt https://target

# HTTP/2 stream hold with nghttp2
nghttp -n -v https://target

# Rapid reset (lab, small)
python h2_reset.py --host target --streams 100
```

```text
GET / HTTP/1.1
Host: target
X-Pad: aaaaaaaaaa...
```

A slow header payload sends the request line and one header, then waits.

## Deployment Matrix

| Stack | Default | Practical difference |
| --- | --- | --- |
| nginx | `client_header_timeout 60s` | Slow headers hold a worker |
| Apache | `RequestReadTimeout` | Config-dependent |
| Envoy | Stream limits | `max_concurrent_streams` |
| Go net/http | No read timeout by default | A slow client holds a goroutine |
| Node | No header timeout | Event loop blocked by many sockets |
| Caddy | Timeouts | Config-dependent |
| CDN | Absorbs some attacks | Origin may still see misses |

## Proof Minimum

A triager accepts this class only with:

1. The exact request pattern and the number of connections.
2. A control request that is fast.
3. The resource: worker count, memory, latency, or a timeout.
4. The server and proxy configuration, if visible.
5. The recovery time after the probe.
6. A small, bounded test; no production outage.

A single slow request is not proof. Show the resource exhaustion with a
bounded number of connections.

## False-Positive Traps

- **Rate limit.** A 429 is the defense.
- **WAF.** A block is the defense.
- **Timeout.** A 408 after 10 seconds is a control; the server is bounded.
- **Proxy.** The proxy absorbs the attack; the origin is fine.
- **Your own network.** A slow client is not server exhaustion.
- **Cache.** A cached response does not hit the origin.

## Impact Ceiling

This class reaches:

- Worker or connection pool exhaustion.
- Latency for other users.
- A full outage with enough connections.
- Cost amplification on serverless or metered infrastructure.

It does not reach code execution. The ceiling is availability and cost.

Severity depends on the shared resource. A single-tenant worker is medium; a
shared origin is high; a full outage is critical; a metered bill is a
financial impact.

A DoS finding needs a clear victim: other users, a tenant, or a shared
origin. A single-user lab is a test, not an impact.

A timeout is a control, not a bug. The bug is a timeout larger than the
server's capacity, or a stream cap that is absent.

A proxy that absorbs the attack is a control. The finding is the origin's
exposure when the proxy is bypassed or the cache misses.

A DoS that only affects the attacker's own connection is not a finding.

## Chains

- **Slowloris -> worker exhaustion.** A few hundred connections hold every
  worker.
- **Rapid reset -> CPU spike.** The server spends CPU on resets.
- **Stream flood -> origin overload.** The proxy passes streams to the
  origin.
- **Cost amplification -> bill shock.** A serverless function bills per
  request.

## Disclosed Anchors

- CVE-2023-44487: HTTP/2 Rapid Reset.
- CWE-400: Uncontrolled Resource Consumption.
- CWE-770: Allocation of Resources Without Limits or Throttling.
- RFC 9113: HTTP/2 stream states and limits.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Header timeout.** The server closes the connection.
- **Stream cap.** The server rejects excess streams.
- **Rate limit.** A 429 blocks the flood.
- **Proxy.** The proxy absorbs the connections.
- **Autoscale.** New workers replace the exhausted ones.
- **WAF.** The pattern is blocked.
- **Connection cap.** The server rejects new connections.
- **Queue.** The proxy queues but does not drop; the latency is bounded.
- **Stream cap.** The server rejects excess streams.
- **Header limit.** The server rejects a large header block.
- **Idle timeout.** The server closes an idle connection quickly.
- **Upstream pool.** The proxy limits origin connections.
- **Queue depth.** The queue rejects excess requests.
- **Bulkhead.** A tenant has its own worker pool.
- **Timeout.** The header and body timeouts are short.
- **Autoscale.** New workers replace the exhausted ones.

## When Not to Use

- The program excludes availability testing.
- The target is a shared production service.
- The server has strict timeouts and stream caps.
- The only endpoint is a static CDN cache.
- The test would require a botnet.

## Tooling Details

```bash
# Timeouts
curl -v --max-time 5 https://target

# HTTP/2 settings
nghttp -nv https://target | grep SETTINGS

# Local load
ab -n 1000 -c 50 http://localhost:8080/
wrk -t4 -c100 -d30s http://localhost:8080/

# Slow client
slowloris target -s 50 -p 443
```

Use a local lab with one worker to see the exhaustion. A production test
should use a handful of connections and a short duration.

## Tooling and Lab Setup

```bash
# Local nginx with a low worker count
nginx -c nginx.conf

# Slowloris
slowloris 127.0.0.1 -s 20 -p 8080

# HTTP/2
nghttp -nv https://localhost:8443

# Measure
ab -n 100 -c 10 http://localhost:8080/
```

A local lab with one worker makes the exhaustion visible. A production test
should be small and authorized.

## Detection Engineering

- A sudden increase in open connections from one IP.
- Many HTTP/2 streams with a short lifetime.
- A high rate of `RST_STREAM` frames.
- Worker or goroutine count at the limit.
- A latency increase without a traffic increase.
- A high rate of connections from one ASN.
- A worker or goroutine count at the limit.
- A high rate of `RST_STREAM` frames.
- An idle connection count above the baseline.
- A sudden drop in available workers.
- A spike in 408 or 499 responses.
- A connection count that stays above the baseline after the attack.
- A worker pool at 100% for more than a minute.

## Remediation

- Set header and body timeouts.
- Cap concurrent streams per connection.
- Cap connections per IP.
- Use a proxy that absorbs slow clients.
- Enable Rapid Reset mitigations and patch the server.
- Autoscale with a cost guard.
- Patch HTTP/2 Rapid Reset and set per-connection stream caps.
- Use a proxy with slow-client protection.
- Set `ReadHeaderTimeout` and `ReadTimeout` in Go.
- Cap request bodies and header sizes.
- Set a per-IP connection cap.
- Use an anycast or a scrubbing service for volumetric attacks.
- Add a load test to the release pipeline.

## Case Shapes

- **nginx.** `client_header_timeout` is 60s; 200 slow connections hold the
  worker pool.
- **Go.** No `ReadHeaderTimeout`; a slow client holds a goroutine.
- **HTTP/2.** Rapid Reset spikes CPU; the server does not limit resets.
- **Serverless.** A slow request bills for the full timeout.
- **Proxy.** A proxy buffers a slow request and holds an origin connection.
- **WebSocket.** A handshake holds a connection with no timeout.
- **gRPC.** A long-lived stream holds a connection and a worker.
- **SSE.** A stream holds a connection open with no event.
- **HTTP/2.** A single connection with 100 streams bypasses a per-IP
  connection cap.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| Timeout | Send a byte before it | Keep the connection alive |
| Stream cap | Open many connections | Each has its own cap |
| Rate limit | Distribute across IPs | A botnet |
| Proxy | Target the origin directly | If reachable |
| Autoscale | Attack the database | The shared bottleneck |

## Budget Checklist

- Header timeout: 5-10 seconds.
- Body timeout: 10-30 seconds.
- Idle keep-alive: 5-15 seconds.
- Max concurrent streams per connection: 100 or less.
- Max connections per IP: 50 or less.
- Max header size: 8-16 KB.
- Max request body: the app's limit.
- Upstream pool: bounded.
- Autoscale: cost-capped.
- WAF: slow-client and reset rules.
- Metrics: connection and stream counts.
- Alerts: worker saturation and reset spikes.

A budget larger than the worker pool is a DoS. The numbers are the defense.

## Operator Checklist

1. Identify the server, proxy, and HTTP version.
2. Measure the header and body timeouts.
3. Test a small number of slow connections.
4. Check the stream and connection caps.
5. Record the resource and the recovery.
6. Stop before an outage.
7. Record the connection count and the resource.
8. Check the proxy and the origin separately.
9. Stop at the first saturation signal.
10. Record the timeout, the cap, and the worker count.
11. Check the proxy's absorption and the origin's exposure.
12. Record the victim and the recovery time.
