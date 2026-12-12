# egressgw - rotating egress gateway

A small HTTP proxy that forwards every request through the next upstream proxy. Upstreams can
be `http://`, `https://`, `socks5://` or `socks5h://`; rotation is round-robin per request and a proxy username
`sticky-<key>` pins a client session to one upstream (a failed dial fails over to another upstream
within the same request, unless the session is sticky). The client's gateway `Proxy-Authorization`
is stripped before plain-HTTP/SOCKS forwarding; any upstream credential comes from the upstream URL.

## Env
| var | default | meaning |
|---|---|---|
| `EGRESS_LISTEN` | `127.0.0.1:18080` | listen address (loopback by default) |
| `EGRESS_UPSTREAMS` | required | comma-separated `http(s)://user:pass@host:port` or `socks5(h)://[user:pass@]host:port` |
| `EGRESS_COOLDOWN` | `30` | seconds an upstream is skipped after a failure |
| `EGRESS_AUTH_TOKEN` | **required** | gateway password: clients send it as the `Proxy-Authorization` password (any username; `sticky-<key>` still pins a session), compared in constant time. The gateway refuses to start without it; a request without a matching password gets 407. When every upstream is cooling it fails closed with 502 rather than dialing a known-bad exit. `https://` upstreams are reached over a TLS-wrapped CONNECT. |
| `EGRESS_CANARY_URL` | empty (off) | optional URL probed through every upstream on an interval; a failed or blocked (403/429/451/503) probe cools that upstream down |
| `EGRESS_CANARY_INTERVAL` | `60` | canary probe interval, seconds (only used when `EGRESS_CANARY_URL` is set) |

## Free upstream: Tor
Tor on the host, one or more SOCKS ports:

```
SocksPort 19050
SocksPort 19051
SocksPort 19052
```

then:

```
EGRESS_AUTH_TOKEN='<choose-a-token>' \
EGRESS_UPSTREAMS=socks5://127.0.0.1:19050,socks5://127.0.0.1:19051,socks5://127.0.0.1:19052 \
EGRESS_LISTEN=127.0.0.1:18080 go run ./cmd/egressgw
curl -x http://127.0.0.1:18080 --proxy-user 'any:<token>' https://api.ipify.org
curl -x http://127.0.0.1:18080 --proxy-user 'sticky-acme:<token>' https://api.ipify.org
```

Replace `<token>` with the `EGRESS_AUTH_TOKEN` value; without it the gateway refuses to start, and
requests without the matching password get 407. Tor exits are often blocked by WAFs; use it where
that is acceptable.

## Paid/cloud upstream: AWS or DigitalOcean
Run a tiny proxy on each VPS (e.g. squid or 3proxy) and list them:

```
EGRESS_UPSTREAMS=http://user:pass@aws-host:3128,http://user:pass@do-host:3128
```

## Wiring into Obsidra
- Per-task: task `egress_proxies` = `http://<user>:<EGRESS_AUTH_TOKEN>@egressgw:18080` (WebFetch rotates; one gateway URL is fine). Any username works; `sticky-<key>` as the username pins a session.
- All target traffic: settings `global_proxy` = `http://<user>:<EGRESS_AUTH_TOKEN>@egressgw:18080` (capture proxy upstream, Bash env,
  browser all follow). A bare `http://egressgw:18080` sends no password and gets 407.
- Leave `global_proxy` empty until you accept Tor latency/block rates; per-task is the safer rollout.

## Tests
`go test ./cmd/egressgw`
