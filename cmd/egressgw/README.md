# egressgw - rotating egress gateway

A small HTTP proxy that forwards every request through the next upstream proxy. Upstreams can
be `http://` or `socks5://`; rotation is round-robin per request and a proxy username
`sticky-<key>` pins a client session to one upstream.

## Env
| var | default | meaning |
|---|---|---|
| `EGRESS_LISTEN` | `127.0.0.1:18080` | listen address (loopback by default) |
| `EGRESS_UPSTREAMS` | required | comma-separated `http://user:pass@host:port` or `socks5://host:port` |
| `EGRESS_COOLDOWN` | `30` | seconds an upstream is skipped after a failure |
| `EGRESS_AUTH_TOKEN` | **required** | gateway password: clients send it as the `Proxy-Authorization` password (any username; `sticky-<key>` still pins a session). The gateway refuses to start without it and answers 407 otherwise. When every upstream is cooling it fails closed with 502 rather than dialing a known-bad exit. `https://` upstreams are reached over a TLS-wrapped CONNECT. |

## Free upstream: Tor
Tor on the host, one or more SOCKS ports:

```
SocksPort 19050
SocksPort 19051
SocksPort 19052
```

then:

```
EGRESS_UPSTREAMS=socks5://127.0.0.1:19050,socks5://127.0.0.1:19051,socks5://127.0.0.1:19052 \
EGRESS_LISTEN=127.0.0.1:18080 go run ./cmd/egressgw
curl -x http://127.0.0.1:18080 https://api.ipify.org
```

Verified: 10/10 successful calls, 3 distinct Tor exit IPs, sticky `--proxy-user sticky-acme:any`
stayed on one exit. Tor exits are often blocked by WAFs; use it where that is acceptable.

## Paid/cloud upstream: AWS or DigitalOcean
Run a tiny proxy on each VPS (e.g. squid or 3proxy) and list them:

```
EGRESS_UPSTREAMS=http://user:pass@aws-host:3128,http://user:pass@do-host:3128
```

## Wiring into Obsidra
- Per-task: task `egress_proxies` = `http://egressgw:18080` (WebFetch rotates; one gateway URL is fine).
- All target traffic: settings `global_proxy` = `http://egressgw:18080` (capture proxy upstream, Bash env,
  browser all follow).
- Leave `global_proxy` empty until you accept Tor latency/block rates; per-task is the safer rollout.

## Tests
`go test ./cmd/egressgw`
