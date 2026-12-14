---
name: cloudflare-workers
category: technologies
aliases: ["cloudflare-workers", "workers-dev"]
description: "Cloudflare Workers attack surface: workers.dev exposure, environment secrets, KV/D1 bindings, route/zone mismatch, and subrequest trust"
depends_on: [api-security, business-logic]
---

# Cloudflare Workers

Workers run at the edge with the zone's privileges around them: the same code
answers both the production route and a forgotten `*.workers.dev` deployment,
bindings (KV, D1, R2, secrets) are ambient to the worker, and the trust
between worker, route, and origin decides what an attacker's request can
reach. Findings come from deployment confusion (stale dev deployments with
loose auth), binding mistakes (secrets readable through unintended code
paths), and route mismatch (the worker enforcing auth on one route pattern
but not another).

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| workers.dev deployment | `<name>.<account>.workers.dev` | Dev/staging parity with production code but old auth |
| Routes/match | zone route patterns vs workers.dev | Auth in the worker enforced per-route, bypassed on the other host |
| Env secrets | `[secrets]` bindings | Readable from any code path in the worker (leak via reflection, error paths, debug routes) |
| KV / D1 / R2 bindings | named bindings | Data-plane reachable with worker's permissions; D1 = SQL surface |
| Subrequests | `fetch()` from the worker | Worker-originated SSRF with the zone's network position |
| Service bindings | worker-to-worker calls | Internal trust: auth expected from routing, not enforced on the callee |
| CORS/error shapes | worker responses | Debug information leakage from unhandled paths |

## Reconnaissance

1. Fingerprint workers: `cf-worker` hints in headers (`Server: cloudflare`
   plus worker-specific `Set-Cookie`/error shapes), response headers the
   worker sets, and workers.dev DNS: query `workers.dev` subdomains for the
   account's names (subdomain enumeration on the account slug found in
   DNS/certs or app JS).
2. Route map: same path on the zone host and the workers.dev host — diff
   auth behavior, headers, and response bodies (stale deployment indicator:
   version-skew in JS asset hashes).
3. Binding inference: error messages leaking binding names, KV read
   reflections in debug params, D1 error bodies with SQL fragments.

## High-Value Tests

### workers.dev parity drift
- The full auth battery on both hosts: your authenticated token accepted on
  the zone but the *old* deployment on workers.dev accepting weaker/none.
  Every state-changing operation tested on the dev host: passwordless admin
  endpoints, permissive CORS, debug flags.
- Stale secrets: the dev deployment may still bind production secrets —
  leak surfaces are debug endpoints and error paths that reflect
  `env` contents; report only what you can make the worker *emit* (a marker
  reflection), never the secret value itself.

### Route/match bypass
- Worker route patterns match the zone host by default; `workers.dev`
  matches when enabled. Auth written as "if on the production host, check
  auth" fails open on the other host. Probe the exact same request to both.
- Route precedence: two workers matching overlapping routes (the first wins)
  — an older worker with no auth shadowing the new one on specific paths
  (path-pair battery: with/without trailing slash, encoded vs raw segments).

### Binding abuse
- KV: keys reachable through the worker's read endpoints (enumerate-style
  reads of session keys — worker endpoints that proxy KV `get` with a
  caller-supplied key are direct key disclosure).
- D1: worker endpoints building SQL with interpolated caller input (the
  worker is the SQL client — `sql-injection` discipline applies, bound via
  the recording proxy).
- R2/bucket bindings: object paths from caller input reaching the binding
  (path traversal inside the bucket namespace).
- Service bindings: the callee worker trusting the call (internal endpoint
  with auth skipped because "only the other worker calls it") — reachable
  via the public worker's forwarding endpoints, or via your own test worker
  on the same account when the engagement provides one.

### Subrequest trust
- `fetch()` with caller-influenced URLs: worker-side SSRF (the worker's
  position may reach origin-internal services; OOB canary for blind).
- Loop: the worker fetching its own route — cache/execution confusion
  (bounded probes; cache-poisoning interaction via
  `cache-poisoning`).

## Proof Minimum

- Parity drift: the same request pair on both hosts, one accepted/one
  denied, both captured.
- Route bypass: the exact path pair with responses, plus the version-skew
  evidence (asset hash diff) when claiming stale deployment.
- Binding leak: the marker reflection from the binding (not the secret
  value; the report redacts to shape/length).
- SQL/bucket: the injection read or traversal response pair with control.

## False Positives / Kill Criteria

- workers.dev disabled for the worker (DNS NXDOMAIN for the account slug):
  no parity surface.
- Both hosts enforcing identical auth: deployment parity holds; kill the
  drift angle.
- KV keys requiring unguessable names with no enumeration surface: the
  binding exists but is unreachable — no finding.

## Related Skills

- `api-security` (the worker's HTTP discipline)
- `sql-injection` (D1 binding surface)
- `ssrf` (worker subrequests)
- `cache-poisoning` (edge cache interactions)
