---
name: retired-endpoint-drift
category: methodology
description: Use when a retired ghost API or deprecated endpoint is still live and the question is control parity rather than liveness, so compare the current path against the old API version on authentication, MFA, ownership and tenant binding, and record the A/B workflow that shows which control the new path enforces and the old one does not.
aliases: ["control-parity", "enforcement-drift", "deprecated-endpoint-parity"]
depends_on: [boundary-spec-violation, surface-mapping]
---

# Retired Endpoint Drift

An endpoint that still answers is not a finding; the control the current path enforces and the
retired path does not is the finding. Deprecation is a policy state, reachability a security
state, and ghost APIs live in the gap. The method is paired requests: same operation on the new
and old path, same identity and object, one row per control, only a missing control counts. The
pattern behind it: a data endpoint never removed, never monitored, still answering ordinary
callers years after the auth model moved on.

## When to Use

- `legacy-surface-hunt` produced a live old path with a current equivalent, and the pair is ready.
- The product added MFA, step-up, rate limits, or tenant isolation on the new surface.
- An old client build, partner integration, or mobile API still calls a path the docs call deprecated.
- The current path refuses an action or filters a field, and the old path may not.
- Not when only one path exists (use `api-security`), the old path is dead, or you cannot name a
  control the new path enforces.

## Inputs

| Input | Where it comes from | Why it must exist first |
|---|---|---|
| Old and new request | `legacy-surface-hunt` pair table | a parity claim needs both sides |
| Identity set | two accounts you own in two tenants, one low-privilege | A and B ask different questions |
| Legacy credential forms | your own accounts and tokens | acceptance testing, not theft |
| Recorded traffic | `traffic_search` rows | the pair is the evidence |
| Object ids | one object A owns, one B owns | ownership needs a target |
| Budget | planner slice | ten paired probes per endpoint |

## Procedure

### 1. Scream-test both paths, anonymously

**Entry:** the pair table. **Exit:** both paths carry a state and the first matrix row is known.
**Budget:** three requests per path (none, baseline, wrong path).

```bash
curl -s -o /dev/null -w 'new %{http_code}\n' https://api.example.com/v2/users/me
curl -s -o /dev/null -w 'old %{http_code}\n' https://api.example.com/v1/users/me
curl -s -o /dev/null -w 'baseline %{http_code}\n' https://api.example.com/v2/this-path-does-not-exist-a91f
```

The read is differential, never single: old 200 with new 401 is the anonymous lane, both 401
moves the question to credential forms, both 200 means no control is proven yet.

### 2. Pair the probes

One probe per control, on both paths, same identity, same object. Keep the bodies; the
field-set row needs them.

```bash
curl -s -H "Cookie: $SESSION_B" https://api.example.com/v2/orders/1001 -o new.json -w 'new %{http_code}\n'
curl -s -H "Cookie: $SESSION_B" https://api.example.com/v1/orders/1001 -o old.json -w 'old %{http_code}\n'
diff <(jq -S . new.json) <(jq -S . old.json) | head -40
curl -s -X POST https://api.example.com/v1/users/me/email -H 'Content-Type: application/json' -d '{"email":"mine@example.com"}' -w '%{http_code}\n'
```

### 3. Switch versions where the path does not

```bash
for v in v1 v2; do curl -s -o /dev/null -w "$v %{http_code}\n" -H "Api-Version: $v" https://api.example.com/users/me; done
curl -s -o /dev/null -w '%{http_code}\n' -H 'Accept: application/vnd.example.v1+json' https://api.example.com/users/me
curl -s https://api.example.com/graphql -H 'Content-Type: application/json' -d '{"query":"{order(id:\"1001\"){id legacyToken billingAddress{line1}}}"}'
```

### 4. Score the matrix

One row per control per endpoint, both results; a row where the paths agree keeps the report
honest.

## Control Parity Matrix

| Control | Current-path probe | Retired-path probe | Drift signal |
|---|---|---|---|
| Authentication | none, then own session only | same two requests | old returns data where new returns 401, or accepts a form new rejects |
| MFA and step-up | export, delete or email change from a session that skipped the challenge | same action | it completes with a password session only |
| Ownership | object A's id from B's session | same | old returns or mutates A's object |
| Tenant binding | tenant B's id from tenant A's session | same | old resolves a cross-tenant object |
| Rate limiting | 20 identical requests, count 429s | same 20 | no limit and no lockout (stop at 20) |
| CSRF and Origin | state change with no token and a foreign Origin | same | old accepts; check SameSite and content type first |
| Mass assignment | add owner, role, tenant, verified fields | same | old binds a field new ignores, or accepts a type it rejects |
| Returned field set | GET the object by id | same | old returns a superset (tokens, other ids, internal flags) |
| Audit logging | marker action, look for the record | same | no record for old, claimable only where logs are observable |
| Error detail | malformed body, wrong type, oversized field | same | old leaks stack, framework or internal host where new is generic |

### 5. Legacy credential forms

Acceptance testing with accounts and tokens you own. One accepted form is a hypothesis; a finding
only when the new path refuses it for the same operation.

| Form | How to present it | If accepted |
|---|---|---|
| HTTP Basic | `Authorization: Basic base64(email:password)` | a password-only channel the new path dropped |
| API key in query | `?api_key=`, `?key=`, `?token=` | key in URL reaches logs, referrer, archives |
| API key in header | `X-Api-Key`, `X-Auth-Token` | a token type the new path refuses |
| Signed URL | `?sig=&expires=` | expiry or scope unenforced; test only an expiry you created |
| Old bearer | JWT with no kid or iss, non-standard prefix | old verifier accepts tokens new rejects |
| Old cookie name | `session`, `connect.sid`, `SESSIONID` | separate middleware with its own checks |
| Field casing | `{"Email":...}` against `{"email":...}` | legacy model binder, often pre-validation-fix |
| Legacy password hash | old login or Basic path with a pre-migration account | migration bypass, usually without lockout |

### 6. Capability drift, then the rule

Export, download, report and pagination endpoints serialize the whole model, so they carry the
most drift. Probe the caps the new path enforces.

```bash
curl -s -o /dev/null -w '%{http_code} %{size_download}\n' 'https://api.example.com/v1/export?page_size=10000'
curl -s 'https://api.example.com/v2/orders?fields=*' -o f.json -w '%{http_code}\n'
```

The drift is a returned field, an ignored cap, or an accepted filter the new path forbids. Then
apply the rule: an endpoint merely being alive is not a finding. Write the sentence that makes it
one - the current path enforces X on operation O for identity I, the retired path performs O and
returns Y. If you cannot write it, record a fact and stop.

## Differential Liveness

| Result | Read |
|---|---|
| old 200 with data, new 401 | anonymous drift; pair the probes |
| old 200 matching the soft-404 | shell or fallback, not an endpoint |
| old 401 or 403, new 401 | credential-form question, not anonymous drift |
| old 404 or 410 | dead; record and drop |
| old 410 with "deprecated" JSON | policy asserted, route still routed; try another method |
| old 5xx or WAF page | error or block; review for detail leaks, not drift |

## GenAI Reconstruction

Docs, changelogs, SDK code and forum answers sit in model training data, so a model can
reconstruct a deprecated API's shape faster than archive reading. Treat it as hypotheses, never
evidence.

```text
Reconstruct the deprecated API of <product> around <year>: likely base hosts, version prefixes,
parameter names and casing, header names, that era's auth scheme. One JSON object per item with
confidence 0-1 and a grounding source; do not invent URLs you cannot ground.
```

Every item is verified live before use, cited nowhere, and flagged unattributed if it turns out
true; an unverified one costs the report.

## Evidence Bar

- Proves it: the request pair with identity, object, timestamp, both statuses and the body or
  state difference, plus the matrix row naming the control the new path enforces.
- Proves it: the same credential form accepted on the old path and refused on the new one, with
  both responses. A credential you own proves acceptance, not impact.
- Weak alone: the old path answering, a doc saying deprecated, an archived capture, a model's
  reconstruction, a scanner finding, a status difference with no body difference.
- `observed` only for a response you hold, `inferred` for anything from naming, docs or an audit
  log you could not see. An untested parity row is a gap, not a pass.

## False Positives and Stop Rules

- An alias or rewrite to the same handler has identical controls: compare headers and error text
  before calling a difference drift.
- A stale doc plus a 404 is a dead endpoint; a generic 200 is a fallback shell. Baseline both.
- A rate-limit difference can be two edge buckets: count from one client, never infer from speed.
- A CDN cache can serve 200 for a removed route: vary a parameter and send `Cache-Control: no-cache`.
- Error detail without a control difference is an information-leak finding of its own, not drift.
- Stop at 20 rate-limit requests; never test a destructive action without a disposable object;
  stop when the old path refuses the credential the new path accepts, or the program forbids
  legacy-endpoint testing. Record the stop, do not work around it.

## Report Framing

- Title names a control, a generation and an identity: "Deprecated v1 order read returns tenant B
  objects to tenant A's session". Never "endpoint is live".
- Body: the request pair as a two-row table, the matrix row that failed, the capability gained, the
  fix (enforce identity at the gateway, then delete the route), and the impact: data class or action
  gained, by whom, cross-tenant or not, credential an ordinary customer holds or not.

## Handoff

- `report_finding`: only after the pair reproduces; attach both requests.
- `bind_finding_traffic` and `update_finding_report`: bind the captured rows and write the pair
  into the report body with the control named.
- `record_fact` and `hunt_memory`: parity rows with no drift, forms refused, dead routes, and which
  legacy forms worked on this host; `add_hint` carries the untested rows.

## Related

`legacy-surface-hunt` (finds and registers the old paths), `api-security` (versioning matrix),
`boundary-spec-violation` (deprecated endpoints, environment differentials), `surface-mapping`
(client parity matrix), `auth-matrix-systematic`, `cross-tenant-isolation`.
