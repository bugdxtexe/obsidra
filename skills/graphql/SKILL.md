---
name: graphql
category: protocols
description: Router for GraphQL testing - fingerprint the endpoint, then decide one of eight branches (introspection, schema history, batching and aliasing, field-level authorization, persisted queries, subscriptions, file upload, federation trust) and hand each deep test catalog to its owner skill
depends_on: [graphql-attacks, api-recon]
---

# GraphQL

A GraphQL endpoint is one URL with a client-chosen document behind it. The route is not the
control surface; the resolver is. The recurring findings are per-field authorization gaps, limiter
model mismatches, and trust edges between a gateway and its subgraphs.

This file is the decision layer: fingerprint, eight questions, one owner per answer. The deep test
catalog is `graphql-attacks` (payload shapes, injection variants, batch mechanics, framework
matrices, tooling) and is not restated here. Specialists own narrow classes: `graphql-depth`,
`graphql-error-disclosure`, `graphql-resolver-injection`, `graphql-admin-analytics`. Stack profiles
own runtime specifics: `apollo`, `hasura`.

## Ownership Boundaries

| Question | Owner |
| --- | --- |
| Deep test catalog: payload shapes, injection variants, batch mechanics, tooling | `graphql-attacks` |
| Depth, width, cost, alias amplification, persisted-query bypass proof | `graphql-depth` |
| Error text, field suggestions, stack traces, debug leakage | `graphql-error-disclosure` |
| Arguments reaching SQL, NoSQL, OS, template or search sinks | `graphql-resolver-injection` |
| Admin, analytics, export and aggregate fields reachable without the role | `graphql-admin-analytics` |
| Apollo Server and Client specifics: APQ, sandbox, federation wiring | `apollo` |
| Hasura specifics: admin secret, role headers, metadata, console | `hasura` |
| Authorization predicate semantics and A/B control discipline | `authorization-semantics-review` |
| Sibling and retired route parity; enumeration after a broken predicate | `retired-endpoint-drift`, `idor`, `bola-systematic-enumeration` |
| Role matrix and privileged action with no action check | `auth-matrix-systematic`, `broken-function-level-authorization` |
| Input-object extra fields; GET cache keys; socket Origin; multipart storage | `mass-assignment`, `cache-poisoning`, `websocket-security`, `insecure-file-uploads` |
| Batched mutations racing; artifacts and schema recovery | `race-conditions`, `api-recon`, `js-analysis` |
| Cookie-auth CSRF on GET or form transports | `csrf`, `cors-misconfiguration` |

## Mechanism Table

| Mechanism | Broken assumption | What you observe | Branch |
| --- | --- | --- | --- |
| Schema visibility as access | "If the client cannot see the field, the caller cannot reach it" | Types, fields and arguments absent from the UI | 1 |
| Client as operation inventory | "The current front end lists everything the server answers" | A valid document naming an operation the UI no longer calls | 2 |
| One request is one operation | "A rate limit, WAF rule or cost cap sees the work" | N operations resolved from one HTTP request | 3 |
| Operation-level authorization | "The resolver that checks covers every child field" | The same field allows under one parent path and denies on the direct path | 4 |
| Hash as the operation | "A persisted hash pins the document" | A hash that resolves to another document or accepts attacker variables | 5 |
| Handshake as session | "Authenticating the socket authenticates every message" | An event stream for a foreign principal id | 6 |
| Part indices as trusted | "The upload map is server-controlled metadata" | A file routed into a field the caller had no authority over | 7 |
| Gateway as control | "The gateway enforces what the subgraph would" | An entity materialized with no subgraph-side check | 8 |

## Fingerprint and Reachability

Read the body, not the status: GraphQL answers errors with HTTP 200.

```http
POST /graphql HTTP/1.1
Host: target.example
Content-Type: application/json
Content-Length: 27

{"query":"{ __typename }"}
```

| Signal in the reply | Likely stack | What it changes |
| --- | --- | --- |
| `"data":{"__typename":"Query"}` | any | Endpoint confirmed; continue the tree |
| `Cannot query field ...` with `extensions.code` | graphql-js family | Error channel open; branch 1 inference, `graphql-error-disclosure` |
| Apollo wording, `INTERNAL_SERVER_ERROR` | Apollo Server | `apollo`; APQ and federation defaults apply |
| `x-hasura-*` headers, `path` array of keys | Hasura | `hasura`; role headers and admin secret apply |

Enumerate the tuple, not the path: `/graphql`, `/api/graphql`, `/v1/graphql`, `/gql`, `/query`,
with and without a trailing slash, over POST and GET, plus `/admin/` and `/internal/` variants. A
WebSocket-only deployment answers nothing on HTTP; try the upgrade before concluding absence.

## Exact Requests

Five wire shapes cover every branch. Copy the shape, change only the branch payload.

A. POST JSON (default):

```http
POST /graphql HTTP/1.1
Host: target.example
Content-Type: application/json
Authorization: Bearer <token>

{"query":"query Q($id: ID!) { node(id: $id) { __typename } }","variables":{"id":"<id>"},"operationName":"Q"}
```

B. GET query string (cookie auth, cacheable): `GET /graphql?query=%7B__typename%7D` with `Cookie`.

C. WebSocket frames, `graphql-transport-ws` subprotocol (modern); legacy `graphql-ws` uses
`{"type":"start"}` in place of `subscribe`. Auth may come from `connection_init`, from cookies on
the upgrade, or from neither.

```json
{"type":"connection_init","payload":{"authorization":"Bearer <token>"}}
{"id":"1","type":"subscribe","payload":{"query":"subscription { event { id } }"}}
```

D. Multipart upload (GraphQL multipart request spec): fields `operations`, `map`, then the file
part named by the map key.

```http
POST /graphql HTTP/1.1
Content-Type: multipart/form-data; boundary=----gql

------gql
Content-Disposition: form-data; name="operations"

{"query":"mutation M($file: Upload!) { upload(file: $file) { id url } }","variables":{"file":null}}
------gql
Content-Disposition: form-data; name="map"

{"0":["variables.file"]}
------gql
Content-Disposition: form-data; name="0"; filename="probe.txt"
Content-Type: text/plain

probe
------gql--
```

E. Batch array (non-standard, server-dependent): a top-level JSON array of A-shaped objects.

## Decision Tree

```
{ __typename } answers?
  no  -> try GET, application/graphql, IDE pages, WebSocket upgrade, archived path
  yes -> fingerprint the stack, then walk the branches in cost order
         |
         +-- B1 can I obtain the schema? ............ no -> infer (suggestions, __type, bundles)
         +-- B2 is the current client the inventory? . no -> replay retired operation names
         +-- B3 does one request carry N operations? . yes -> limiter unit and authz per alias
         +-- B4 same field by two graph paths? ....... yes -> field-level authorization
         +-- B5 hash-only or full document? .......... hash -> persisted and cache checks
         +-- B6 subscription answered? ............... yes -> handshake-only or per-message auth
         +-- B7 multipart spec accepted? ............. yes -> upload routing and ownership
         +-- B8 _service or _entities answer? ........ yes -> gateway versus subgraph trust
```

Take the cheapest branch that answers first, and close a branch once its decision is recorded. A
schema dump is not a finding; it is the map every later branch needs.

### B1 - Introspection

Signal: `__schema` answers, `__type` answers, or a typo returns "Did you mean".

```json
{"query":"{ __schema { types { name kind } } }"}
{"query":"{ __type(name: \"Query\") { fields { name args { name } } } }"}
{"query":"{ me { usrname } }"}
```

The third is an inference probe: servers that disable introspection usually keep the
spec-mandated field suggestion, which returns valid sibling names for free.

Decides: whether the schema is available and by which channel; which types carry sensitive naming
(`private_`, `internal_`, `admin_`, `token`, `key`, `hash`); whether introspection answers on one
transport and not another. Snapshot the dump with a hash and `record_fact` before testing.

Route: extraction and framework bypasses to `graphql-attacks`; suggestion and error-shape recovery
to `graphql-error-disclosure`; sensitive-field sweep to `graphql-admin-analytics`; stack
fingerprint to `apollo` or `hasura`.

### B2 - Schema History

Signal: a client bundle, mobile build, archived page or changelog names an operation current
introspection does not, or two snapshots taken at different dates disagree.

```json
{"query":"mutation { ThemePublishLegacy(input: {}) { __typename } }"}
```

| Reply | Meaning | Next |
| --- | --- | --- |
| `Cannot query field` | Removed from the schema | Try sibling names from the same artifact |
| Validation error naming an argument | Exists; wrong input shape | Recover the shape from the artifact |
| Authorization or permission error | Exists and is gated | Test the predicate with a second principal |
| Success or resolver error | Exists and ran | Live endpoint; full test in `graphql-attacks` |

Decides: the live operation inventory, which is the server's, not the current client's. Highest
yield on products with mobile clients and versioned releases.

Route: artifact mining to `api-recon` and `js-analysis`; archived bundles to `recon_run` plus
`retired-endpoint-drift`; legacy mutation patterns to `graphql-attacks`.

### B3 - Batching and Aliasing

Signal: the limiter is described per request or per IP per minute; the endpoint accepts an array
body; aliases come back in one payload.

```json
{"query":"query { a: user(id: \"A\") { id } b: user(id: \"B\") { id } }"}
[{"query":"{ __typename }"},{"query":"{ __typename }"}]
```

Decides: what the limiter counts (requests or operations); whether each alias is decided
independently (an allow and a deny in one document prove per-field evaluation); whether mutations
resolve concurrently (a race window) or serially.

Route: batch mechanics, brute-force and OTP payloads to `graphql-attacks`; cost and amplification
proof to `graphql-depth`; concurrent writes to `race-conditions`; login or OTP limit impact to
`broken-authentication`.

### B4 - Field-Level Authorization

Signal: role-dependent fields, sensitive naming, a `node` interface, interfaces or unions that
narrow to internal types, a UI that hides an action.

Probe the same field through two graph paths in one document, then again with a foreign object id:

```json
{"query":"query { direct: user(id: \"FOREIGN\") { email } viaPost: post(id: \"OWN\") { author { email } } }"}
```

Decode relay ids before treating them as opaque (`VXNlcjox` is `User:1`) and run the `node`
interface against the same checks the direct field applies.

| Verdict shape | Meaning |
| --- | --- |
| Authorization code at the field path in `errors[].extensions` | Predicate ran and denied there |
| `data` with the field `null` plus a child-path error | Parent passed, child denied |
| Data present, no error | Allow; confirm it is foreign data, not your own |
| `Cannot query field` | Not a decision; the field is not in this schema |

Decides: whether authorization is enforced per resolver, at the parent only, or in the client. The
working path is the control that proves the bypassing path is wrong.

Route: predicate shape and A/B controls to `authorization-semantics-review`; admin, export and
aggregate fields to `graphql-admin-analytics`; enumeration to `idor` or
`bola-systematic-enumeration`; node and cursor payloads to `graphql-attacks`.

### B5 - Persisted Queries

Signal: the client sends `extensions.persistedQuery`, operation names resolve without a document,
or GET requests carry only an `id`.

```json
{"query":"{ __typename }","extensions":{"persistedQuery":{"version":1,"sha256Hash":"7f56e67dd21ab3f30d1ff8b7bed08893f0a0db86449836189b361dd1e56ddb4b"}}}
```

| Reply | Meaning |
| --- | --- |
| `PersistedQueryNotFound` | APQ is on; resend the hash with the document to register it |
| Data, no error, document absent | Hash registered; replay it with attacker variables |
| A different operation resolves | Hash collision or trusted-hash config; test what ran |
| `PersistedQueryNotSupported` or validation error | Hash path is off; documents are accepted |

Then the cache question: a GET whose only variable is the URL is a classic CDN key. Send the same
persisted GET from two clients and compare `Age`, `X-Cache`, `Vary` and body.

Decides: whether the hash pins the document, whether registration is open, and whether a victim
response can be stored under a shared key.

Route: Apollo APQ and federation wiring to `apollo`; persisted bypass and cost proof to
`graphql-depth`; CDN key confusion to `cache-poisoning` and `web-cache-deception`; a parser that
disagrees with the cache to `parser-differential-kit`.

### B6 - Subscriptions

Signal: a subscription type in the schema, the upgrade accepted, or the app streams notifications.

```json
{"id":"1","type":"subscribe","payload":{"query":"subscription { userNotifications(userId: \"FOREIGN\") { message } }"}}
```

Decides: whether the socket is authenticated as a session or per message; whether the filter
argument is authorized; whether the handshake validates `Origin` (absent validation plus cookie
auth is a cross-site read).

Route: handshake, Origin and cross-site read to `websocket-security`; subscription payloads to
`graphql-attacks`; cross-tenant event scope to `cross-tenant-isolation`.

### B7 - File Upload

Signal: `Upload` scalar, multipart accepted, or an upload mutation returning a URL. Send shape D,
then read the returned object as a second principal and by a second path.

```json
{"query":"mutation { upload(file: $file) { id url owner { id } } }"}
```

Decides: whether file routing, stored path and ownership are enforced server-side; whether returned
URLs are guessable and served sniffable.

Route: storage, traversal, content type and served headers to `insecure-file-uploads`; upload
payloads to `graphql-attacks`; metadata bound into the file record to `mass-assignment`.

### B8 - Federation Trust

Signal: `_service` or `_entities` answers, the schema has `_Any` and `_Entity`, or a gateway sits
in front of more than one service.

```json
{"query":"{ _service { sdl } }"}
{"query":"query($reps: [_Any!]!) { _entities(representations: $reps) { ... on User { id email } } }","variables":{"reps":[{"__typename":"User","id":"FOREIGN"}]}}
```

Decides: which layer enforces authorization for an entity, and whether the gateway's decision is
assumed for a subgraph. The pair is the finding: allowed at the subgraph and denied at the
gateway, or the reverse.

Route: federation configuration and trust edges to `apollo`; payloads to `graphql-attacks`; boundary
mapping to `trust-boundary-mapping`; cross-tenant reads to `cross-tenant-isolation`.

## Validation

- Endpoint and wire shape named; exact document bytes quoted; two principals and two objects named.
- A/B pair: intended path denies, alternate path allows, requests differ only in the tested axis.
  Aliases inside one document are a convenience; confirm the allow standalone.
- Read `errors[].extensions.code`, `errors[].path`, and whether `data` carries the foreign value.
  HTTP status is not the verdict; a 200 can be a denial.
- Transport parity: the decision holds over the transports the app uses (POST, GET, persisted hash,
  WebSocket, multipart). A decision that differs by transport is itself a finding.
- Server-side effect: re-read as the legitimate principal, or read a write back in a fresh
  session. Schema exposure is validated by resolving a sensitive field, not by listing it.
- Batch claims need the counterexample: N separate requests blocked, one batch allowed, same total
  operations. Federation claims need both layers.

## False Positives

- Introspection open on staging, closed on production: record which host the dump came from.
- A schema field whose resolver always returns null or denies: schema visibility is not access.
- A 200 status read as success while the body is an `errors` array.
- A batch accepted syntactically but executed serially under per-operation limits.
- A relay id that looks sequential but is checked per node.
- A hash accepted while the server ignores `extensions` and needs the full document.
- A socket that authenticates at handshake and then delivers only the caller's own events; a
  `_service` SDL exposed while `_entities` needs a trusted internal header.
- GET accepted for queries but mutations rejected; a cacheable GET the CDN refuses to store; a 403
  from a WAF in front of the resolver, which is correct behavior, not a bypass.

## Chain

| Base finding | Chain with | Impact | Second owner |
| --- | --- | --- | --- |
| Schema dump with a sensitive field | Field-level authorization gap on it | Mass PII read by a low-privilege caller | `graphql-admin-analytics`, `bola-systematic-enumeration` |
| Retired mutation that still resolves | Missing authorization on the legacy path | Entitlement or payment bypass | `retired-endpoint-drift`, `business-logic` |
| Alias batching defeating the limiter | Login, OTP or reset brute force | Account takeover | `graphql-attacks`, `broken-authentication` |
| Persisted GET answer stored at the CDN | Cache key confusion | Another user's response served to you | `cache-poisoning`, `web-cache-deception` |
| Subscription with no Origin check | Cookie-auth socket opened cross-site | Victim event stream read cross-site | `websocket-security` |
| Upload with weak ownership | Stored object served under attacker control | Stored XSS or SSRF pivot | `insecure-file-uploads`, `xss`, `ssrf` |
| `_entities` bypassing subgraph authorization | Cross-tenant entity materialization | Platform-wide record read | `trust-boundary-mapping`, `cross-tenant-isolation` |

## Evidence Bar

A GraphQL finding needs all of: the endpoint and wire shape; the minimal document and variables as
sent; the schema or artifact that names the field; the two principals and two object ids; the A/B
transcripts with the one-axis difference visible; the server-side effect read back through a second
request; the transport parity statement (which of shapes A to E were tested); the coverage count
(types, fields or mutations exercised out of the schema total); and the honest boundary (untested
branches, inferred authorization, what a retest would need).

Not proof: a schema dump alone, a field that renders in a browser, a client bundle string, an
`errors` message, a null value, an HTTP 200, a scanner report, or a payload that only works against
your own account.

## Platform Execution Path

- `traffic_search` with `host` and `body_contains` (`__typename`, `persistedQuery`, `_entities`)
  finds the endpoint, captured operations and persisted hashes; `traffic_get` and `traffic_blob`
  read the bytes. Replay the captured document so the pair differs only in id or variable.
- `browser_session` drives SPA-only flows that add `Authorization` headers, exposed IDEs and
  subscription UIs; `audit_identity` confirms the principal. Its traffic lands in the proxy.
- `js_pipeline` (source `traffic` or source `run`) pulls operation documents, persisted hashes and
  endpoint paths out of bundles; `recon_run` returns archived bundles and retired documents for
  branch 2.
- `obsidra_test_account` supplies the principals: `plan`, `register`, `import`, `list`, `get`,
  `verify`, `confirm`, `delete`, `email_check`, `lease`, `renew_lease`, `release_lease`,
  `lease_status`. Prefer program-provided accounts; lease only accounts you own.
- `program_intel` for scope, rate limits and classes the program pays; `service_intel` for the
  stack fingerprint framework defaults are matched to; `honeypot_check` before trusting a perfect
  introspection dump on an odd host.
- `record_fact` for the fingerprint, schema snapshot hash and branch verdict with `confidence`
  observed or inferred; `hunt_memory` before repeating a dead branch.
- `chain-building` for the chain shape; `bind_finding_traffic` with the denial as `baseline`
  and the allow as `proof`; `report_finding`; `update_finding_report` for the coverage matrix.

## Stop Rules

- A branch whose decision is recorded is closed: do not send the full catalog at a mapped schema.
- A field that denies on both paths, with a control showing the endpoint can allow, is a strong
  predicate: record it and move on.
- Do not cross into another tenant's data to prove a point: record status and shape, then stop.
- If a write is needed to prove impact, prove the read half and state the write half as inferred.
- One root cause, one finding. Transport and path variants belong in the same report as a coverage
  matrix; duplicate identity belongs to `duplicate-convergence`.

## Corpus Basis

- `synack-009` - authorization enforced at a different layer than the caller talks to: the UI hid
  the field, the directory gate covered the index only, an API response was not scoped -
  https://www.synack.com/exploits-explained/preventing-broken-access-control-the-no-1-vulnerability-in-the-owasp-top-10-2021/
- `synack-014` - a server-evaluated filter grammar accepted a substituted operator and became a
  cross-tenant selector; the GraphQL analogue is a filter argument reaching the query builder -
  https://www.synack.com/exploits-explained/exploits-explained-nosql-injection-returns-private-information/
- `given-001` - deprecation is a documentation state, reachability is a routing state, and the
  current client under-reports the server surface; branch 2 exists because of that gap -
  https://www.cyberdefensemagazine.com/the-app-was-deprecated-the-endpoint-wasnt/
- `vendor-030` - when knowledge of an unguessable id is the only enforcement it is a bearer token;
  relay node ids are that id with a base64 wrapper -
  https://www.nccgroup.com/research/toxic-tokens-using-uuids-for-authorization-is-dangerous-even-if-they-re-cryptographically-random/
- `vendor-015` - an ORM filter that passed unknown keys reached relation traversal and a
  start-with operator became a character oracle; the GraphQL shape is a filter argument that
  exposes hidden fields through counts instead of values -
  https://bishopfox.com/blog/cve-2026-27886-unauthenticated-boolean-oracle-exfiltration-of-administrator-secrets-in-strapi
- `vendor-024` - WebSocket handshakes are not covered by the same-origin policy, so a subscription
  socket relying on cookies without Origin validation is a cross-site read channel -
  https://blog.includesecurity.com/2025/04/cross-site-websocket-hijacking-exploitation-in-2025/
- `vendor-001` and `vendor-009` - cache rules and the origin parse the URL differently, so a
  prefix-cacheable path can store a sensitive response under an attacker-chosen key; the persisted
  GET branch uses the same discipline - https://portswigger.net/research/gotta-cache-em-all and
  https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html
