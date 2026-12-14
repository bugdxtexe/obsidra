---
name: graphql-depth
category: vulnerabilities
aliases: ["graphql_complexity", "graphql_depth_limit", "query_depth"]
description: GraphQL depth, cost, alias amplification, fragment cycles, and persisted-query bypass
depends_on: []
---

# GraphQL Depth and Cost Abuse

GraphQL lets the client choose the shape of the response. That is the feature
and the bug: a query can be deeper, wider, or more aliased than the resolver
budget assumes. The impact is usually availability or over-fetch, not code
execution, and a good report proves the cost with a control query rather than
a single slow request.

## When This Applies

Use this file when any of these are true:

- The target exposes `/graphql`, `/api/graphql`, `/v1/graphql`, or a
  GraphQL-over-HTTP endpoint.
- Introspection is enabled, or a schema is available from the client bundle.
- The endpoint accepts arbitrary queries rather than only persisted IDs.
- A gateway enforces a rate limit per HTTP request, not per resolver.
- The schema has recursive relationships: `user.friends.friends`, `post
  .comments.replies`, `org.children.children`.

## Mechanics and Parser Model

A GraphQL request is a document with operations, fields, arguments, aliases,
fragments, and directives. The server parses it, validates it against the
schema, and executes each field with a resolver. Cost grows with the number
of resolver calls, not with the byte size of the request.

Depth and width vectors:

| Vector | Shape | Why it costs |
| --- | --- | --- |
| Deep nesting | `user { friends { friends { ... } } }` | One resolver per level, often N+1 |
| Alias fan-out | `a: user(id:1) b: user(id:2) ...` | Many root resolvers in one HTTP request |
| List multiplication | `users(first:1000) { posts(first:1000) { ... } }` | N×M rows |
| Fragment cycle | Recursive fragment spread | Validation or execution loop |
| Directive repetition | `@include(if:true)` repeated | Resolver re-entry |
| Batched operations | Multiple operations in one document | One HTTP request, many operations |

The HTTP layer sees one request. The GraphQL layer sees hundreds of
resolvers. A per-request rate limit or WAF rule does not see the difference.
That is the core of the class.

Persisted queries change the surface. If the server accepts only a hash, an
attacker cannot send arbitrary depth. But many servers accept both a
persisted ID and a full query, or allow automatic persisted queries (APQ)
where the client registers a query by hash. Test both paths.

## Target Signals

- Introspection returns types with recursive fields.
- Error text names a depth limit, a cost limit, or `maxDepth`.
- A query with aliases returns all aliases in one response.
- Response time grows with alias count while the request size grows slightly.
- The gateway has a body-size limit but no query-cost limit.
- The schema has `first`, `last`, `limit`, or `pageSize` arguments without a
  visible cap.

## Probes

Use a control query at depth 2 with one alias. Measure server time and
response size, not only wall time from the client.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| Depth growth | nested `friends` 5, 10, 15 levels | depth 2 | Cost grows with depth |
| Alias fan-out | 10, 50, 100 aliases of the same field | one alias | Per-request limits are bypassed |
| List multiplication | `users(first:100){posts(first:100)}` | `first:1` | Row explosion |
| Fragment cycle | recursive fragment spread | acyclic fragment | Validation or execution loop |
| Directive repetition | repeated `@include(if:true)` | no directive | Resolver re-entry |
| Persisted bypass | send a full query when only IDs are expected | valid persisted ID | The server accepts arbitrary documents |
| APQ registration | register a deep query by hash | shallow query | The cache accepts attacker queries |
| Batch operations | two operations in one document | one operation | The gateway counts one request |

Stop at the smallest input that shows a stable difference. Do not run a
100,000-alias query against production; 50 aliases is enough for proof.

## Payload Variants

Depth:

```graphql
query {
  user(id: "1") {
    friends { friends { friends { friends { friends { id } } } } }
  }
}
```

Aliases:

```graphql
query {
  a: user(id: "1") { id }
  b: user(id: "2") { id }
  c: user(id: "3") { id }
}
```

List multiplication:

```graphql
query {
  users(first: 100) {
    posts(first: 100) {
      comments(first: 100) { id }
    }
  }
}
```

Fragment cycle:

```graphql
fragment A on User { friends { ...B } }
fragment B on User { friends { ...A } }
query { user(id: "1") { ...A } }
```

Directive repetition:

```graphql
query {
  user(id: "1") @include(if: true) @include(if: true) { id }
}
```

Persisted-query bypass:

```json
{"query":"query { __typename }","operationName":null}
```

Send the full document with the persisted header:

```http
POST /graphql HTTP/1.1
Content-Type: application/json
X-APOLLO-OPERATION-ID: <known-hash>

{"query":"query { user(id: \"1\") { friends { friends { id } } } }"}
```

## Deployment Matrix

| Stack | Default limit | Practical difference |
| --- | --- | --- |
| Apollo Server | No depth limit by default | Cost analysis is opt-in |
| graphql-js | No depth limit | Validation only checks syntax and schema |
| Hasura | Row limits per role | Nested relationships can still multiply |
| AWS AppSync | Resolver and query limits | WAF may count one request |
| Shopify / GitHub | Published cost limits | Test the documented cap |
| Graphene / Strawberry | No depth limit by default | Python resolvers may be slow |
| Envoy / Kong GraphQL | Query cost plugins | Plugin may be off |

Check whether the gateway parses the GraphQL document. A gateway that only
proxies `POST /graphql` cannot enforce a depth rule.

## Proof Minimum

A triager accepts this class only with:

1. The exact query document and variables.
2. A control query at shallow depth with the same endpoint and auth.
3. A measurable difference: server time, response size, resolver count, or
   error. Client-side time alone is weak.
4. The smallest input that reproduces; do not report a 10,000-alias query if
   50 aliases already saturate.
5. The affected user or tenant, and whether the endpoint is shared.
6. For persisted-query bypass, the request that sends a full document when
   only hashes are expected.

A single timeout is not proof. Repeat the control and the payload, and show
the server-side metric if the program provides one.

## False-Positive Traps

- **The depth limit works.** A validation error at depth 6 is correct
  behavior; the finding is the limit, not the query.
- **The gateway rate-limits.** A 429 after 50 aliases is a control working,
  not a bypass.
- **The response is cached.** A fast second response may be a cache hit; use
  a unique alias or a cache-busting variable.
- **The query is rejected by cost analysis.** A 400 with a cost message is
  the defense; do not call it a vulnerability.
- **Your own network.** A slow client or proxy is not server cost.
- **The schema is small.** A tiny schema with no recursive fields has no
  depth vector; do not force it.

## Impact Ceiling

This class reaches:

- Service degradation or outage through resolver amplification.
- Over-fetch of data the user could already access, in bulk.
- Rate-limit bypass when the limit is per HTTP request.
- Cache poisoning of persisted-query stores when registration is open.

It does not reach data the user is not authorized to read. That is an
authorization bug and belongs to the `graphql-resolver-injection` skill or
the `idor` skill. Do not claim a data leak from a depth finding unless you show the
unauthorized object.

## Chains

- **Alias fan-out -> rate-limit bypass.** One request performs 100 login or
  OTP attempts; the per-request limiter counts one.
- **Depth -> database load.** Nested resolvers issue N+1 queries; show the
  database latency or connection pool exhaustion.
- **Persisted-query bypass -> WAF bypass.** A full document reaches resolvers
  the persisted-only path would not expose.
- **Cost abuse -> tenant isolation.** A shared resolver pool degrades another
  tenant; the proof is cross-tenant latency.

## Disclosed Anchors

- CWE-400: Uncontrolled Resource Consumption.
- OWASP GraphQL Cheat Sheet: depth limiting, query cost analysis, and
  persisted queries.
- GraphQL Foundation security best practices: limit query depth and
  complexity.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Depth limit.** A validation error at the configured depth; record the
  limit and stop.
- **Cost analyzer.** A 400 with a complexity score; the defense is working.
- **Persisted-only server.** A full document is rejected; the bypass is not
  available.
- **Rate limit.** A 429 after a small number of requests; respect it.
- **Timeouts.** A timeout can be the client or the proxy; use server metrics.
- **WAF.** A body-size or keyword rule may block the query before GraphQL
  parses it.

## When Not to Use

- The endpoint accepts only persisted queries and rejects full documents.
- The schema has no recursive or list-heavy fields.
- The gateway enforces depth and cost limits that reject the probe.
- The program excludes availability testing.
- The only reachable endpoint is a static schema or a mock.

## Detection Engineering

- A query with a depth above the normal baseline.
- A query with many aliases of the same field.
- A `first`/`limit` value above the UI maximum.
- A request that times out while the server CPU is high.
- A persisted-query endpoint receiving a full document.
- A fragment cycle or a directive repetition.

## Remediation

- Enable depth and cost analysis; reject above the budget.
- Cap `first`/`last` at the resolver.
- Limit aliases and operation count per request.
- Accept only persisted queries in production.
- Rate-limit per resolver, not just per request.
- Add a test with 100 aliases and a depth of 20.

## Tooling and Lab

```graphql
query {
  user(id: "1") { friends { friends { friends { id } } } }
}
```

```bash
# Send
curl -X POST https://target/graphql -H 'Content-Type: application/json'   -d '{"query":"query { __typename }"}'

# Measure
time curl ...
```

A local Apollo or graphql-js server with introspection is enough to test the
limits.

## Case Shapes

- **Alias fan-out.** One request performs 100 login attempts; the per-request
  limiter counts one.
- **Depth.** A recursive `friends` field issues N+1 queries.
- **List multiplication.** `users(first:100){posts(first:100)}` returns 10,000
  rows.
- **Persisted bypass.** The server accepts a full document despite a
  persisted-only policy.
- **APQ poisoning.** A deep query is registered by hash and reused.

## Operator Checklist

1. Check introspection and the schema.
2. Send a control at depth 2.
3. Increase aliases and depth slowly.
4. Measure server time and response size.
5. Record the smallest input that saturates.
6. Stop; do not run a production flood.

## Variant Notes

- **Depth limit.** A validation error at depth 6 is the control.
- **Cost analysis.** A 400 with a complexity score is the defense.
- **Persisted queries.** A hash-only server blocks arbitrary depth.
- **Batching.** Two operations in one document count as one request.
- **Fragments.** A recursive fragment can loop validation.
- **Directives.** Repeated `@include` can re-enter a resolver.

## Evidence to Capture

- The query document and variables.
- The control query.
- The server time and response size.
- The limit or the error.
- The affected endpoint and auth.

## Query Cost Model

- A resolver call is the unit of cost, not a byte.
- A list field multiplies by its page size.
- An alias is another root call.
- A fragment is inlined; a cycle can loop.
- A persisted query is one document; its cost is still the resolver count.

The server should compute cost before execution and reject above a budget.

## Limits Review

- Is there a depth limit? What is the value?
- Is there a cost limit? Is it per query or per user?
- Is there an alias limit?
- Is there a `first`/`last` cap?
- Is there a batch limit?
- Is the limiter at the gateway or the resolver?

A limit that counts HTTP requests but not resolvers is not a limit.

## Field Notes

- A fast response can still be expensive; use server metrics.
- A cached response is not a new cost.
- A 429 is the defense, not the bug.
- A timeout is a control; the bug is the missing budget.
- A deep query from an admin is still a DoS.

## Evidence Details

- The query document and variables.
- The control query at depth 2.
- The server time and response size.
- The depth/cost limit or the missing limit.
- The number of aliases and the page size.
- The endpoint and auth.

## Remediation Examples

```js
// Reject above a cost budget
const cost = analyze(query);
if (cost > MAX_COST) throw new GraphQLError("query too complex");
```

```graphql
# Persisted only
{ "id": "sha256:..." }
```

## Lab Notes

Use a local Apollo server with a recursive schema and no depth limit. Measure
the cost at 5, 10, and 20 levels; the curve is the proof.

- A depth limit below the schema's recursion is the control.
- A cost limit that counts bytes is not a resolver limit.
- A persisted query bypass is a separate finding.
- An alias cap is the simplest defense.
- A batch cap is a separate defense.

- A query with 100 aliases is a rate-limit bypass.
- A recursive fragment is a validation DoS.
- A list field with no cap is a row explosion.
- A timeout is the control; the missing budget is the bug.
- A cost analyzer is the correct control.
- A depth limit without aliases is incomplete.

- A depth limit of 10 is common; test 11.
- A cost limit of 1000 is common; test 1001.
- A persisted-only endpoint is the strongest control.
- A query cost above the budget is rejected.
- A query below the budget is allowed.
