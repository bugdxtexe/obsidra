---
name: apollo
category: technologies
description: "Apollo Server attack surface: introspection, persisted-query bypass, batching, federation trust"
depends_on: []
---

# Apollo

Apollo Server is a GraphQL runtime; Apollo Client is the consumer. The high-value questions are whether the schema or operations are exposed beyond the intended role, whether persisted-query enforcement can be bypassed, and whether batching defeats per-request limits. Federation adds cross-subgraph trust edges.

## When to Use

- The target fingerprints as Apollo and you can reach the relevant endpoint with an authorized identity.
- You need a class-specific test plan, not a version banner: every claim below ends in a concrete observation or a kill.

## Version Fingerprint

- `/graphql` errors with `extensions.code` values such as `GRAPHQL_VALIDATION_FAILED` or `GRAPHQL_PARSE_FAILED`.
- Apollo Sandbox or Explorer assets at `/graphql`, `/graphql/sandbox`, or `?sandbox=true`.
- Response headers or source maps naming `ApolloServer`, `apollo-server`, or `@apollo/client`.
- `x-apollo-tracing`, `apollo-federation-include-trace`, or `_entities`/`_service` fields when federation is enabled.

A banner or asset name is **not** proof of a vulnerable version. Record the exact version and the file/header that disclosed it, then check current advisories for that version.

## High-Value Tests

### 1. Introspection is not the finding

POST a minimal introspection query and record whether `__schema` returns. Then ask what the schema exposes that the current role cannot reach in the UI or documented API.

```http
POST /graphql HTTP/1.1
Content-Type: application/json

{"query":"{__schema{types{name fields{name}}}}"}
```

If introspection is disabled, test a known field from the client bundle instead. The finding is an unauthorized field or mutation, not the schema dump itself.

### 2. Persisted-query bypass

Apollo APQ normally returns `PersistedQueryNotFound` for an unknown hash. Send a full `query` alongside a bogus `extensions.persistedQuery.sha256Hash` and see whether the server executes the query anyway. If it does, the allowlist is not enforced.

```json
{"query":"query { __typename }","extensions":{"persistedQuery":{"version":1,"sha256Hash":"0000000000000000000000000000000000000000000000000000000000000000"}}}
```

Confirm with a query that returns role-gated data; a plain `__typename` response is only a parser observation.

### 3. Batching and alias amplification

Send a JSON array of independent operations, or one operation with many aliases, and compare the response count and latency with a single request. This matters only if the server's rate limit counts HTTP requests rather than operations.

```json
[{"query":"{__typename}"},{"query":"{__typename}"},{"query":"{__typename}"}]
```

Measure a bounded number (for example 10, not 10,000) and stop if the target shows strain. Do not run a load test.

### 4. Federation trust edge

If `_service { sdl }` or `_entities` is reachable, check whether a subgraph accepts `__typename`/representation objects from a caller without verifying the gateway. Prove it by resolving a field that belongs to another subgraph and is not exposed by the public gateway.

### 5. Sandbox exposure

Probe `/graphql/sandbox` and `?sandbox=true`. A reachable Sandbox is an observation; it becomes a finding only if it exposes operations or data that the current role cannot otherwise use.

## Proof and Negative Control

The proof is a request from identity A that returns data or performs a mutation that identity B (lower privilege, different tenant, or anonymous) is not authorized to perform. Capture the full response and the identity context. The negative control is the same operation with a lower-privileged token, which must fail or return a redacted result.

Do not report introspection, batching, or a Sandbox URL on their own. They are capabilities; the finding is the unauthorized consequence.

## False Positives / Kill Criteria

- Introspection is intentionally public for a public API; it is not a vulnerability by itself.
- Batching works but the server still enforces per-operation authorization; no data or state change crosses a boundary.
- The Sandbox is disabled in production or requires the same authentication as the API.
- A version banner or source map names Apollo but the deployed behavior is patched; validate the behavior, not the package name.

## Impact Ceiling

Highest: cross-tenant data access or an unauthorized mutation through a hidden field. Medium: persisted-query allowlist bypass that reaches only public operations. Low/observation: introspection, batching, or Sandbox exposure without a demonstrated consequence. DoS claims require measured resource exhaustion and are usually out of scope.

## Exit Criteria

- Record the exact request/response pair and the identity used.
- State the demonstrated consequence in one sentence; if it is only "version disclosed" or "endpoint exists", kill it or downgrade to an observation.
- Re-run the same test with a lower-privileged or unauthenticated identity as the negative control.
- Stop after the first proven consequence; do not enumerate unrelated data to inflate impact.

## Related Skills

`graphql-attacks`, `api-security`, `idor`, `resource-exhaustion-dos`
