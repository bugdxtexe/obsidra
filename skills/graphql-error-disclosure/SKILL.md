---
name: graphql-error-disclosure
category: vulnerabilities
aliases: ["graphql_errors", "graphql_debug", "field_suggestions"]
description: GraphQL error paths, field suggestions, stack traces, and debug leakage
depends_on: []
---

# GraphQL Error Disclosure

GraphQL errors are structured and often verbose. A single typo can return the
correct field name, a bad argument can return a stack trace, and a debug mode
can return the schema, the SQL, or the resolver source. The class is
information disclosure: the bug is what the error tells an unauthenticated or
low-privilege caller.

## When This Applies

Use this file when any of these are true:

- The endpoint returns a GraphQL `errors` array with `message`,
  `extensions`, `path`, or `locations`.
- A typo in a field name produces a "Did you mean" suggestion.
- An invalid argument produces a stack trace or a database error.
- The server runs with `debug: true`, `NODE_ENV=development`, or a playground
  enabled in production.
- Introspection is disabled but suggestions still reveal schema names.
- A resolver throws and the error includes the query or the variables.

## Mechanics and Parser Model

A GraphQL error has a shape:

```json
{
  "errors": [
    {
      "message": "Cannot query field \"emial\" on type \"User\". Did you mean \"email\"?",
      "locations": [{"line": 2, "column": 3}],
      "path": ["user", "emial"],
      "extensions": {"code": "GRAPHQL_VALIDATION_FAILED"}
    }
  ]
}
```

Leak channels:

| Channel | What it reveals |
| --- | --- |
| Field suggestions | Valid field and type names |
| Validation errors | Schema shape and required arguments |
| Execution errors | Resolver names, stack traces, file paths |
| Database errors | SQL, table names, column names, driver |
| `extensions` | Exception class, code, debug payload |
| Playground / GraphiQL | Schema docs, examples, mutations |
| Batch errors | One error per operation, including hidden fields |

Validation errors happen before execution; execution errors happen inside a
resolver. Both can leak, but the proof differs: validation leaks schema,
execution leaks internals.

The phase is visible in `extensions.code`:

| Code | Phase | Leak |
| --- | --- | --- |
| `GRAPHQL_VALIDATION_FAILED` | Before execution | Field and type names |
| `BAD_USER_INPUT` | Argument coercion | Expected types and formats |
| `INTERNAL_SERVER_ERROR` | Resolver | Stack or driver error |
| `GRAPHQL_PARSE_FAILED` | Parse | Query syntax, no schema |
| `PERSISTED_QUERY_NOT_FOUND` | Lookup | Whether persisted queries are enforced |

A `BAD_USER_INPUT` with a detailed coercion message is often enough to map a
type without introspection. A masked `INTERNAL_SERVER_ERROR` is the defense;
do not treat it as a leak.

Introspection is a separate feature. Disabling introspection does not disable
suggestions; many servers still validate a typo against the schema and return
the closest field name. That is the common bypass.

## Target Signals

- A typo returns `Did you mean`.
- An error includes `at resolver` or a file path.
- A database error appears in the `message` or `extensions`.
- The playground is reachable at `/graphql` with a GET.
- The response includes `extensions.exception.stacktrace`.
- A malformed variable produces a detailed coercion error.
- The server returns the full query in the error.

## Probes

Use a valid query as the control and change one field or argument.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| Field suggestion | `query { user { emial } }` | `email` | The schema suggests names |
| Type suggestion | `query { usr(id:"1") { id } }` | `user` | The schema suggests types |
| Argument error | `user(id: {})` | `id:"1"` | Coercion leaks the expected type |
| Resolver throw | `user(id:"not-a-number")` | valid id | Stack or driver error |
| Debug extensions | inspect `extensions` | normal error | Debug payload is on |
| Playground | GET `/graphql` with `Accept: text/html` | POST JSON | The IDE is public |
| Batch leak | two operations, one invalid | one valid | Errors expose other operations |
| Introspection | `__schema` query | typo | Schema is reachable one way or another |
| Unauthenticated error | send a valid query with no token | same with token | Errors leak before auth |

Do not enumerate the entire schema through suggestions one character at a
time. A few probes are enough to prove the channel; the report is the
channel, not a schema dump.

## Payload Variants

Suggestions:

```graphql
query { user { emial } }
query { user { passwrd } }
query { usr(id: "1") { id } }
```

Coercion:

```graphql
query { user(id: {}) { id } }
query { user(id: ["1"]) { id } }
query { user(id: 1.5) { id } }
```

Execution:

```graphql
query { user(id: "not-a-number") { id } }
query { user(id: "1'") { id } }
mutation { updateUser(input: {}) { id } }
```

Debug and playground:

```http
GET /graphql HTTP/1.1
Accept: text/html
```

```graphql
query { __schema { types { name fields { name } } } }
```

Batch:

```json
[
  {"query":"query { user(id:\"1\") { id } }"},
  {"query":"query { nope }"}
]
```

## Deployment Matrix

| Stack | Default error detail | Practical difference |
| --- | --- | --- |
| Apollo Server | `extensions.exception.stacktrace` in dev | Production may still include code |
| graphql-js | Validation suggestions | Execution errors include original error |
| Hasura | SQL errors and hints | Permissions may hide some tables |
| AWS AppSync | Mapped errors | Resolver logs may be separate |
| Spring GraphQL | Exception resolver | Stack traces depend on config |
| Graphene / Strawberry | Python traceback | Debug mode exposes frames |
| GraphQL Yoga | Masked errors by default | `maskedErrors: false` leaks |

## Proof Minimum

A triager accepts this class only with:

1. The exact query and variables.
2. A control query that returns a normal response.
3. The leaked value: a field name, a stack frame, a SQL fragment, a file
   path, or a debug payload.
4. The caller's privilege: an unauthenticated request is stronger than a
   low-privilege one.
5. For suggestions, the typo and the suggested name; a schema dump is not
   required.
6. For debug mode, the response showing the stack or the playground.

A generic "Internal Server Error" is not disclosure. Show the field or the
frame.

## False-Positive Traps

- **The error is intentional validation.** A required-argument message is
  normal GraphQL behavior; only the schema-name suggestion is a leak.
- **The suggestion is public.** A field name already in the public docs is not
  a finding; an internal admin field is.
- **The stack is from the gateway.** A proxy error page is not the GraphQL
  resolver.
- **The playground is disabled in production.** A 200 on GET may be the SPA,
  not GraphiQL.
- **The debug payload is empty.** An `extensions` object with only `code` is
  normal.
- **The error is your own query.** A syntax error you caused is not a leak.

## Impact Ceiling

This class reaches:

- Schema discovery when introspection is disabled.
- Internal field, mutation, and type names.
- Stack traces with file paths, dependency versions, and code fragments.
- Database errors with table and column names.
- Debug information that shortens the path to another bug.

It does not reach data by itself. A leaked schema is a map, not a key. Do not
claim database access from an error message.

Errors can also leak personal data directly: a duplicate-email error that
echoes the address, a validation message with a phone number, or a stack frame
with a query variable. Treat that as the same class with a higher ceiling.

## Chains

- **Suggestions -> hidden mutation.** Discover an admin mutation, then test
  its authz.
- **Stack trace -> dependency version.** Match the version to a known CVE,
  then test applicability.
- **SQL error -> injection.** The error names the sink; the injection file
  proves it.
- **Playground -> saved queries.** A public IDE may expose examples with
  tokens or internal endpoints.
- **Debug error -> source path.** A file path can reveal the deploy layout and
  the next target.

## Disclosed Anchors

- CWE-209: Generation of Error Message Containing Sensitive Information.
- CWE-200: Exposure of Sensitive Information.
- OWASP GraphQL Cheat Sheet: disable introspection and mask errors in
  production.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Errors are masked.** A generic `INTERNAL_SERVER_ERROR` is the defense.
- **Suggestions disabled.** Some servers turn off `didYouMean`.
- **Introspection disabled and suggestions disabled.** The schema may still
  leak through the client bundle; that is a different source.
- **WAF.** Error keywords may be blocked; use a body variant.
- **Rate limit.** Schema probing can trip a limiter; keep the count low.
- **Playground behind auth.** A 401 is the control, not the finding.

## When Not to Use

- The endpoint masks all errors and suggestions.
- The leaked field is already public documentation.
- The only error is a syntax error you caused.
- The program excludes information-disclosure findings without impact.
- The endpoint is a mock or a test fixture.

## Detection Engineering

- A `Did you mean` suggestion for an internal field.
- A stack trace in a GraphQL `extensions` object.
- A database error in `message`.
- A public playground at `/graphql`.
- An error that includes the query or the variables.
- A schema suggestion from an unauthenticated request.

## Remediation

- Mask execution errors in production.
- Disable field suggestions.
- Disable introspection for untrusted users.
- Return a generic error with a request ID.
- Log the details server-side.
- Add a test with a typo and an invalid argument.

## Tooling and Lab

```graphql
query { user { emial } }
query { __schema { types { name } } }
```

```bash
curl -X POST https://target/graphql -H 'Content-Type: application/json'   -d '{"query":"query { user { emial } }"}'
```

A local Apollo server with introspection on is enough to test the suggestions.

## Case Shapes

- **Suggestion.** A typo reveals `internalNotes`; the next query reads it.
- **Stack.** An invalid ID returns a Prisma stack with the query.
- **Playground.** A public GraphiQL exposes the schema and saved queries.
- **Batch.** One invalid operation reveals the error path for another.
- **Debug.** `extensions.exception.stacktrace` includes file paths.

## Operator Checklist

1. Send a typo and an invalid argument.
2. Check `message`, `extensions`, and `path`.
3. Try a GET for the playground.
4. Try introspection.
5. Record the leaked field or stack.
6. Stop at one leak.

## Variant Notes

- **Suggestions.** Disabling introspection does not disable suggestions.
- **Masking.** `maskedErrors` in Yoga and `formatError` in Apollo are the
  controls.
- **Playground.** A GET may return the SPA, not GraphiQL.
- **Batch.** A batch response has one error per operation.
- **Validation vs execution.** Validation leaks schema; execution leaks
  internals.

## Evidence to Capture

- The query and variables.
- The error object.
- The control query.
- The schema or field leaked.
- The caller's auth.

## Error Taxonomy

| Code | Phase | Leak |
| --- | --- | --- |
| `GRAPHQL_VALIDATION_FAILED` | Validation | Field names |
| `BAD_USER_INPUT` | Coercion | Types and formats |
| `INTERNAL_SERVER_ERROR` | Resolver | Stack or driver |
| `GRAPHQL_PARSE_FAILED` | Parse | Syntax only |
| `PERSISTED_QUERY_NOT_FOUND` | Lookup | Persisted mode |

The code tells you which phase failed and what it can leak.

## Field Notes

- A validation error is expected; the suggestion is the leak.
- A masked error with a request ID is the production control.
- A playground is a GET; a POST is the API.
- A batch error can reveal the schema for a hidden operation.
- A stack trace is a disclosure even without data.

## Lab Notes

Use a local server with introspection and suggestions on. Send a typo, an
invalid argument, and a resolver error; compare the three responses.

## Remediation Examples

```js
// Apollo
new ApolloServer({ formatError: () => ({ message: "Internal error" }) });
```

```ts
// Yoga
createYoga({ maskedErrors: true });
```

Both mask the execution error; validation suggestions still need a setting.

## Evidence Details

- The query and variables.
- The error object.
- The control query.
- The leaked field or stack.
- The caller's auth.

## Operator Notes

- A suggestion is a schema leak; a stack is an internal leak.
- A public playground is a schema leak.
- A masked error is the control.
- A batch error is a separate response per operation.

## Limits

- A typo can reveal one field; a schema dump is not required.
- A stack can reveal a dependency version; match it to a CVE.
- A suggestion can reveal an admin field; test it.

- A suggestion for a field that is not in the docs is a leak.
- A stack with a file path is an internal leak.
- A playground on a production host is a schema leak.
- A batch error can reveal a hidden operation.
- A masked error is the control.

- A suggestion is a schema leak.
- A stack is an internal leak.
- A public playground is a schema leak.
- A masked error is the control.
- A batch error is per operation.
- A debug extension is a leak.
- A masked error is the production control.
- A request ID is a safe correlation key.
- A suggestion is a leak; a masked error is the control.
- A stack is an internal leak.
- A request ID is a safe correlation key.
