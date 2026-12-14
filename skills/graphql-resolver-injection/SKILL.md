---
name: graphql-resolver-injection
category: vulnerabilities
aliases: ["graphql_sqli", "graphql_injection", "resolver_injection"]
description: GraphQL arguments reaching SQL, NoSQL, OS, template, and search sinks, plus batching abuse
depends_on: []
---

# GraphQL Resolver Injection

A GraphQL resolver is a function. Its arguments come from the client. If the
resolver passes an argument to a query builder, a shell, a template, or a
search engine without binding it, the bug is the same as the REST version of
that sink. GraphQL adds three wrinkles: input objects, custom scalars, and
batching.

## When This Applies

Use this file when any of these are true:

- A GraphQL argument reaches SQL, NoSQL, Elasticsearch, a shell, a template,
  or an ORM raw query.
- The schema exposes custom scalars such as `JSON`, `Date`, `Upload`, or
  `BigInt`.
- Mutations accept input objects with nested fields.
- The endpoint supports batching or multiple operations per request.
- A search or filter argument accepts a free-form string.

## Mechanics and Parser Model

A resolver receives `(parent, args, context, info)`. The `args` object is
typed by the schema, but the typing is not sanitization. Three paths matter:

1. **Scalar arguments.** A `String` argument can carry a quote, a NoSQL
   operator, or a shell metacharacter.
2. **Input objects.** A nested input can add fields the resolver spreads into
   a query or a model update. This is mass assignment.
3. **Custom scalars.** A `JSON` scalar can carry an object where the resolver
   expects a string; a `Date` scalar can carry an invalid value that reaches
   the database.

Batching is a fourth path. A single HTTP request can contain multiple
operations or aliases, each with its own arguments. A per-request authz check
may run once while every operation executes.

GraphQL does not change the sink. A SQL injection in a resolver is SQL
injection: the proof is a SQL error or extracted data, not "GraphQL".

Inline literals and variables take different paths. A value in the query
document is parsed as GraphQL syntax; a value in the `variables` object is
decoded from JSON and coerced by the schema. Test both: a WAF may inspect the
document and miss the variables object, and a resolver may log one but not
the other.

Persisted queries and APQ add a cache layer. If the server registers a query
by hash and later executes it, a poisoned registration can run with the
victim's context. That is a chain, not the base class.

Input coercion is not validation. A `String` argument can carry anything; an
`Int` can be negative; a `JSON` scalar can carry an object. The resolver
still has to bind or escape.

## Target Signals

- Errors name `Sequelize`, `Prisma`, `MongoServerError`, `json_parse`, or a
  database driver.
- A search argument changes response time with a quote or a boolean.
- The schema has `filter`, `where`, `orderBy`, `search`, or `q` arguments.
- A `JSON` scalar accepts an object in a field that looks like a string.
- Mutations accept a nested `input` with fields the UI never sends.
- The endpoint accepts an array of operations or aliases.
- A resolver error names a database driver, an ORM, or a shell; that is the
  sink telling you where to aim.
- The same query with a benign value and a payload differs in response time,
  row count, or error text.

## Probes

Use a captured query as the control. Change one argument at a time.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| SQL quote | `user(id: "1'")` | `user(id: "1")` | The argument reaches SQL |
| SQL boolean | `id: "1' OR '1'='1"` | `id: "1"` | The predicate can be changed |
| NoSQL operator | `{"id":{"$ne":null}}` in a JSON scalar | `{"id":"1"}` | The argument reaches a NoSQL query |
| Search injection | `search: "a\" OR *"` | `search: "a"` | The search engine parses the value |
| OS command | `host: "127.0.0.1; id"` | `127.0.0.1` | The argument reaches a shell |
| Template injection | `name: "{{7*7}}"` | `name: "x"` | The value is evaluated as a template |
| Mass assignment | mutation input includes `role: "admin"` | no role field | The resolver spreads unknown fields |
| Batching | two aliases with different users | one alias | Authz is checked per request, not per alias |
| Custom scalar | `JSON` field with an object | string | The scalar bypasses type validation |
| Variable injection | payload in `variables` instead of the document | same in the document | The WAF or logger sees only one path |

Use the variables form when the document is filtered but the variables are
not. `{"query":"query($id:String){user(id:$id){id}}","variables":{"id":"1' OR '1'='1"}}`
is the same sink with a different transport.

Stop at the first error that names the sink. A generic 500 is not enough.

## Payload Variants

SQL:

```graphql
query { user(id: "1' OR '1'='1") { id email } }
query { user(id: "1' AND (SELECT 1 FROM users LIMIT 1)='1") { id } }
```

NoSQL:

```graphql
query { user(filter: {id: {$ne: null}}) { id email } }
query { login(email: {"$gt": ""}, password: {"$gt": ""}) { token } }
```

Search:

```graphql
query { search(q: "a\" OR *") { id } }
query { products(filter: "price:[0 TO *]") { id } }
```

Command and template:

```graphql
mutation { ping(host: "127.0.0.1; id") }
mutation { render(name: "{{7*7}}") }
mutation { render(name: "${7*7}") }
```

Mass assignment:

```graphql
mutation {
  updateUser(input: {id: "1", email: "a@b.c", role: "admin"}) {
    id role
  }
}
```

Batching:

```graphql
query {
  a: user(id: "1") { email }
  b: user(id: "2") { email }
}
```

## Deployment Matrix

| Stack | Sink | Practical difference |
| --- | --- | --- |
| Apollo + Prisma | `$queryRaw`, `findMany` | Raw queries inject; ORM filters usually bind |
| Hasura | Generated SQL | Permission rules may scope rows; raw SQL is a separate feature |
| GraphQL + Sequelize | `where` object | Operator injection through a JSON scalar |
| GraphQL + Mongoose | Query object | `$ne`, `$gt`, `$regex` if the input is not cast |
| GraphQL + Elasticsearch | Query string | `query_string` parses Lucene syntax |
| GraphQL + shell | `exec`, `spawn` | Any argument is a command candidate |
| Custom scalar | JSON/Date | Type validation may be cosmetic |

## Proof Minimum

A triager accepts this class only with:

1. The exact query document and variables.
2. A control query with the payload removed or the boolean flipped.
3. The sink evidence: a database error, a changed result set, extracted data,
   or a command output. A generic 500 is not proof.
4. For mass assignment, the field written and a read that shows the new value.
5. For batching, the per-request authz check and the second alias's response.
6. The affected object or tenant, not just "the query returned data".
7. The raw response body, including the GraphQL `errors` array and the
   `data` shape; a screenshot of a 500 without the body is not evidence.

## False-Positive Traps

- **The ORM binds.** A quote that returns the same result as the control is a
  bound parameter, not injection.
- **The error is GraphQL validation.** A schema error before the resolver is
  not the sink.
- **The search argument is a filter DSL.** A syntax error from the search
  engine may be expected input validation.
- **The `role` field is ignored.** Mass assignment only counts if the write
  changes state; read it back.
- **The second alias is the same user.** Batching is only a finding if the
  aliases cross a boundary.
- **The command ran on the tester.** A callback from your own machine is not
  server execution.

## Impact Ceiling

This class reaches whatever the sink reaches:

- SQL/NoSQL: read or write rows the resolver's query can access.
- Search: documents the query can see; cross-index if the search is shared.
- Shell: code execution as the resolver process.
- Template: server-side template injection, often RCE.
- Mass assignment: privilege or ownership fields the caller should not set.
- Batching: many objects or attempts in one request.

It does not make an authorization check disappear. A SQL injection that reads
the caller's own row is still a finding, but the ceiling is data access, not
admin takeover.

## Chains

- **SQL injection -> credential dump.** Extract hashes or tokens, then use
  them against the same tenant.
- **NoSQL operator -> auth bypass.** `$ne` on a password field logs in as the
  first user; show the victim.
- **Mass assignment -> role escalation.** Write `role=admin`, then call an
  admin-only query.
- **Batching -> OTP brute force.** One request tries 100 codes; the per-request
  limiter counts one.
- **Command injection -> host pivot.** Keep the second hop authorized.

## Disclosed Anchors

- CWE-89: SQL Injection.
- CWE-943: Improper Neutralization of Special Elements in Data Query Logic.
- CWE-78: OS Command Injection.
- OWASP GraphQL Cheat Sheet: input validation and resolver authorization.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Bound parameters.** The resolver uses a prepared statement; quotes are
  data.
- **Schema validation.** The custom scalar enforces a strict type; the JSON
  object is rejected.
- **WAF.** GraphQL-aware WAFs may block quotes or `$` keys; test body and
  variables.
- **Rate limit.** Batching may be capped; respect the limit.
- **Read-only replica.** A write payload may fail while the read injection
  still works.
- **Sandbox.** A shell resolver runs in a container with no egress; the
  command evidence is still valid, the pivot is not.
- **GraphQL validation.** A type error before the resolver means the value
  never reached the sink; fix the document before claiming injection.
- **Persisted-only mode.** A full query is rejected; use the variables path
  only if the persisted query accepts variables.
- **Database permissions.** The resolver's role may be read-only or scoped to
  one tenant; the injection still works, but the ceiling is that role.

## When Not to Use

- The resolver uses an ORM with bound parameters and the control confirms it.
- The argument is an enum or a numeric ID with strict validation.
- The only sink is a static map or an in-memory lookup.
- The program excludes injection testing on this endpoint.
- The query is a mock fixture with no real data.

## Detection Engineering

- A GraphQL error naming a database driver or an ORM.
- A quote or a boolean in an argument that changes the result.
- A `filter`/`where` argument with an object where a string is expected.
- A mutation input with a field the UI never sends.
- A batch of aliases with different object IDs.
- A custom scalar receiving an unexpected type.

## Remediation

- Bind arguments; never concatenate query text.
- Validate input objects against a schema.
- Use an allowlist for sort and filter fields.
- Authorize each alias/operation, not just the request.
- Disable raw query resolvers for untrusted users.
- Add a test with a quote, an operator object, and a batch.

## Tooling and Lab

```graphql
query { user(id: "1'") { id email } }
query { user(filter: {id: {$ne: null}}) { id } }
```

```bash
curl -X POST https://target/graphql -H 'Content-Type: application/json'   -d '{"query":"query { user(id:"1") { id } }"}'
```

A local GraphQL server with a SQL and a Mongo resolver is enough.

## Case Shapes

- **SQL resolver.** `user(id:)` reaches a raw query; a quote returns the user
  table.
- **NoSQL resolver.** A JSON `filter` accepts `$ne` and bypasses the password.
- **Mass assignment.** A mutation input includes `role: "admin"`; the resolver
  spreads it.
- **Batching.** Two aliases read two tenants in one request.
- **Custom scalar.** A `JSON` scalar carries an object into a string sink.

## Operator Checklist

1. Identify the sink from errors or the stack.
2. Send a quote and a control.
3. Test a JSON filter and a mutation input.
4. Test two aliases with different IDs.
5. Record the query, the error, and the data.
6. Stop at one proof.

## Variant Notes

- **Bound parameters.** A quote that returns the control is safe.
- **ORM.** Prisma `$queryRawUnsafe` and Sequelize `literal` are raw.
- **NoSQL.** `$ne`, `$gt`, and `$regex` are operator injection.
- **Mass assignment.** A field that is ignored is not a finding; read it back.
- **Batching.** Per-request authz is the bug.
- **Custom scalar.** Type coercion is not validation.

## Evidence to Capture

- The query document and variables.
- The control query.
- The error or the extracted data.
- The resolver and the ORM.
- The object and the tenant.

## Sink Review

- Which resolver takes an argument and builds a query?
- Does it use a raw method (`$queryRaw`, `literal`, `text`)?
- Does it pass an input object to the ORM?
- Does it accept a sort/limit/where string?
- Does it run with a privileged database user?
- Does it log the query and the arguments?

A safe resolver binds; an unsafe one concatenates.

## Argument Review

- Is the argument a scalar, an enum, or a JSON object?
- Is the JSON object validated against a schema?
- Is the sort field an allowlist?
- Is the limit capped?
- Is the mutation input filtered to known fields?
- Is the alias count limited?

An input object that reaches the ORM is a mass-assignment path.

## Field Notes

- A GraphQL error can name the sink; use it.
- A bound parameter returns the control.
- An operator object is not a string; it is a different injection.
- A mutation that ignores `role` is not a finding; read it back.
- A batch that reads two tenants is a per-request authz bug.

## Evidence Details

- The query document and variables.
- The control query with a benign value.
- The error or the extracted data.
- The resolver and the ORM.
- The database user and the object.
- The tenant and the victim.

## Remediation Examples

```js
// Bind the value
const user = await prisma.user.findUnique({ where: { id } });
```

```graphql
# Allowlist the sort
enum Sort { NAME CREATED_AT }
```

## Lab Notes

Use a local GraphQL server with a SQL and a Mongo resolver. Test the quote,
the operator object, and a mutation input; the difference is the finding.

- A bound parameter is the control; a concatenated string is the bug.
- A JSON scalar is not validation.
- A mutation input needs an allowlist.
- A sort field needs an allowlist.
- A batch needs per-alias authz.
- A raw resolver is only safe with a static query.

- A quote that returns the control is bound.
- An operator object is NoSQL injection.
- A mutation input with `role` is mass assignment.
- Two aliases with two IDs test per-alias authz.
- A custom scalar with an object tests coercion.
- A query builder with bound values is safe.
- A raw method with user input is the bug.

- A quote is the first probe.
- A boolean is the second.
- An operator object is the third.
- A batch is the fourth.
- A safe resolver binds.
- An unsafe resolver concatenates.
- A batched resolver checks each alias.
