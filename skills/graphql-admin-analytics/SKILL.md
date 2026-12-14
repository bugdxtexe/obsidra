---
name: graphql-admin-analytics
category: vulnerabilities
aliases: ["graphql_admin", "graphql_analytics", "admin_field_authz"]
description: Admin and analytics GraphQL fields reachable without the role, including exports and aggregates
depends_on: []
---

# GraphQL Admin and Analytics Fields

GraphQL schemas often carry more than the UI shows. Admin types, analytics
aggregates, internal flags, and export mutations sit in the same schema as the
public fields. The bug is a missing field-level authorization check, not a
parser trick. The impact is data exposure: another tenant's rows, revenue
figures, user lists, or a mutation that changes state.

## When This Applies

Use this file when any of these are true:

- The schema has types or fields named `admin`, `internal`, `audit`,
  `analytics`, `revenue`, `export`, `impersonate`, or `featureFlag`.
- The UI hides a field but the schema exposes it.
- A `viewer` or `me` query returns role-dependent fields.
- The endpoint has a public schema and a private admin schema on the same
  server.
- A dashboard queries aggregates such as `userCount`, `ordersByDay`, or
  `revenue`.
- Mutations accept a `role`, `tenantId`, `ownerId`, or `impersonate` input.

## Mechanics and Parser Model

GraphQL authorization has three layers:

1. **Operation auth.** The caller must be logged in. A missing check is an
   auth bypass.
2. **Type auth.** The caller must be allowed to see a type at all. A
   `AdminUser` type may be reachable only through an admin field.
3. **Field auth.** The caller must be allowed to see each field. `User.email`
   may be public, `User.ssn` may not, and `User.role` may be admin-only.

Most implementations check layer 1 and forget layers 2 and 3. A schema that
returns `User` to everyone may still expose `User.internalNotes` if the
resolver does not check the field.

Aggregates are a special case. `analytics { revenue }` may not return rows,
but it returns a number computed over all tenants. The authorization check is
often on the dashboard, not on the resolver.

Role claims are another boundary. A JWT may carry `role: "user"` and the
resolver may trust a `role` argument or an `X-Role` header. Test both the
token and the argument.

Schemas are often split rather than guarded. A public endpoint may hide the
admin types, while an internal endpoint or a second path exposes them with a
weaker token check. Check `/graphql`, `/admin/graphql`, `/internal/graphql`,
and any gateway route in the client bundle. A schema that looks clean on the
public path can be wide open on the admin path.

Federation adds another edge. An admin field may live in a subgraph that
trusts the gateway's `x-user-role` header. If the gateway forwards the header
without stripping a client-supplied value, the check is only as strong as the
edge.

Aggregates are computed, not stored. A `revenue` resolver may call a data
warehouse with a service account that sees every tenant. The GraphQL layer
checks the dashboard role; the warehouse does not know the tenant.

## Target Signals

- Introspection lists fields the UI never calls.
- A permission error names a field rather than the operation.
- The schema has `Admin` types but the public UI never renders them.
- `__typename` reveals a type the UI does not use.
- The `viewer` query returns a `role` field.
- Mutations accept `role`, `tenantId`, `ownerId`, or `isAdmin`.
- Analytics fields return numbers that look global rather than scoped.

## Probes

Use a low-privilege account and a control query on a public field.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| Admin field | `query { adminUsers { id email } }` | `users { id }` | The admin field has no role check |
| Field-level leak | `query { user(id:"victim") { internalNotes } }` | own id | A field bypasses its own guard |
| Viewer role | `query { viewer { role permissions } }` | public viewer | Role data is exposed |
| Aggregate leak | `query { analytics { revenue userCount } }` | scoped stats | The aggregate spans tenants |
| Admin mutation | `mutation { setRole(userId:"me", role:"admin") }` | no-op mutation | The mutation lacks authz |
| Role argument | `users(role:"admin")` | `users(role:"user")` | The resolver trusts an argument |
| Nested admin type | `user { adminProfile { ... } }` | `user { profile }` | A nested type skips the check |
| Batch bypass | aliases mixing public and admin fields | one public alias | Authz is per request, not per field |
| Export mutation | `mutation { exportUsers { url } }` | no export | An export is reachable |

Start with introspection: the schema tells you which fields are worth testing.
If introspection is disabled, use the client bundle, error suggestions, or a
leaked schema.

Test plan:

1. Enumerate types and fields; mark every admin, analytics, export, role, and
   tenant field.
2. Call each marked field with a low-privilege token and a public control.
3. For a hit, read the object owner or tenant and confirm the boundary.
4. For a mutation, read back the state change.
5. For an aggregate, compare the caller's tenant with a global number.
6. Stop at one object per class; do not dump the tenant.

## Payload Variants

```graphql
query { adminUsers { id email role } }
query { adminUser(id: "1") { id email } }
query { user(id: "1") { internalNotes ssn } }
query { viewer { id role permissions } }
query { analytics { revenue userCount ordersByDay { date total } } }
query { users(role: "admin") { id email } }
mutation { updateUser(input: {id: "me", role: "admin"}) { id role } }
mutation { impersonate(userId: "victim") { token } }
mutation { exportUsers { url } }
```

Nested and alias variants:

```graphql
query {
  me { id }
  admin: me { role }
}
```

```graphql
query {
  user(id: "1") {
    profile { id }
    adminProfile { permissions }
  }
}
```

Role and tenant variants:

```graphql
query { users(tenantId: "other-tenant") { id } }
query { orders(ownerId: "victim") { id total } }
```

## Deployment Matrix

| Stack | Authz model | Practical difference |
| --- | --- | --- |
| Hasura | Role-based permissions per table/column | A column may be selectable through a relationship |
| Apollo + custom | Resolver checks | Field-level checks are easy to miss |
| GitHub / Shopify | Documented scopes | Test the scope, not the UI |
| AWS AppSync | Resolver mapping templates | Auth may be at the field or the operation |
| Spring GraphQL | Method security | `@PreAuthorize` on a field may be absent |
| Graphene / Strawberry | Resolver decorators | Nested fields may not inherit the guard |

## Proof Minimum

A triager accepts this class only with:

1. The exact query and the low-privilege token (or no token).
2. A control query on a public field with the same token.
3. The response containing another tenant's data, an admin-only field, or a
   global aggregate.
4. The object or tenant that owns the data, so the boundary is clear.
5. For a mutation, the state change and a read-back showing the new role or
   value.
6. For an aggregate, the scope: global numbers versus the caller's own.

A field name alone is not proof. The response has to carry the data.

## False-Positive Traps

- **Admins are allowed.** A field returned to an admin token is expected. Use
  a low-privilege account.
- **The field is public.** Some "admin" fields are intentionally public; the
  control shows the same data without the role.
- **The aggregate is per-tenant.** A revenue number for the caller's tenant is
  not a leak; compare two tenants.
- **The mutation is a no-op.** A role field that is ignored by the resolver
  does not change state; read it back.
- **The schema is a public contract.** A public schema can include admin types
  that are never resolvable; the proof is a response, not introspection.
- **The export is empty.** An export URL that returns no rows is not a leak.

## Impact Ceiling

This class reaches:

- Cross-tenant data: users, orders, invoices, messages, analytics.
- Admin-only fields: roles, permissions, internal notes, audit logs.
- Global aggregates: revenue, counts, growth, retention.
- Privilege escalation through a role or impersonation mutation.
- Bulk export of the above.

It does not reach code execution. A GraphQL admin field is an authorization
bug, not an injection.

Revenue, billing, and retention aggregates are often the highest-value
finding on a SaaS target: they are competitive data even when no personal
record is exposed. Treat the aggregate as its own proof, not a stepping stone.

## Chains

- **Admin field -> tenant data.** Read another tenant's users, then use an
  email for a reset or invite flow.
- **Role mutation -> admin panel.** Set your role, then call an admin
  operation that proves the new privilege.
- **Impersonation mutation -> account takeover.** Get a token for the victim,
  then show an action as that user.
- **Aggregate leak -> business intelligence.** Revenue and retention numbers
  are competitive data; the proof is the global scope.
- **Export -> bulk PII.** A signed URL with all users is a higher ceiling than
  a single row.

## Disclosed Anchors

- CWE-862: Missing Authorization.
- CWE-639: Authorization Bypass Through User-Controlled Key.
- OWASP API Security Top 10: API5 BFLA.
- OWASP GraphQL Cheat Sheet: field-level authorization.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Field-level guards.** Every field checks the role; the admin query returns
  `null` or an error. That is the control.
- **Introspection off.** Use the client bundle or a leaked schema.
- **Role from token only.** An argument-based role is ignored; the token is
  the only source.
- **Tenant scoping.** The resolver adds `tenantId` from the session; an
  argument is ignored.
- **Rate limit.** Admin probes may be more sensitive; keep the count low.
- **Audit logging.** Admin mutations may alert; use a test tenant and an
  authorized window.
- **Federation.** The subgraph may trust a gateway header that the gateway
  strips; test the edge before claiming the subgraph is open.

## When Not to Use

- The schema has no admin or analytics fields.
- The caller is an admin and the field is expected.
- The field is public and documented.
- The program excludes authorization testing on admin surfaces.
- The endpoint is a mock or a read-only demo.
- The admin field exists but returns `null` for every caller; that is dead
  code, not a missing check.

## Detection Engineering

- A query for `adminUsers`, `audit`, `revenue`, or `export`.
- A field that returns data the UI does not show.
- A mutation with `role`, `impersonate`, or `tenantId`.
- A global aggregate from a tenant user.
- A schema type the UI never renders.
- A batch mixing public and admin fields.

## Remediation

- Check the role on every admin field and mutation.
- Scope aggregates to the tenant.
- Do not trust a `role` or `tenantId` argument.
- Hide admin types from the public schema.
- Log admin field access.
- Add a test that calls each admin field as a user.

## Tooling and Lab

```graphql
query { adminUsers { id email role } }
query { analytics { revenue userCount } }
mutation { updateUser(input: {id: "me", role: "admin"}) { role } }
```

```bash
curl -X POST https://target/graphql -H 'Authorization: Bearer $USER'   -H 'Content-Type: application/json' -d '{"query":"..."}'
```

A local schema with a public and an admin field is enough.

## Case Shapes

- **Admin list.** A user calls `adminUsers`; the resolver has no role check.
- **Field leak.** `User.internalNotes` is readable by any authenticated user.
- **Aggregate.** `analytics.revenue` is global, not tenant-scoped.
- **Role mutation.** `updateUser` accepts `role` and writes it.
- **Impersonation.** `impersonate` returns a token for another user.

## Operator Checklist

1. Enumerate admin/analytics fields.
2. Call each as a user with a public control.
3. Check the object and the tenant.
4. Read back a mutation.
5. Record the field and the data.
6. Stop at one proof.

## Variant Notes

- **Field-level authz.** A type check is not a field check.
- **Aggregates.** A number can leak more than a row.
- **Arguments.** A `role` argument is not a role check.
- **Nested types.** A nested admin type can skip the guard.
- **Federation.** A subgraph may trust a gateway header.
- **Exports.** A signed URL is bulk data.

## Evidence to Capture

- The query and the token.
- The control query.
- The data and the owner.
- The mutation and the read-back.
- The schema and the version.

## Schema Review

- List every type and field; mark admin, analytics, export, role, tenant.
- Check whether each field has a resolver-level role check.
- Check whether the public schema hides the admin types.
- Check whether a second endpoint exposes them.
- Check whether a role argument is trusted.
- Check whether an aggregate is global.

## Field Notes

- A field name alone is not a finding; the response is.
- A mutation that ignores `role` is not a finding.
- A global aggregate is a business-intelligence leak.
- A tenant ID in the session is safer than an argument.
- A federation subgraph may trust a gateway header.

## Lab Notes

Use a local schema with a public and an admin field. Call each as a user; the
field that returns data is the finding.

## Remediation Examples

```js
// Field-level guard
resolve: (parent, args, ctx) => {
  if (ctx.user.role !== "admin") throw new GraphQLError("Forbidden");
  return db.adminUsers();
}
```

```graphql
# Scope the aggregate
analytics(tenantId: $tenant) { revenue }
```

The tenant should come from the session, not the argument.

## Evidence Details

- The query and token.
- The control query.
- The data and owner.
- The mutation and read-back.
- The schema and version.

## Operator Notes

- A public field is a control; an admin field is a candidate.
- A global aggregate is a business leak.
- A role argument is not a role check.
- A nested type can bypass a parent guard.

## Limits

- One record proves the boundary; a dump is not required.
- A global revenue number is enough for a business leak.
- A mutation read-back is the proof of write.

- A field with a role check is the control.
- A global aggregate is a leak even without PII.
- A role mutation needs a read-back.
- A nested admin type needs its own check.
- A public schema can still hide admin types.
- A second endpoint can expose them.

- A public field is the control.
- An admin field is a candidate.
- A global aggregate is a leak.
- A role mutation needs a read-back.
- A nested type needs its own check.
- A second endpoint can expose the schema.
- A federation header can be trusted.
- A tenant filter must come from the session.
- An aggregate must be tenant-scoped.
- A mutation must re-read the value.
- A role argument is not a role check.
- A nested type needs its own guard.
- A global aggregate is a leak.
- A field guard is the control.
- A tenant filter is the control.
