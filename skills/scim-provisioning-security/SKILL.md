---
name: scim-provisioning-security
category: vulnerabilities
description: SCIM provisioning authorization and lifecycle testing covering tenant-bound tokens, Users/Groups operations, PATCH membership, identity linking, deactivation, and reprovisioning
depends_on: []
---

# SCIM Provisioning Security

Use when recon observes SCIM media types, `/scim/v2`, `/Users`, `/Groups`, `ServiceProviderConfig`, or an identity-provider provisioning integration. SCIM provisions identities; it is not itself a login protocol. Confirm the tenant and administrative scope authorized for testing before mutating users or memberships.

## Model the Provisioning Boundary

Obtain two owned test tenants or clearly separated authorization scopes where permitted. Create disposable test users and groups; retain a separate administrator and rollback plan. Inventory the provisioning principal's permissions, token lifecycle, tenant selection mechanism, resource IDs, `externalId`, login identifiers, and supported operations advertised by `ServiceProviderConfig`.

SCIM paths are examples, not guaranteed deployment prefixes. Follow observed routes and schemas. Do not bulk-enumerate real accounts or deactivate shared administrators.

## Authorization Matrix

| Operation | Controlled check |
| --- | --- |
| Read/query Users or Groups | Token A must not read B's resources through IDs, filters, pagination, search, or tenant selectors unless explicitly authorized. Test with known owned resource IDs; distinguish public schemas/config from identity data. |
| Create user/group | Verify the server derives tenant and permissible roles from the authenticated provisioning principal, not caller-controlled extension fields or tenant headers alone. |
| PATCH / PUT | Check resource ownership before each supported operation. Mutating one user's profile must not change another resource or grant roles beyond the principal's authority. |
| Group membership | Test `add`, `remove`, and `replace` on `members`, including filtered paths and supplied member IDs. Verify both the group and referenced members are within the authorized scope; nested-group behavior is implementation-dependent. |
| Delete/deactivate | Token A must not remove B's identities or groups. Compare `DELETE` with `active: false`; these have different lifecycle meanings and may have different policy effects. |
| Bulk, if supported | Enforce the same authorization on every operation and resolved `bulkId` reference. Use a small reversible fixture, not production-wide batches. |

Use valid SCIM requests and inspect structured errors. Unsupported PATCH paths, schemas, or operations returning errors are not bypasses. An HTTP success without a protected state change is insufficient evidence.

## Identity Linking and Lifecycle

1. **Linking:** track immutable service-provider `id`, client-issued `externalId`, username/email, tenant, and the application's internal identity. `externalId` is scoped to a provisioning domain/client, not a globally trusted authentication identifier. Test whether a conflicting identifier attaches an owned provisioned user to a different owned account without the required ownership checks.
2. **Uniqueness:** establish the documented uniqueness scope for usernames and extension attributes. Test case/normalization collisions where the application consumes them differently, but do not assume every attribute must be globally unique.
3. **Deactivation:** observe the expected handling of new logins, established sessions, API tokens, and downstream groups after `active: false`. SCIM does not prescribe every session-revocation policy; report only a demonstrated violation of the target's security contract or authorization boundary, not a preferred policy.
4. **Deletion/reprovisioning:** delete a disposable identity, recreate it, and check whether stale roles, memberships, recovery state, or resource ownership are wrongly inherited. Do not assume identifier reuse alone is a flaw.
5. **Integration removal:** revoke/rotate the provisioning token or disconnect the integration, then test whether the old principal still changes protected state beyond any documented grace period.
6. **Concurrency:** if ETags/versioning are supported, test stale `If-Match` updates on owned fixtures. Missing optional versioning alone is not a finding; prove a security-relevant overwrite or privilege-restoration path.

## Distinguish Protocol Options from Security Failures

- `/Schemas`, `/ResourceTypes`, and capability discovery may intentionally be readable; identity/resource authorization is a separate question.
- Filter operators, PATCH, bulk operations, sorting, and ETags depend on advertised support. Do not report a feature simply for being absent.
- A provisioning administrator may intentionally manage every user in its tenant. Cross-user access within that grant is not IDOR.
- Group-to-role mapping and session invalidation are application policy. Demonstrate unauthorized privilege, cross-tenant state change, or a documented security guarantee being violated.

## Evidence and Remediation Direction

Record the provisioning principal, owned tenant/resource IDs, baseline permission, exact SCIM operation/path, response, and resulting application authorization. Use one reversible change and verify rollback. Redact bearer tokens and personal data. Recommend tenant-bound provisioning principals, per-operation resource/reference authorization, deliberate identity-linking rules, and lifecycle handling consistent with the application's access policy.

Protocol basis: RFC 7643 resource schemas and RFC 7644 protocol semantics; use advertised capabilities and the target's documented lifecycle policy when interpreting results.

## Protocol Model

SCIM 2.0 is a REST API for identity provisioning. The core resources:

- `/Users` — create, read, update, delete, filter.
- `/Groups` — membership and roles.
- `/Bulk` — multiple operations in one request.
- `/ServiceProviderConfig` — capabilities.
- `/ResourceTypes` and `/Schemas` — metadata.

A provisioning client (Okta, Azure AD, OneLogin) authenticates with a bearer
token and manages users and groups. The token is often long-lived and
tenant-wide.

## Endpoint Inventory

```text
GET    /scim/v2/Users
POST   /scim/v2/Users
GET    /scim/v2/Users/{id}
PATCH  /scim/v2/Users/{id}
PUT    /scim/v2/Users/{id}
DELETE /scim/v2/Users/{id}
GET    /scim/v2/Groups
PATCH  /scim/v2/Groups/{id}
POST   /scim/v2/Bulk
```

A `GET` that returns users without a token is the first finding. A `PATCH`
that changes a role is the second.

## Auth and Token Scope

- Is the endpoint authenticated at all?
- Is the token scoped to one tenant?
- Is the token read-only or read-write?
- Is the token shared across tenants?
- Is the token in a URL or a header?
- Is the token rotated?

A token that can read every tenant is a cross-tenant leak even if the UI is
scoped.

## Probes

| Probe | Request | Control | What it proves |
| --- | --- | --- | --- |
| Unauth list | `GET /Users` no token | with token | The endpoint is public |
| Cross-tenant | `GET /Users` with tenant A token | tenant B token | The token is global |
| Filter | `GET /Users?filter=userName eq "victim"` | own user | The filter is not scoped |
| Patch role | `PATCH` a user's role | read-only | The token can escalate |
| Deprovision | `DELETE` a user | no delete | The token can remove |
| Bulk | `POST /Bulk` | single op | Bulk is enabled |
| Token in URL | `?access_token=` | header | The token leaks in logs |

## Payloads

```http
GET /scim/v2/Users?filter=userName%20eq%20%22admin%22 HTTP/1.1
Authorization: Bearer <token>
```

```json
{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
 "Operations":[{"op":"replace","path":"roles","value":[{"value":"admin"}]}]}
```

```json
{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],
 "Operations":[{"method":"POST","path":"/Users","bulkId":"1","data":{...}}]}
```

## Cross-Tenant and Filter

- The token may be tenant-wide; test a second tenant.
- The filter may be passed to the database without a tenant clause.
- A `userName` filter can enumerate accounts.
- A `Groups` filter can reveal membership.
- A `Bulk` request can cross tenants if the token is global.

## Deprovisioning

- A `DELETE` should revoke sessions and tokens.
- A disabled user should not authenticate.
- A removed group member should lose access.
- A deprovisioned user should not keep API keys.

A delete that leaves the session active is a critical finding.

## Detection Engineering

- A SCIM request from a new IP or a new client.
- A token used across tenants.
- A filter for `admin` or a wildcard.
- A bulk request.
- A role change via PATCH.
- A delete followed by an active session.

## Remediation

- Require a bearer token on every endpoint.
- Scope the token to one tenant and one operation.
- Validate the filter and add a tenant clause.
- Disable Bulk unless needed.
- Revoke sessions on delete.
- Rotate tokens and log every request.

## Case Shapes

- **Public SCIM.** A staging endpoint returns every user without a token.
- **Global token.** A token for tenant A reads tenant B.
- **Role PATCH.** A provisioning token changes a user to admin.
- **Deprovision gap.** A deleted user keeps a valid session.
- **Bulk.** One request creates 1,000 users.

## Checklist

1. Find the SCIM base URL.
2. Try a list without a token.
3. Try a filter for a known user.
4. Try a second tenant.
5. Try a PATCH role change on a test user.
6. Record the token scope and the data.

## Variants

- **SCIM 1.1.** Different paths and schemas.
- **Azure AD.** `/Users` with a tenant token.
- **Okta.** A per-app token.
- **Custom.** A hand-rolled endpoint.

## Evidence

- The request and the token.
- The user or group returned.
- The tenant.
- The PATCH and the read-back.
- The session after delete.

## Lab

Use a local SCIM server or a test tenant. Create two users and a token.

## Field Notes

- A public SCIM endpoint is a user directory leak.
- A global token is a cross-tenant bug.
- A role PATCH is privilege escalation.
- A delete without revocation is persistence.

## Limits

- One user is enough to prove the leak.
- One role change is enough to prove escalation.
- One active session after delete is enough.

## Schema Examples

A SCIM user:

```json
{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
  "userName": "alice@example.com",
  "name": {"givenName": "Alice", "familyName": "Example"},
  "emails": [{"value": "alice@example.com", "primary": true}],
  "active": true,
  "groups": [{"value": "group-id", "display": "Admins"}]
}
```

A group:

```json
{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
  "displayName": "Admins",
  "members": [{"value": "user-id", "display": "alice@example.com"}]
}
```

A role attribute is often an extension:

```json
{
  "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
    "department": "IT",
    "manager": {"value": "manager-id"}
  }
}
```

## Filter Grammar

SCIM filters:

```text
userName eq "alice@example.com"
userName sw "alice"
active eq true
groups[value eq "admin"]
meta.lastModified gt "2026-01-01T00:00:00Z"
```

The filter is parsed by the server. A filter that is concatenated into a
database query is an injection point. A filter that ignores the tenant is a
cross-tenant read.

## Auth Flows

- **Bearer token.** The most common; long-lived and tenant-wide.
- **OAuth client credentials.** A client ID and secret; scoped.
- **Basic auth.** Rare; often a service account.
- **mTLS.** Strong; the client certificate identifies the tenant.
- **Signed request.** Rare; a signature over the body.

A bearer token in a URL is a log leak. A token in a header is better.

## PATCH Operations

```json
{"op":"replace","path":"active","value":false}
{"op":"replace","path":"roles","value":[{"value":"admin"}]}
{"op":"add","path":"groups","value":[{"value":"admin-group"}]}
{"op":"remove","path":"groups","value":[{"value":"user-group"}]}
```

A PATCH that accepts `roles` from a provisioning token is an escalation if
the token is not scoped to the tenant's allowed roles.

## Group and Role Mapping

- Does a group map to a role?
- Is the mapping fixed or user-defined?
- Can a provisioning client add a user to an admin group?
- Is the group scoped to the tenant?
- Is the role checked on the app side?

A group mapping that trusts the IdP is normal; a mapping that accepts an
arbitrary group name is a risk.

## Provisioning Lifecycle

1. Create a user in the IdP.
2. The IdP pushes a SCIM create.
3. The app creates the account.
4. The IdP updates the user; the app updates.
5. The IdP deactivates the user; the app disables.
6. The IdP deletes the user; the app revokes.

A gap at step 5 or 6 is a persistence finding.

## More Probes

- `GET /ServiceProviderConfig` without auth.
- `GET /Schemas` without auth.
- `POST /Users` with a duplicate userName.
- `PUT` a user with a new `active` value.
- `PATCH` a group membership.
- `DELETE` a user, then log in.
- `POST /Bulk` with a large batch.

## More Cases

- **Staging.** A staging SCIM endpoint is public and returns production users.
- **IdP.** A compromised IdP token provisions an admin.
- **Deprovision.** A disabled user keeps a session.
- **Group.** A user is added to an admin group by a provisioning token.
- **Filter.** A filter enumerates every user.

## More Remediation

- Use a per-tenant token with a minimal scope.
- Validate the filter grammar and add a tenant clause.
- Restrict PATCH to the fields the IdP owns.
- Revoke sessions on deactivate and delete.
- Disable Bulk and Schemas for untrusted clients.
- Log the client, the tenant, and the operation.

## More Evidence

- The token and the client.
- The tenant.
- The user or group.
- The PATCH and the read-back.
- The session after deactivate.

## More Field Notes

- A public schema endpoint is informational.
- A public user endpoint is a leak.
- A global token is a cross-tenant bug.
- A role PATCH is escalation.
- A delete without revocation is persistence.

## Test Matrix

| Test | Expected | Finding if |
| --- | --- | --- |
| No token | 401 | 200 with users |
| Tenant A token | A only | B users returned |
| Filter admin | no match | admin returned |
| PATCH role | 403 | role changed |
| DELETE | 204 | session still valid |
| Bulk | 403 | 200 |
| Token in URL | rejected | accepted |

## Final Checklist

- The endpoint requires a token.
- The token is tenant-scoped.
- The filter is tenant-scoped.
- PATCH is field-scoped.
- DELETE revokes sessions.
- Bulk is disabled.
- The token is not in a URL.

## Limits

- One user is enough for the leak.
- One role change is enough for escalation.
- One active session after delete is enough for persistence.

## Lab

Use a local SCIM server or a test tenant. Create two users, a group, and a
token. Test the no-token path, the cross-tenant path, and the PATCH.

## Field Notes

- A public SCIM endpoint is a directory leak.
- A global token is a cross-tenant bug.
- A role PATCH is escalation.
- A delete without revocation is persistence.
- A filter without a tenant clause is a leak.

## Final Notes

- The token scope is the boundary.
- The tenant clause is the filter.
- The PATCH allowlist is the write control.
- The delete revocation is the lifecycle control.
- The Bulk endpoint is the blast-radius control.
- The log is the evidence.
- The token scope is the boundary.
- The tenant clause is the filter.
- The token scope is the boundary.
- The tenant clause is the filter.
