---
name: saas-platform-security
category: vulnerabilities
aliases: ["saas_security", "salesforce_security", "servicenow_security", "m365_security"]
description: Object, field, and guest-access misconfigurations in Salesforce, ServiceNow, M365, and similar SaaS platforms
depends_on: []
---

# SaaS Platform Security

Enterprise SaaS platforms have their own permission models: Salesforce
sharing rules, ServiceNow ACLs, Microsoft 365 sharing links, Google Drive
permissions, SAP authorization objects, and Jira space permissions. The bugs
are misconfigurations that expose records, fields, or guest access outside the
intended audience. The platform is the target, not the network.

## When This Applies

Use this file when any of these are true:

- The target uses Salesforce, ServiceNow, Microsoft 365, Google Workspace,
  Workday, SAP, Jira, Confluence, or a similar platform.
- A community, portal, or guest user can access records.
- An API exposes objects by ID.
- A sharing link or a public report is reachable.
- An integration user or a connected app has broad scopes.
- A platform export or a reporting endpoint is public.

## Mechanics and Parser Model

Each platform has a layered model:

| Platform | Layers |
| --- | --- |
| Salesforce | Organization-wide defaults, role hierarchy, sharing rules, object/field permissions, guest user |
| ServiceNow | ACLs, roles, scoped apps, guest user, import sets |
| Microsoft 365 | Entra roles, SharePoint sharing, Teams guest, Graph scopes |
| Google Workspace | Drive sharing, Groups, OAuth scopes, admin roles |
| SAP | Authorization objects, roles, RFC, Fiori |
| Jira/Confluence | Space permissions, anonymous access, gadgets |

The common failure: a public or guest-facing layer is added without the
object-level check. A Salesforce community guest can read a record if the
sharing set grants it; a SharePoint link can be "anyone with the link"; a
ServiceNow ACL can be missing on a new table.

Object IDs are often sequential or predictable (Salesforce 15/18-char IDs,
ServiceNow sys_id is a 32-char hex, SharePoint item IDs). If the API does not
check ownership, an ID is enough.

Platform notes:

- **Salesforce.** Organization-wide defaults set the baseline; sharing rules,
  role hierarchy, and manual shares widen it. Guest users have their own
  profile and sharing set. Field-level security is separate from object
  permissions. Apex can run `without sharing`, bypassing the record-level
  check.
- **ServiceNow.** ACLs are evaluated per table and field. A new table without
  an ACL is open to any role that can reach it. The service portal has a
  guest user; scoped apps can have separate ACLs.
- **Microsoft 365.** SharePoint sharing links can be "anyone", "people in
  the organization", or "specific people". A link with "anyone" is public.
  Teams guest access adds external users. Graph scopes decide what an app can
  read.
- **Google Workspace.** Drive sharing can be public, domain-wide, or
  restricted. A shared drive can override a user's default. OAuth scopes
  decide what an app can access.
- **Jira/Confluence.** Space permissions and anonymous access are separate.
  A public space can be browsed without login.
- **SAP.** Authorization objects are checked per transaction; a missing
  object is an open function. Fiori apps can expose RFC-backed services.

Object IDs are often predictable. Salesforce IDs encode the object type and
the instance; ServiceNow `sys_id` is a 32-char hex; SharePoint item IDs are
small integers; Jira keys are project plus number. If the API checks the
session but not the object owner, an ID is enough.

Guest profiles are the usual gap. A platform adds a public community, a
portal, or a sharing link, and the guest profile inherits a broad object
permission. The fix is a dedicated guest profile with the minimum objects and
fields, reviewed after every release.

Data classification decides severity. A public catalog is not a leak; a
record with an email, a phone, a contract value, or a health note is. The
platform may label the object; read the label, but verify the fields.

## Platform Coverage Notes

The same class appears on every platform with a different name. A Salesforce
sharing set, a ServiceNow ACL, a SharePoint link, a Google Drive permission,
and a Jira space permission are all object-level checks. The test is the
same: create a record as the owner, access it as the outsider, and compare.

## Target Signals

- A community, portal, or "public" site on the platform domain.
- A sharing link with `?share=` or `:x:/r/`.
- An API response with object IDs and fields the UI hides.
- A guest user or an anonymous session.
- A connected app or an integration user.
- A report or dashboard with a public URL.
- A platform version or a "powered by" footer.

## Probes

Use a test tenant and a test record. Do not enumerate a production org.

| Probe | Request | Control | What it proves |
| --- | --- | --- | --- |
| Guest record | guest API GET a record ID | authenticated GET | The guest can read |
| Field-level | request a hidden field | visible field | Field permissions are missing |
| Sharing link | open a "anyone" link in a private window | internal link | The link is public |
| Object IDOR | change an ID in the URL | own ID | The object check is missing |
| API query | SOQL/Sysparm/Graph query | own scope | The API returns other records |
| Export | a report export URL | own report | The export is public |
| Integration user | a connected app token | user token | The app scope is broad |
| Guest write | POST a record as guest | authenticated POST | The guest can write |

A record that renders in the UI is not proof; the API response with fields is.

Test plan:

1. Identify the platform and the guest surface.
2. Create a test record with a canary.
3. Access it as a guest or a low-privilege user.
4. Compare with the owner's access.
5. Check a sharing link and an integration app.
6. Record the record ID and the fields.

## Payload Variants

```text
/lightning/r/Account/001XXXXXXXXXXXX/view
/apex/AccountPage?id=001XXXXXXXXXXXX
/api/now/table/incident/<sys_id>
/_api/web/lists/getbytitle('Documents')/items(1)
/drive/u/0/folders/<id>
/rest/api/3/issue/<key>
```

Salesforce SOQL:

```text
/services/data/v60.0/query?q=SELECT+Id,Name,Email+FROM+Contact
```

ServiceNow:

```text
/api/now/table/sys_user?sysparm_query=active=true
```

Microsoft Graph:

```text
/v1.0/users?$select=displayName,mail
/v1.0/sites/<site>/drive/root/children
```

## Deployment Matrix

| Platform | Guest surface | Common bug |
| --- | --- | --- |
| Salesforce | Community/Experience Cloud | Guest sharing set too broad |
| ServiceNow | Service portal | ACL missing on a table |
| Microsoft 365 | SharePoint/Teams | "Anyone with the link" |
| Google Workspace | Drive | Link sharing with no expiry |
| SAP | Fiori/NetWeaver | Authorization object missing |
| Jira | Public project | Anonymous browse |
| Workday | Report sharing | Public report URL |

## Proof Minimum

A triager accepts this class only with:

1. The exact URL or API call and the session type (guest, user, admin).
2. A control call as an authenticated user or the owner.
3. The record and fields returned, with an owner or tenant.
4. The platform, edition, and environment.
5. For a sharing link, the link and the private-window access.
6. For a write, the record created or changed.

A screenshot of a page is weak; an API response with IDs and fields is strong.

## False-Positive Traps

- **The record is public by design.** A public knowledge article or a
  marketing page is not a leak.
- **The guest is intended.** A portal guest with read access to public
  catalogs is expected; the bug is the private record.
- **The field is a copy.** A field may be a publicly visible summary; check
  the source.
- **The link is internal.** A link that requires a login is not public.
- **The API is scoped.** A query returns only the caller's records; the
  control is the same query from another user.
- **The tenant is a sandbox.** A sandbox with test data is lower.

## Impact Ceiling

This class reaches:

- Cross-tenant or cross-department record access.
- PII, contracts, tickets, invoices, and HR data.
- Field-level secrets such as SSNs or bank accounts.
- Guest write and data modification.
- Integration tokens for downstream systems.

It does not always reach platform admin. A guest read is data exposure; a
connected app with broad scopes can reach more.

Severity depends on the data and the session. A public knowledge article is
low; a customer record with PII is high; a finance or HR record is critical;
a guest write is a data-integrity issue.

A record may expose fields the UI hides. Check the API response, not the
rendered page; the page may omit a field that the API returns.

A guest write is often more severe than a read: it can poison a record that
an internal user trusts. Test a write only on a test record.

A cross-tenant read is the highest form. If the platform serves multiple
customers, the record owner and the tenant ID are part of the proof.

## Chains

- **Guest record -> PII.** Read a customer record, then a support case.
- **Sharing link -> document.** Open a finance folder, then a contract.
- **Field-level -> identity.** Read an SSN or a bank account, then a reset.
- **Integration app -> downstream.** Use the token against the connected
  service.
- **Guest write -> stored data.** Create a record that an internal user
  trusts.

## Disclosed Anchors

- CWE-284: Improper Access Control.
- CWE-862: Missing Authorization.
- CWE-639: Authorization Bypass Through User-Controlled Key.
- OWASP SaaS security guidance and platform hardening guides.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Object permissions.** The guest has no read on the object.
- **Sharing rules.** The record is private and not shared with the guest.
- **Field-level security.** The field is hidden even when the record is
  visible.
- **Link expiry.** The sharing link expired or requires a login.
- **API scope.** The token is scoped to the user, not the org.
- **Sandbox.** The org is a sandbox with no production data.
- **Field-level security.** The record is visible but the sensitive field is
  null.
- **Sharing set.** The guest has no access to the object.
- **Link policy.** The tenant blocks "anyone" links.
- **Object ACL.** The table or object has no guest permission.
- **Session binding.** The API requires a user token, not a guest token.
- **Record ownership.** The record belongs to the test user, not the guest.
- **Link expiry.** The sharing link expired before the test.
- **Tenant isolation.** The platform enforces a tenant boundary you cannot
  cross.
- **Data classification.** The record is labeled public and contains no
  sensitive fields.

## When Not to Use

- The record is public by design.
- The guest surface is empty or read-only on public data.
- The platform is a sandbox with no real users.
- The program excludes SaaS or tenant testing.
- The only access is a login page with no data.

## Platform Hardening Notes

Salesforce:

- Set organization-wide defaults to private.
- Review guest user sharing sets; use a dedicated profile.
- Enforce field-level security for SSN, bank, and salary fields.
- Audit Apex classes for `without sharing`.

ServiceNow:

- Add an ACL to every new table.
- Disable the guest user unless the portal needs it.
- Review scoped app roles.

Microsoft 365:

- Set the sharing link default to "specific people".
- Require expiration and a password for external links.
- Review Graph application permissions.

Jira:

- Disable anonymous access unless a public project needs it.
- Review space permissions after a project import.

## API Notes

- Salesforce REST returns fields based on the object and field permissions of
  the session. A guest token is a different profile.
- ServiceNow Table API returns fields based on ACLs; a missing ACL returns
  all fields.
- Microsoft Graph returns fields based on the token scopes; a delegated token
  is narrower than an application token.
- Jira REST returns fields based on the user's project permissions.

Always compare the API response with the UI. The UI may hide a field the API
returns.

## Tooling and Lab Setup

```bash
# Salesforce API with a test user
curl -H "Authorization: Bearer $TOKEN" \
  "https://instance.salesforce.com/services/data/v60.0/query?q=SELECT+Id,Name+FROM+Account"

# ServiceNow
curl -u user:pass "https://instance.service-now.com/api/now/table/incident"

# Microsoft Graph
curl -H "Authorization: Bearer $TOKEN" "https://graph.microsoft.com/v1.0/users"

# Jira
curl -u user:token "https://instance.atlassian.net/rest/api/3/issue/KEY-1"
```

Use a developer org or a sandbox. Do not enumerate a customer's production
tenant.

## Detection Engineering

- A guest or anonymous session reading a private object.
- A sharing link created with "anyone" or "external".
- A connected app with broad scopes.
- A report exported by a user outside the intended group.
- An API query for an object the user never accessed in the UI.
- A sharing link created with "anyone".
- A guest session reading a record with PII.
- A connected app with `*.Read.All` scopes.
- A guest API token used from a new IP.
- A record exported by a user outside the intended group.

## Remediation

- Set organization-wide defaults to private; share explicitly.
- Review guest and community sharing sets.
- Enforce field-level security for sensitive fields.
- Disable "anyone with the link" or require expiry and a password.
- Scope connected apps and integration users to the minimum.
- Audit public reports and dashboards quarterly.
- Review guest users and external sharing after every release.
- Add a data classification check for sensitive objects.
- Log guest and external sharing events.
- Review connected app scopes after every integration change.

## Case Shapes

- **Salesforce community.** A guest user can read a case record because the
  sharing set includes all cases; the record contains an email and a phone.
- **ServiceNow portal.** A new table has no ACL; the portal API returns every
  incident.
- **SharePoint link.** A finance folder is shared with "anyone with the
  link"; the link is in an email archive.
- **Jira public project.** Anonymous browse is enabled; the project contains
  security tickets.
- **Workday report.** A report is shared with a public URL; it includes
  compensation data.
- **Google Drive.** A folder is shared with "anyone with the link"; the link
  is in a public doc.
- **Teams guest.** A guest can read a channel with a partner; the channel
  contains internal pricing.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| Object permission | Field-level read | The record is visible |
| Sharing rule | Apex/Flow without sharing | Code runs in system mode |
| Guest disabled | A public API endpoint | Different surface |
| Link login | A guest link with a token | Token in URL |
| API scope | Another connected app | Broader scopes |

## Operator Checklist

1. Identify the platform and the guest surface.
2. Create a test record with a unique canary.
3. Access it as a guest or a low-privilege user.
4. Confirm the fields and the owner in the API.
5. Check a sharing link and an integration app.
6. Record the platform, session, and record ID.
7. Check the field-level security, not just the object.
8. Stop at one record; do not enumerate the org.
9. Check the API response against the UI.
10. Record the platform, session, record, and fields.
11. Check the record owner and the tenant.
12. Record the exact URL and the session type.
13. Stop at one record; do not enumerate.
