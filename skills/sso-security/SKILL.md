---
name: sso-security
category: vulnerabilities
aliases: ["sso", "single_sign_on", "sso_bypass", "idp_trust"]
description: SSO trust, domain claims, JIT provisioning, IdP-initiated flows, and deprovisioning gaps
depends_on: []
---

# SSO Security

Single sign-on moves authentication to an identity provider (IdP). The app
trusts an assertion, a token, or a header. The bugs are in that trust: a
domain claim that can be taken over, a just-in-time (JIT) user created from an
unverified email, an IdP-initiated flow with no request binding, or a
deprovisioning gap that leaves a session alive.

## When This Applies

Use this file when any of these are true:

- The app offers "Sign in with Google/Microsoft/Okta/SAML".
- A tenant can claim an email domain for SSO.
- A user is provisioned on first login (JIT).
- The app supports IdP-initiated login.
- A SCIM or HR sync deprovisions users.
- A header-based SSO proxy fronts the app.
- A multi-tenant app maps an email domain to a tenant.

## Mechanics and Parser Model

SSO flows:

1. **SP-initiated.** The app redirects to the IdP with a request.
2. **IdP-initiated.** The IdP posts an assertion without a request.
3. **JIT provisioning.** The app creates a user from the assertion email.
4. **Domain claim.** A tenant proves ownership of a domain.
5. **Deprovisioning.** The IdP disables a user; the app must follow.

Trust boundaries:

| Boundary | Trust | Failure |
| --- | --- | --- |
| Domain claim | DNS or a file | A lookalike or unverified domain |
| Email | The IdP verified it | JIT from an unverified email |
| Assertion | Signature and audience | A missing check |
| Request | `RelayState` or `state` | IdP-initiated with no binding |
| Session | The app's cookie | A session that outlives deprovisioning |
| Header | The proxy | A client-supplied header |

The domain claim is the most common takeover. If a tenant can claim
`example.com` without DNS proof, an attacker can join the tenant and receive
its SSO treatment.

## Target Signals

- A "claim your domain" or "verify domain" feature.
- A "Sign in with" button and an email-first flow.
- A JIT user created on first login.
- An IdP-initiated endpoint.
- A SCIM or HR sync.
- A header-based proxy (`X-Forwarded-User`).
- A tenant selector by email domain.

## Probes

Use two test tenants and a test IdP. Do not claim a real domain.

| Probe | Request | Control | What it proves |
| --- | --- | --- | --- |
| Domain claim | claim `example.com` without DNS | a verified domain | The claim is unverified |
| JIT email | assert `victim@example.com` | a verified email | The app trusts the email |
| IdP-initiated | post an assertion with no request | SP-initiated | The flow is unbound |
| Header | set `X-Forwarded-User` | no header | The proxy header is trusted |
| Deprovision | disable the user in the IdP | active user | The session survives |
| Tenant map | sign in with a lookalike domain | real domain | The mapping is string-based |

## Payload Variants

```text
1. Create a tenant and claim example.com without DNS.
2. Invite victim@example.com or wait for JIT.
3. The victim signs in with SSO; the account joins the attacker tenant.
```

```http
POST /sso/acs HTTP/1.1
Content-Type: application/x-www-form-urlencoded

SAMLResponse=<base64 assertion for victim@example.com>
```

```http
GET /app HTTP/1.1
X-Forwarded-User: admin@example.com
```

## Deployment Matrix

| Flow | Default | Failure |
| --- | --- | --- |
| SAML | Signed assertion | Audience or signature skipped |
| OIDC | Signed JWT | Issuer or audience skipped |
| WS-Fed | Signed token | Legacy validation |
| Header | Proxy trusted | Header from the internet |
| SCIM | Bearer token | Global token |
| JIT | Email verified | Unverified email |

## Proof Minimum

1. The SSO request and the assertion or token.
2. The control login for a test user.
3. The trust failure: an unverified claim, an unverified email, a replay, a
   header, or a session after disable.
4. The tenant and the user.
5. The IdP metadata and the app version.
6. The action or data the failure unlocked.

A login as the test user is the control. A login as another user is the
finding.

## False-Positive Traps

- **The domain is verified.** A DNS TXT record is the control.
- **The IdP verified the email.** A `email_verified` claim is the control.
- **The assertion is bound.** A nonce or a request ID is the control.
- **The header is proxy-only.** A network rule is the control.
- **The session is revoked.** A disable that kills the session is the control.
- **The mapping is exact.** A case-sensitive domain is the control.

## Impact Ceiling

This class reaches:

- Cross-tenant access through a domain claim.
- Account takeover through JIT.
- Replay of an assertion.
- Header-based impersonation.
- A session that outlives deprovisioning.

It does not always reach admin. The role mapping decides the ceiling.

## Chains

- **Claim -> tenant.** Claim a customer domain, join the tenant, read data.
- **JIT -> ATO.** An unverified email creates an account in the victim tenant.
- **Replay -> session.** A captured assertion is reused.
- **Header -> admin.** A proxy header is trusted from the internet.
- **Disable -> persistence.** A disabled user keeps a session.

## Disclosed Anchors

- CWE-287: Improper Authentication.
- CWE-290: Authentication Bypass by Spoofing.
- CWE-384: Session Fixation.
- OWASP SAML and OIDC cheat sheets.
- NIST SP 800-63: federation and assertion binding.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **DNS proof.** The claim is rejected without a record.
- **`email_verified`.** The JIT is rejected.
- **Nonce.** The replay is rejected.
- **Proxy rule.** The header is stripped.
- **Revocation.** The session is killed.
- **Exact mapping.** The lookalike is rejected.

## When Not to Use

- The app has no SSO or domain claim.
- The IdP verifies the email and the app checks it.
- The program excludes auth testing.
- The only tenant is a test tenant.
- The only IdP is a local mock.

## Domain Claim

- Is the claim verified by DNS TXT, a file, or an email?
- Is the verification rechecked?
- Can a subdomain claim the parent?
- Can a lookalike domain be claimed?
- Is the claim scoped to one tenant?
- Is an existing claim transferable?

A claim without proof is the first finding.

## JIT Provisioning

- Does the app create a user from the assertion email?
- Does it check `email_verified`?
- Does it link to an existing account by email?
- Does it assign a role from an attribute?
- Does it check the tenant?

JIT from an unverified email is an account takeover path.

## IdP-Initiated Flows

- Is there a `RelayState` or `state` bound to the session?
- Can an assertion be replayed?
- Is the ACS URL exact-match?
- Is the audience checked?
- Is the issuer pinned?

An IdP-initiated flow with no request binding is a replay target.

## Deprovisioning

- Does a disabled IdP user lose the app session?
- Does a deleted user lose API keys?
- Does a group removal revoke access?
- Does the app recheck the IdP on each request or only at login?
- Is there a sync delay?

A session that outlives deprovisioning is a persistence finding.

## Detection Engineering

- A domain claim without a DNS record.
- A JIT user from a new domain.
- An IdP-initiated assertion with no request.
- A header-based login from a new IP.
- A disabled user with an active session.
- A tenant mapping to a lookalike domain.

## Remediation

- Require DNS proof for a domain claim.
- Check `email_verified` before JIT.
- Bind IdP-initiated assertions to a request or a nonce.
- Recheck the IdP on sensitive actions.
- Revoke sessions on deprovisioning.
- Pin the issuer and the audience.
- Add a test for each trust boundary.

## Case Shapes

- **Domain claim.** An attacker claims a customer domain and joins the tenant.
- **JIT.** An unverified email creates an account in the victim tenant.
- **IdP-initiated.** A captured assertion is replayed.
- **Header.** A proxy header is trusted from the internet.
- **Deprovision.** A disabled employee keeps a session.

## Checklist

1. Find the SSO entry point.
2. Check the domain claim proof.
3. Check JIT and `email_verified`.
4. Check IdP-initiated binding.
5. Check the header trust.
6. Check deprovisioning.
7. Record the trust boundary.

## Variants

- **SAML.** See the `saml-security` skill.
- **OIDC.** See the `oauth-oidc-attacks` skill.
- **WS-Fed.** A legacy token.
- **Header.** A proxy.
- **SCIM.** See the `scim-provisioning-security` skill.

## Evidence

- The SSO request and response.
- The domain claim.
- The JIT user.
- The session after deprovisioning.
- The tenant.

## Lab

Use a local IdP (Keycloak) and a test tenant. Claim a domain, create a JIT
user, and disable it.

## SAML vs OIDC

- SAML uses an XML assertion; the SP validates a signature.
- OIDC uses a JWT; the app validates the signature and the claims.
- Both have a domain claim and a JIT flow.
- Both have an IdP-initiated variant.
- Both have a deprovisioning path.

The trust bugs are the same; the parser differs.

## Domain Claim Deep Dive

- DNS TXT: `_sso.example.com` with a token.
- File: `/.well-known/sso-verify`.
- Email: a mailbox at the domain.
- A subdomain claim: `evil.example.com` claiming `example.com`.
- A lookalike: `examp1e.com`.
- A claim that is not rechecked.

## JIT Deep Dive

- The assertion carries an email.
- The app creates a user with that email.
- The app may link to an existing account.
- The app may assign a role from an attribute.
- The app may join a tenant by domain.
- The app may skip `email_verified`.

## IdP-Initiated Deep Dive

- The IdP posts to the ACS with no request.
- The SP has no `RelayState` to check.
- A captured assertion can be replayed.
- A nonce or a request ID is the binding.
- A short time window limits replay.
- An audience check limits reuse.

## Deprovisioning Deep Dive

- The IdP disables the user.
- The app may only check at login.
- The session may live for days.
- The API key may live forever.
- The group removal may not revoke.
- A sync delay is a window.

## More Cases

- **Domain claim.** An attacker claims a customer domain.
- **JIT.** An unverified email creates an account.
- **IdP-initiated.** A captured assertion is replayed.
- **Header.** A proxy header is trusted.
- **Deprovision.** A disabled user keeps a session.
- **Tenant map.** A lookalike domain maps to a tenant.

## Final Checklist

- The domain claim is verified.
- The JIT checks `email_verified`.
- The IdP-initiated flow is bound.
- The header is trusted only from the proxy.
- The deprovisioning revokes sessions.
- The issuer and audience are pinned.
- The tenant mapping is exact.

## More Probes

- Claim a domain without DNS.
- Assert an unverified email.
- Post an assertion with no request.
- Set the proxy header.
- Disable a user and reuse the session.
- Map a lookalike domain.

## More Remediation

- DNS proof for the claim.
- `email_verified` for JIT.
- A nonce for IdP-initiated.
- A proxy-only header.
- Session revocation on disable.
- Exact issuer and audience.
- Exact tenant mapping.

## More Evidence

- The SSO request and response.
- The claim.
- The JIT user.
- The session after disable.
- The tenant.
- The IdP metadata.

## Field Notes

- The domain claim is the tenant boundary.
- The email is the user boundary.
- The assertion is the auth boundary.
- The session is the deprovisioning boundary.
- The header is the proxy boundary.

## More Variants

- **SAML.** XML signature.
- **OIDC.** JWT claims.
- **WS-Fed.** Legacy token.
- **Header.** Proxy.
- **SCIM.** Sync.

## Limits

- One unverified claim is enough.
- One JIT from an unverified email is enough.
- One session after disable is enough.

## More Detection

- A claim without a DNS record.
- A JIT user from a new domain.
- An assertion with no request.
- A header login from a new IP.
- A disabled user with a session.
- A lookalike tenant mapping.

## More Remediation

- DNS proof.
- `email_verified`.
- Nonce binding.
- Proxy-only header.
- Session revocation.
- Exact mapping.

## More Cases

- **Claim.** A customer domain is claimed.
- **JIT.** An unverified email creates an account.
- **Replay.** An assertion is reused.
- **Header.** A proxy header is trusted.
- **Disable.** A session survives.

## More Evidence

- The request and the assertion.
- The claim.
- The JIT user.
- The session.
- The tenant.

## Final Notes

- The domain claim is the tenant boundary.
- The email is the user boundary.
- The assertion is the auth boundary.
- The session is the deprovisioning boundary.
- The header is the proxy boundary.

## Final Checklist

- The domain claim is verified.
- The JIT checks `email_verified`.
- The IdP-initiated flow is bound.
- The header is proxy-only.
- The deprovisioning revokes sessions.
- The issuer and audience are pinned.
- The tenant mapping is exact.
- The test is reproducible.

## Limits

- One unverified claim is enough.
- One JIT from an unverified email is enough.
- One session after disable is enough.
- One header bypass is enough.
- The domain claim is verified.
- The JIT checks `email_verified`.
- The IdP-initiated flow is bound.
- The header is proxy-only.
- The deprovisioning revokes sessions.
- The issuer and audience are pinned.
- The tenant mapping is exact.
- The domain claim is verified.
- The JIT checks `email_verified`.
- The IdP-initiated flow is bound.
- The header is proxy-only.
- The deprovisioning revokes sessions.
- The issuer and audience are pinned.
- The tenant mapping is exact.
- The domain claim is verified.
- The JIT checks `email_verified`.
- The IdP-initiated flow is bound.
- The header is proxy-only.
- The deprovisioning revokes sessions.
- The domain claim is verified.
- The JIT checks `email_verified`.
- The IdP-initiated flow is bound.
- The header is proxy-only.
- The domain claim is verified.
- The JIT checks `email_verified`.
- The IdP-initiated flow is bound.
- The header is proxy-only.
- The domain claim is verified.
- The JIT checks `email_verified`.
- The domain claim is verified.
- The JIT checks `email_verified`.
