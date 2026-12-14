---
name: saml-security
category: vulnerabilities
aliases: ["saml_signature_wrapping", "sso_saml"]
description: SAML assertion signature wrapping, audience, replay, and ACS handling
depends_on: []
---

# SAML Security

SAML is an XML assertion signed by an identity provider and consumed by a
service provider. The protocol is mature; the implementations are not. Most
SAML bugs are validation bugs: the SP checks a signature but not which
assertion it covers, or accepts an assertion for the wrong audience, or lets a
replay through.

## When This Applies

Use this file when any of these are true:

- The target has a `/saml`, `/sso`, `/acs`, or `/SAML2/SSO` endpoint.
- A login flow redirects to an external identity provider and posts a
  `SAMLResponse` back.
- The application supports "Sign in with SSO" for enterprise tenants.
- A `SAMLResponse` parameter is base64-encoded XML.
- The stack includes Shibboleth, Spring Security SAML, `python3-saml`,
  `passport-saml`, ADFS, Okta, Azure AD, or OneLogin.

## Mechanics and Parser Model

The SP-initiated flow:

1. The SP creates an `AuthnRequest` and redirects the browser to the IdP.
2. The IdP authenticates the user and returns a `SAMLResponse` to the ACS URL.
3. The SP validates the XML signature, the assertion conditions, and the
   audience.
4. The SP creates a local session for the `NameID`.

The assertion contains:

```xml
<saml:Assertion ID="a1" IssueInstant="..." Version="2.0">
  <saml:Issuer>https://idp.example</saml:Issuer>
  <ds:Signature>...</ds:Signature>
  <saml:Subject>
    <saml:NameID>alice@example.com</saml:NameID>
  </saml:Subject>
  <saml:Conditions NotBefore="..." NotOnOrAfter="...">
    <saml:AudienceRestriction>
      <saml:Audience>https://sp.example</saml:Audience>
    </saml:AudienceRestriction>
  </saml:Conditions>
  <saml:AuthnStatement>...</saml:AuthnStatement>
  <saml:AttributeStatement>...</saml:AttributeStatement>
</saml:Assertion>
```

Validation checks that must all hold:

| Check | Bug when skipped |
| --- | --- |
| Signature covers the assertion you use | Signature wrapping |
| Reference URI points to the signed element | Detached signature reuse |
| Canonicalization matches | Signature bypass with comments or namespaces |
| Issuer is the expected IdP | Assertion from another IdP |
| Audience is this SP | Assertion replay to another SP |
| Recipient is this ACS | Assertion forwarded to another endpoint |
| Conditions time window | Expired or future assertion accepted |
| `InResponseTo` matches the request | Unsolicited assertion accepted |
| Assertion ID is single-use | Replay |
| Certificate is pinned | Rogue IdP certificate |

XML Signature Wrapping (XSW) is the classic: the attacker moves the signed
assertion to a harmless location and inserts a forged assertion where the SP
reads the subject. The signature still verifies; the SP uses the wrong node.
There are many variants (XSW1-XSW8); the principle is always a mismatch
between the signed node and the consumed node.

## Target Signals

- A `SAMLResponse` hidden field or a POST to `/acs`.
- Base64 XML that decodes to `samlp:Response`.
- Error text: `Signature validation failed`, `Audience mismatch`,
  `Assertion expired`, `Invalid issuer`.
- The SP accepts an unsigned assertion when the IdP normally signs.
- The SP accepts an assertion with a different `Recipient`.
- The login response sets a session cookie before validating.

## Probes

Use a test tenant and a test IdP if the program provides one. Never modify a
real user's assertion.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| Unsigned assertion | remove `ds:Signature` | signed response | The SP requires a signature |
| Signature wrapping | move the signed assertion, add a forged one | original | The SP uses the unsigned node |
| Audience mismatch | change `Audience` to another SP | original | Audience is not checked |
| Recipient mismatch | change `Recipient` | original | Recipient is not checked |
| Expired assertion | set `NotOnOrAfter` in the past | current | Time window is not checked |
| Replay | send the same response twice | fresh response | The assertion is single-use |
| Issuer swap | change `Issuer` to a test IdP | original | The issuer is not pinned |
| Comment injection | insert an XML comment in `NameID` | plain | Canonicalization is broken |
| XXE | add a DOCTYPE entity | no DOCTYPE | The parser expands entities |

A successful login as the test user is the control. A successful login as
another user is the finding.

Test plan:

1. Capture a valid response for the test user; decode the XML.
2. Remove the signature and confirm the SP rejects it.
3. Move the signed assertion and add a forged one; confirm the SP uses the
   forged subject.
4. Change the audience and recipient; confirm each is checked.
5. Replay the response once; confirm the SP rejects the second use.
6. Stop at the first check that is missing.

## Payload Variants

Signature wrapping skeleton:

```xml
<samlp:Response>
  <saml:Assertion ID="signed">...valid signature...</saml:Assertion>
  <saml:Assertion ID="evil">
    <saml:Subject><saml:NameID>admin@example.com</saml:NameID></saml:Subject>
  </saml:Assertion>
</samlp:Response>
```

Comment injection:

```xml
<saml:NameID>alice<!-- -->@example.com</saml:NameID>
<saml:NameID>admin<!---->@example.com</saml:NameID>
```

Audience and recipient:

```xml
<saml:Audience>https://other-sp.example</saml:Audience>
<saml:Recipient>https://other-sp.example/acs</saml:Recipient>
```

Time:

```xml
<saml:Conditions NotBefore="2000-01-01T00:00:00Z"
                 NotOnOrAfter="2000-01-01T00:01:00Z">
```

Encoding:

- Base64 with or without line breaks.
- Deflate-then-base64 for redirect bindings.
- XML namespace prefixes changed; the signature may still verify.

## Deployment Matrix

| Stack | Validation library | Practical difference |
| --- | --- | --- |
| Spring Security SAML | OpenSAML | XSW protections depend on config |
| Shibboleth SP | OpenSAML | Strict by default; test the ACS |
| `python3-saml` | `xmlsec` | Signature and audience checks |
| `passport-saml` | `xml-crypto` | Node implementation; test XSW |
| Azure AD / Okta | Managed IdP | You test the SP, not the IdP |
| ADFS | Microsoft | Claim rules may map attributes loosely |
| Custom SP | Hand-rolled | The most likely to miss a check |

## Proof Minimum

A triager accepts this class only with:

1. The original `SAMLResponse` (redacted) and the modified one.
2. A control login as the test user.
3. A login as a different user or with elevated attributes, showing the
   session or the action.
4. The exact validation failure that should have occurred.
5. The SP version and library, if visible.
6. For replay, the second use and the session it created.

A base64 blob alone is not proof. Show the decoded XML and the resulting
session.

## False-Positive Traps

- **The IdP signs the response, not the assertion.** A valid signature on the
  response may still cover the assertion; check what the SP consumes.
- **The SP re-validates server-side.** A modified browser request may be
  rejected by the backend even if the frontend accepts it.
- **The test tenant is isolated.** A cross-tenant login in a test environment
  may not reflect production.
- **The assertion is encrypted.** An encrypted assertion hides the subject;
  the signature may still be valid.
- **The error is a clock skew.** A small time difference is not a bypass;
  test a clearly expired window.
- **The IdP is the target.** If the program only covers the SP, do not test
  the IdP.

## Impact Ceiling

This class reaches:

- Login as another user (account takeover).
- Privilege escalation through modified attributes or roles.
- Cross-tenant access when the audience is not checked.
- Session persistence through replay.

It does not reach code execution. The ceiling is authentication and
authorization. A cross-tenant login is higher than a same-tenant role change;
state the tenant and the action.

## Chains

- **XSW -> admin session.** Forge an assertion for an admin, then perform an
  admin action.
- **Audience mismatch -> cross-SP replay.** Use an assertion issued for a
  weaker SP against a stronger one.
- **Replay -> persistent session.** Reuse a captured assertion within its
  window.
- **Attribute injection -> role escalation.** Add an admin role attribute the
  SP maps without validation.
- **XXE -> file read.** Only if the parser expands entities; the XXE file
  carries the proof.

## Disclosed Anchors

- CWE-347: Improper Verification of Cryptographic Signature.
- CWE-290: Authentication Bypass by Spoofing.
- CWE-384: Session Fixation.
- OWASP SAML Security Cheat Sheet: signature, audience, and replay checks.
- XML Signature Wrapping research (Somorovsky et al.): the XSW variant family.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Strict library.** OpenSAML or `xmlsec` rejects the wrapped assertion; the
  control fails.
- **Server-side validation.** The SP re-checks the assertion and rejects the
  modified one.
- **Encrypted assertion.** The subject is not readable without the key.
- **Clock skew.** A small window difference is not a bypass.
- **Certificate pinning.** A rogue IdP certificate is rejected.
- **Rate limit.** Repeated ACS posts may throttle; keep the count low.

## When Not to Use

- The application uses OAuth/OIDC, not SAML.
- The SP validates the signature and the consumed node correctly.
- The only IdP is a test stub with no real users.
- The program excludes authentication testing.
- The assertion is encrypted and no key is available.

## Detection Engineering

- A SAMLResponse with more than one Assertion.
- A signature that covers a different element than the subject.
- An Audience or Recipient mismatch.
- A response with no signature when the IdP normally signs.
- An assertion reused within its window.
- A login from a new IdP or a new certificate.

## Remediation

- Validate the signature over the consumed assertion, not the response.
- Check Audience, Recipient, InResponseTo, and the time window.
- Pin the IdP certificate and the issuer.
- Reject unsigned assertions.
- Store assertion IDs and reject a replay.
- Add tests for XSW, audience, and replay.

## Tooling and Lab

```bash
# Decode
echo "$SAMLResponse" | base64 -d | xmllint --format -

# Replay
# A local SP and a test IdP
```

Use a test SP and a test IdP. Do not modify a real user's assertion.

## Case Shapes

- **XSW.** A signed assertion is moved; a forged subject is consumed.
- **Audience.** An assertion for a weaker SP is replayed to a stronger one.
- **Replay.** A captured response is reused within the window.
- **Attribute.** An admin role attribute is added to the assertion.
- **Certificate.** A rogue IdP certificate is trusted.

## Operator Checklist

1. Capture a valid response and decode it.
2. Remove the signature; check the SP rejects it.
3. Move the signed assertion and add a forged one.
4. Change the audience and the recipient.
5. Replay once.
6. Record the check that is missing.

## Variant Notes

- **Signed response vs assertion.** The SP may validate the response only.
- **Canonicalization.** A comment can change the signed value.
- **Encrypted assertion.** The subject is hidden; the signature remains.
- **Clock skew.** A small window is not a bypass.
- **Metadata.** The IdP metadata may include a rogue certificate.

## Evidence Details

- The original and modified response.
- The decoded XML.
- The control login.
- The victim session or action.
- The SP version.

## Validation Order

1. Parse the XML with DTDs disabled.
2. Check the issuer and the destination.
3. Validate the signature over the assertion.
4. Check the audience and the recipient.
5. Check the time window and InResponseTo.
6. Check the assertion ID for replay.
7. Map the NameID to the session.

A failure at any step is a rejection.

## Attack Variants

- XSW1-XSW8: move the signed node.
- Comment injection in the NameID.
- Audience swap to a weaker SP.
- Recipient swap to another ACS.
- Replay within the window.
- Rogue IdP certificate.
- XML entity expansion.

## Evidence Details

- The response and the decoded XML.
- The check that failed or was skipped.
- The control login.
- The victim session.
- The SP version.

## Final Checks

- The signature covers the consumed assertion.
- The audience is checked.
- The recipient is checked.
- The time window is checked.
- The replay is rejected.
- The certificate is pinned.
- The DTD is disabled.

## SP Checklist

- The ACS URL is exact-match.
- The XML parser disables DTDs.
- The signature is verified over the assertion.
- The audience and recipient are checked.
- The time window is small.
- The assertion ID is single-use.
- The certificate is pinned.

## IdP Checklist

- The signing certificate is current.
- The audience is the SP entity ID.
- The NameID format is expected.
- The attributes are signed.
- The metadata is published over HTTPS.
- The clock is synced.

## Field Notes

- A response-level signature is not an assertion-level signature.
- A comment can change the canonicalized value.
- A replay needs an ID store.
- A rogue certificate needs pinning.
- A clock skew is not a bypass.

- The ACS is exact-match.
- The parser disables DTDs.
- The signature covers the assertion.
- The audience is checked.
- The replay is rejected.
- The certificate is pinned.
- The signature covers the consumed node.
- The audience and recipient are checked.
- The replay store is required.
- A response-only signature is not enough.
- A comment can change the canonical value.
- A replay needs an ID store.
- A response-only signature is not enough.
- A replay needs an ID store.
