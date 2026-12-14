---
name: webauthn-security
category: vulnerabilities
description: WebAuthn and passkey registration/authentication validation covering challenge freshness, RP and origin binding, credential ownership, user verification, and account lifecycle
depends_on: []
---

# WebAuthn / Passkey Security

Use when an authorized target exposes `navigator.credentials.create/get`, PublicKeyCredential options, passkey enrollment, or WebAuthn verification endpoints. Test only owned accounts and authenticators; preserve a recovery path before changing credentials.

## Establish the Ceremony and Policy

Capture registration and authentication separately, including server-issued options, session/account identity, credential ID, `clientDataJSON`, authenticator data, and verification result. Identify whether the ceremony performs login, step-up, enrollment, or account linking. Record the expected RP ID, allowed origins, user-verification policy, and challenge expiration/consumption rules.

Use two owned accounts and separate browser sessions. A successful passkey login without a separate OTP is not inherently an MFA bypass: a user-verifying authenticator may satisfy the intended authentication policy.

## Verification Invariants

| Boundary | Required analysis and controlled negative test |
| --- | --- |
| Challenge | Decode base64url correctly and compare the signed challenge with the server's pending ceremony. Test expired, already consumed, and cross-session challenges. Bind enrollment and step-up to the intended account/action. |
| Ceremony type | Registration expects `webauthn.create`; authentication expects `webauthn.get`. Test mixing response types and endpoints; client-side validation is not sufficient. |
| Origin | Verify `clientDataJSON.origin` against explicit allowed origins, including scheme and port. Inspect cross-origin/top-origin handling where embedded authentication is intentionally supported. Domain suffix checks alone are not sufficient. |
| RP ID | Verify authenticator `rpIdHash` against the expected RP ID. An RP ID may legitimately cover allowed subdomains; do not mistake that policy for cross-origin acceptance. |
| Signed bytes | Authentication verifies the signature over authenticator data plus SHA-256 of the original `clientDataJSON` bytes, using the stored credential public key. Parsing and reserializing JSON must not substitute different signed bytes. |
| User presence / verification | Check UP and, when required by the server's policy, UV flags from signed authenticator data. Requesting `userVerification: required` in browser options does not replace server enforcement. |
| Credential ownership | Credential ID must resolve to the correct RP and user. For discoverable login, resolve the account from the verified stored credential and validate any returned `userHandle`; never trust a caller-supplied username/account ID instead. |
| Enrollment | Require the intended authenticated account or authorized recovery flow. Validate credential public-key format, allowed algorithm and attestation format; apply attestation trust policy only when the product requires it. |

## Controlled Test Matrix

1. Record a successful baseline for each ceremony and account.
2. Replay a completed assertion, then an expired one; confirm a new challenge is required where the operation relies on freshness.
3. Start ceremonies in sessions A and B; exchange the pending challenge or response using owned accounts. Observe which account or action is authorized, not just HTTP status.
4. Send account A's valid credential response with account B's user/credential hints. Confirm lookup and `userHandle` handling cannot authenticate or enroll against B.
5. With a controllable test authenticator, generate validly signed responses varying the origin, RP ID, ceremony type, and UV/UP flags. Editing signed bytes without resigning tests signature verification only, not the individual invariant.
6. Test credential deletion, account recovery, account merge/linking, and re-enrollment. A removed credential must not regain authority through stale caches or old sessions beyond documented revocation semantics.
7. Check enrollment CSRF and reauthentication requirements according to the operation's threat model; verify that the registered credential belongs to the intended owned account.

## Avoid False Positives

- Synced passkeys may report zero or non-monotonic signature counters. Counter anomalies are a risk signal, not sufficient proof of cloning or mandatory rejection; inspect backup eligibility/state and authenticator behavior.
- `attestation: none` is normal when device provenance is not a requirement. Absence of an enterprise trust chain is not automatically a vulnerability.
- Public credential IDs and public keys are not secrets. Demonstrate unauthorized authentication, enrollment, or protected action rather than mere identifier disclosure.
- Browser rejection can prevent the negative test from reaching the server. Distinguish browser behavior, server verification, and an actually reachable attacker path.

## Evidence and Remediation Direction

Keep the baseline and altered ceremony, decoded signed fields, server account resolution, challenge lifetime, and resulting session/action identity. Redact credentials and user handles from shared reports. Prefer established WebAuthn verification libraries with explicit RP/origin/policy configuration and server-owned challenge state; do not replace signature verification with decoded JSON checks.

Protocol basis: W3C Web Authentication registration and authentication verification procedures; validate behavior against the implementation's supported version and declared policy.

## Protocol Model

WebAuthn has two ceremonies:

1. **Registration.** The server sends a challenge and a relying party (RP)
   ID. The authenticator creates a key pair and returns an attestation and a
   credential ID.
2. **Assertion.** The server sends a challenge and the allowed credential
   IDs. The authenticator signs the challenge with the private key.

The server must verify:

- The challenge matches the one it issued.
- The origin matches the expected origin.
- The RP ID hash matches the expected RP ID.
- The signature is valid for the credential.
- The user verification flag meets the policy.
- The sign counter increased (if supported).
- The credential is bound to the user.

A failure at any step is a rejection.

## Endpoint Inventory

```text
POST /webauthn/register/begin
POST /webauthn/register/finish
POST /webauthn/login/begin
POST /webauthn/login/finish
GET  /webauthn/credentials
DELETE /webauthn/credentials/{id}
```

A `begin` that returns a challenge without a session is a candidate. A
`finish` that accepts a credential for another user is the bug.

## Auth and Binding

- Is the challenge stored server-side and single-use?
- Is the challenge bound to the session?
- Is the credential ID bound to the user?
- Is the RP ID checked against the origin?
- Is the user verification flag checked?
- Is the sign counter checked?

A challenge that is not stored is a replay. A credential ID that is not bound
is an account takeover.

## Probes

| Probe | Request | Control | What it proves |
| --- | --- | --- | --- |
| Origin | finish from a different origin | same origin | Origin is checked |
| RP ID | a credential for another RP | same RP | RP ID is checked |
| Challenge replay | reuse a challenge | fresh | The challenge is single-use |
| Credential confusion | use A's credential for B | own | The credential is bound |
| UV bypass | set UV false | UV true | UV is required |
| Sign count | replay an assertion | fresh | The counter is checked |
| Attestation | `none` attestation | packed | Attestation policy |
| Resident key | discoverable credential | non-resident | The flow supports it |

## Payloads

```json
{"id":"...","rawId":"...","type":"public-key",
 "response":{"clientDataJSON":"...","attestationObject":"..."}}
```

```json
{"id":"...","rawId":"...","type":"public-key",
 "response":{"clientDataJSON":"...","authenticatorData":"...",
             "signature":"...","userHandle":"..."}}
```

Decode `clientDataJSON` and check `origin`, `challenge`, and `type`.

## Origin and RP ID

- The browser sends the origin in `clientDataJSON`.
- The server must compare it to the expected origin, not a suffix.
- The RP ID is a registrable domain; a subdomain can be a different RP.
- A malicious subdomain can host a credential for the parent if the RP ID
  allows it.
- A reverse proxy must preserve the original origin.

## User Verification

- `UV` is a flag, not a guarantee.
- A policy that requires UV must reject `UV=0`.
- A passwordless flow may allow UV=0 for a second factor.
- A step-up flow should require UV.
- A biometric prompt is not a server check.

## Sign Counter

- The counter is optional; many authenticators do not increment.
- A server that requires an increment may reject a valid authenticator.
- A server that ignores the counter cannot detect a cloned key.
- A counter regression is a signal, not proof.

## Detection Engineering

- A registration from a new origin.
- A challenge reused.
- A credential ID used by two users.
- A login with UV=0 when the policy requires UV.
- A sign counter regression.
- A credential added and used within seconds.

## Remediation

- Store the challenge server-side and expire it.
- Bind the credential ID to the user.
- Check origin and RP ID exactly.
- Require UV for sensitive actions.
- Check the sign counter when supported.
- Add tests for replay, origin, and credential confusion.

## Case Shapes

- **Origin.** A phishing origin finishes a registration for the real RP.
- **Replay.** A captured assertion is reused.
- **Credential confusion.** A's credential logs in as B.
- **UV bypass.** A login without UV is accepted for an admin action.
- **Subdomain.** A subdomain hosts a credential for the parent RP.

## Checklist

1. Capture a registration and an assertion.
2. Decode `clientDataJSON`.
3. Change the origin; check the server.
4. Replay the challenge.
5. Use another user's credential ID.
6. Set UV false.
7. Record the check that is missing.

## Variants

- **Platform authenticator.** Touch ID, Windows Hello.
- **Roaming authenticator.** A security key.
- **Passkey.** A synced resident credential.
- **Attestation.** `none`, `packed`, `tpm`.
- **Conditional UI.** Autofill.

## Evidence

- The registration and assertion.
- The decoded client data.
- The origin and RP ID.
- The credential ID and user.
- The server response.

## Lab

Use a local RP with a test authenticator (Chrome virtual authenticator). Test
the origin, the challenge, and the credential binding.

## Attestation Formats

- `none`: no attestation; the server learns nothing about the authenticator.
- `packed`: a signature over the attestation; common.
- `tpm`: a TPM quote; enterprise.
- `android-key`: Android keystore.
- `apple`: Apple anonymization.
- `fido-u2f`: legacy U2F.

Attestation is a policy decision. A server that requires a specific
attestation must verify the certificate chain and the AAGUID.

## Registration Verification

```python
# Pseudocode
expected = {
    "challenge": stored_challenge,
    "origin": "https://app.example",
    "rp_id_hash": sha256("app.example"),
}
verify(client_data, expected)
verify_attestation(attestation_object)
store(credential_id, public_key, user_id)
```

A server that skips the challenge or the origin is the bug.

## Assertion Verification

```python
# Pseudocode
expected = {
    "challenge": stored_challenge,
    "origin": "https://app.example",
    "rp_id_hash": sha256("app.example"),
}
verify(client_data, expected)
verify_signature(authenticator_data, client_data_hash, signature)
check_user_handle(user_handle, credential_id)
```

A server that looks up the credential by ID without checking the user is the
credential-confusion bug.

## Library Bugs

- A library that compares the origin with `startswith` accepts a suffix.
- A library that ignores the RP ID hash accepts a credential for another RP.
- A library that does not store the challenge accepts a replay.
- A library that does not bind the credential to the user accepts a
  cross-user login.
- A library that treats UV as optional when the policy requires it.

Read the library's verification code; the browser does not enforce the server
policy.

## Passkeys and Sync

- A passkey is a synced resident credential.
- A passkey can be used across devices.
- A server that requires a hardware-bound key must check the AAGUID.
- A passkey backup is a recovery path; it is not a bug.
- A passkey export is a risk if the platform allows it.

## Threat Model

- **Phishing.** WebAuthn resists it if the origin is checked.
- **Replay.** Resisted if the challenge is stored.
- **Credential confusion.** Resisted if the credential is bound.
- **Cloned key.** Detected only by the sign counter.
- **Subdomain.** A subdomain can be a different RP.

## Final Checklist

- The challenge is stored and single-use.
- The origin is exact-match.
- The RP ID hash is checked.
- The credential is bound to the user.
- The signature is verified.
- UV is checked when required.
- The counter is checked when supported.

## Limits

- One replay is enough.
- One credential confusion is enough.
- One origin bypass is enough.

## More Probes

- Register a credential with `attestation: "none"`; check the server policy.
- Register a resident key; check the discovery flow.
- Use a virtual authenticator with UV false.
- Replay an assertion after a successful login.
- Use a credential ID from another user.
- Change the origin in `clientDataJSON`.

## More Cases

- **Staging RP.** A staging RP shares the production database.
- **Subdomain.** A marketing subdomain hosts a credential for the app RP.
- **Proxy.** A reverse proxy rewrites the origin.
- **Passkey.** A synced passkey is used on a new device.
- **Attestation.** A policy requires a hardware key but accepts `none`.

## More Remediation

- Use a maintained library; do not hand-roll verification.
- Pin the origin and the RP ID.
- Store the challenge with the session.
- Bind the credential to the user at registration.
- Require UV for admin actions.
- Add a regression test for each check.

## More Evidence

- The registration and assertion.
- The decoded client data.
- The credential ID and user.
- The server response.
- The library and version.

## Field Notes

- A browser prompt is not a server check.
- A passkey is not a hardware key.
- An origin suffix is not an origin.
- A credential ID is not a user ID.
- A challenge is not a nonce unless it is stored.

## Test Matrix

| Test | Expected | Finding if |
| --- | --- | --- |
| Wrong origin | reject | accepted |
| Wrong RP ID | reject | accepted |
| Replayed challenge | reject | accepted |
| A's credential for B | reject | accepted |
| UV false | reject | accepted |
| Counter regression | warn | ignored |
| None attestation | policy | accepted |

## More Variants

- **Conditional UI.** The passkey is offered in autofill.
- **Cross-device.** A QR code moves the ceremony.
- **Hybrid.** A phone as an authenticator.
- **Backup.** A synced passkey is a recovery path.

## Final Notes

- The origin is the anti-phishing control.
- The challenge is the anti-replay control.
- The credential binding is the anti-confusion control.
- UV is the step-up control.
- The counter is the clone signal.

## Final Checklist

- The challenge is stored.
- The origin is exact.
- The RP ID hash is checked.
- The credential is bound.
- The signature is verified.
- UV is required.
- The counter is checked.
- The attestation policy is enforced.

## Limits

- One replay proves the challenge gap.
- One credential confusion proves the binding gap.
- One origin bypass proves the phishing gap.
- One UV bypass proves the step-up gap.

- The challenge is stored.
- The origin is exact.
- The RP ID is checked.
- The credential is bound.
- UV is required.
- The counter is checked.
- The challenge is stored.
- The origin is exact.
- The credential is bound.
- The counter is checked.
- The challenge is stored.
- The origin is exact.
- The challenge is stored.
- The origin is exact.
