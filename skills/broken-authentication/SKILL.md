---
name: broken-authentication
category: vulnerabilities
aliases: ["broken_auth", "authentication_flaws", "credential_handling"]
description: Credential policy, lockout, remember-me, MFA enrollment, reset, and session flaws
depends_on: []
---

# Broken Authentication

Broken authentication is the login system itself: weak credential policy,
missing lockout, a remember-me token that never expires, MFA that can be
disabled without proof, a reset token that leaks, or a session that survives
logout. It is distinct from an auth bypass, which is a missing check on a
route.

## When This Applies

Use this file when any of these are true:

- The app has a login, registration, or password reset.
- A "remember me" or "stay signed in" option exists.
- MFA can be enabled, disabled, or reset.
- A password policy is enforced in the UI only.
- A lockout or rate limit is claimed.
- A session survives logout or password change.
- Credentials are stored or logged.

## Mechanics and Parser Model

Authentication stages:

1. **Registration.** Email verification and password policy.
2. **Login.** Credential check, lockout, rate limit.
3. **MFA.** Enrollment, verification, recovery.
4. **Session.** Cookie, token, lifetime, rotation.
5. **Reset.** Token generation, delivery, use.
6. **Logout.** Server-side invalidation.

Failure shapes:

| Stage | Failure |
| --- | --- |
| Registration | No email verification |
| Login | No lockout or rate limit |
| MFA | Disable without password |
| Session | No rotation, no expiry |
| Reset | Token in URL, reusable |
| Logout | Session still valid |

## Target Signals

- A password field with no policy hint.
- A "remember me" checkbox.
- An MFA settings page.
- A reset link with a token.
- A logout that redirects but keeps the cookie.
- A login that never locks.
- A session cookie without `HttpOnly`/`Secure`.

## Probes

Use a test account and a test browser.

| Probe | Request | Control | What it proves |
| --- | --- | --- | --- |
| Weak password | register `123456` | strong | The policy is UI-only |
| Lockout | 20 wrong passwords | 3 | No lockout |
| Remember-me | a token that never expires | short | Persistent token |
| MFA disable | disable without password | with password | MFA is optional |
| Session rotation | login again | same ID | No rotation |
| Logout | reuse the cookie | rejected | No invalidation |
| Reset | reuse a token | single-use | Reusable token |
| Email verify | log in unverified | blocked | Verification bypass |

## Payload Variants

```text
password=123456
password=password
password=letmein
```

```http
POST /mfa/disable HTTP/1.1
Cookie: session=<valid>
```

```http
GET /reset?token=<token> HTTP/1.1
```

## Deployment Matrix

| Stack | Default | Failure |
| --- | --- | --- |
| Django | Password validators | A custom form skips them |
| Rails | `has_secure_password` | No lockout |
| Spring | `PasswordEncoder` | No breached list |
| Express | `bcrypt` | No rate limit |
| Auth0 | Policy and lockout | A custom rule |
| Cognito | Policy and MFA | A custom flow |

## Proof Minimum

1. The request and the stage.
2. A control with a strong password or a valid session.
3. The failure: a weak password accepted, no lockout, a token that never
   expires, MFA disabled, a session after logout, a reused reset token.
4. The account and the environment.
5. The impact: account takeover, persistence, or a bypass.
6. The repeat.

A UI hint is not proof. Show the server accepted the weak value.

## False-Positive Traps

- **The policy is server-side.** A 400 is the control.
- **The lockout is timed.** A temporary lock is still a control.
- **The remember-me expires.** A short TTL is the control.
- **MFA requires a code.** The disable flow is protected.
- **Logout invalidates.** A rejected cookie is the control.
- **The reset token is single-use.** A second use fails.

## Impact Ceiling

This class reaches:

- Account takeover through a weak password.
- Credential stuffing without a limit.
- Persistence through a remember-me token.
- MFA bypass through the disable flow.
- Session persistence after logout.
- Reset takeover.

It does not always reach admin. The account's role decides the ceiling.

## Chains

- **Weak password -> ATO.** Guess or stuff, then log in.
- **No lockout -> stuffing.** Try a list, then take over.
- **Remember-me -> persistence.** Use the token after logout.
- **MFA disable -> ATO.** Disable, then log in.
- **Reset -> ATO.** Reuse or poison the token.

## Disclosed Anchors

- CWE-287: Improper Authentication.
- CWE-521: Weak Password Requirements.
- CWE-384: Session Fixation.
- CWE-620: Unverified Password Change.
- OWASP ASVS: authentication and session management.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Server policy.** A weak password is rejected.
- **Lockout.** The account locks after a few attempts.
- **Remember-me TTL.** The token expires.
- **MFA code.** The disable flow requires a code.
- **Session invalidation.** The cookie is rejected.
- **Reset single-use.** The token is consumed.

## When Not to Use

- The app has no login.
- The program excludes auth testing.
- The only account is a test account.
- The policy is enforced server-side and the control passes.
- The session is invalidated and the control passes.

## Credential Policy

- Is the policy enforced server-side?
- Is a breached-password list used?
- Is the minimum length 8 or 12?
- Is a maximum length present?
- Is the password trimmed or truncated?
- Is the password logged?

## Lockout and Rate Limit

- Is the limit per account, per IP, or both?
- Does the response reveal the limit?
- Can the limit be bypassed with a header or a new session?
- Is the lockout permanent or timed?
- Is there a CAPTCHA?
- Is the limit applied to reset and MFA?

## Remember-Me

- Is the token random and long?
- Is it bound to the user and the device?
- Does it expire?
- Is it rotated on use?
- Is it revoked on logout and password change?
- Is it stored hashed?

## MFA

- Can MFA be disabled without a password or a code?
- Can the recovery code be reused?
- Can the MFA secret be read from the API?
- Can a backup code be brute-forced?
- Is the MFA check skipped on an API path?
- Is the MFA enrollment bound to the session?

## Session

- Is the session ID rotated at login?
- Is it rotated at privilege change?
- Is it invalidated at logout?
- Is it invalidated at password change?
- Is it bound to the device or IP?
- Is the cookie `HttpOnly`, `Secure`, `SameSite`?

## Reset

- Is the token random and long?
- Is it single-use?
- Does it expire?
- Is it bound to the user?
- Is it leaked in the URL, the referrer, or an email scanner?
- Is the reset page accessible without the token?

## Detection Engineering

- A login with a weak password.
- Many failed logins from one IP.
- A remember-me token reused.
- MFA disabled without a password.
- A session reused after logout.
- A reset token used twice.

## Remediation

- Enforce the policy server-side.
- Use a breached-password list.
- Add a per-account lockout and a per-IP rate limit.
- Bind remember-me tokens to the user and rotate them.
- Require a password or a code to disable MFA.
- Rotate and revoke sessions.
- Make reset tokens single-use and short-lived.

## Case Shapes

- **Weak password.** A 4-digit password is accepted.
- **Lockout.** 1,000 attempts are allowed.
- **Remember-me.** A token never expires.
- **MFA.** A user disables MFA without a password.
- **Logout.** The cookie still works.
- **Reset.** A token is reused.

## Checklist

1. Try a weak password.
2. Try 20 wrong passwords.
3. Inspect the remember-me token.
4. Try to disable MFA.
5. Reuse the session after logout.
6. Reuse a reset token.
7. Record the failure.

## Variants

- **Credential stuffing.** No rate limit.
- **Password spraying.** No lockout.
- **MFA fatigue.** Push bombing.
- **Session fixation.** No rotation.
- **Reset poisoning.** Host header.

## Evidence

- The request and the response.
- The token.
- The session.
- The control.
- The environment.

## Lab

Use a local app with a login, a remember-me, and MFA. Test each stage.

## Field Notes

- The UI policy is not the server policy.
- A lockout that is per-IP is bypassable.
- A remember-me token is a credential.
- MFA is only as strong as its disable flow.
- Logout must invalidate server-side.

## More Probes

- A weak password.
- 20 wrong passwords.
- A remember-me token.
- An MFA disable without a password.
- A session after logout.
- A reset token twice.

## More Cases

- **Weak.** `123456` is accepted.
- **Lockout.** 1,000 attempts.
- **Remember.** A token never expires.
- **MFA.** Disable without a password.
- **Logout.** The cookie works.
- **Reset.** The token is reused.

## More Remediation

- Server-side policy.
- Breached list.
- Per-account lockout.
- Token binding and rotation.
- MFA proof.
- Session revocation.

## More Evidence

- The request and the response.
- The token.
- The session.
- The control.
- The environment.

## Final Checklist

- The policy is server-side.
- The lockout is enforced.
- The remember-me expires.
- MFA requires proof.
- Logout invalidates.
- Reset is single-use.
- The test is reproducible.

## Limits

- One weak password is enough.
- One lockout gap is enough.
- One session after logout is enough.

## More Detection

- A weak password accepted.
- Many failed logins.
- A remember-me token reused.
- MFA disabled without a password.
- A session after logout.
- A reset token reused.

## More Remediation

- Server policy.
- Breached list.
- Lockout.
- Token binding.
- MFA proof.
- Session revocation.

## Final Notes

- The UI policy is not the server policy.
- A per-IP lockout is bypassable.
- A remember-me token is a credential.
- MFA is only as strong as its disable flow.
- Logout must invalidate server-side.

## More Cases

- **Weak.** `123456`.
- **Lockout.** 1,000 attempts.
- **Remember.** Never expires.
- **MFA.** Disable without a password.
- **Logout.** Cookie works.
- **Reset.** Token reused.

## Limits

- One weak password is enough.
- One lockout gap is enough.
- One session after logout is enough.
- The UI policy is not the server policy.
- A per-IP lockout is bypassable.
- A remember-me token is a credential.
- MFA is only as strong as its disable flow.
- Logout must invalidate server-side.
- The UI policy is not the server policy.
- A per-IP lockout is bypassable.
- A remember-me token is a credential.
- MFA is only as strong as its disable flow.
- Logout must invalidate server-side.
- The UI policy is not the server policy.
- A per-IP lockout is bypassable.
- A remember-me token is a credential.
- The UI policy is not the server policy.
- A per-IP lockout is bypassable.
- A remember-me token is a credential.
