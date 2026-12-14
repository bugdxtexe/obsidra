---
name: user-enumeration
category: vulnerabilities
aliases: ["username_enumeration", "account_enumeration", "cwe-204"]
description: Registration, login, reset, and invite responses that reveal whether an account exists
depends_on: []
---

# User Enumeration

User enumeration is an oracle: a response, status code, or timing difference
tells the attacker whether an account exists. On its own it is usually low
severity. It becomes high when it feeds credential stuffing, phishing, or a
reset flow with a second bug.

## When This Applies

Use this file when any of these are true:

- Registration rejects an existing email with a distinct message.
- Login returns "unknown user" versus "wrong password".
- Password reset says "email sent" only for existing accounts.
- An invite or team-membership endpoint reveals whether a user exists.
- The API returns different status codes for existing and missing accounts.
- SSO or directory lookup reveals account presence.

## Mechanics and Parser Model

The oracle can be:

| Channel | Example |
| --- | --- |
| Response text | "No account with that email" |
| Status code | 404 vs 401 vs 200 |
| Header | `X-User-Exists: true` |
| Timing | Password hash computed only for existing users |
| Rate-limit message | "Too many attempts for this account" |
| Redirect | Existing user goes to `/verify`, missing to `/signup` |
| Email side effect | A reset email is sent only when the account exists |

Timing is the subtle one. A server that computes a password hash only when the
user exists takes longer for valid accounts. A server that always hashes takes
the same time. Measure the distribution, not a single request.

Enumeration is not authentication. The finding is the ability to build a list
of valid accounts, not access to them. Severity depends on what the list
unlocks: a login page with no rate limit, a reset flow, or an admin panel.

Why flows leak:

- Registration needs to know whether the email is taken, so it returns a
  conflict.
- Login wants to be helpful, so it distinguishes "no such user".
- Reset wants to avoid sending mail to strangers, so it returns 404 for a
  missing account.
- SSO needs to route to the right IdP, so it reveals provisioning.

The fix is usually a generic message plus a constant-time path. The server
can still take the correct action internally; it just must not tell the
caller which branch it took.

Measurement:

- Send 20 requests for a valid and 20 for a missing account.
- Use the same endpoint, headers, and TLS session.
- Record status, body length, and time.
- Compare medians and the overlap, not the min and max.
- A difference under 10 ms is usually noise; a consistent separation is the
  oracle.

Registration is the most common leak because it has a real conflict to
report. A good flow accepts the request, sends a verification email, and says
"check your inbox" whether or not the address existed. A bad flow returns
"email already registered" and hands the attacker a valid list.

Reset is the second most common. A flow that returns 404 for a missing
address, or sends an email only for a real one, is an oracle even when the
message is generic. The email side effect is observable through timing and
through the victim's inbox.

## Target Signals

- Different error text for "user not found" and "wrong password".
- Different status codes for the same logical failure.
- A reset endpoint returns 200 for existing and 404 for missing.
- Registration says "email already in use".
- The login page has no rate limit or CAPTCHA.
- A public team page lists members; an invite endpoint confirms them.
- SSO reveals whether an email is provisioned.

## Probes

Use two test addresses: one registered, one not. Repeat each probe.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| Registration | register an existing email | new email | The response differs |
| Login text | valid user + wrong password | missing user | The error distinguishes |
| Login status | `401` vs `404` | same body | The status is the oracle |
| Reset | reset an existing email | missing email | The response or email differs |
| Timing | 20 valid vs 20 missing logins | same endpoint | The distribution differs |
| Invite | invite an existing member | new member | The API confirms membership |
| SSO | start SSO with an existing email | missing email | The IdP or SP reveals |
| Rate limit | many attempts on a valid vs missing user | mixed | The limit message leaks |
| Reset email | request reset for both; compare inbox | same message | The email is sent only for real accounts |

Do not enumerate a whole domain. Ten addresses are enough to prove the
oracle; a list of thousands is abuse and may violate the program.

Test plan:

1. Create one test account; use a second address that is not registered.
2. Try registration, login, reset, and invite for both.
3. Record status, body, headers, and timing.
4. Repeat each probe at least three times.
5. If a difference appears, confirm it on a second endpoint.
6. Stop at one repeatable oracle; do not build a list.

## Payload Variants

```json
{"email":"known@example.com","password":"wrong"}
{"email":"missing@example.com","password":"wrong"}
{"email":"known@example.com","password":"correct"}
{"email":"missing@example.com"}
```

```text
POST /register {"email":"known@example.com"}
POST /register {"email":"new@example.com"}
POST /reset {"email":"known@example.com"}
POST /reset {"email":"missing@example.com"}
```

Timing:

```bash
for i in $(seq 1 20); do curl -s -o /dev/null -w "%{time_total}\n" ...; done
```

## Deployment Matrix

| Stack | Behavior | Practical difference |
| --- | --- | --- |
| Django auth | Generic error by default | Custom views may leak |
| Rails Devise | `paranoid` mode | Off by default in some apps |
| Spring Security | `hideUserNotFoundExceptions` | Custom providers may leak |
| Auth0 / Cognito | Generic error | Enumeration may be via signup |
| Custom API | Developer choice | The most common leak |
| SSO | IdP reveals provisioning | Depends on the IdP |

## Proof Minimum

A triager accepts this class only with:

1. The exact requests for one existing and one missing account.
2. A repeatable difference: text, status, header, timing distribution, or
   email side effect.
3. The number of samples and the summary for timing.
4. The impact: a login page without rate limit, a reset flow, or a list that
   feeds another attack.
5. The scope: test addresses you own; do not use a real customer list.
6. For timing, the environment and the measurement method.

A single different response is weak. Repeat it and show the pattern.

## False-Positive Traps

- **The message is generic.** "Invalid credentials" for both is the defense.
- **The status differs for another reason.** A validation error on the email
  format is not account existence.
- **Rate limit.** A 429 after one request is not enumeration; it is the
  defense.
- **The test address is yours.** A known test account is the control.
- **The reset always returns 200.** A generic "if the account exists" message
  is the defense.
- **Timing noise.** A single slow request is not an oracle; use a
  distribution.

## Impact Ceiling

This class reaches:

- A list of valid accounts for credential stuffing or phishing.
- Confirmation of a target's presence on the platform.
- A reset flow with a second bug (token leak, host header).
- Membership discovery for private teams.

It does not reach account takeover by itself. Do not claim ATO from an
enumeration finding; the chain needs a second step.

Severity depends on the consumer. A public marketing site with generic
errors is low; an admin login with no rate limit and a list of valid emails is
medium; a reset flow that leaks a token is the chain to high. State which
consumer makes the list useful.

Remediation is generic messaging plus a constant-time path. The server should
compute the same work for both branches, send the same response, and put the
real outcome in an email the caller cannot read.

## Chains

- **Enumeration -> credential stuffing.** A valid list plus no rate limit is
  the chain; test one account, not the list.
- **Enumeration -> phishing.** A confirmed account makes a targeted email
  credible.
- **Enumeration -> reset flow.** A reset endpoint that leaks a token or a host
  header becomes ATO.
- **Enumeration -> SSO discovery.** A provisioned email reveals the IdP and
  the tenant.

## Disclosed Anchors

- CWE-204: Observable Response Discrepancy.
- CWE-203: Observable Discrepancy.
- OWASP WSTG-IDNT-04: Testing for Account Enumeration and Guessable User
  Account.
- OWASP Authentication Cheat Sheet: generic authentication errors.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Generic errors.** The same response for both cases; stop.
- **Rate limit.** A 429 or CAPTCHA after a few attempts; the defense is
  working.
- **Timing equalized.** The server hashes a dummy password for missing users.
- **Email verification.** The reset email is sent regardless, with the same
  message.
- **SSO.** The IdP handles enumeration and may not reveal.
- **Test data.** A test tenant may not reflect production.
- **The response is cached.** A CDN or service worker may return the same
  page for both addresses; bypass the cache.
- **The email is normalized.** `user+tag@example.com` may map to the same
  account; test the canonical form.
- **The account is disabled.** A disabled account may respond like a missing
  one; check the test account state.

## When Not to Use

- The application returns a generic error for every case.
- The endpoint is rate-limited and CAPTCHA-protected.
- The program excludes account enumeration.
- The only accounts are test accounts with no real users.
- The finding would require testing a real customer list.
- The reset flow sends the same generic message for every address.
- The login endpoint has a strict rate limit and CAPTCHA; the oracle cannot
  be scaled.
- The response is identical in status, length, and timing for both cases.

## Detection Engineering

- A registration response that says "email already in use".
- A login that distinguishes "unknown user" from "wrong password".
- A reset endpoint that returns 404 for a missing account.
- A timing gap between a valid and a missing user.
- An invite endpoint that confirms membership.
- A rate-limit message that names the account.

## Remediation

- Use a generic error for login, reset, and registration.
- Compute the same work for both branches (dummy hash).
- Send the reset email regardless; say "if the account exists".
- Rate-limit by IP and by account.
- Add a CAPTCHA after a few attempts.
- Add a test with a known and a missing address.

## Tooling and Lab

```bash
# Timing
for i in $(seq 1 20); do curl -s -o /dev/null -w "%{time_total}\n" ...; done

# Status
curl -i -X POST https://target/login -d 'email=known@example.com&password=x'
curl -i -X POST https://target/login -d 'email=missing@example.com&password=x'
```

Use two test addresses.

## Case Shapes

- **Registration.** "Email already registered" returns a valid list.
- **Login.** "No account" vs "wrong password" is a direct oracle.
- **Reset.** A 404 for a missing address confirms the account.
- **Timing.** The hash is computed only for valid users.
- **Invite.** The API confirms whether a user is a member.

## Operator Checklist

1. Create one account; use one missing address.
2. Try registration, login, reset, and invite.
3. Record status, body, headers, and timing.
4. Repeat each probe.
5. Confirm the oracle.
6. Stop at one proof.

## Variant Notes

- **Generic message.** The control.
- **Timing.** Repeat and compare distributions.
- **Reset.** A generic "if exists" is the control.
- **SSO.** The IdP may reveal provisioning.
- **Rate limit.** A 429 is the defense.
- **Test data.** A sandbox may differ.

## Evidence Details

- The requests for both addresses.
- The responses.
- The timing distribution.
- The consumer: login, reset, or invite.

## Timing Measurement

- Use the same endpoint, headers, and TLS session.
- Send 20 valid and 20 missing requests.
- Compare medians and the overlap, not min/max.
- A difference under 10 ms is noise.
- A consistent separation is the oracle.
- Use a local network to reduce noise.

## Flow Review

- Registration: does it say "already registered"?
- Login: does it distinguish unknown user?
- Reset: does it return 404 or send mail only for real users?
- Invite: does it confirm membership?
- SSO: does the IdP reveal provisioning?
- Rate limit: does the message name the account?

## Final Checks

- The response is generic.
- The timing is equalized.
- The reset is generic.
- The rate limit is per account.
- The test uses owned addresses.
- The list is not enumerated.

## Evidence Details

- The requests for one valid and one missing address.
- The responses and the status codes.
- The timing samples and the summary.
- The consumer and the impact.
- The rate limit and the test addresses.

## Field Notes

- A generic error is the control.
- A timing gap needs a distribution.
- A reset that leaks is a chain.
- A rate limit is the defense.
- A public site is low; an admin login is high.

## Limits

- One oracle is enough.
- One list is not required.
- One account is not a takeover.

## Remediation Examples

```python
# Dummy hash for missing users
user = find(email) or DUMMY_USER
if not verify(password, user.hash):
    return generic_error()
```

```text
# Reset
"If an account exists, we sent an email."
```

## Lab Notes

Use a local app with two addresses. Measure 20 samples each; the median is the
oracle.

## Final Checklist

- Generic error.
- Dummy hash.
- Generic reset.
- Per-account limit.
- Owned addresses.
- A generic error is the control.
- A dummy hash is the control.
- A generic reset is the control.
- A per-account limit is the control.
- A generic error is the control.
- A dummy hash is the control.
- A per-account limit is the control.
- A generic error is the control.
- A dummy hash is the control.
- A generic error is the control.
