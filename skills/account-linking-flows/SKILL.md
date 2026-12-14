---
name: account-linking-flows
category: vulnerabilities
aliases: ["account_linking", "account_prehijacking", "email_verification_bypass", "invite_flow"]
description: Account linking, email verification, invites, and merge flows that hand over an identity
depends_on: []
---

# Account Linking Flows

Account linking is the join between identities: a social login, an email, a
phone, an invite, or a merge. The bug is a missing proof of ownership at the
join. If an attacker can link a victim's email, invite themselves into a
tenant, or merge accounts without verifying both sides, the result is account
takeover.

## When This Applies

Use this file when any of these are true:

- The app supports "Sign in with Google/GitHub/Apple" and an email link.
- A user can add an email, a phone, or a social identity to an account.
- An invite or a team membership is accepted by email.
- A merge or a "combine accounts" feature exists.
- A password reset or an email change is available.
- An SSO tenant auto-links by domain.
- A user can change the email before verifying it.

## Mechanics and Parser Model

Linking shapes:

| Shape | Trust assumption | Failure |
| --- | --- | --- |
| Social login by email | The IdP verified the email | The app links by unverified email |
| Add email | The user owns the email | No verification before link |
| Invite | The invite token is bound to the email | Any email can accept |
| Merge | Both accounts belong to the same user | A merge without proof |
| SSO by domain | The domain is verified | A lookalike domain |
| Phone link | The SMS code is verified | A code sent to the attacker |

The classic pre-hijack:

1. The victim has not signed up yet.
2. The attacker registers with the victim's email (unverified).
3. The victim later signs up with a social login for the same email.
4. The app merges the accounts and keeps the attacker's password or session.

The fix is to require verification of both identities before a merge, and to
never trust an unverified email for linking.

Invite flows fail when the token is not bound to the invited email, or when
the accept endpoint does not check the session email. A leaked invite link is
a one-click join.

Identity proof is the whole class. An email is proof only if the app sent a
message to it and the user clicked. A social login is proof only if the IdP
marked the email verified. An invite is proof only if the token is bound to
the invited identity.

A pre-hijack works because the attacker can create an identity with the
victim's email before the victim does. The app later merges on email without
checking who controls the account. The fix is to verify the email at signup,
not at link time.

OAuth linking is a separate edge. The app receives an ID token with an email
and a `email_verified` claim. If it ignores the claim, an unverified IdP email
links to a local account. If it links by `sub`, the link is stable per IdP but
a new IdP can create a second identity.

Invite tokens need three properties: a random value, a binding to the invited
email, and a short expiry. A token that is only random can be reused by
anyone who sees it; a token that is bound to the email cannot be used by a
different address.

Threat model: the attacker does not need to compromise the IdP or the email
provider. They need to create an identity before the victim does, or to
receive an invite that is not bound to them. The window is the signup and
invite flow.

Identity providers to check: Google, GitHub, Apple, Microsoft, Okta, Auth0,
and a custom OIDC. Each returns an email and a verification claim; the app
must read the claim, not the email alone.

OAuth account linking needs a state parameter, a PKCE verifier, and a
callback that binds the code to the session. A missing state lets an attacker
link their IdP account to the victim's session.

## Target Signals

- "Link your Google account" or "Connect email".
- A signup that accepts an email and a password without verification.
- An invite link with a token in the URL.
- A merge or a "combine" button.
- An SSO domain claim.
- An email change that does not require the current password.
- A password reset that reveals whether an account exists.

## Probes

Use two test accounts and a test tenant. Do not target a real user.

| Probe | Request | Control | What it proves |
| --- | --- | --- | --- |
| Unverified link | register victim@example.com, then social login same email | a verified email | The app links without proof |
| Pre-hijack | register the victim email, wait for the victim's social login | a fresh email | The merge keeps the attacker session |
| Invite accept | accept an invite as another email | the invited email | The token is not bound |
| Email change | change the email without the current password | with password | The change is unauthenticated |
| Merge | merge two accounts with one password | both passwords | The merge lacks proof |
| SSO domain | claim a lookalike domain | a verified domain | The domain check is weak |
| Reset | reset a victim email | own email | The reset is an oracle |
| Phone | link a phone with a code sent to the attacker | the victim's phone | The code is not bound |
| OAuth claim | link an unverified IdP email | verified email | The claim is ignored |
| Re-auth | change email without the current password | with password | The change is unauthenticated |
| Token reuse | accept the same invite twice | one accept | The token is reusable |

A successful link is not proof. Show the session or the data that moved.

Test plan:

1. Map the link, invite, and merge flows.
2. Create two test accounts.
3. Try an unverified email link.
4. Try an invite with a different email.
5. Try an email change without the password.
6. Record the flow and the takeover.
7. Check the email verification step.
8. Check the invite token binding.
9. Check the IdP email_verified claim.
10. Check the invite expiry and binding.
11. Check the merge proof and the notification.
12. Record the two identities and the session.
13. Check the OAuth state and the merge proof.

## Payload Variants

```text
1. Register victim@example.com with attacker password.
2. Wait for the victim to sign up with Google for the same email.
3. Log in with the attacker password; the account now has the victim's data.
```

```text
1. Invite victim@example.com to the tenant.
2. Change the invite URL's email parameter to attacker@example.com.
3. Accept; the attacker joins the tenant.
```

```text
1. Start an email change to attacker@example.com.
2. Skip the verification step by calling the confirm endpoint directly.
3. Log in with the new email.
```

## Deployment Matrix

| Flow | Default | Failure |
| --- | --- | --- |
| Social link | Link by verified email | Link by unverified email |
| Email add | Send verification | Link immediately |
| Invite | Token bound to email | Token reusable |
| Merge | Both passwords | One password |
| SSO | Verified domain | Any domain |
| Phone | SMS code | Code not bound |

## Proof Minimum

A triager accepts this class only with:

1. The two identities and the flow.
2. The exact requests in order.
3. The control: a verified email or a fresh account.
4. The takeover: a session, a password, or data that moved.
5. The victim account and the action.
6. The token or the verification step that was skipped.

A link that only joins your own two accounts is not a finding.

## False-Positive Traps

- **The IdP verified the email.** A Google login with a verified email is a
  proof of ownership; linking it is expected.
- **The app sends a verification email.** The link is pending until the email
  is confirmed.
- **The invite is single-use.** A reused token is rejected.
- **The merge requires both passwords.** The flow is safe.
- **The domain is verified.** An SSO domain claim with DNS proof is safe.
- **Test accounts share an email.** A test setup with one email is not a
  takeover.

## Impact Ceiling

This class reaches:

- Account takeover through a pre-hijacked email.
- Tenant access through an invite.
- Data merge across accounts.
- Email change without the current password.
- SSO domain impersonation.

It is often critical because the identity is the product. A link is not
enough; show the victim's data or action.

Severity depends on the victim. A test account is low; a tenant admin is
high; a production user with data is critical.

A pre-hijack that only reserves an email is a lead; the victim must later
sign up for the merge to happen.

A link flow that requires the current password is a strong control; report
the bypass only if you can skip it.

A pre-hijack is a race: the victim must later use the same email. If the
victim never signs up, the attacker has an empty account.

A pre-hijack with a social login is stronger: the victim's first login merges
into the attacker's account, and the attacker keeps the password.

A merge that keeps the attacker's session is the highest-impact shape; the
victim sees their own data in a session the attacker still controls.

## Chains

- **Pre-hijack -> ATO.** Register the victim email, wait for the social
  login, use the attacker password.
- **Invite -> tenant.** Accept an invite as the attacker, read the tenant.
- **Email change -> reset.** Change the email, then reset the password.
- **SSO domain -> tenant.** Claim a lookalike domain, then auto-join.
- **Phone link -> 2FA bypass.** Link a phone the attacker controls.

## Disclosed Anchors

- CWE-287: Improper Authentication.
- CWE-384: Session Fixation.
- CWE-620: Unverified Password Change.
- Account pre-hijacking research (2022): the pre-hijack patterns.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Verification required.** The email must be confirmed before linking.
- **Both passwords.** The merge requires both.
- **Token binding.** The invite is bound to the email.
- **Domain proof.** The SSO domain requires DNS.
- **Current password.** The email change requires it.
- **Rate limit.** Repeated invites are throttled.
- **Email verification.** The link is pending until the email is confirmed.
- **Both passwords.** The merge requires both sides.
- **IdP claim.** The app checks `email_verified`.
- **Re-auth.** The email change requires the password or a fresh login.
- **Token expiry.** The invite expires before reuse.
- **Domain check.** The SSO domain is verified by DNS.
- **Token expiry.** The invite expires quickly.
- **Re-auth.** The link requires a fresh login.
- **Email claim.** The IdP marks the email unverified and the app rejects it.
- **State check.** The OAuth callback verifies the state.

## When Not to Use

- The app has no linking, invite, or merge flow.
- The IdP verifies the email and the app checks it.
- The program excludes account takeover testing.
- The only accounts are test accounts with no data.
- The flow requires a real victim's inbox.

## Tooling Details

```bash
# Mail catcher
docker run -d -p 1025:1025 -p 8025:8025 mailhog/mailhog

# Invite and accept
curl -X POST https://target/invite -d 'email=victim@example.com'
curl -X POST https://target/invite/accept -d 'token=...&email=attacker@example.com'

# Email change
curl -X POST https://target/email -d 'email=attacker@example.com'
curl -X POST https://target/email/confirm -d 'token=...'
```

Use a test tenant and a mail catcher. Do not send invites to real users.

## Tooling and Lab Setup

```bash
# Capture the flows
# 1. Register victim@example.com
# 2. Social login with the same email
# 3. Check the session and the data

# Invite
curl -X POST https://target/invite -d 'email=victim@example.com'
curl -X POST https://target/invite/accept -d 'token=...&email=attacker@example.com'
```

Use a mail catcher (MailHog, Mailpit) for the test emails. Do not use a real
person's address.

## Detection Engineering

- A new social identity linked to an existing email.
- An invite accepted by a different email.
- An email change without a password prompt.
- A merge from a new IP.
- A new account with an email that already exists.
- An invite accepted by a different email.
- A social identity linked to an unverified email.
- A merge from a new IP or a new device.
- An invite accepted outside the invited email domain.
- A merge request from a new device.
- A link request followed by a login from a new IP.
- An invite accepted from a different email domain.
- A merge request with a mismatched email.
- A new social identity linked to an existing account.
- An OAuth callback with a missing or reused state.

## Remediation

- Verify the email before linking or merging.
- Require the current password for an email change.
- Bind the invite token to the invited email.
- Require both identities for a merge.
- Verify SSO domains with DNS.
- Notify the user on every link or merge.
- Add a re-authentication step for an email change.
- Rate-limit invites and merges.
- Log every link, merge, and email change.
- Require a fresh login for a sensitive link.
- Use a short invite expiry.
- Require the current password for a link or an email change.
- Add a notification on every link.
- Verify the email at signup, not at link time.

## Case Shapes

- **Pre-hijack.** An attacker registers a victim's email; the victim signs up
  with Google; the account keeps the attacker's password.
- **Invite.** An invite link is not bound to the email; the attacker joins a
  private tenant.
- **Email change.** A support user changes the email without the password,
  then resets.
- **SSO.** A tenant allows any Google domain; a personal account joins.
- **Phone.** A phone link code is sent to the attacker; the attacker adds 2FA.
- **Support.** A support agent changes the email after a weak identity check.
- **OAuth.** A malicious OAuth app requests the email scope and links.
- **Invite.** A public invite link is reused across accounts.
- **Merge.** A user merges a personal account into a corporate one without
  proving both.
- **Invite leak.** An invite link is posted in a public channel; anyone can
  join.
- **Email change.** A support flow changes the email without the password.
- **Invite reuse.** A leaked invite is used twice; the second user joins.
- **SSO.** A tenant auto-joins any email at a lookalike domain.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| Email verification | Use a social login with the same email | The IdP verified it |
| Invite binding | Change the email parameter | The server trusts it |
| Current password | Use a support flow | A weaker path |
| Domain proof | Use a lookalike domain | The check is string-based |
| Both passwords | Use a reset on one account | A weaker path |

## Merge Safety Checklist

- Both identities are verified before the merge.
- The merge requires a recent login or a password.
- An unverified email cannot be used as the merge key.
- The invite is bound to the email and expires.
- The SSO domain is verified by DNS.
- The user is notified of the merge.
- The attacker's session is invalidated.

## Identity Proof Details

Email proof is a click on a link sent to that email. Social proof is an IdP
claim marked verified. Invite proof is a token bound to the invited email.
Merge proof is both identities, not one. A support override needs a second
reviewer. An invite link needs a single use and a short expiry.

## Operator Checklist

- Verify both identities before any link or merge.

1. Map the linking, invite, and merge flows.
2. Create two test accounts.
3. Try an unverified email link.
4. Try an invite with a different email.
5. Try an email change without the password.
6. Record the flow and the takeover.
7. Check the email verification step.
8. Check the invite token binding.
9. Check the IdP email_verified claim.
10. Check the invite expiry and binding.
11. Check the merge proof and the notification.
12. Record the two identities and the session.
13. Check the OAuth state and the merge proof.
