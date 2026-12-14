---
name: cognito
category: technologies
aliases: ["amazon-cognito", "cognito-user-pools", "identity-pools"]
description: "Amazon Cognito attack surface: app client secrets, sign-up and confirmation flows, identity pools, token trust and claim fixation"
depends_on: [authentication-jwt, auth-bypass, account-takeover]
---

# Amazon Cognito

Cognito has two halves that get confused with each other and with the
applications around them: **user pools** (authentication: sign-up, login,
tokens) and **identity pools** (AWS credential federation). The high-value
classes are flow-level: confirmation-bypass on sign-up, MFA-step confusion,
the client-id-vs-secret model, identity-pool role grabbing, and downstream
applications that trust token claims Cognito never intended to guarantee.

## Trust Model First

| Object | What it is | The confusion |
|---|---|---|
| App client id | Public identifier of an app | Not a secret by itself — but flows that *should* require the client secret, don't |
| App client secret | Optional per-client secret | "Optional" is the misconfiguration generator |
| User pool id | Pool namespace | Token/audience confusion across pools in one account |
| Identity pool id | Federation namespace | Which roles unauthenticated/authenticated users get |
| ID token | User attributes + audience (client id) | Applications treating it as an access token or vice versa |
| Access token | Scopes, for Cognito's own endpoints | Applications doing their own authorization with `sub`+custom claims |
| `custom:` attributes | Developer-asserted claims | Set by the *client* on sign-up when writable — the role/tenant fixation vector |

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| Sign-up/confirmation | `SignUp`/`ConfirmSignUp`/`ResendCode` | Confirmation bypass = unverified accounts; code brute force |
| Auth flows | `USER_SRP_AUTH`, `REFRESH_TOKEN`, custom auth | Flow confusion: refresh flow not re-checking MFA/phone |
| MFA steps | `RespondToAuthChallenge` | Steps skippable or replayable |
| Identity pools | `GetId`/`GetCredentialsForIdentity` | Unauthenticated role granted; token-provider confusion |
| User attribute write | `UpdateUserAttributes` | `email`/`phone` change without verification then reset-flow trust |
| App client config | per-client secret, `ALLOW_USER_PASSWORD_AUTH` etc. | The "optional secret" and legacy-flow toggles |

## High-Value Tests

### Sign-up and confirmation
- **Verification-code brute force**: `ConfirmSignUp` with wrong codes — the
  attempt limit and lockout behavior are the finding (rate your tries; a
  6-digit code with no limit is takeover-grade on the account being
  registered — test only your own sign-up).
- **Admin-less confirmation**: some clients permit `PreSignUp`/custom flows
  that auto-confirm or trust a client-side "confirmed" flag; register and
  attempt login pre-confirmation.
- **Duplicate email/phone sign-up**: a second sign-up with a *victim's*
  verified email (unverified alias tolerance) — on your own two accounts,
  testing whether the pool allows alias collision and whether the reset flow
  then resolves to the wrong account.

### MFA and challenge flow
- Initiate auth with `USER_PASSWORD_AUTH`, and when the MFA challenge
  returns, replay the *previous* step's response (`ChallengeResponse` of the
  non-MFA stage) — step-sequencing bugs in custom auth lambdas.
- Refresh-token flow after enabling MFA / changing password: `REFRESH_TOKEN`
  minting fresh access tokens without the new challenge (stale-trust window).
- `ForgotPassword` + `ConfirmForgotPassword`: code delivery to the *old*
  email after an unverified email change; code reuse; code brute-force
  limits (same discipline as sign-up).

### Attribute and claim trust
- **Writable custom attributes at sign-up**: register with
  `custom:role="admin"` / `custom:tenant_id=...` — if the attribute is
  writable at self-sign-up, the downstream app that trusts it is broken at
  its own boundary; proof requires the app's authorization actually reading
  the claim (two-account differential in the app).
- **Unverified email/phone then reset**: change `email` to your second
  address (unverified state), trigger the app's reset, observe which address
  receives it — the reset-flow-trust differential.
- **Token audience confusion**: take your ID token from client A of the same
  pool to client B's endpoints; apps that verify signature but not `aud`.

### Identity pools
- `GetId` with the pool id (public by design) then
  `GetCredentialsForIdentity` **unauthenticated**: if the pool maps an
  unauthenticated role, you get AWS credentials — the severity is that
  role's policy (read the role via the returned creds' `GetCallerIdentity`
  and IAM visibility).
- **Token-provider confusion**: feed a *user-pool* ID token where the
  identity pool expects a different provider (or a token from provider A to
  a pool trusting provider B): when the logins map accepts it, the role
  grants again.
- Authenticated role trust: the role given to *any* logged-in user of the
  app — its policy is often broader than the app's own authorization (cloud
  resources by role, per `cloud-identity-chain` once held).

## Proof Minimum

- Confirmation brute force: rate evidence (N wrong codes accepted without
  lockout) plus the successful confirm of your own registration.
- MFA skip: the replayed challenge response producing tokens, with the
  correct-sequence control.
- Claim fixation: the sign-up request carrying the custom attribute, the
  decoded token showing it, and the app-level authorization it influenced
  (two-account differential).
- Identity pool: `GetCallerIdentity` transcript of the minted credentials
  and one read-only action proving scope — never state-changing calls.

## False Positives / Kill Criteria

- Lockout after 5 wrong codes: the limit works; the flow is fine.
- Identity pool refusing unauthenticated `GetCredentials`: the role model is
  closed; only the token-provider confusion remains.
- Custom attributes rejected at sign-up (not writable): the fixation vector
  is dead; the app's trust in *verified* attributes is a different (usually
  sound) design.

## Related Skills

- `authentication-jwt` (token verification discipline downstream)
- `account-takeover` (reset-flow endgames)
- `cloud-identity-chain` (post-credential role walk)
- `auth-bypass` (the app-level gates these tokens feed)
