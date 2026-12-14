---
name: token-entropy
category: vulnerabilities
aliases: ["weak-tokens", "predictable-tokens", "low-entropy-secrets", "token-guessing"]
description: Session tokens, API keys, reset codes or PINs are generated with so little entropy that guessing is practical
depends_on: [authentication-jwt]
---

# Token Entropy

The secret's strength is what the generator put into it. Short numeric PINs,
timestamp-seeded ids, predictable prefixes, shared secrets across accounts and
reused nonces are all guessable within a bounded budget. The finding is the
generator, not one guessed value: prove the space is small enough to enumerate
and that the endpoint lets you spend enough attempts.

## Discovery Signals

| # | Signal | Where to Find | Why Vulnerable |
|---|---|---|---|
| 1 | Reset/verification codes are 3-6 digits | Reset emails, API responses | At most 10^6 space; often rate-limit-free |
| 2 | Tokens share a visible prefix/structure | Collected samples across accounts | Generator leaks state (machine id, timestamp, counter) |
| 3 | Sequential ids used as secrets | Two account registrations | Guessable by arithmetic |
| 4 | Same token value across accounts or sessions | Two controlled accounts | No per-principal randomness |
| 5 | Tokens correlate with time of issue | Register two accounts seconds apart | Time-seeded PRNG; `seed ≈ unix_time` |
| 6 | Hex/base64 tokens of short length | Any bearer/CSRF token in a response | 8 hex chars = 32 bits = 4 billion; feasible online or trivial offline |
| 7 | JWT ids/`jti` or API keys with checksum digit patterns | Multiple decoded samples | Key derivation from a small master space |
| 8 | CSRF/session token identical across logins | Log in twice, compare | Session fixation masquerading as entropy |

## Collection Method

1. Collect N>=20 tokens for the same purpose from the accounts/flows you
   control (register, reset, refresh, invite, gift card). Record the wall-clock
   time of each issue to the second.
2. Decode the alphabet and length: numeric only? hex? base64url? Strip
   transport formatting (dashes, dots, checksum suffixes).
3. Test structure: constant prefix + variable part? Split at every position and
   compare within-account vs across-account variance; a segment that never
   changes across accounts is machine identity, one that changes within one
   account is a counter or nonce.
4. Correlate: sort by issue time; check monotonic segments (counter), segments
   that match `unix_time/2^k` masks, and repeated values (shared secret).

## Entropy Estimation

- Per-symbol upper bound: `log2(alphabet^length)` — 6 decimal digits = 19.9
  bits; 8 hex = 32 bits; 16 base62 = 95 bits.
- Structure reduces it: a constant 4-char prefix on a 12-char token cuts the
  variable space to 8 chars; a timestamp prefix (down to the minute) you can
  observe leaves only the remainder to guess.
- Detect the PRNG: consecutive tokens differing by a fixed delta = counter;
  tokens that decode to embedded timestamps = time-seeded; Mersenne-twister
  symptoms (32-bit chunks) mean the whole stream falls to ~624 observations
  (untemper + predict) — treat as offline-breakable, not brute-forceable.

## Probes

| Probe | Target | Control | What it proves |
| --- | --- | --- | --- |
| Structure | collect N tokens, measure length/alphabet/segments | expected entropy from design | The space is small |
| Time-correlation | register two accounts T seconds apart, diff tokens | two registrations with no time gap | Time-seeded generator |
| Cross-account reuse | same flow on two accounts | two flows on one account | Shared secret |
| Prefix stability | tokens from same account over time | tokens from different accounts | Machine-id leak |
| Online budget | request 20 guesses against the verification endpoint at a natural cadence | guesses against a known-invalid constant | The endpoint enforces (or does not enforce) a real limit |
| Offline break | when structure implies <=2^32, brute the token for a controlled account locally | token from a different scheme | Confirmation without target load |

## Online Attempt Budget Rules

Guessing at a third party costs load and can lock accounts. Bound yourself:
never exceed what one patient human user could do (tens of attempts per
target, spread naturally), stop at the first success, and prefer the offline
route whenever structure allows computing the answer without the target. A
successful guess on your own controlled account is sufficient proof; never
guess toward a stranger's account. Rate limits discovered here are themselves
reportable findings (missing limit on an OTP endpoint).

## Proof Minimum

- The token-generation evidence: >=20 collected samples with issue times, the
  decoded structure, and the entropy estimate.
- A prediction that worked: either an offline-computed token accepted by the
  platform, or an online guess that succeeded on your own account.
- The control: the same endpoint rejecting a token from a different scheme
  (proves it validates rather than accepts anything).

## Impact Ceiling

Account takeover of any account whose tokens share the generator (compute the
target's token offline where full-stream prediction applies); at minimum,
guessable verification codes enabling reset-code brute force.

## Chains

Per `chain-building` (auth-bypass): a guessed reset code chains into a
password reset on the victim, then full session takeover; a predicted session
token chains directly into impersonation; a small API-key space chains into
`public-credential-disclosure` once keys fall. Feed the rate-limit evidence
into the missing-throttle finding as its own report.

## False Positives

- Tokens that look short but are positionally derived from a server secret
  (HMAC truncation) — the visible space is not the search space; test
  correlation across accounts before claiming.
- One repeated token across two flows may be intentional session fixation
  (separate class, report under it, not entropy).
- CAPTCHA or device-binding on the guess endpoint that you bypassed with a
  stale cookie: the mitigation exists, your session was trusted; document it.

## Related Skills

- `authentication-jwt` (weak secret key on the signature — the other half of
  token weakness)
- `auth-bypass` (chain target once a token is predicted)
- `account-takeover` (reset-flow endgame)
- `race-conditions-methodology` (concurrent registration to reveal counters)
