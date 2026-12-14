---
name: rate-limiting-bypass
aliases: ["rate-limiting-bypass"]
category: vulnerabilities
description: Executable rate limit bypass procedure - threshold measurement, key discovery, header and transport rotation, endpoint and origin pivots, race-window amplification, OTP and coupon impact proofs, decision tree, validation, false positives, chain-to-impact, evidence bar and platform handoff.
depends_on: [business-logic, race-conditions]
---

# Rate Limiting Bypass

A rate limit is a defense-in-depth control on a primitive that is dangerous without it: password
checking, OTP verification, reset token guessing, coupon redemption, signup and invite claiming,
enumeration, and every financial action behind a form. Bypassing the limit is the enabler; the finding
is the protected primitive you can now run at will, plus the state change it produces. A bare "I sent
rate limit plus one requests" is informational; "I guessed the OTP and the account is mine" is the
finding, and the bypass is its root cause section.



Every limiter is three decisions, and every test below measures one:

1. **The key.** What identifies the client: IP, account, session, token, phone number, path, API key,
   device ID, or a composite.
2. **The counter and window.** Where the count lives, how it increments, and when it resets. A limit
   that allows N attempts per window is not a wall when N attempts can enter the window at once.
3. **The enforcement point.** The edge, the gateway, the application, the identity provider, the
   client. The layer that enforces is the layer whose bypass rules you use, and it is the layer a fix
   lands on.

Two rules keep the work honest. Measure the limit; never trust the documentation, the UI message or
the presence of a `429`. Then compute the attack cost after the bypass: a thousand attempts per hour
against a six-digit code with a per-account lockout may still be a non-issue, and saying so is part of
the result.

## Ownership boundary

This file owns the bypass: which key, which window, which layer, and how many attempts the bypass buys.

| Question | Owner |
|---|---|
| The protected primitive's workflow and invariant, and whether the business state can be abused | `business-logic` |
| Repeated, stacked or raced coupon redemption and the value it produces | `coupon-abuse` |
| Turning the extra attempts into an account compromise, and the ATO chain catalogue | `account-takeover` |
| Wire-level request synchronisation for a race window | `race-conditions` |
| The mechanics of reset-token and MFA state machines | `password-reset-flow-attacks`, `voice-otp-bypass` |
| Bulk SMS pumping and telephony abuse | `messaging-abuse` |
| Token entropy and predictable-identifier analysis | `predictable-token-enumeration` |

- `business-logic` already lists a rate-limit key-space table as a catalogue; this file is the
  measurement procedure and proof standard, not a duplicate of its workflow tests.
- `coupon-abuse` owns redemption rules and the order/credit proof. This file proves the extra attempts
  entered the window; that file proves the value.
- `account-takeover` owns the ATO chain; this file supplies the enabler and the attempt budget.
  `race-conditions` owns wire-level synchronisation and its stop rules; this file measures how many
  attempts landed in one limit window.
- A gate that is only client-side (a disabled button, a JavaScript timer) is a server-trust finding
  for `business-logic`; here it is a direct bypass, proven with a request the UI would not send.

## Mechanism table

| Mechanism | The assumption that breaks | What you can see | First test |
|---|---|---|---|
| Key is a value you control | The key identifies the client | The counter resets when that value changes | Test 2 |
| One request is one attempt | The limiter counts requests | N operations per request, or N attempts in one window | Test 3, Test 5 |
| Only the edge enforces | The edge is the only door | The origin answers without a 429 | Test 4 |
| Only the client enforces | The client reports its own attempts | A crafted request the UI would never send passes | Test 6 |
| Check and increment are separate | The limiter's check-then-act is atomic | A burst lands inside the same window | Test 5 |
| Fixed window boundary | The counter belongs to a clock | Two allowances at the boundary | Test 1 |
| Normalization differs | Limiter and router parse the identifier the same way | Case, slash or encoding hits another bucket | Test 3 |
| One action, many surfaces | Every surface carries the same control | Mobile, legacy, internal or GraphQL route lacks it | Test 3 |
| A generous threshold is safe | The measured threshold bounds the attack | Attempts times window beats the keyspace | Test 7 |
| Key is the target, not the requester | An attacker cannot spend a victim's quota | Victim's SMS or reset quota exhausted from your session | Test 7 |

Every row is a measurement. If the limiter blocks every probe, record the measured threshold and the
attempt budget it implies; a strict limiter is a valid negative result.

## Attack surface

**Protected primitives.** `POST /login`, `POST /mfa/verify`, `POST /otp/verify`,
`POST /password/reset/confirm`, `POST /email/verify`, `POST /signup`, `POST /invite/claim`,
`POST /promo/redeem`, `GET /user/{id}` (enumeration), `POST /search` (enumeration),
`POST /graphql` (batched mutations), `POST /transfer`, `POST /withdraw`, `POST /refund`, admin
impersonation and admin password reset.

**Where the limit is enforced.** CDN or WAF (Cloudflare, Akamai, AWS WAF) - bypass through an origin
reachable without it; reverse proxy or API gateway (Kong, Tyk, nginx `limit_req`); application
middleware (`express-rate-limit`, Django Ratelimit); the identity provider (Auth0, Okta, Cognito);
payment or SMS provider quotas (Twilio, Stripe), which are per-account quotas rather than security
controls.

**Block signals.** `429 Too Many Requests`, `Retry-After`, a captcha page, a custom `403`, a silent
sleep, a soft fail to zero results, email or SMS that stops sending, and a session that suddenly
requires re-authentication. Each shape implies a different key and a different fix.

## Discovery signals

| Signal | Where to find it | Why it matters |
|---|---|---|
| Login form with username and password | Feature scan | Brute force and stuffing when the key is per-IP |
| OTP or 2FA input, 4 to 6 digits | Auth flow | A 10^4 to 10^6 keyspace is brute-forceable without a real limit |
| Password reset by email or SMS | Auth flow | Bombing and short-token brute force when the key is the requester IP |
| A captcha on a form | Feature scan | Client-side check, test sitekey in production, replayable response |
| `429` or `Retry-After` seen in traffic | Proxy history | A limit exists, likely single-dimension and edge-only |
| A mobile app with its own API | App proxy | Mobile auth often lacks the web endpoint's limits |
| A GraphQL endpoint accepting batched mutations | API scan | N operations in one HTTP request bypass a per-request counter |
| `/api/v1/` alongside `/api/v2/` | Path enumeration | Legacy versions often lack the limit added to the current version |
| An SMS or phone verification step | Auth flow | Phone numbers are low entropy; a missing limit makes the send step abusable |
| Promo or referral code redemption | Feature scan | Short keyspace codes are enumerable, and each valid code is value |
| Account lockout after N failures | Auth flow | A lockout keyed on the target username is a DoS against any user |
| Step-up verification on new IP or device | Auth flow | Secondary verification is often the forgotten surface for limits |

## Probe harness

Use an account you own, a test identifier and an authorized path. Every probe sends a wrong secret,
never a candidate secret from a real password list.

```python
# /tmp/rl/threshold.py <host> <path> <body>: send N attempts, report the block index and shape.
import http.client, ssl, sys
HOST, PATH, BODY = sys.argv[1], sys.argv[2], sys.argv[3]
N, first, statuses = 60, None, []
ctx = ssl.create_default_context()
for i in range(N):
    conn = http.client.HTTPSConnection(HOST, 443, context=ctx, timeout=15)
    conn.request("POST", PATH, body=BODY,
                 headers={"Content-Type": "application/json", "User-Agent": os.environ.get("UA", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36")})
    resp = conn.getresponse()
    headers = {n.lower(): v for n, v in resp.getheaders()}
    resp.read(2048)
    statuses.append(resp.status)
    if first is None and resp.status in (403, 429):
        first = i + 1
        print("first block:", first, "retry-after:", headers.get("retry-after"))
    conn.close()
print("block index:", first, "of", N, "statuses:",
      {s: statuses.count(s) for s in set(statuses)})
```

```bash
# One attempt, with the full response, to fingerprint the block shape.
curl -sS -D - -X POST "https://app.example/api/login" \
  -H "Content-Type: application/json" -o /tmp/rl/login.body \
  --data-binary '{"username":"marcus.reed412@example.test","password":"wrong-password-1"}'
head -c 400 /tmp/rl/login.body
```

Repeat the run from a cold client (new cookie jar, new connection) before believing the first block
index. If the second run blocks at a different index, the limiter is proportional (latency, sliding
window) and the threshold is the range, not the number.

## Test 1: Measure the threshold and the block shape

The measured threshold is the unit everything else is traded against: attempts per key per window, the
window length, and what a blocked response looks like. Record all three.

```bash
curl -sS -D - -X POST "https://app.example/api/login" \
  -H "Content-Type: application/json" -o /dev/null \
  --data-binary '{"username":"marcus.reed412@example.test","password":"wrong-password-1"}'
python3 /tmp/rl/threshold.py app.example /api/login \
  '{"username":"marcus.reed412@example.test","password":"wrong-password-1"}'
```

Then measure the window and the recovery rule by retrying after a fraction of the advertised cooldown
and again after twice it; a counter that resets early is a weaker limit than it advertises.

Record the shape: attempts before block, window, recovery, and the response signature (status,
`Retry-After`, body, latency). If the block arrives after a fixed count with a fixed cooldown, the limiter is a fixed-window counter; if the count
drifts with request rate, it is a sliding window or a token bucket. The distinction decides whether the
boundary burst in Test 5 applies.

## Test 2: Discover the key by rotating one dimension

Send the same number of attempts while changing exactly one candidate key per round. The dimension
whose rotation resets the counter is the key.

```python
# /tmp/rl/key.py <host> <path>: rotate one dimension per round, count attempts until the block.
import http.client, ssl, json, sys

HOST, PATH = sys.argv[1], sys.argv[2]
USER = "marcus.reed412@example.test"
def body(u=USER):
    return json.dumps({"username": u, "password": "wrong-1"})
ROUNDS = {
    "baseline":   lambda i: (body(), {}),
    "xff":        lambda i: (body(), {"X-Forwarded-For": "203.0.113.%d" % (i % 250 + 1)}),
    "username":   lambda i: (body("marcus.reed%d@example.test" % i), {}),
}
ctx = ssl.create_default_context()
for name, make in ROUNDS.items():
    blocked = None
    for i in range(40):
        payload, extra = make(i)
        conn = http.client.HTTPSConnection(HOST, 443, context=ctx, timeout=15)
        conn.request("POST", PATH, body=payload,
                     headers={"Content-Type": "application/json", **extra})
        resp = conn.getresponse()
        resp.read(2048)
        if resp.status in (403, 429):
            blocked = i + 1
            conn.close()
            break
        conn.close()
    print(name, "blocked after", blocked, "attempts")
```

Read the matrix as a verdict: a dimension that never blocks is the key; a dimension that moves the
block later is a secondary contributor; the baseline block index is the control.

The sweep continues across header shapes, because a last-wins parser, a first-wins parser and a
proxy-chain parser differ: `X-Forwarded-For: 127.0.0.1`, `X-Forwarded-For: 203.0.113.9, 127.0.0.1`,
and `Forwarded: for=127.0.0.1;proto=https`. Rotating a header the deployment genuinely trusts is not a
bypass, it is the deployment working as designed; the finding is a header trusted while the program
expects the real client IP to be the key. Prove the trust against a second identifier (an IP echo, a
debug header) or show that the per-account counter also fires.

## Test 3: Endpoint, path, method and body variance

The same action usually exists on several surfaces, and the limit was added to one of them.

```bash
# Version and path variants.
curl -sS -o /dev/null -w "v1 %{http_code}\n" -X POST "https://app.example/api/v1/login" -H "Content-Type: application/json" --data-binary '{"username":"marcus.reed412@example.test","password":"w"}'
curl -sS -o /dev/null -w "v2 %{http_code}\n" -X POST "https://app.example/api/v2/login" -H "Content-Type: application/json" --data-binary '{"username":"marcus.reed412@example.test","password":"w"}'
curl -sS -o /dev/null -w "slash %{http_code}\n" -X POST "https://app.example/api/login/" -H "Content-Type: application/json" --data-binary '{"username":"marcus.reed412@example.test","password":"w"}'
```

Run the threshold harness against each variant and compare block indices. Continue the sweep across
legacy and mobile routes (`/api/v1/login`, `/api/v0/login`, `/api/internal/login`, `/m/login`,
`/mobile/api/login`, `/app/login`, `/rest/V1/login`, a GraphQL `mutation login`, the
`/.well-known/openid-configuration` issuer host); other hosts sharing the identity store
(`api.example`, `app.example`, `mobile-api.example`, staging); documented legacy surface
(`/swagger.json`, `/api-docs`, `/openapi.json`); body shape (JSON, form, multipart for the same field);
and identifier normalization (`admin%00`, `Admin`, trailing space, HTTP parameter pollution, array
wrap, duplicate JSON keys), where the limiter hashes the raw value and the authenticator normalizes
later. Batch surfaces (GraphQL aliases, XML-RPC multicall, a JSON array body, a bulk endpoint) matter
most because one request may carry N guesses.

Measure the batch factor: if the limiter counts requests and the handler counts operations, the
threshold multiplies by N. Prove it by sending a batch of failures and checking which one the
application evaluated, not just the status. If the batch surface is a bulk import, a search or a
lookup that returns per-item verdicts, that verdict is the oracle: one request, N answers.

## Test 4: Enforcement-layer pivot

When the 429 comes from the edge, find a route that reaches the same authorization or login logic
without the edge: the origin address, another listener, another hostname on the same backend, or a
direct internal route.

```bash
# Origin discovery is passive first: certificate transparency, historical DNS, favicon hash.
curl -sS "https://crt.sh/?q=%25.example.com&output=json" -o /tmp/rl/crt.json
jq -r '.[].name_value' /tmp/rl/crt.json | sort -u | head -40

# Then confirm an origin candidate answers for the hostname.
curl -sS -o /dev/null -w "direct %{http_code}\n" -k \
  --resolve app.example:443:203.0.113.50 "https://app.example/api/login" -X POST \
  -H "Content-Type: application/json" --data-binary '{"username":"marcus.reed412@example.test","password":"w"}'

# Backend-only routes worth a look once the origin answers.
curl -sS -o /dev/null -w "actuator %{http_code}\n" "https://app.example/actuator/health"
curl -sS -o /dev/null -w "internal %{http_code}\n" "https://app.example/_internal/status"
```

The bypass is proven when the origin answers the same action with a fresh counter while the edge keeps
returning 429.

## Test 5: Race-window amplification

A limiter that checks and then increments is not atomic. Send the burst so many attempts land inside
one window, then measure how many the backend processed. Wire-level single-packet synchronisation
belongs to `race-conditions`; this test measures attempts against the limit and uses plain threading
when precision is not the constraint.

```python
# /tmp/rl/burst.py <host> <path> <n>: N attempts as simultaneously as the runtime allows.
import http.client, ssl, sys, threading, json

HOST, PATH, N = sys.argv[1], sys.argv[2], int(sys.argv[3])
ctx = ssl.create_default_context()
results, lock = [], threading.Lock()

def one(i):
    conn = http.client.HTTPSConnection(HOST, 443, context=ctx, timeout=20)
    conn.request("POST", PATH,
                 body=json.dumps({"username": "marcus.reed412@example.test",
                                  "password": "wrong-%d" % i}),
                 headers={"Content-Type": "application/json", "User-Agent": os.environ.get("UA", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36")})
    resp = conn.getresponse()
    resp.read(2048)
    with lock:
        results.append(resp.status)
    conn.close()

threads = [threading.Thread(target=one, args=(i,)) for i in range(N)]
for th in threads:
    th.start()
for th in threads:
    th.join()
print("statuses:", {s: results.count(s) for s in set(results)})
print("processed:", sum(1 for s in results if s in (200, 302, 401)))
```

Warm the connection and the session first (one harmless request), start every thread before any
completes, and record the response order. A server that processes all N is a bypass; a server that
returns N-1 failures and one success is a race on the protected primitive, which is the better finding
and belongs to `race-conditions` and `business-logic`.



Two shapes are worth separating. A **limit race**: N attempts enter one window and the limit admits
M; the bypass factor is N/M. A **window boundary**: a fixed-window counter resets on a clock, so a burst
at the end of one window plus a burst at the start of the next gets two allowances back to back; time
the runs against the measured window from Test 1.

## Test 6: CAPTCHA and client-side gates

A captcha or a submit timer that the server never validates is a bypass, and the proof is the request
the UI would not send.

```bash
# The same attempt with the captcha field removed entirely.
curl -sS -o /tmp/rl/nocap.body -w "no-captcha %{http_code}\n" -X POST "https://app.example/api/login" \
  -H "Content-Type: application/json" \
  --data-binary '{"username":"marcus.reed412@example.test","password":"wrong-1"}'

# Replay one solved token across several attempts.
curl -sS -o /dev/null -w "replay-1 %{http_code}\n" -X POST "https://app.example/api/login" \
  -H "Content-Type: application/json" \
  --data-binary '{"username":"marcus.reed412@example.test","password":"wrong-1","g-recaptcha-response":"REPLACED_TOKEN"}'
```


Reads that turn a captcha into a bypass: the server never calls the verification API (removing the
field works); the token is accepted twice (not single-use); the site key in the page source is the
public test key, which always passes; reCAPTCHA v3 runs with a permissive score threshold; or the check
is JavaScript only. Inspect the page source and console with the browser tool, then replay by hand.
Paid solving services exist for every type; paying per solve is a cost, not a bypass, and the finding
is the missing server-side check.

## Test 7: Secondary impact proof

The bypass is only an enabler. Convert it into a measured outcome: guessed OTP, guessed reset token,
stuffed credential, enumerated user, drained coupon, or exhausted victim quota.

```python
# /tmp/rl/otp_budget.py: attempts needed vs attempts the bypass buys, for a decimal code.
import math
space, per_window, window_seconds, budget_hours = 10 ** 6, 20, 60, 24
tries = per_window * (3600 // window_seconds) * budget_hours
print("keyspace:", space, "expected tries:", space // 2, "tries per day:", tries,
      "p(guess in a day):", round(1 - math.exp(-tries / space), 6))
```


Pick the cheapest downstream primitive before spending the budget. A reset token in the response, a
weak token format, a client-trusted MFA verdict or an existing IDOR is worth more than any brute force
and belongs to `account-takeover`; a first-party coupon or referral loop belongs to `coupon-abuse`. Use
`obsidra_test_account` for the victim-side identity so the outcome is measured on an account you own.
For the enumeration oracle, compare a known-existing account with a random one: same status and
length means no oracle; a stable difference is an oracle at machine speed. For a blind outcome, mint an
`oob_create` token only if the action triggers an outbound side effect; otherwise prove the state change
in a follow-up authenticated request.

## Rate limit key-space matrix

| Key dimension | Bypass technique | Test method | Observed in |
|---|---|---|---|
| Source IPv4 | Rotate via proxy pool, Tor or cloud IPs | Hit the limit, change IP, retry | Login limits bypassed by IP rotation |
| Source IPv6 | Rotate low 64 bits of a /64 prefix | Bind a random IPv6 per request | A cloud provider keyed on /128 while customers hold a /64 |
| Session cookie | Drop or rotate the cookie between attempts | Clear cookies after the limit, resend | A fix-bypass that rotated the session key |
| Device ID | Reuse one device ID across many targets (aggregation inversion) | Issue codes for many accounts on one ID | A social platform's mass OTP attempt |
| Target phone | Exhaust the victim's quota from your session | Send resend-OTP with the victim's number | A commerce platform's lockout DoS |
| API key or OAuth client ID | Register many free-tier apps, rotate client IDs | Check whether app creation is unlimited | Common in SaaS platforms with free developer tiers |
| Request path | `/login` vs `/Login` vs `/login/` vs `/login?x=1` | Vary case, slash, query, double-encode | Public path-bypass write-ups |
| HTTP method | `POST` limited but `PUT`/`PATCH` reach the handler | Switch method on the same endpoint | Django and Express method-agnostic views |
| Per-request count | Batch N operations in one request (GraphQL aliases, XML-RPC multicall, JSON array) | Send N mutations per POST | A WordPress xmlrpc multicall login batch |
| CSRF or nonce token | Each fresh token resets the counter | Fetch a page per attempt, use a fresh nonce | Common in WordPress and legacy PHP applications |
| Identifier normalization | `admin%00`, `Admin`, trailing space, HPP, array wrap as different keys | Null byte, case, duplicate parameter | A social platform's email confirmation brute force |
| Rate limit placement | The error leaks state before the limit fires | Compare "invalid user" with "wrong password" before 429 | Registration and reset enumeration |

## Endpoint-specific patterns

| Endpoint type | Common key | Typical bypass | Impact when bypassed |
|---|---|---|---|
| Login (`/login`, `/oauth/token`) | IP or session | Mobile API or OAuth token endpoint lacks web limits | Credential stuffing to ATO |
| OTP verify | Per account, lenient threshold | Enough attempts per minute over days | 2FA brute force on a 6-digit TOTP |
| Password reset send | Per requester IP | Header spoof plus rotation, or a parallel surface | Email or SMS bombing, reset-token enumeration |
| Email confirmation code | None, sometimes | Direct brute force of a 6-digit code | Email hijack across products |
| Promo or referral redeem | Per IP | Rotate IPs, enumerate a short code space | Financial loss from harvested codes |
| Account registration | CAPTCHA only | Remove the CAPTCHA field, replay a token, test sitekey | Mass fake accounts, referral abuse |
| SMS resend or OTP send | Per phone number (wrong key) | Spend the victim's quota from your session | Lockout DoS for a fixed period |
| Step-up challenge | None | Brute force the secondary factor | ATO through secondary auth |
| API key regeneration | None | Rapid regeneration, harvest keys | Key prediction when the PRNG is weak |
| GraphQL mutations (batched) | Per request | N login mutations per request via aliases | N-fold amplification of brute force |

## CAPTCHA bypass matrix

| CAPTCHA type | Bypass | How to test | Precondition |
|---|---|---|---|
| reCAPTCHA v2 | Remove `g-recaptcha-response` entirely | Intercept, delete the field, forward | Server never calls siteverify |
| reCAPTCHA v2 | Replay a solved token before expiry (about two minutes) | Solve once, reuse the token | Server does not check single-use |
| reCAPTCHA v2 | Public test sitekey left in production | Compare the page sitekey with the known test key | Staging configuration deployed to production |
| reCAPTCHA v3 | Score threshold too low (0.1 to 0.3) | Submit from a headless browser, check the action proceeds | Default or misconfigured threshold |
| hCaptcha | Solve through a paid solving API | Integrate the solver into the loop | Always works; adds cost, not a bypass |
| Any captcha | HTTP method switch (`POST` limited, `PUT` or `GET` not) | Change the method | Different code path skips the check |
| Any captcha | Client-side validation only | Disable JavaScript, replay without the field | Custom captcha with no server verify |
| Any captcha | Triggered only above the limit threshold | Stay below the threshold with key rotation | Captcha is defense-after-limit, not instead-of |

## Defense-bypass pairs

| Defense | Specific bypass | Seen in |
|---|---|---|
| Per-IP limit | IPv6 /64 rotation, or XFF spoof when the header is trusted | Cloud storage provider keyed on /128 |
| Per-account lockout | Trigger the lockout on the victim's account (DoS) | A social platform's failed-login lockout |
| Login lockout on web | Mobile token endpoint lacks the lockout | Mobile API of a delivery platform |
| Limit added in a fix | Rotate the patched key dimension (cookie, IP, UA) | Commerce fix-bypass by rotating session cookies |
| Per-request limit | Batch N operations in one request (multicall, GraphQL) | WordPress xmlrpc multicall |
| CAPTCHA gate | Remove the parameter from the request | Exchange accepted signup without captcha |
| Account-based limit | Register many throwaway accounts, spray one password each | Reverse brute force and password spraying |
| Limit on the main login | State confusion reaches an alternate login page without limits | Email-change edge case reaching an unprotected login |
| TOTP rate limit | Enough attempts per minute over days becomes probable | A code host's 6-digit TOTP |
| Per-device limit | Scale targets so the probability inverts | Social platform's cross-account OTP attempt |
| Token-based limit | Fetch N fresh tokens and use one per attempt | Apps issuing a CSRF token per page load |

## Chain to impact

| Chain | Steps | Impact |
|---|---|---|
| Header spoof then brute force then weak password | Spoof the IP key, run a credential list | Account takeover |
| Mobile endpoint then no limit then credential stuff | Proxy the mobile app, find the token endpoint, run breach credentials | Mass ATO |
| Aggregation inversion then OTP across many accounts | Issue codes for many accounts on one device ID, search the space | Million-account compromise in minutes |
| No limit then promo enumeration then financial loss | Iterate a short code space, harvest valid codes | Direct revenue loss at scale |
| Lockout DoS then social engineering then reset | Lock the target, call support claiming a lockout | ATO by social engineering |
| Batch operation then parameter coercion | Send many tokens in one request through an array parameter | Orders of magnitude speedup |
| State confusion then alternate login | Trigger an edge-case redirect to an unprotected login | ATO through a hidden page |
| IPv6 rotation then unlimited login | Rotate the low 64 bits, each request a new address | Unlimited brute force from a residential line |
| Race window then coupon double redeem | Fire N redemptions inside one window | One code redeemed many times |
| Client-only gate then scripted request | Skip the UI timer or captcha with curl | The protected primitive runs at machine speed |

The chain table doubles as the impact section: the impact of a bypass is the row you can finish, and
the bypass alone is never the finding.

## Decision tree

```
Start: a protected primitive returns 429, 403, captcha, or a delay.
|
+- Measure the threshold (Test 1): attempts, window, recovery, block signature.
|   +- Deterministic count and cooldown -> fixed-window counter.
|   +- Drifts with rate -> sliding window or token bucket; test the boundary burst.
|   +- No block within a sane budget -> no effective limit; go to Test 7.
|
+- Does rotating one dimension reset the counter (Test 2)?
|   +- Yes -> that dimension is the key. Verify trust, then rotate at scale.
|   +- No dimension resets -> key is composite or server-side identity.
|       +- Test 3: alternate surfaces (mobile, legacy, GraphQL, method, batch).
|       +- Test 4: alternate enforcement layer (origin, listener, hostname).
|       +- Test 5: race window; if attempts enter one window, measure the factor.
|
+- Is the gate a captcha or client-side timer (Test 6)?
|   +- Remove or replay the token; if the action proceeds, the gate is cosmetic.
|   +- If the server verifies, the gate is real; look for another surface (Test 3).
|
+- Convert to impact (Test 7):
|   +- Cheaper primitive available first? Reset token in response, MFA verdict in
|   |   client, IDOR, weak token format -> account-takeover; do not spend a budget.
|   +- OTP or code guess -> compute keyspace and expected tries; report measured
|   |   probability for the observed budget, not "brute-forceable".
|   +- Coupon or referral loop -> coupon-abuse owns the value proof.
|   +- Victim quota exhaustion -> lockout DoS; measure duration and recovery.
|
+- Cannot convert to impact? -> Informational. Record the threshold and stop.
```

## Validation

1. Show the baseline: N requests, the block index, the block shape and the window.
2. Show the bypass: the same requests after the key, layer or endpoint change, with no block for at
   least 10 times the baseline N, and the rotation actually shown (not inferred).
3. Show the downstream impact with the account, order or state you own, and state the attempt budget
   that produced it.
4. Provide a reproducible command or script and the response samples for each control and test run.
5. State the enforcement layer that was bypassed (edge, gateway, application, client) so the fix has a
   landing zone.

## False positives

- A "limit" that is load shedding under a traffic spike, not a security control: check whether the
  same response appears on non-sensitive endpoints.
- A counter that resets after a cooldown the program publishes as expected.
- A public, unauthenticated, idempotent endpoint with no secondary impact.
- A demo or staging environment where limits are disabled by configuration; prove production or do not
  report.
- `X-Forwarded-For` bypass on an endpoint where the app trusts the header by design: show the real
  per-username counter also fires before claiming a bypass.
- A 429 from a third party (WAF, CDN) the program does not own: check headers and scope.
- The protected primitive is not actually protected by the limit (for example, a login with a second
  unthrottled factor): report the surface, not the math.
- A bypass buying fewer attempts than the primitive needs inside its expiry: compute the budget first.

## Evidence bar

| Claim | Minimum evidence | Reject when |
|---|---|---|
| A limit exists and its threshold | Baseline attempt series with block index, window and block shape | A single 429 or a UI claim without measurement |
| The key is X | One-variable rotation showing the counter resets only for X | A header sent once and an assumption about the parser |
| The bypass works | Same budget with the rotation shown, at least 10 times baseline, no block | A single request that happened not to be blocked |
| The primitive is protected by the limit | The blocked response for the protected action, and the same action succeeding after bypass | A bypass on an endpoint with no sensitive effect |
| Downstream impact | State change on an account, order or quota you own, plus the attempt budget | A probability calculation with no observed outcome |
| Enforcement layer | Headers and behavior identifying edge, gateway or app | A 429 of unknown origin |

## Platform execution path

1. `chain-building` with `vulnclass="rate-limiting-bypass"` for the chain skeleton and proof bar.
2. `program_intel` with `action="scope"`, `platform` and `handle` to confirm the host is in scope and
   authentication testing is not excluded; `action="detail"` when severity is contested.
3. `traffic_search` with `host` and `body_contains` (the 429 body, `Retry-After`, the path) to find
   captured attempts; `traffic_get` with the row `id` for the control and test pair. Reuse first.
4. `obsidra_test_account`: `action="plan"` with `host` or `signup_url` makes no requests;
   `action="register"` with `max_accounts=2` creates the target account and a control; `action="lease"`
   with `owner` and `slots` reserves them; `action="verify"` or `action="email_check"` reads the
   verification artifact. Secrets stay hidden unless `reveal=true`.
5. `browser_session` when the gate is a captcha or client-side timer: `action="open"`, `action=
   "navigate"`, `action="checkpoint"` and `action="screenshot"` for page state and console,
   `action="har"` when the UI request differs from the API request.
6. `oob_create` only when the outcome is blind: read `configured`, embed `url` or `token.host_hint` in
   the field the primitive controls, then `oob_hits` with `token`, `after_id` and `wait_seconds`. An OTP
   or coupon outcome is normally proven in band.
7. `record_fact` once per host and key: `summary` the key, threshold and bypass factor, `detail` the
   block shape, rotation and attempt budget, `evidence` one line with block indices, `confidence`
   `observed` or `inferred`; failed rotations go in `facts[]` as one negative.
8. `report_finding` with `vulnclass="rate-limiting-bypass"`, `name` a title within 96 characters,
   `severity`, `summary`, `evidence` (baseline block, bypass series, impact state), `description` the
   failing key or layer, `impact` the primitive reached with its measured budget, `remediation` (a
   server-side counter on the identity that matters, atomic increment, combined keys, uniform block
   shape), `asset_ids`, `intent_id`, `traffic_refs` roles `baseline` and `proof`.
9. `bind_finding_traffic` with the standalone `finding_id` and verified refs; then
   `get_finding_traffic` and `update_finding_report` with the `evidence_version` you read.
10. `honeypot_check` before a rotation sweep; `set_finding_triage` when the program classifies
    rate-limit issues differently from the primitive; `prove_goal` or `goal_met` only when the
    downstream primitive actually executed.

## Corpus basis

The corpus has no record whose class is rate-limit bypass. That is a coverage fact, not a reason to
invent one; each mechanism transfers from a record that establishes the same primitive elsewhere.

| Id | What it establishes here |
|---|---|
| `synack-067` | Balance validation and mutation were separate, so concurrent requests each validated the same pre-state. Basis of Test 5. |
| `vendor-022` | Validation and update in separate statements, all concurrent readers seeing one pre-state. Basis of the race factor and of why a per-request 429 proves nothing. |
| `vendor-021` | A protected backend is reachable through a less restricted rule, listener or origin. Basis of Test 4. |
| `synack-024` | Filters are keyed on parts of a request, so an unkeyed part is the injection point. Basis of the one-variable key discovery. |
| `synack-044` | One backend behind many hand-rolled front ends, with path trimming reaching the real handler. Basis of Test 3. |
| `synack-049` | Authorization enforced only in the client, with a route guard and a storage flag deciding access. Basis of Test 6. |
| `synack-052` | The OTP verdict was returned to the client and never recorded server-side. Basis of the OTP budget and follow-up proof. |
| `synack-019` | Cheap ATO entry points, including a reset token returned in the response. Basis of looking for a cheaper primitive before spending a budget. |
| `vendor-005` | Side channels are a core primitive, and a blind bug with no output is reportable through a channel. Basis of the timing, length and state oracles. |
| `vendor-026` | "Probably not exploitable" is a bet on validation cost, not a verdict. Basis of the evidence bar. |
| `synack-064` | Three boring defects stacking into resource exhaustion with no per-IP cap. Basis of quota exhaustion and lockout DoS. |
| `synack-066` | A predictable counter plus a sibling endpoint without an ownership check. Basis of the token-entropy math and the sibling-endpoint sweep. |

## Pro tips

1. Measure before you bypass: threshold, window and block shape. A limit you have not measured cannot be
   bypassed, only guessed at, and rotating one dimension at a time keeps the result attributable.
2. Check the cheapest ATO primitive before brute force: a token in the response, a client-trusted MFA
   verdict, a weak token format or an IDOR ends the search faster than any attempt budget.
3. HTTP/2 single-packet synchronisation wins on check-then-act limiters even when the limit reads one
   per second; the engine and the discipline live in `race-conditions`.
4. Rotate IP and User-Agent together when the WAF correlates the pair, and IP alone when the key is
   clearly an address. Check `Retry-After: 0` and small values, which some clients treat as retry now.
5. Mobile endpoints assume a trusted client and often carry weaker limits; compare the app traffic with
   the web endpoint. GraphQL batching sends N operations in one request, so count operations.
6. After any fix is deployed, retest by rotating each key dimension: fix-bypass is its own finding and
   the fix usually patches one dimension. State the enforcement layer in the report.
7. Array parameter coercion (`token[]=a&token[]=b`) can turn one request into thousands of token checks
   in ORMs that build an IN clause; measure the amplification.
8. A limit keyed on the target rather than the requester is a DoS vector: exhaust the victim's SMS or
   reset quota from your own session and measure the lockout. A limit keyed on IPv6 /128 hands a
   customer with a /64 unlimited keys.
9. Error responses that leak validation state before the limit fires are enumeration oracles. When one
   endpoint is limited, sweep every parallel endpoint (web, mobile, REST, GraphQL, v1, v2, internal,
   WebDAV, SAML).

## Summary

A rate limit is defense in depth, never the protection itself. Measure the threshold, find the key,
change the enforcement layer or compress time, then prove the primitive the limit was supposed to
bound. The bypass is the root cause; the state change on an account you own is the finding. State the
budget in the report, because a bypass that cannot reach the primitive's keyspace within its expiry is
a negative result, not a finding.
