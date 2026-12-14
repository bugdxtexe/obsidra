---
name: timing-side-channels
description: Use when authentication, reset, lookup, or comparison logic is observable through response time and a secret-dependent branch is plausible, to test whether timing leaks the branch.
category: vulnerabilities
---

# Timing side channels

A timing oracle turns a secret-dependent comparison into a measurable difference.
The trap is measurement: jitter, caching, and shared infrastructure produce
differences that are not the vulnerability. Prove the distribution, not one slow
response.

## When this applies

- Login, password reset, token lookup, coupon validation, or username discovery
  returns slightly different work for valid and invalid inputs.
- A response-time difference is visible across repeated requests from the same
  client and connection shape.
- The target sets consistent cache headers, or the test can bypass caches.

## What you are testing

1. Whether a valid identifier (user, token, coupon) takes measurably longer than
   an invalid one because of a database lookup, hash, or branch.
2. Whether the difference survives randomization and is large enough to classify
   a single request.
3. Whether the oracle reveals data (username existence, token prefix) or only a
   coarse state.

## Test patterns

- **Interleaved sampling:** alternate valid/invalid inputs in random order; use
  many samples per class and compare medians and confidence intervals. A control
  with two invalid inputs measures baseline noise.
- **Length and work:** test inputs that trigger different comparison lengths or
  parsing paths; compare distributions rather than maxima.
- **Cache control:** repeat with a cache-busting query and with `Cache-Control:
  no-store` requests. A difference that disappears is caching, not timing.
- **Remote vs local:** measure from the same network position for both classes;
  a CDN or anycast difference invalidates the comparison.

## Evidence to capture

- Sample counts, medians, and a confidence interval per class.
- The request pairs and the exact inputs used.
- A second run at a different time, or a statistical test showing separation.
- The inferred branch and the data it reveals.

## False positives and stop conditions

- A single fast or slow response is noise.
- A difference explained by response size, compression, or caching is a
  different channel.
- If classification needs thousands of requests or degrades service, report the
  measurable difference and the cost, not a practical exploit.
- Stop if the only way to amplify the signal is a request flood.

## Primary sources

- [Exposing Private Information by Timing Web Applications](https://crypto.stanford.edu/~dabo/pubs/abstracts/webtiming.html) — Stanford.
- [Username Enumeration Timing Attacks](https://www.sensepost.com/blog/1303.html) — SensePost.
- [On Race Vulnerabilities in Web Applications](https://roberto.greyhats.it/pubs/dimva08-web.pdf) — DIMVA.

## Protocol Model

A timing side channel leaks a secret through the time a comparison takes. The
classic shapes:

- **String comparison.** `==` stops at the first different byte; a longer
  match takes longer.
- **Password hash.** A valid user computes a hash; a missing user returns
  early.
- **Token lookup.** A token that exists is compared; a missing one is not.
- **Cache.** A cached response is faster than a miss.
- **Crypto.** A non-constant-time MAC or RSA operation leaks bits.

Remote timing is noisy. The signal must be larger than the jitter, and the
attacker needs many samples.

## Attack Shapes

1. **User enumeration.** A valid user takes longer because the password hash
   runs.
2. **Token enumeration.** A prefix that matches takes longer.
3. **Password reset.** A valid email triggers a mail send.
4. **API key.** A valid prefix is compared longer.
5. **Cache.** A hit is faster than a miss.

## Probes

| Probe | Request | Control | What it proves |
| --- | --- | --- | --- |
| Login | valid user + wrong pass | missing user | The hash runs only for valid |
| Token | prefix match vs mismatch | random | The compare is early-exit |
| Reset | valid email | missing | The mail path runs |
| API key | valid prefix | random | The compare leaks |
| Cache | warm vs cold | cold | The cache is observable |

## Statistics

- Send 20-50 samples per case.
- Use the same connection and TLS session.
- Compare medians, not means.
- Remove outliers above 3× the median.
- A difference under 10 ms is usually noise.
- A consistent separation is the oracle.

## Payloads

```bash
for i in $(seq 1 50); do
  curl -s -o /dev/null -w "%{time_total}\n"     -X POST https://target/login -d 'user=known&pass=x'
done
```

```python
# Compare two distributions
import statistics
print(statistics.median(valid), statistics.median(missing))
```

## Login Timing

- A valid user hashes the password; a missing user returns early.
- A dummy hash for missing users equalizes the time.
- A rate limit can hide the signal.
- A CAPTCHA can hide the signal.
- A lockout can hide the signal.

## Token Comparison

- `==` on strings stops at the first difference.
- A constant-time compare removes the signal.
- A hash of the token removes the prefix signal.
- A database lookup is usually constant-ish.
- A cache hit is a different signal.

## Crypto Timing

- A non-constant-time MAC comparison leaks bytes.
- RSA padding errors can leak through timing.
- AES-NI is constant-time; table-based AES is not.
- A remote crypto oracle needs many samples.
- A local attacker is stronger.

## Detection Engineering

- A login response time that differs for valid users.
- A token check that is faster for a wrong prefix.
- A reset that sends mail only for valid addresses.
- A cache hit/miss difference.
- A crypto library warning.

## Remediation

- Use a constant-time compare for secrets.
- Hash the password for missing users (dummy hash).
- Add a random delay to auth responses.
- Rate-limit and CAPTCHA.
- Use a vetted crypto library.
- Add a timing test with a distribution.

## Case Shapes

- **Login.** A valid user takes 200 ms; a missing user 20 ms.
- **API key.** A valid prefix takes longer.
- **Reset.** A valid email triggers a mail send.
- **Cache.** A hit is 5 ms; a miss 50 ms.
- **MAC.** A byte-by-byte comparison leaks.

## Checklist

1. Identify the secret comparison.
2. Send 50 samples per case.
3. Compare medians.
4. Remove outliers.
5. Confirm the separation.
6. Record the distribution.

## Variants

- **Local.** A local attacker has less noise.
- **Remote.** A remote attacker needs many samples.
- **Cache.** A shared cache is observable.
- **Crypto.** A library-specific issue.

## Evidence

- The requests and timings.
- The medians.
- The control.
- The environment.
- The sample count.

## Lab

Use a local service with a deliberate early return. Measure 50 samples.

## Measurement Details

- Use a single keep-alive connection.
- Warm up the server with 5 requests.
- Randomize the order of the two cases.
- Record the full distribution.
- Compare the 25th, 50th, and 75th percentiles.
- Repeat on a second day.

A single request is not a measurement.

## Login Deep Dive

- The server looks up the user.
- If missing, it returns early.
- If valid, it hashes the password.
- The hash is the dominant cost.
- A dummy hash equalizes it.
- A rate limit hides it.
- A CAPTCHA hides it.

## Token Deep Dive

- The server compares the token to a stored value.
- A byte comparison stops at the first difference.
- A prefix that matches takes longer.
- A constant-time compare removes it.
- A hash lookup is constant-ish.
- A cache hit is a different signal.

## Cache Deep Dive

- A warm cache is faster than a cold one.
- A cache key that includes the user is not shared.
- A shared cache leaks the presence of a resource.
- A CDN can be probed from a different region.
- A cache timing oracle is weaker than a content oracle.

## Crypto Deep Dive

- A MAC comparison must be constant-time.
- A table-based AES is vulnerable to cache timing.
- AES-NI is constant-time.
- RSA padding errors can leak.
- A remote crypto oracle needs many samples.
- A local attacker is stronger.

## More Cases

- **API key.** A valid prefix is compared longer.
- **Password reset.** A valid email triggers a mail send.
- **Username.** A valid user takes longer.
- **Session.** A valid session is looked up.
- **Cache.** A hit is faster.

## Final Checklist

- The secret comparison is identified.
- The sample size is 50.
- The medians differ.
- The outliers are removed.
- The control is stable.
- The environment is recorded.
- The oracle is reproducible.

## More Probes

- A valid user with a wrong password.
- A missing user with a wrong password.
- A valid token prefix.
- A wrong token prefix.
- A valid reset email.
- A missing reset email.
- A warm and a cold cache.

## More Remediation

- Use `hmac.compare_digest` or an equivalent.
- Hash the password for missing users.
- Add a small random delay.
- Rate-limit auth endpoints.
- Use a vetted crypto library.
- Add a timing regression test.

## More Evidence

- The request and the timing.
- The median and the percentiles.
- The control.
- The sample size.
- The environment.

## More Field Notes

- A single request is not a measurement.
- A 10 ms difference is usually noise.
- A 100 ms difference is a signal.
- A rate limit is a control.
- A CAPTCHA is a control.

## More Variants

- **Local.** Less noise.
- **Remote.** More samples.
- **Cache.** Shared cache.
- **Crypto.** Library-specific.
- **Network.** Jitter.

## Limits

- One reproducible distribution is enough.
- One account is enough.
- One token is enough.

## More Measurement

- Use a single connection.
- Warm up the server.
- Randomize the order.
- Record the full distribution.
- Compare percentiles.
- Repeat on a second day.

## More Cases

- **Login.** A valid user hashes; a missing user returns.
- **Reset.** A valid email sends mail.
- **API key.** A valid prefix compares longer.
- **Session.** A valid session is looked up.
- **Cache.** A hit is faster.

## More Remediation

- Constant-time compare.
- Dummy hash.
- Random delay.
- Rate limit.
- Vetted crypto.
- Timing test.

## Final Checklist

- The comparison is identified.
- The sample size is 50.
- The medians differ.
- The outliers are removed.
- The control is stable.
- The environment is recorded.
- The oracle is reproducible.

## Limits

- One distribution is enough.
- One account is enough.
- One token is enough.

## Final Notes

- A timing oracle is a measurement, not a single request.
- A median difference is the signal.
- A 10 ms difference is usually noise.
- A 100 ms difference is a signal.
- A rate limit is a control.
- A constant-time compare is the fix.

## More Evidence

- The request and the timing.
- The median and the percentiles.
- The control.
- The sample size.
- The environment.
- The repeat.
- A timing oracle is a measurement.
- A median difference is the signal.
- A 10 ms difference is noise.
- A 100 ms difference is a signal.
- A rate limit is a control.
- A constant-time compare is the fix.
- A dummy hash is the fix.
- A random delay is a mitigation.

## Final Checklist

- The comparison is identified.
- The sample size is 50.
- The medians differ.
- The outliers are removed.
- The control is stable.
- The environment is recorded.
- The oracle is reproducible.
- The fix is known.
- The comparison is identified.
- The sample size is 50.
- The medians differ.
- The control is stable.
- The fix is known.
- The comparison is identified.
- The sample size is 50.
- The comparison is identified.
- The sample size is 50.
