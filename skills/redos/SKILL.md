---
name: redos
category: vulnerabilities
aliases: ["regex_dos", "catastrophic_backtracking", "cwe-1333"]
description: Regex backtracking that turns a short input into CPU exhaustion
depends_on: []
---

# ReDoS

ReDoS is a regular expression that backtracks exponentially on a crafted
input. The regex is usually a validation rule; the input is a short string.
The impact is CPU exhaustion on the server, a worker, or the client. A single
request is not proof; the growth curve is.

## When This Applies

Use this file when any of these are true:

- The application validates an email, URL, filename, phone, or slug with a
  regex.
- A search or filter endpoint parses a pattern or a query string.
- A WAF, a router, or a content scanner uses a regex on user input.
- A client-side form validates with a regex.
- The regex has nested quantifiers, overlapping alternation, or a backreference.
- The input length is unbounded.

## Mechanics and Parser Model

Backtracking engines try alternatives. A pattern like:

```text
^(a+)+$
```

on `aaaaaaaaaaaaaaaaaaaaaaaaaaaa!` explores exponentially many ways to split
the `a` run before failing. A pattern like:

```text
(a|aa)+$
```

has two ways to consume each `a`, so the number of paths doubles with the
input.

| Pattern shape | Why it explodes |
| --- | --- |
| `(a+)+` | Nested quantifier over the same characters |
| `(a|aa)+` | Ambiguous alternation |
| `(.*a){n}` | Repeated wildcard with a suffix |
| `(\w+\s?)+` | Overlapping character classes |
| `^(a+)+@example\.com$` | Anchor plus nested quantifier |

Engine differences:

| Engine | Behavior |
| --- | --- |
| PCRE / PHP | Backtracking; vulnerable |
| Java `java.util.regex` | Backtracking; vulnerable |
| Python `re` | Backtracking; vulnerable |
| JavaScript | Backtracking; vulnerable |
| .NET | Backtracking; can time out |
| Go `regexp` (RE2) | Linear; not vulnerable |
| Rust `regex` | Linear; not vulnerable |

The input length needed grows with the pattern. A 20-character input may be
enough for `(a+)+$`; a 50-character input may freeze a worker for minutes.

How to measure:

1. Pick a length that is clearly below the cap.
2. Send the payload with an invalid suffix.
3. Record server-side time for 10, 15, 20, 25 characters.
4. Compare with a control of the same length.
5. Watch CPU and the worker pool, not just the response time.
6. Stop at a few seconds; do not exhaust a production worker.

Regex review:

- Nested quantifiers: `(a+)+`, `(a*)*`, `(a+)*`.
- Overlapping alternation: `(a|aa)+`.
- Repeated wildcard with a suffix: `(.*a){n}`.
- Backreferences: `(a+)\1`.
- Anchors that force a full scan: `^...$` on a long string.
- User-controlled regex: the pattern itself is attacker input.

The suffix matters. A valid string may return quickly because the engine
finds a match early; an invalid suffix forces every path to fail. The
classic payload is a long run of `a` followed by `!`, not a long valid email.

## Target Signals

- A validation error appears only after a delay.
- The endpoint accepts a free-form string and returns a regex error.
- CPU spikes correlate with a specific field.
- The regex is visible in a client bundle or an open-source repo.
- The server has a timeout and returns 504 on long inputs.
- The input length is capped at a value that still allows exponential growth.

## Probes

Measure the time for increasing input lengths with a fixed suffix.

| Probe | Input | Control | What it proves |
| --- | --- | --- | --- |
| Nested quantifier | `a` × 20 + `!` | `a` × 20 | Time grows with length |
| Alternation | `a` × 20 + `!` | `a` × 20 | The branch count explodes |
| Suffix mismatch | valid prefix, invalid suffix | valid input | The failure triggers backtracking |
| Length curve | 10, 15, 20, 25 | small input | Exponential growth |
| Engine check | send a ReDoS payload to a Go endpoint | linear | The engine is safe |
| CPU observation | watch worker CPU | idle | The server is busy |

Stop at a few seconds, not minutes. A production worker can be exhausted by
one request; do not hold it.

Test plan:

1. Identify the field and the regex, if visible.
2. Send a short valid input; record the baseline.
3. Send increasing lengths with an invalid suffix.
4. Compare the curve; a linear response is not ReDoS.
5. Check the engine and the input cap.
6. Stop at the first exponential step.

## Payload Variants

```text
aaaaaaaaaaaaaaaaaaaaaaaaaaaa!
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!
```

```text
aaaaaaaaaaaaaaaaaaaaaaaaaaaa@example.com
aaaaaaaaaaaaaaaaaaaaaaaaaaaa@example.com!
```

Pattern-specific:

```text
^(a+)+$
^(a|aa)+$
^([a-zA-Z]+)*$
^(\w+\s?)*$
```

## Deployment Matrix

| Stack | Engine | Practical difference |
| --- | --- | --- |
| PHP | PCRE | `pcre.backtrack_limit` may cap |
| Java | `java.util.regex` | No default timeout |
| Python | `re` | No default timeout |
| Node | V8 regex | Event loop blocked |
| .NET | `Regex` | `MatchTimeout` can cap |
| Go | RE2 | Linear; not vulnerable |
| Rust | `regex` crate | Linear; not vulnerable |

## Proof Minimum

A triager accepts this class only with:

1. The exact input and the pattern, if known.
2. A control input of the same length that returns quickly.
3. A time curve: 10, 15, 20, 25 characters.
4. The server-side effect: CPU, latency, or a timeout.
5. The endpoint and the field.
6. The engine and version, if known.

A single slow request is not proof. Show the growth and the repeat.

## False-Positive Traps

- **Network latency.** A slow request may be the network; measure
  server-side time.
- **Rate limit.** A 429 is the defense, not the bug.
- **Input cap.** A 20-character cap may prevent the exponential case.
- **Timeout.** A 504 means the server limited the damage; the bug may still
  be reachable at a smaller length.
- **Linear engine.** Go and Rust `regex` are not vulnerable.
- **Cache.** A cached slow response is not a new computation.

## Impact Ceiling

This class reaches:

- CPU exhaustion on a worker or a function.
- Latency for other users sharing the worker.
- A denial of service with a small number of requests.
- Client-side freeze in a browser or a mobile app.

It does not reach code execution. The ceiling is availability; state the
requests per second needed and the recovery time.

Severity depends on the worker. A single-threaded Node process freezes on one
request; a pool with 100 workers needs more. A serverless function bills for
the time and may hit a concurrency cap. Report the pool size and the
requests needed.

## Chains

- **ReDoS -> worker exhaustion.** A few requests saturate the pool; other
  requests time out.
- **ReDoS -> cost amplification.** A serverless function bills for the
  execution time.
- **Client ReDoS -> UI freeze.** A browser regex blocks the main thread.
- **ReDoS -> WAF bypass.** A WAF regex is busy; other requests pass.

## Disclosed Anchors

- CWE-1333: Inefficient Regular Expression Complexity.
- CWE-400: Uncontrolled Resource Consumption.
- OWASP ReDoS: pattern shapes and engine differences.
- OWASP WSTG-INPV-13: Testing for ReDoS.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Linear engine.** RE2 or Rust regex; no backtracking.
- **Timeout.** The server kills the regex after 100 ms; the bug is bounded.
- **Input cap.** The field limits length before the regex.
- **Rate limit.** A few requests are allowed; the pool survives.
- **WAF.** The payload is blocked before the regex.
- **Caching.** The result is cached; the regex runs once.
- **Timeout.** The engine has a match timeout; the bug is bounded.
- **Input cap.** The field truncates before the regex; the exponential case
  is unreachable.
- **Linear engine.** Go or Rust regex; no backtracking.
- **Prefix match.** A valid prefix returns early; the invalid suffix is the
  trigger.
- **WAF.** A payload-length rule blocks the long string.
- **Worker isolation.** A separate worker per request bounds the blast
  radius.

## When Not to Use

- The engine is linear (Go, Rust).
- The input is capped below the exponential threshold.
- The regex is simple and has no nested quantifier.
- The program excludes availability testing.
- The endpoint is a static mock with no regex.
- The input is a fixed enum or a number; no attacker-controlled string.
- The regex is simple and the engine is linear.
- The input is validated by a non-regex parser.
- The regex is a compiled, reviewed pattern with a length cap.
- The engine is linear and no backtracking is possible.
- The server has a per-request CPU budget and a timeout.
- The endpoint is behind a rate limiter that counts the requests.

## Detection Engineering

- A response time that grows with input length.
- A regex error or a timeout.
- A CPU spike correlated with a field.
- A client-side freeze.
- A WAF regex with a long input.

## Remediation

- Use a linear engine (RE2, Rust regex) where possible.
- Cap the input length before the regex.
- Rewrite nested quantifiers.
- Add a match timeout.
- Add a ReDoS test with a length curve.
- Avoid user-supplied regex.

## Tooling and Lab

```bash
python -c "import re; re.match(r'^(a+)+$', 'a'*30+'!')"
```

Use a local service and measure 10/15/20/25 characters.

## Case Shapes

- **Email.** A nested quantifier on a long local part.
- **URL.** A regex on a long query string.
- **Search.** A user-supplied pattern.
- **WAF.** A regex on a header.
- **Client.** A browser regex freezes the UI.

## Operator Checklist

1. Identify the field and the regex.
2. Measure the baseline.
3. Increase the length with an invalid suffix.
4. Compare the curve.
5. Record the engine and the cap.
6. Stop at the first exponential step.

## Variant Notes

- **Engine.** Go/Rust are linear.
- **Timeout.** A bounded regex is a control.
- **Input cap.** A short cap is a control.
- **Rate limit.** A 429 is the defense.
- **Client.** The freeze is local.

## Evidence Details

- The input and the pattern.
- The time curve.
- The control.
- The engine and version.
- The server resource.

## Pattern Review

- Nested quantifiers.
- Overlapping alternation.
- Repeated wildcard with a suffix.
- Backreferences.
- Anchors on a long string.
- User-supplied patterns.

## Engine Review

- PCRE, Java, Python, JS: backtracking.
- Go, Rust: linear.
- .NET: timeout option.
- A WAF regex is a separate engine.

## Final Checks

- The pattern is vulnerable.
- The input reaches it.
- The length is under the cap.
- The curve is exponential.
- The engine is backtracking.

## Remediation Examples

```python
# Linear engine
import re2
re2.match(r"^(a+)+$", value)
```

```python
# Input cap
value = value[:100]
```

## Lab Notes

Use a local service and measure 10/15/20/25 characters.

## Field Notes

- A linear engine is a control.
- A timeout is a control.
- An input cap is a control.
- A rate limit is the defense.
- A client freeze is local.

## Limits

- One curve is enough.
- One worker exhaustion is enough.
- One request is not enough.

## Final Checklist

- The pattern is vulnerable.
- The input reaches it.
- The length is under the cap.
- The curve is exponential.
- The engine is backtracking.
- The server is affected.
- The client is affected.

## Evidence

- The input and the pattern.
- The time curve.
- The control.
- The engine and version.
- The server resource.
- A linear engine is a control.
- A timeout is a control.
- An input cap is a control.
- A rate limit is the defense.
- A client freeze is local.
- A curve is the proof.
- A single request is not.
- A worker exhaustion is the impact.
- A linear engine is a control.
- A timeout is a control.
- An input cap is a control.
- A rate limit is the defense.
- A client freeze is local.
- A curve is the proof.
- A linear engine is a control.
- A timeout is a control.
- An input cap is a control.
- A linear engine is a control.
- A timeout is a control.
