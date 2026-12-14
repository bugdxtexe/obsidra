---
name: url-parser-confusion
category: vulnerabilities
description: Prove a security-relevant divergence between two URL parsers (validator/proxy/browser/server).
---

# URL parser confusion

Prove a security-relevant divergence between two URL parsers (validator/proxy/browser/server).

## When to use
- Only on authorized in-scope targets and your own test accounts.

## Discovery signals
- Allowlists, redirect validators, SSRF filters, proxy normalization.
- Grammar edges: userinfo, backslash, encoding, dot segments.

## Chain
1. Find a URL checked by one component and consumed by another.
2. Craft a URL that passes the check but resolves elsewhere.
3. Confirm the blocked destination is reached.

## Verify
- The crafted URL and both interpretations plus the resulting access.
- State the parsers and the grammar edge.

## Tooling
- Bash/curl; browser skill for client-side parsers

## False positives
- A difference with no security consequence is not a finding.

## Safety
- Authorized targets only.

## Concrete checks
- Payloads: `http://expected@evil`, `http://expected\@evil`, `%2f`, `%2e%2e`, `?`/`#` splits, unicode dot/backslash.
- Parser pairs: WHATWG URL vs Python `urllib`/`requests`, nginx normalizer vs backend, proxy vs app.
- Find a validator that accepts the URL and a consumer that resolves it elsewhere (redirect, SSRF, allowlist).

## Evidence
- The crafted URL, both interpretations, and the resulting blocked-destination access.
- The parsers and grammar edge used.

Cross-component parser differentials (the general method, with the component-pair matrix and normalization families) are owned by `parser-differential-kit`.
