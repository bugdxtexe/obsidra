---
name: iframe-sandbox-escape
category: vulnerabilities
description: Prove framed untrusted content escapes its sandbox to act on the parent origin.
---

# Iframe sandbox escape

Prove framed untrusted content escapes its sandbox to act on the parent origin.

## When to use
- Only on authorized in-scope targets and your own test accounts.

## Discovery signals
- Framed user content, sandbox flags, postMessage bridges.
- allow-scripts + allow-same-origin pairs.

## Chain
1. Find untrusted content rendered in a frame.
2. Craft content that reaches the parent/privileged context.
3. Show the action or data read after escape.

## Verify
- The framing PoC and the action/read performed.
- State the missing flag or origin check.

## Tooling
- Browser skill; static HTML PoC

## False positives
- Script execution inside the frame is not an escape.

## Safety
- Test accounts only.

## Concrete checks
- Sandbox combinations: `allow-scripts` with `allow-same-origin`, missing `allow-forms`/`allow-popups`, postMessage bridges.
- Craft framed content that reaches the parent context (form submit, navigation, postMessage).
- Confirm a parent-origin action or data read after the escape.

## Evidence
- The framing PoC and the parent action/read performed.
- The missing flag or origin check.
