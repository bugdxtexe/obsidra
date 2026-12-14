---
name: tabnabbing
category: vulnerabilities
description: Prove a victim can be redirected/phished from a trusted flow via window.opener.
---

# Reverse tabnabbing

Prove a victim can be redirected/phished from a trusted flow via window.opener.

## When to use
- Only on authorized in-scope targets and your own test accounts.

## Discovery signals
- target=_blank links, popups, OAuth redirects.
- Missing rel=noopener/noreferrer.

## Chain
1. Find a sensitive flow that opens an attacker-influenced page.
2. Control the opened page and navigate window.opener.
3. Show the victim lands on an attacker page from the trusted origin.

## Verify
- The PoC page and the opener navigation evidence.
- State the missing rel or opener policy.

## Tooling
- Browser skill/playwright; static HTML PoC

## False positives
- Same-origin opener manipulation is not cross-origin tabnabbing.

## Safety
- Test accounts only.

## Concrete checks
- Modern browsers default `target="_blank"` to noopener, so first check `window.open(url)` without `noopener` and embedded webviews/legacy clients.
- PoC HTML: a page that sets `window.opener.location = 'https://attacker.example'` and a trusted page that opens it.
- Verify the opener is cross-origin and the navigation actually happens.

## Evidence
- The PoC page, the trusted page that opens it, and a screenshot/log of the opener URL changing to the attacker origin.
- The missing `rel=noopener`/`window.open` feature that made it exploitable.
