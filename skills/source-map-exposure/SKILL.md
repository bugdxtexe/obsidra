---
name: source-map-exposure
category: vulnerabilities
description: Prove shipped source maps reveal original source or secrets.
---

# Source map exposure

Prove shipped source maps reveal original source or secrets.

## When to use
- Only on authorized in-scope targets and your own test accounts.

## Discovery signals
- *.js.map, sourcesContent, sourceMappingURL.
- CDN/build artifacts.

## Chain
1. Locate map files for shipped bundles.
2. Fetch maps and recover sources.
3. Extract secrets/endpoints/internal logic.

## Verify
- The map file and recovered source/secret.
- State deployment flaw and sensitivity.

## Tooling
- Bash/curl; jq for map parsing

## False positives
- A map with no sourcesContent and minified-only code is weak evidence.

## Safety
- Public assets only.

## Concrete checks
- Locate `sourceMappingURL` in shipped JS and fetch `*.js.map`; inspect `sourcesContent`.
- Recover original files and search for secrets/endpoints/internal logic.
- Try CDN/build artifact paths as well as the app origin.

## Evidence
- The map file and the recovered source/secret, with sensitivity.
- The deployment flaw and the path reached.
