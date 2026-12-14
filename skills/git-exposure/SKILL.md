---
name: git-exposure
category: vulnerabilities
description: Prove source, history or secrets recoverable from exposed VCS metadata.
---

# Exposed .git / VCS metadata

Prove source, history or secrets recoverable from exposed VCS metadata.

## When to use
- Only on authorized in-scope targets and your own test accounts.

## Discovery signals
- /.git/, /.svn/, /.hg/, pack files, HEAD/config.
- Deployment artifacts on web roots.

## Chain
1. Fetch VCS metadata paths.
2. Recover objects/pack files and reconstruct source/history.
3. Extract secrets or endpoints not meant to be public.

## Verify
- The fetched metadata and recovered file/secret.
- State the path and recovery method.

## Tooling
- Bash/curl; git CLI for reconstruction

## False positives
- An empty .git directory with no objects is not exposure.

## Safety
- Public assets only; do not push/modify.

## Concrete checks
- Paths: `/.git/HEAD`, `/.git/config`, `/.git/index`, `/.git/logs/HEAD`, `/.git/objects/info/packs`, `/.git/packed-refs`.
- Fetch objects/packs, then reconstruct with `git fsck --lost-found` / `git cat-file` / `git checkout`.
- Exclude SPA catch-all and WAF soft-404s: require real object bytes and a matching hash.

## Evidence
- The fetched metadata and the recovered file/secret, with the ref/hash match.
- The path and recovery method.
