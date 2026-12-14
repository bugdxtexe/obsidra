---
name: backup-file-exposure
category: vulnerabilities
description: Prove backup, dump, archive or editor files are served with sensitive content.
---

# Backup / artifact exposure

Prove backup, dump, archive or editor files are served with sensitive content.

## When to use
- Only on authorized in-scope targets and your own test accounts.

## Discovery signals
- Naming patterns: .bak, .old, ~, .save, date suffixes.
- Backup directories, dumps, configs.

## Chain
1. Probe common backup names for known paths.
2. Fetch the file and inspect for credentials/data.
3. Confirm sensitivity and access.

## Verify
- The fetched file and credentials/data it contains.
- State the naming pattern reachable.

## Tooling
- Bash/curl with a bounded wordlist

## False positives
- A 200 with an HTML error page is not a backup file.

## Safety
- Read-only; do not download bulk customer data.

## Concrete checks
- Wordlist: `.bak`, `.old`, `~`, `.save`, `.swp`, `.zip`, `.tar.gz`, `.sql`, `.env`, date suffixes, `backup/`, `db/`.
- Require a real file: check status, `Content-Type`, magic bytes and size - not just 200.
- Extract only credentials/config proving exposure.

## Evidence
- The fetched file and the credentials/data it contains (redacted in the report).
- The naming pattern that was reachable.
