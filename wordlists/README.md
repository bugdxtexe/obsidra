# Bundled recon wordlists (LLM-generated)

These files are **generated artefacts**, not a hardcoded or vendored wordlist.
They are produced by asking an LLM for target-agnostic, use-case-agnostic
vocabulary in batches, then validating and de-duplicating its output with
`scripts/generate_wordlist.py`. The image copies them to `/opt/wordlists/` and the
worker recon guidance names those paths.

- `common-paths.txt` — 11,100 unique relative web paths (directories, API/versioned
  routes, admin/auth surfaces, backups/config/secrets-looking files, monitoring and
  integration endpoints, static/docs/i18n/report/search surfaces). The generator
  prompts for target-agnostic vocabulary, then the script charset- and
  shape-validates every line and de-duplicates the merged output.
- `common-subdomains.txt` — 300 generic DNS labels (environments, services, infra,
  auth/API/gateway, internal/tooling/docs/support).

## Regenerate (LLM, not hardcoded)

```
OBSIDRA_WORDLIST_LLM_BASE_URL=https://<openai-compatible>/v1 \
OBSIDRA_WORDLIST_LLM_API_KEY=... \
OBSIDRA_WORDLIST_LLM_MODEL=<model> \
python3 scripts/generate_wordlist.py --out wordlists/common-paths.txt --count 12000

OBSIDRA_WORDLIST_LLM_BASE_URL=... ... \
python3 scripts/generate_wordlist.py --out wordlists/common-subdomains.txt --count 300 --labels
```

Keep regenerated lists target-agnostic: never add a customer's hosts, program names
or exploit payloads to these files.
