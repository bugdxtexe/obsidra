# Instance credentials

`scripts/import-obsidra-credentials.sh` configures this instance with the
credentials of the source obsidra deployment. Everything it writes lives in the
gitignored `.secrets/` directory or in `.env`; nothing is stored in git. The
source locations are overridable via `OBSIDRA_SOURCE_HOME` (default
`~/.obsidra`) and `OBSIDRA_SOURCE_REPO` (default `~/Desktop/Malloclabs/obsidra`);
the HackerOne/recon source is fixed at
`~/.dsh/mcp/recon-mcp/env/.env` and AWS at `~/.aws`.

## What the script imports

| Credential | Source | Lands in |
| --- | --- | --- |
| LLM provider (DashScope/OpenAI-compatible) | `$OBSIDRA_SOURCE_REPO/.env`: `OPENAI_API_KEY`, `OBSIDRA_LLM_PROVIDER/MODEL/BASE_URL/PROXY` | `.env` (same names; `ANTHROPIC_API_KEY` is not imported) |
| OpenRouter key | `$OBSIDRA_SOURCE_HOME/*.env` (`OPENROUTER_API_KEY`) | `.secrets/runtime.env` only — creating an LLM profile from it is a manual UI step |
| Program poller proxy | `$OBSIDRA_SOURCE_REPO/.env` | `.env`: `OBSIDRA_PROGRAMS_PROXY` (a `127.0.0.1` tunnel rewritten to `host.docker.internal`), `OBSIDRA_PROGRAMS_PROXY_EXCLUDE` |
| Test-email provider | script defaults (not read from the source env) | `.env`: `OBSIDRA_TEST_EMAIL_PROVIDER=mailtm`, `OBSIDRA_MAILTM_BASE=https://api.mail.tm` |
| HackerOne user + token | `~/.dsh/mcp/recon-mcp/env/.env` (`H1_USERNAME`, `H1_API_TOKEN`, or `H1_TOKEN_FILE`) | `.secrets/runtime.env` (`H1_*`, with `H1_TOKEN_FILE=/root/.config/hackerone/tokens/<file>`), token file under `.secrets/hackerone/tokens/` |
| Shodan, Chaos, GitHub, Firecrawl (recon env) and 2captcha, grizzly, SerpAPI, Scrape.do, InstaBox, AbuseCH, VirusTotal, OpenRouter (`~/.obsidra/*.env`) | `~/.dsh/mcp/recon-mcp/env/.env`, `$OBSIDRA_SOURCE_HOME/*.env` | `.secrets/runtime.env`; verbatim copies of the `*.env` files under `.secrets/obsidra-home/` |
| AWS profiles | `~/.aws/credentials` + `~/.aws/config` | `.secrets/aws/`; the default profile's id/secret/region are also emitted into `.secrets/runtime.env` as `AWS_*` |
| Test-account vault | `$OBSIDRA_SOURCE_HOME/test_accounts.json` | `.secrets/obsidra-home/test_accounts.json` (copy it into the `obsidra-home` volume at `/root/.obsidra/` to serve it in Docker) |
| Intel provider keys (Shodan, VirusTotal) | `~/.obsidra/*.env`, recon env | `.secrets/runtime.env` only — the script writes no DB `settings` rows; set those in the UI/`PUT /api/settings` |

Two things the script does **not** do, whatever older notes claimed: nothing at
HEAD reads `.secrets/runtime.env` (no compose mount or env file references it,
and no server code loads it), and the script writes no DB settings or LLM
profiles. The copies under `.secrets/` are the handover record — wire the
values you need into `.env`, the DB settings/profile UI, or a compose
passthrough yourself, and re-check that every consumer actually sees them.

## Agent-shell environment boundary

Machine credentials do not cross into agent shells by default. The boundary is
the SDK bash tool's allowlist (`executorEnvNames` in
`third_party/obsidra-sdk/tool/task.go`): only PATH/HOME/locale/TZ/TMPDIR,
proxy and CA-trust variables, `PLAYWRIGHT_BROWSERS_PATH` and
`ADB_SERVER_SOCKET` are inherited, and a host that needs another variable
passes it explicitly via `ToolContext.Env`. The instance's own secrets stay
sealed the same way: the PostgreSQL DSN (which embeds the password), LLM
provider keys and `OBSIDRA_*` configuration are stripped before any agent
shell runs, and the custom-tool and artifact-receipt executors go through the
same allowlist under a sandbox uid (see `OBSIDRA-ARTEXPOT-EXPOSURE.md`). AWS
credentials therefore stay file-based: with no env passthrough, a tool that
needs AWS must read the profiles from a file the sandbox uid can actually read
— the script's `.secrets/aws/` copies are not mounted into the container by
the shipped compose file.

## Re-check after import

The counts below are instance state at import time, not properties of this
tree — they change as vaults, programs and keys rotate, so re-measure instead
of trusting them:

- vault: the script prints the account count from the copied
  `.secrets/obsidra-home/test_accounts.json` when it finishes; confirm the
  serving copy inside the `obsidra-home` volume matches.
- mail provider: `mailtm` with `https://api.mail.tm` (the script's `.env`
  defaults).
- LLM: confirm the imported key actually authenticates upstream before making
  its profile active; a rejected key (401) leaves the engine idle.
- program pollers: read the live program/scope counts from the poller status
  rather than this file; they drift daily.
- MCP servers: enumerate them in the UI after the env they need is wired in
  (see above — `.secrets/runtime.env` alone wires nothing).

## Gaps

- Bugcrowd: private/invited programs need either an API token, a saved
  `_bugcrowd_session` cookie, or explicit public-only mode; with none of those
  configured only the public program list is polled.
- DigitalOcean: the script has no DigitalOcean import (no `DO_*` case in its
  emit list), so nothing was imported for it.
- The `service_intel` host tool is ported: it is a deferred, worker-bound,
  read-only tool (`server/service_intel.go`) that reads the stored
  Shodan/VirusTotal/etc. settings keys per call. Keys copied into
  `.secrets/runtime.env` take effect only once they are also stored under
  those setting names (UI or `PUT /api/settings`).
