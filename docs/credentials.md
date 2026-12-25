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

The script writes no DB settings and no LLM profiles, whatever older notes
claimed. Whether the `.secrets/` copies reach the running server depends on
which compose files are layered:

- **Base `docker-compose.yml`** has no `env_file` and no `.secrets/*` bind
  mounts. It forwards only the variables named in its `environment:` block
  from `.env` (plus the inline `OBSIDRA_PG_DSN`). Under the base stack,
  `.secrets/runtime.env`, `.secrets/aws/` and `.secrets/hackerone/` are
  handover copies only — wire the values you need into `.env`, the DB
  settings/profile UI, or an explicit compose passthrough yourself.
- **Docker Desktop overlay `docker-compose.desktop.yml`** (layered as
  `docker compose -f docker-compose.yml -f docker-compose.desktop.yml ...`)
  adds `env_file: .secrets/runtime.env` with `required: false` and mounts
  `.secrets/obsidra-home -> /root/.obsidra` (read-write), plus read-only
  mounts `.secrets/aws -> /root/.aws` and
  `.secrets/hackerone -> /root/.config/hackerone`. With that overlay the
  imported env vars are present in the obsidra container and the AWS/HackerOne
  files are mounted for the server process. That still does not create DB
  settings or LLM profiles, and it does not by itself expose env vars or files
  to agent shells (see the next section).

Re-check that every consumer actually sees the values it needs; a file
existing under `.secrets/` is not evidence that a particular code path reads it.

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
needs AWS must read the profiles from a file the sandbox uid can actually read.
The base compose file does not mount the script's `.secrets/aws/` copies into
the container; the Docker Desktop overlay mounts them read-only at `/root/.aws`,
which still only helps if the agent's sandbox uid can read that path.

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
  (see above — `.secrets/runtime.env` alone creates no DB settings; the base
  compose stack does not load it at all).

## Gaps

- Bugcrowd: private/invited programs need either an API token, a saved
  `_bugcrowd_session` cookie, or explicit public-only mode; with none of those
  configured only the public program list is polled.
- DigitalOcean: the script has no DigitalOcean import (no `DO_*` case in its
  emit list), so nothing was imported for it.
- The `service_intel` host tool is ported: it is a deferred, worker-bound,
  read-only tool (`server/service_intel.go`) that reads the stored
  Shodan/VirusTotal/etc. settings keys per call. Even under the Docker Desktop
  overlay, keys copied into `.secrets/runtime.env` take effect for this tool
  only once they are also stored under those setting names (UI or
  `PUT /api/settings`).
