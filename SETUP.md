# Obsidra × DashScope — local install

Obsidra (autonomous black-box bug bounty hunting, Go + Next.js + Postgres) running locally,
with Alibaba Model Studio (DashScope) serving the LLM through its OpenAI-compatible endpoint.

- **UI:** http://localhost:8787
- **Traffic-recording proxy:** http://127.0.0.1:8788
- **Source:** https://github.com/obsidra/obsidra (mirror of `obsidra/obsidra`)
- **Install dir:** the repo root of this checkout (run the commands below from there)

## LLM

| Setting | Value |
|---|---|
| Provider format | `openai` (OpenAI Chat Completions) |
| Base URL | `https://dashscope-intl.aliyuncs.com/compatible-mode/v1` |
| Model | `deepseek-v4.1-flash-1017` |
| Context window | 128K (used for compaction thresholds) |
| Max output tokens | 8192 (reasoning model — it spends tokens thinking first) |
| Key | read from `~/.codex/dashscope.key` (same credential DSH uses) |

The key is wired in two places, on purpose:

1. **`.env`** — `OPENAI_API_KEY` + `OBSIDRA_LLM_*`, applied at container start
   (`[engine] LLM configured from env: openai / deepseek-v4.1-flash-1017`).
2. **DB profile `id=1` "DashScope deepseek-v4.1-flash"** — created through the API,
   activated. DB config outranks env, and this is what the **LLM** page shows and edits.

Rotate the key: drop the new value in `~/.codex/dashscope.key`, update `.env`, then
`docker compose up -d --force-recreate obsidra` and edit the profile in the UI
(the profile keeps its own copy of the key).

## Admin login

The admin credentials are **not** stored in this repository. The admin account is
created at install time through `POST /api/auth/init`; keep its password in your
secret store (the app never reads the admin password from an environment
variable) and retrieve it from there when you need to log in. Change it in the
UI (top right -> Settings) once logged in, and rotate it after any handover or
suspected exposure, updating your secret store at the same time. First-run
setup is guarded: a direct loopback caller (peer and `Host` both
127.0.0.1/localhost) may initialize directly, but any other
caller must send the one-time setup token printed on the server console
(stderr only, never the persisted `/api/logs` sink:
`[auth] admin password is not set; setup token (send as the X-Obsidra-Setup-Token header): …`,
visible via `docker compose logs obsidra`) in the
`X-Obsidra-Setup-Token` header — an exposed-but-uninitialized instance must not
be claimable by whoever reaches it first.

When the console is behind a reverse proxy or Docker, paste the token printed on
the server console into the **Setup token** field on the first-run setup page.
The field is optional for direct loopback setup (`http://localhost:8787`).

## Run it

`DOCKER_HOST` in this shell points at Docker Desktop's socket, which is not running;
OrbStack is the live daemon, so pass the context explicitly.

```bash
docker --context orbstack compose up -d      # start
docker --context orbstack compose ps        # status
docker --context orbstack compose logs -f obsidra   # live logs (LLM stream included)
docker --context orbstack compose down      # stop (keeps the pgdata, obsidra-data and obsidra-home named volumes)
docker --context orbstack build -t obsidra:local . && OBSIDRA_TAG=local docker --context orbstack compose up -d obsidra   # after rebuilding the binary (compose has no build section — see Deployment hygiene)
```

Ports `8787` / `8788` belong to these containers, published on `127.0.0.1`
only — nothing else should bind them. The compose file lists `8788` before
`8787` on purpose: OrbStack routes the bare `*.orb.local` hostname to the last
published port, so that order makes the hostname reach the console instead of
the capture proxy.

The test-account vault and the mail provider config live in `~/.obsidra` (the vault at
`~/.obsidra/test_accounts.json`, the provider config at `~/.obsidra/test-email.env`) on the
host. Under Docker they are served from the `obsidra-home` **named volume**
mounted at `/root/.obsidra` — the host directory is not bind-mounted, so copy
the files into the volume once (e.g. `docker compose cp`) and both survive
container recreation (`docker compose up -d --force-recreate`, `down`/`up`).
Provider config can also come from the `OBSIDRA_TEST_EMAIL_*` /
`OBSIDRA_IMAP_*` / `OBSIDRA_MAILTM_*` environment variables of the server
process, or from the DB settings the UI writes (which outrank both). Note the
compose file only passes `OBSIDRA_TEST_EMAIL_PROVIDER` and `OBSIDRA_MAILTM_BASE`
into the container today; IMAP/domain variables set in `.env` need a compose
passthrough added (or the UI settings) to take effect under Docker.

## Layout

| Path | What |
|---|---|
| `dist/arm64/obsidra` | Linux arm64 binary embedded with the built frontend (input to the image) |
| `obsidra-data` volume (`/app/data`) | container data dir (`.keys/jwt.key`, traffic archive, transcripts, master key, etc.) — named Docker volume, survives container recreation |
| `skills/` | agent skills, bind-mounted at `/app/skills` so edits apply without a rebuild (the mount must stay writable — the server's own skill API writes there) |
| `.env` | compose + LLM env |
| `config.json` | native-run DB config, generated locally by `install.sh` option 2 (gitignored, absent in a fresh checkout; unused under Docker, where `OBSIDRA_PG_DSN` carries the DB config) |
| `run-obsidra.sh` | native runner (exported DashScope env + `start.sh`) — see build notes |

## Verified end-to-end

Snapshot from a working local install; counts below are current-tree expectations at
schema v77. Re-measure on your own instance — data-dependent counts vary:

| Check | Command | Expected |
|---|---|---|
| Console up | `curl -s localhost:8787/api/health` | `{"ok":true,...}` |
| Schema migrated | `docker exec obsidra-postgres-1 psql -U obsidra -d obsidra -tAc "select count(*) from information_schema.tables where table_schema='public'"` | 142 tables on a fresh DB at schema v77: 139 `CREATE TABLE` statements in `db/schema.sql`, plus `schema_migrations` (`db/migrate.go`), `llm_usage` (`db/llm_usage.go`) and `llm_records` (`db/commands.go`) |
| Skills visible | `... -tAc "select count(distinct skill_name) from agent_skill_visibility"` | 166 on a fresh DB: `seedDefaultSkillVisibility` (`server/skill_enablement.go`) enables every on-disk library skill for `worker`, `auto` and `pentest` once; there are 166 `SKILL.md` files under `skills/` |
| Agents seeded | `... -tAc "select count(*) from agents"` | 6 |
| Model calls landing | `... -tAc "select count(*) from llm_usage where ts > now() - interval '5 minutes'"` | non-zero while a task runs |
| Toolkit present | `docker exec obsidra-obsidra-1 sh -c 'command -v ffuf nuclei httpx subfinder naabu sqlmap nmap'` | all resolve |
| Binary provenance | `go version -m dist/arm64/obsidra \| grep -E "^(path\|mod\|dep.*obsidra)"` | `path obsidra/cmd/obsidra`, `mod obsidra …`, and `obsidra-sdk` replaced by `./third_party/obsidra-sdk` (no upstream module path) |

A first run should also show the loop working: create a task, let the planner
dispatch, watch a worker claim an intent, and see the exploration graph gain
assets and facts from real tool output.

## Build notes

Retested 2026-12-11 (go1.27.1, darwin/arm64): both `go build ./...` and the embedded
frontend build (`go build -tags embedui ./cmd/obsidra`) succeed on this host. An earlier
note here recorded a darwin post-link failure (`go tool buildid -w ...: operation not
permitted` — the Mach-O code-signature rewrite refused by the host file layer); that
failure did not reproduce in the 2026-12-11 retest, but may still occur on hosts with the
same restriction, in which case use the **linux/arm64** cross-build below (no Mach-O path),
which is what the Docker image needs anyway:

```bash
cd web && npm ci && NEXT_EXPORT=1 npx next build && cd ..
rm -rf server/webui/dist && mkdir -p server/webui/dist && cp -R web/out/. server/webui/dist/
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags embedui -o dist/arm64/obsidra ./cmd/obsidra
docker --context orbstack build -t obsidra:local .
OBSIDRA_TAG=local docker --context orbstack compose up -d
```

**Deployment hygiene.** There is no published image, so the image is built locally.
The compose `obsidra` service has **no `build:` section** — it runs
`obsidra:${OBSIDRA_TAG:-latest}` — so build the Dockerfile yourself, tag it
`obsidra:local`, and pin `OBSIDRA_TAG=local` in `.env` (the `.env.example`
default is `latest`, which will not match a locally built `local` tag). The
compose file binds 8787/8788 to `127.0.0.1` only (8788 listed first, for the
OrbStack hostname routing noted above), so the console never listens on the
network.
The console password is bcrypt-hashed in Postgres; finish the initial setup before
exposing anything anywhere. Never run a prebuilt third-party image for this platform:
build it yourself from this tree and check the binary you ship.

## Naming

The project, module, binary, environment variables, login handle, cookie, database,
compose service and asset names are all `obsidra` (`obsidra/...` imports, `OBSIDRA_*`
env vars, `obsidra_token`, `obsidra:local`). Docs point at
`https://github.com/obsidra/obsidra` as the canonical slug - change it if you publish
under a different org. `LICENSE` is untouched.

## Output language: why Chinese appeared once, and how it is pinned to English

Chinese surfaced twice, from three different sources. All are fixed and verified.

**1. LLM output language.** One goal node came back in Chinese: every agent prompt was
English, but **no prompt enforced an output language**, so deepseek defaulted to Chinese on
terse input. All 8 agent prompts (goals / planner / worker / mainagent / auto / pentest /
reporter / retester) now carry an explicit language rule - in the code defaults *and* the
live DB rows (the DB outranks the code once seeded). Verified live: a fresh task's goal node
came back in English.

**2. The obsidra-sdk SDK shipped Chinese strings** (shell-tool descriptions, the
`已完成 (exit 0)…` task notification). It is vendored at `third_party/obsidra-sdk` and pinned via
`replace obsidra-sdk => ./third_party/obsidra-sdk` in `go.mod` (the vendored module declares
`module obsidra-sdk`, so the binary and `go version -m` carry no upstream module path); 66 strings across
7 files are English now. The vendored WebFetch user agent was also changed away from `obsidra-sdk/0.4`
(public threat-intel reports publish that string as an indicator of compromise; carrying
it got authorized hunts flagged as attacker traffic). Every outbound client now sends an ordinary browser
identity - the same Chrome UA the assessment browser uses - unless an endpoint requires
a specific one (DuckDuckGo needs a browser-like UA, which the common identity satisfies).
That includes recon (CommonCrawl/Wayback), mail.tm, notification webhooks,
remote MCP servers, the LLM model-list probe, and the SDK's model and search requests.
There is no `obsidra-*`-style User-Agent left, and the HackerOne program sync no longer
names this repo. Re-sync the vendored copy if you bump obsidra-sdk.

**3. Dates were formatted with a hard-coded `"zh-CN"` locale** - 25 call sites across 18
files (`toLocaleString("zh-CN", …)`, `Intl.DateTimeFormat("zh-CN", …)`), which rendered
`11月17日周二` in the Broadcast tab, chat, findings, traffic, workspace and elsewhere. The
string itself is ASCII, so every text-translation pass missed it. All are `"en-US"` now, and
bare `toLocaleString()` date calls (which fall back to the browser's locale) were pinned to
`"en-US"` too. Verified by scraping every page and tab of the live UI: zero CJK.

The one-off Chinese artifacts (the goal node, 21 activity rows, 17 transcript files) were
translated in place - history preserved, nothing deleted.

If a model still emits Chinese despite the prompt rule, translate the node/row in place; do
not delete history.

## Skills: the bundled library

The library ships in `skills/<name>/SKILL.md` and is bind-mounted into the
container, so editing a skill needs no rebuild.

| | |
|---|---|
| Count | **166** `SKILL.md` files under `skills/` (`find skills -name SKILL.md -type f` returns 166) |
| Frontmatter | agentskills.io shape: `name`, `description`, plus optional `category`, `aliases`, `depends_on` |
| Visibility | On a fresh DB, `seedDefaultSkillVisibility` (`server/skill_enablement.go`, one-shot setting `skill_visibility_default_all_v1`) enables every on-disk library skill for `worker`, `auto` and `pentest`, so all 166 `skill_name`s are visible in `agent_skill_visibility`. The built-in map in `db/db.go` also binds a few skills to `planner`/`mainagent`/`reporter`/`triager`. Operator toggles after the seed are preserved across restarts; a new skill directory added later still needs to be enabled. |
| Naming | lower-case hyphenated; `depends_on` entries use the same names |

Binding a skill added later:

```sql
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, v.skill, true FROM agents a JOIN (VALUES ('new-skill-name')) AS v(skill) ON true
WHERE a.key IN ('worker','pentest','auto')
ON CONFLICT (agent_id, skill_name) DO NOTHING;
```

Skill listing budget: the Skill tool's listing budget is small relative to the
full library, so with all 166 skills visible most entries degrade to name-only
in the listing — by design (the model can still invoke any by name; descriptions
are browsable in the UI's Skills page).

## English conversion (this checkout)

The upstream project is Chinese-first. Every Chinese string in this checkout has been
translated to English — UI copy, agent prompts, tool descriptions, seeded database rows,
logs, errors, docs, changelog and shell scripts. That is **371 files** and roughly 26,000
translated strings.

Scope covered:

| Area | What was translated |
|---|---|
| `web/src/**` | every page, component, mock/demo fixture, type comment |
| `agent/**` | system prompts, planner/worker orchestration text, all tool descriptions |
| `db/**` | schema comments and the seeded agents / prompts / rules / templates |
| `server/**`, `notify/`, `intercept/`, `traffic/`, `sidequestion/`, `report/`, `enrich/`, `evidence/`, `guard/`, `llmpool/`, `llmrec/`, `mcphttp/` | logs, API errors, notification templates, review prompts |
| `skills/**`, `docs/`, `README.md`, `CHANGELOG.md` | docs and the agent-facing skill files |
| scripts, `Dockerfile`, compose, `.env.example`, `.gitignore`, CI workflow | comments and echoed messages |
| `screenshots/*.png` | regenerated from the English UI |

Two things stay non-English on purpose, and neither is our copy:

- `web/src/lib/company-scope.ts` / `db/company_scope.go` keep the ICP-filing marker as
  `\u5907\u6848` escapes, because Chinese ICP numbers genuinely contain that text and the
  parser has to match real filings.
- The built bundle carries `@antv/component`'s Timebar tooltips (a transitive dependency of
  `@antv/g6`). That component is never rendered by Obsidra.

Rebuild after touching any of it:

```bash
cd web && rm -rf .next out && NEXT_EXPORT=1 npx next build && cd ..
rm -rf server/webui/dist && mkdir -p server/webui/dist && cp -R web/out/. server/webui/dist/
TMPDIR=/tmp CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags embedui -o dist/arm64/obsidra ./cmd/obsidra
docker --context orbstack build -t obsidra:local .
OBSIDRA_TAG=local docker --context orbstack compose up -d --force-recreate obsidra
```

Seeded rows only reach a **fresh** database. An existing install keeps its old Chinese
agent names and prompts (the seeds are `ON CONFLICT DO NOTHING`); drop the volume to reseed:

```bash
docker --context orbstack compose down -v   # destroys ALL named volumes: pgdata, obsidra-data and obsidra-home
docker --context orbstack compose up -d
```

## Browser engines (optional)

The browser tools (`browser_session`) ship with the full control plane — lease,
scope gate, approval, evidence, checkpoint/resume — but **no engine runs until you
configure one**. Without configuration the tool answers honestly that no engine is
registered; it does not pretend a browser exists.

Two engines are supported. Set the variables in `.env` or the process
environment, then recreate the container. The compose file passes the engine,
image, network, proxy and profile variables through with its own defaults (its
default engine list is `obscura-cdp` alone, with a digest-pinned Obscura
image); `OBSIDRA_PLAYWRIGHT_MCP` and `OBSIDRA_BROWSER_LEASE_TTL` are **not** in
the compose environment today, so setting them in `.env` alone does not reach
the container — rely on their defaults or add a compose passthrough:

```sh
# Which engines exist. Both entries are optional; a deployment may name one.
# (compose default: obscura-cdp)
OBSIDRA_BROWSER_ENGINES=obscura-cdp,playwright-mcp

# Obscura runs as a container, so its image MUST be pinned by digest.
OBSIDRA_OBSCURA_IMAGE=ghcr.io/<org>/obscura@sha256:<64 hex>

# The Playwright MCP binary the image already installs (default: playwright-mcp).
# Not passed by compose today — see the note above.
OBSIDRA_PLAYWRIGHT_MCP=playwright-mcp

# Engine containers join this docker network, so the server dials them by name
# and they can reach the capture proxy. Leave empty to publish an ephemeral
# loopback port per lease instead. (compose default: obsidra_default)
OBSIDRA_BROWSER_NETWORK=<compose project>_default

# Host directory for per-lease engine profiles (cookies, storage state).
# Code default: <data>/data/protected/browser-profiles; compose overrides it
# to /app/data/browser-profiles inside the obsidra-data volume.
OBSIDRA_BROWSER_PROFILES=

# Lease lifetime; an abandoned lease expires and is reaped (default 2h).
# Not passed by compose today — see the note above.
OBSIDRA_BROWSER_LEASE_TTL=2h
```

Notes that matter in practice:

- **The session bearer is minted per launch** and handed to the engine through a
  0600 env-file, never on the docker command line. Nothing in this configuration
  holds a secret.
- **Engines get a minimal environment.** A launched engine inherits only
  `PATH`/`HOME`/`TMPDIR`/`TZ`/`LANG`/`LC_*` (with `HOME` pointed at its own
  profile), never the database DSN or the LLM API keys the server process holds.
- **Private networks stay denied.** Obscura refuses loopback/RFC1918/link-local
  fetches unless the lease is explicitly authorized as a lab target; the local
  engine binds `127.0.0.1` only because it has no auth token of its own.
- **A crash-custody record** (`supervisor.json`, 0600) lets a restarted server
  sweep an orphaned engine process group. It is only signalled when the recorded
  process start time still matches, so a recycled pid is never killed.
- **Deleting or archiving a task stops its engines first**, so a profile with that
  task's cookies never outlives the task.

The tool itself is unbound by default: enable `browser_session` for the agents that
should drive a browser (tool bindings), and give the agent the `browser-session`
skill.

## External recon/intel provider keys

The `service_intel` host tool (deferred, bound to the worker by default) queries
metered recon services server-side and returns compact metadata: subdomains,
host/port pairs, URLs, banner categories and counts. Provider keys live in the
instance settings and are never part of a tool input, prompt or result.

| Provider | Settings key | Form |
|---|---|---|
| Shodan | `shodan_api_keys` | comma-separated key list (rotation on 401/403/402/429) |
| VirusTotal | `virustotal_api_keys` | comma-separated key list (same rotation) |
| SecurityTrails | `securitytrails_api_key` | single key |
| urlscan.io | `urlscan_api_key` | single key (also used by `recon_run source=urlscan`) |
| LeakIX | `leakix_api_key` | single key |
| Netlas | `netlas_api_key` | single key |
| FOFA | `fofa_api_key` | `email:key` |

Set them through `PUT /api/settings` with the same field names (`null` leaves a
stored key untouched, `""` clears it). `GET /api/settings` reports only
`*_keys_set` / `*_key_set` booleans, never the values. Quotas belong to the
operator account: a rejected key or exhausted quota is surfaced as a typed tool
error (`<provider> rejected the API key`, `<provider> rate limit/quota reached`,
`fofa query quota exhausted for this account`) so an agent stops instead of
retrying.

At rest these keys follow the instance's secret policy: without a valid master
key they are stored in plaintext in the settings table, so configure one (see
the hardening notes) before treating the database as a safe place for provider
credentials. `OBSIDRA_MASTER_KEY_FILE` must point at a file holding the 32-byte
AES-256 key in exactly one of three shapes: 32 raw bytes, 64 hex characters, or
44-character standard base64 of 32 bytes. Anything else — including a longer
passphrase file — is rejected at startup, never silently truncated into a key.
(The compose environment defaults the path to `/app/data/master.key` inside the
`obsidra-data` volume; keep the real file out of the repository regardless.)
