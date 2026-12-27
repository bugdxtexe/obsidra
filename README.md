<div align="center">

# Obsidra

Autonomous black-box bug bounty hunting platform (Go monolith + embedded Next.js console + PostgreSQL).

[![Release](https://img.shields.io/github/v/release/bugdotexedotcom/obsidra)](https://github.com/bugdotexedotcom/obsidra/releases)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)

</div>

Obsidra is a multi-agent autonomous black-box bug bounty hunter: a planner, parallel workers, and a triager share an **asset graph**, an **exploration graph**, a **canonical route/input matrix**, a **passive auth/object matrix**, and a **primitive-to-chain synthesizer**, backed by deterministic wire-level policy enforcement, 166 retained capability/methodology skills (the 253 per-class/past-report playbooks were removed on 2026-12-15), deep JS/chunk/sourcemap mining, human-in-the-loop approval, and full MITM traffic recording. It ships as one binary or a Docker Compose stack.

> See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the complete system architecture, database model, policy pipeline, and subsystem reference.

---

## Screenshots

The images are rendered from the frontend's demo mode (`NEXT_PUBLIC_MOCK=1`), so
every name, host and finding in them is synthetic.

| Dashboard (operations overview / activity stream) | Task queue |
| :---: | :---: |
| ![Dashboard](screenshots/dashboard.png) | ![Tasks](screenshots/tasks.png) |

| Task · execution (sessions / tool calls) | Findings ledger |
| :---: | :---: |
| ![Execution](screenshots/sessions.png) | ![Findings](screenshots/findings.png) |

| Assets | Traffic recording |
| :---: | :---: |
| ![Assets](screenshots/assets.png) | ![Traffic](screenshots/traffic.png) |

| Human-in-the-loop chat | Hunt board |
| :---: | :---: |
| ![Chat](screenshots/chat.png) | ![Hunt board](screenshots/hunt-board.png) |

| Agent management | LLM configuration |
| :---: | :---: |
| ![Agents](screenshots/agents.png) | ![LLM](screenshots/llm.png) |

| Intercept approvals | Backend logs |
| :---: | :---: |
| ![Intercept](screenshots/intercept.png) | ![Logs](screenshots/logs.png) |

| Skill library | Tool catalog |
| :---: | :---: |
| ![Skills](screenshots/skills.png) | ![Tools](screenshots/tools.png) |

---

## Approval record details

The global "approval records", the per-task "intercept approval" and the approval cards in chat all expand to show details, following a compact approval-detail pattern built from Obsidra components and theme.


## Asset sync

Sync asset data from an external asset-sync service instead of collecting it again:

- enter the service address and API key on the **Asset sync** page to connect the data source;
- choose the targets and asset types to sync by **project** or **task** (domains / subdomains / IPs / ports / sites / endpoints...);
- import in one click and merge them by company asset scope, straight into Obsidra's asset graph for the agent to explore.

---

## Installation

> Requires the **PostgreSQL** database; exploration needs **LLM** configuration (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, or set it in the UI).

### Option 1: one-command install script (recommended)

```bash
git clone https://github.com/bugdotexedotcom/obsidra
cd obsidra
./install.sh
```

The script will: detect / auto-install Docker → let you choose **① everything in Docker** or **② build and run locally**:

- **① everything in Docker**: enter a Postgres password (Enter for a random one) → it writes `.env` → `docker compose up -d`.
- **② run locally**: choose the database (connect to an existing one / start one with Docker) → generate `config.json` → compile the embedded single binary with `go` → start.

Once installed, open **http://localhost:8787** (the first visit goes to `/setup` to set the admin password).

### Option 2: Docker Compose (recommended)

```bash
git clone https://github.com/bugdotexedotcom/obsidra
cd obsidra
cp .env.example .env          # set POSTGRES_PASSWORD and optionally ANTHROPIC_API_KEY
docker compose up -d          # pull obsidra + postgres + docker-socket-proxy images
# → http://localhost:8787
```

The image already ships common tools (ripgrep/curl/vim/npm/nmap...). `./skills` is bind-mounted; runtime state (`data`, the signing keys and browser profiles) lives in the `obsidra-data` Docker named volume, not a `./data` bind mount. Postgres and the restricted Docker socket-proxy (below) are pinned by digest in `docker-compose.yml`, and the `obsidra` container reaches the Docker daemon only through that proxy — there is no direct host `docker.sock` mount by default.

For remote MCP you can choose `http` (Streamable HTTP) or `sse` (legacy SSE) in system settings.
A legacy SSE server usually uses `GET /sse` to open the event stream and then receives JSON-RPC
requests through the `/message?sessionId=...` URL it returns; configure the URL as `/sse` and the
header as `Authorization=Bearer <token>`.

### Option 3: build the single binary from source

```bash
# 1) static frontend export
cd web && npm ci && npm run build:static && cd ..
# 2) copy into the embed directory
cp -r web/out server/webui/dist
# 3) build (-tags embedui is what embeds the frontend)
CGO_ENABLED=0 go build -tags embedui -o obsidra ./cmd/obsidra
./start.sh
```

### Option 4: build cross-platform release archives

`build.sh` builds and embeds the frontend first, then strips debug info with the Go linker and zips the release files. Release mode produces zips for Linux amd64/arm64, macOS amd64/arm64 and Windows amd64 by default:

```bash
./build.sh --release
# output: dist/obsidra-2.3.0-*.zip   (version from the git tag / OBSIDRA_BUILD_VERSION)
```

UPX self-extracting binaries may be incompatible with some Linux kernels, virtualization environments or security policies, so UPX is off by default. Customize targets with `OBSIDRA_TARGETS`; pass `--upx` explicitly to shrink the binary further once the target runtime is known to be compatible:

```bash
OBSIDRA_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

---

## Updating and upgrading

> Upgrading only replaces the program, never the data: the Postgres data volume `pgdata`, the `obsidra-data` volume (local binary: `./data` — signing keys under `.keys/`, traffic store, browser profiles) and `./skills` are all preserved. **No manual database migration step is needed** -- the schema is versioned in `db/migrate.go` (currently `schemaVersion` 77). On startup the binary compares the stored version in `schema_migrations` with its own: the `schema.sql` DDL runs only when the database is behind, under a schema-migration advisory lock with a bounded `lock_timeout`; at the current version it verifies the recorded checksum and applies no schema DDL. A checksum mismatch at the same version fails closed (startup refuses with a schema-drift error), and a database newer than the binary is refused by the downgrade guard. Back up the data volume (or `./data`) and the database before upgrading anyway.

### Option 1: one-command update script

```bash
cd obsidra
./update.sh
```

The script first offers an optional `git pull` of the latest code, then lets you choose **① Docker update** or **② local build update** (matching `install.sh`):

- **① Docker**: you can specify a target image tag (Enter keeps `OBSIDRA_TAG` from `.env`, default `latest`) → `docker compose pull` → `docker compose up -d` (restarting on the new image migrates automatically).
- **② local**: rebuild the frontend static artifacts → recompile `./obsidra` (restart the process afterwards for it to take effect).

### Option 2: Docker Compose (manual)

```bash
cd obsidra
# pin a version: set OBSIDRA_TAG=v2.3.0 in .env; otherwise latest is used
docker compose pull obsidra
docker compose up -d obsidra     # restart on the new image -> schema migrates automatically
docker image prune -f          # clean up old images (optional)
```

### Option 3: rebuild and swap the binary

Download the new version's zip from [Releases](https://github.com/bugdotexedotcom/obsidra/releases), stop the old process, then overwrite `obsidra` and `skills/` (keeping your `config.json` and `data/`) and restart:

```bash
cp -r <extract dir>/skills ./ && cp <extract dir>/obsidra ./
./start.sh
```

### Option 4: build from source

```bash
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -trimpath -tags embedui -o obsidra ./cmd/obsidra
# restart ./start.sh
```

---

## Configuration

**Database** (`config.json`, or override with the `OBSIDRA_PG_DSN` environment variable):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "obsidra", "password": "yourpass",
    "dbname": "obsidra", "sslmode": "disable"
  }
}
```

**LLM**: `export ANTHROPIC_API_KEY=sk-...` (or `OPENAI_API_KEY`), or fill it in on the "LLM configuration" page in the UI.
Optional: `OBSIDRA_LLM_PROVIDER` / `OBSIDRA_LLM_MODEL` / `OBSIDRA_LLM_BASE_URL` / `OBSIDRA_LLM_PROXY`.

**Concurrency**: the number of work agents per task is configured in "System settings" (default 3).

**Common flags**: `./start.sh -addr :8787 -proxy 127.0.0.1:8788` (`-addr` console + API, default `:8787`; `-proxy` traffic recording proxy, default loopback `127.0.0.1:8788`, empty to disable). The start script passes the flags through to `obsidra` unchanged.

**Standalone helpers (not in the default Compose stack)**: the egress gateway (`cmd/egressgw`) refuses to start without `EGRESS_AUTH_TOKEN` — clients send it as the `Proxy-Authorization` password — and fails closed when every upstream is cooling; the mobile device-agent (`tools/device-agent`, default loopback port 8799) refuses to start without a token of at least 32 bytes (`OBSIDRA_DEVICE_TOKEN`).

### Bounty program polling proxy (`OBSIDRA_PROGRAMS_PROXY`)

Programs and scope are refreshed by a background poller, not by the agents. Some platforms
(HackerOne and Bugcrowd in particular) block datacenter IPs, so the poller can be pointed at a
separate egress proxy while the rest of the platform keeps talking to targets directly:

```shell
export OBSIDRA_PROGRAMS_PROXY=http://user:pass@egress.example:8080   # http://, https:// or socks5://
# Optional: platforms that work directly (or time out through the proxy) stay direct.
export OBSIDRA_PROGRAMS_PROXY_EXCLUDE=hackenproof
```

It applies **only** to the platform API calls (program, scope and changelog reads). Agent
traffic is unaffected - that is the separate global proxy setting in the UI. Leave it unset
to poll directly. A proxy that is misconfigured shows up as platform errors on the Programs
page, never as a startup failure, so a broken proxy cannot keep the console offline.

Sessions reconnect instead of waiting: a Bugcrowd cookie that expires mid-round is retried
once when a fresh cookie has been saved, saving a cookie clears any parked schedule and
starts a poll immediately, and a dropped HackenProof MCP session is re-dialled and the call
retried once (an MCP session is stateful, so otherwise one drop fails every remaining
program read in the round). A session that genuinely expired still parks the platform and
says so on the Programs page.

### Out-of-band collaborator (`oob_public_url`)

The proof for a blind SSRF, XXE, command injection or template injection is not in the
response: it is that the target contacted a host we control. Obsidra runs a small callback
collaborator for exactly that, and a blind-class finding is **quarantined** until the
callback is recorded - a suspicion without a hit is never promoted into the report.

1. Give the instance an externally reachable base URL, either in
   **System settings → Out-of-band collaborator** or through the API:

   ```shell
   TOKEN=...   # a session JWT (Authorization: Bearer is still accepted for API clients; the web UI itself authenticates with the HttpOnly session cookie)
   curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
        -d '{"public_url":"https://collab.example.com"}' \
        http://127.0.0.1:8787/api/settings/oob
   ```

   The URL must be reachable from the internet (through the reverse proxy above or a tunnel).
   Without it tokens can be minted but no payload can call home, and agents are told to report
   blind classes honestly instead of inventing a URL.

2. A target that fetches `https://collab.example.com/oob/<token>` is recorded against the task
   that minted the token. Tokens are 16 random bytes; an unknown token is answered exactly like
   a missing path, and a hit is always filed under the token's own task, so the public endpoint
   is neither an oracle nor a way to inject evidence.

3. **DNS is optional.** Blind payloads that resolve a name but cannot open HTTP (UNC paths,
   JNDI, external DTDs) are caught by the DNS listener:

   ```shell
   export OBSIDRA_OOB_DNS_ADDR=:53     # or set the field in the same settings card
   ```

   It answers `A 127.0.0.1` for a live token and NXDOMAIN otherwise, and records the query
   (`proto=dns`) as evidence. Point the callback zone's NS record at this host, and remember
   port 53 is commonly taken on a host by systemd-resolved: publish it explicitly (in Docker
   the `53:53` mapping is commented out and `NET_BIND_SERVICE` / the unprivileged-port sysctl
   must be restored for the container to bind 53) or leave DNS off.

The collaborator is disabled by default and stores only what a target sends (method, path,
remote address, headers, body) against the minting task. `GET /api/settings/oob` reports
`enabled`/`addr`/`zone`/`ready` so the UI (and the agent reading its own tool output) can tell
whether a DNS payload can work right now.

### Automatic memory and scoring

Two settings keys tune how long the cross-task hunt memory is kept, both writable through
`PUT /api/settings/hunt-memory` and readable (with current size, age range and cluster count)
through `GET /api/settings/hunt-memory`:

- `hunt_memory_retention_days` (default 90, clamped 1-3650): a direction not touched for this
  long is deleted. Memory is a prior - a year-old "this is dead" is worse than none after the
  target was rebuilt.
- `hunt_memory_max_rows` (default 20000, clamped 100-1000000): the table keeps the most
  recently touched rows and deletes the rest, so an install hunting thousands of hosts cannot
  grow it without bound.

The frontier's expected-value priors are learned from this install's own outcomes: settled
intents are attempts, and an intent that yielded a surviving finding is a success. The learned
values are smoothed toward the hand-written priors and installed at startup and every six
hours; `GET /api/settings/ev-priors` shows the base prior, the learned prior and the
observations behind both, per class, together with how often the planner named a class itself
(the compliance number the guidance is judged by).

### Reverse proxy deployment (HTTPS / expose only 443)

The frontend and the API/SSE are both served by the same backend port (`:8787` by default), and the realtime activity stream uses a **same-origin** address by default, so **`NEXT_PUBLIC_SSE_BASE` needs no configuration**; just expose 443 publicly and keep 8787 on the internal network. The shipped Compose file binds 8787/8788 to loopback for exactly this reason — do not widen that binding.

SSE connections authenticate with the HttpOnly session cookie. The console opens every `EventSource` with credentials and never puts the JWT or a ticket in the stream URL, so the browser's own cookie handling (including automatic reconnect) is the credential path. In development, `next dev` on `:5173` connects directly to the backend on `:8787`; the server allows credentialed CORS for the exact origins in `OBSIDRA_CORS_ORIGINS` (comma-separated, e.g. `https://console.example.com`; unset defaults to `http://localhost:5173` and `http://127.0.0.1:5173`; setting it replaces the defaults; an empty value disables the cross-origin allowlist). Allowed origins are echoed exactly with `Access-Control-Allow-Credentials: true`; arbitrary origins are never reflected.

SSE is a long-lived connection with continuous pushes, so the reverse proxy **must disable buffering**, otherwise the browser connects but never receives events (the activity stream spins forever). Browser takeover also opens a same-origin WebSocket at `/api/tasks/{taskID}/browser/leases/{leaseID}/takeover/stream`; the proxy must forward `Upgrade` and `Connection` for that path (the generic SSE `Connection ""` setting is not enough). Nginx example:

```nginx
# http context: map the WebSocket upgrade header for takeover streams
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    # Browser takeover live view/control WebSocket (cookie or single-use ticket).
    # Regex location wins over the generic location / below.
    location ~ ^/api/tasks/[^/]+/browser/leases/[^/]+/takeover/stream$ {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 3600s;
        proxy_buffering off;
        proxy_cache off;
    }

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        # SSE essentials: no buffering, long timeout, HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

> Set `NEXT_PUBLIC_SSE_BASE` **at build time** only when SSE must come from an origin different from the page (e.g. a separate same-site subdomain); the variable is baked into the static bundle by `next build` and setting it while the container runs has no effect. Add the console page origin to `OBSIDRA_CORS_ORIGINS` so the credentialed `EventSource` is allowed. The session cookie is `SameSite=Lax`, so the SSE origin must be same-site with the console (same scheme and registrable domain; port may differ); cross-site SSE is not supported by the cookie-authenticated console client. `/api/auth/sse-ticket` and stream-only `?ticket=`/`?token=` query auth remain available for legacy SSE routes for non-browser clients but are not used by the bundled console. The browser takeover WebSocket accepts the session cookie or a single-use `?ticket=` but never a long-lived `?token=` JWT in the query.

> **Login throttling behind this proxy:** set `OBSIDRA_TRUSTED_PROXIES` to the proxy's address (e.g. `127.0.0.1/32` for the same-host nginx above) and have the proxy send `proxy_set_header X-Forwarded-For $remote_addr;`. The login and change-password limiters then key on the real client; without it they key on the proxy's address (everyone shares one bucket) and the header is ignored. A direct loopback caller may still run first-run setup without the setup token, but a request arriving *through* this proxy carries the public `Host` and must present the token printed on the server console — paste it into the **Setup token** field on the first-run setup page.

---



## Development

### Manual vulnerability retest

The "Retest" tab on the task detail page lets you page through this task's findings, view past conclusions and evidence, and start a retest by hand. The current tab is kept after starting, showing a spinner and "retesting"; confirming a fix updates the finding status.

Click "Retest" in each finding row's action area, or "Start retest" in the "Vulnerability retest" section of a finding, and fill in the optional fixed version, test conditions or limits; the system creates a separate retest agent session and keeps the current page after launch. The list's flat, by-task-grouped and asset views all support this entry point; while a retest runs, a spinner and "retesting" are shown, click through to the matching session when you need it, and "Retest" returns when it finishes. A retest needs no restart of the original scan task, and the conclusion is one of "still reproducible", "fixed" or "cannot confirm"; every conclusion, evidence and session link is kept on the finding detail.

The first start of the new backend seeds an editable "vulnerability retest" (`retester`) agent whose prompt, LLM, budget and tools can be configured in agent management. It uses its bound LLM by default, or the globally active configuration when unbound. When a retest session finishes successfully with the conclusion "fixed", the system sets the finding's handling status to "fixed" automatically; running, failed, stopped or other conclusions keep the original status. The original evidence and report are always kept. You can also pick "fixed" manually from the status dropdown. While a finding is being retested, the existing session is reused; after a stop, failure or service restart you can start another.

Retest history is kept on the finding detail and in the retest session, and PostgreSQL task archives preserve and restore `finding_retests`. Finding report exports (Markdown/CSV/JSON) still omit full retest history, and traffic is not linked automatically. A completed `fixed` verdict does not promote dismissed/unproven triage states (`false_positive`, `ignored`, `duplicate`, `quarantined`, `needs_evidence`, `needs_review`). Demo mode only produces clearly marked simulated records and never contacts a real target.

### Running and testing locally

```bash
./dev.sh    # backend(:8787) + traffic proxy(:8788) + frontend next dev(:5173) → http://localhost:5173
```

- Backend: `go run ./cmd/obsidra` (without `-tags embedui` the frontend is not embedded)
- Frontend: `cd web && npm run dev` (`/api` is reverse-proxied to the backend, with hot reload)
- Tests: `go test ./...`
- Mock preview (no backend): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev` — includes synthetic Evolution Center/RSI panels and operator flows (demo state only; no RSI evidence or live targets).

---

## System architecture

Obsidra is an **LLM multi-agent autonomous black-box bug bounty platform**: a Go monolith backend (with an embedded Next.js console) plus PostgreSQL and a recording MITM proxy (`:8788`), where agent capabilities come from `obsidra-sdk` (`agentcore` / `tool` / `permission` / `harness` / `memory` / `transcript`). Browser-engine containers are launched through a digest-pinned, restricted Docker socket-proxy (`tecnativa/docker-socket-proxy:3.4`); the backend holds no direct host-socket mount by default. Authentication is an HttpOnly session cookie; browser SSE streams use the cookie via credentialed `EventSource` with an exact-origin CORS allowlist (`OBSIDRA_CORS_ORIGINS`). For full architectural detail, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Core capabilities built around the dual-graph engine:
- **Deterministic policy & scope enforcement:** program out-of-scope exclusions (`task_scope_exclusion`) are always hard-blocked by `guard` even in default `ScopeModeWarn`; mandatory researcher headers (`X-HackerOne`, custom `User-Agent`) and per-host RPS rate limits are enforced directly on the wire inside `:8788`.
- **Canonical surface matrix & wildcard host triage:** collapses numeric, UUID, hex, and prefixed SaaS IDs (`WO_...`, `AGR-...`, `cus_...`, `acct_...`) into canonical templates (`{id}`), tracks tested inputs per class, and ranks multi-subdomain targets by untested inputs, object-ID density, auth routes, and staging/dev/admin/api novelty.
- **Auto-routed skill engine & class diversity:** automatically matches and injects relevant local `skills/*/SKILL.md` capability/methodology digests into worker prompts and recommends untested modern bounty classes (`oauth-oidc`, `race-condition`, `graphql`, `mass-assignment`, `cache-poisoning`, `cors`, `request-smuggling`) from observed route signals. The 253 per-class/past-report playbooks were removed on 2026-12-15; MCP/grizzly/mobile/recon/tooling/validation skills remain active.
- **Passive traffic-to-auth-matrix & deep JS/sourcemap mining:** automatically extracts principals and reusable object IDs from 200/201 exchanges (`test_principals`, `observed_objects`, `auth_matrix_cells`), runs SHA-deduped JS analysis across bundles and recovered `.js.map` source maps (secrets, `postMessage` listeners, GraphQL ops, gRPC services, cloud buckets), and fetches authorized lazy chunks and source maps through `:8788`.
- **Worker capability ledger & Primitive x Consumer chain synthesis:** both workers and the planner write to `record_capability`; verified capabilities wake the planner, reopen stale `not_escalatable` findings for cross-primitive chaining, and feed a zero-LLM-cost `chain_opportunities` board in `graph_overview`.

### Overall layering

```mermaid
flowchart TB
  subgraph FE["Frontend: Next.js (go:embed single binary · :8787)"]
    UI["Dashboard · Tasks · Sessions · Structured Evidence · Findings · Assets · Traffic · Approvals · Skills (166) · Settings"]
  end
  subgraph SRV["Server (Go net/http)"]
    API["REST /api/* · HttpOnly Cookie Auth · Credentialed SSE · Immediate-Flush SSE"]
    ENG["Event-Driven Engine (Planner Loop + N Workers)"]
    MGR["Manager (Lifecycle · Policy Seeding · Proxy Upstream Policy)"]
    DISC["Traffic Discovery (2m) · Auto JS/Chunk/Sourcemap Miner"]
  end
  subgraph AG["Agents (obsidra-sdk)"]
    GO["goals: objective decomposition + scope/exclusion extraction"]
    PL["planner: wildcard triage + chain synthesizer + intent frontier"]
    WK["worker xN: auto-routed skills + record_capability + Bash/Browser/Mobile"]
    TR["triager & retester: proof gate + re-openable escalations"]
    MA["mainagent: human-in-the-loop chat"]
  end
  subgraph DB["PostgreSQL (Schema v78)"]
    AGRAPH["asset graph: companies · assets · task_scope · task_scope_exclusion"]
    CGRAPH["canonical & auth: canonical_routes · canonical_inputs · test_principals · observed_objects · auth_matrix_cells"]
    EGRAPH["exploration graph: goals · intents · facts · capabilities · findings · finding_escalations"]
  end
  subgraph SUB["Supporting Subsystems"]
    PROXY["Recording MITM Proxy (:8788): Per-Host Headers/RPS + Fail-Closed Upstream"]
    GUARD["Guard / Intercept: OOS Exclusion Hard-Block + Approval Gate"]
    ENR["Enrich + OOB Collaborator (HTTP + optional DNS :53)"]
    EXT["MCP · 166 Local Skills · Hunt Memory · Report"]
  end

  UI -->|HTTP / SSE| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  ENG --> TR
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  TR --> DB
  MA --> DB
  GO --> DB
  WK -->|"All HTTP / CLI / Browser traffic"| PROXY
  DISC --> PROXY
  DISC --> DB
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| Layer | Responsibility |
| --- | --- |
| **Frontend** | Next.js static export embedded into the single binary with `go:embed`; live fleet telemetry, structured tool/probe/JSON evidence viewer, tasks/assets/coverage graph, traffic inspector, and human-in-the-loop chat |
| **server** | `net/http` routing + HttpOnly cookie auth (credentialed cookie SSE with explicit-origin CORS; `Authorization: Bearer` still accepted for API clients; stream-only tickets/query token remain for non-browser clients) + immediate-flush SSE; `Manager` owns task lifecycle, runtime policy seeding, and 2-minute traffic discovery (endpoint/auth/JS/sourcemap automation) |
| **engine** | one `plannerLoop` plus N parallel worker goroutines per task; event-driven claiming, timeouts/pause/drain, and triager/retester lanes |
| **agent** | goals / planner / worker / triager / retester / mainagent on `obsidra-sdk` with auto-routed skills, worker capability ledger, and deterministic `SynthesizeChainOpportunities` |
| **db** | asset graph, canonical route/input matrix, passive auth/object matrix, scope exclusions, and exploration graph in Postgres (`pgx`); versioned `go:embed` schema, DDL applied only when the stored version is behind, checksum-checked and fail-closed |
| **support** | recording MITM proxy (`:8788`) with per-host policy headers/RPS & fail-closed configured upstream (no silent direct dial when the upstream is unreachable), explicit OOS hard-block guard, async enrichment, OOB collaborator, MCP/retained skills/hunt memory |

### Dual-graph & canonical auth-matrix architecture

The system splits **target truth**, **canonical parameterized surface**, **authorization state**, and **per-task exploration** into linked layers:

- **Asset graph (globally shared):** single source of asset truth (`root_domain / subdomain / ip / service / app / endpoint`) scoped per company, with explicit `task_scope_exclusion` rows always subtracted and hard-blocked.
- **Canonical surface & auth matrix (per task):** `canonical_routes` (`authority x method x path_template` with numeric/UUID/hex/prefixed-ID collapsing) and `canonical_inputs` (9 parameter locations + `is_object_id` + `tested_classes`), paired with traffic-derived `test_principals`, `observed_objects`, and `auth_matrix_cells`.
- **Exploration graph (per task):** `goal / intent / fact / capability / finding / hint` joined by `spawns / derived_from / yields / proves` edges and anchored to assets via `exploration_anchors`.

```mermaid
flowchart LR
  subgraph EG["Exploration Graph (per task · advancement & chaining)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact / capability (held/required)"]
    CH["chain_opportunities (top-8 EV)"]
    I2["intent B (chain / escalation)"]
    FD["finding + finding_escalations"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 --> CH --> I2
    I2 -->|proves| FD
  end
  subgraph CS["Canonical Surface & Auth Matrix"]
    direction TB
    CR["canonical_routes ({id}/{uuid})"]
    CI["canonical_inputs (tested_classes)"]
    AM["test_principals · observed_objects · auth_matrix_cells"]
    CR --> CI
    CR --> AM
  end
  subgraph AG["Asset Graph (globally shared)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  EP -. normalized .-> CR
  F1 -. anchor .-> EP
  FD -. anchor .-> EP
```

> Division of labour: the **planner** reads `graph_overview` (including `wildcard_host_triage`, `recommended_untested_classes`, `auth_matrix_summary`, and `chain_opportunities`) and dispatches focused **intents** into the frontier; each **worker** claims **one intent**, receives auto-routed digests from Obsidra's 166 retained capability/methodology skills, executes probes through `:8788`, and writes back assets, facts, capabilities (`record_capability`), hypotheses, and findings.

### Engine, discovery & chaining lifecycle

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant TD as traffic discovery (2m)
  participant P as planner + chain synthesizer
  participant FR as frontier intent queue
  participant W as worker (auto-routed skills)
  participant PX as proxy :8788 (headers + RPS + record)
  participant DB as PostgreSQL graphs + ledgers

  EV-->>P: wake
  P->>DB: read graph_overview (wildcard triage + auth matrix + chain_opportunities)
  P->>FR: dispatch 0..N prioritized intents
  W->>FR: claimNext claims one intent
  W->>W: auto-inject matched SKILL.md digests (166 retained skills)
  W->>PX: execute Bash / HTTP / Browser probes (OOS exclusions hard-blocked)
  PX-->>W: response (policy headers + per-host RPS enforced, exchange recorded)
  W->>DB: write fact / capability / hypothesis / finding
  Note over W,DB: verified held capability wakes planner & reopens stale not_escalatable findings
  TD->>PX: mine recent traffic (endpoints, auth principals, objects, JS bundles & .js.map)
  TD->>DB: upsert canonical_routes, auth_matrix, JS leads & hints
  DB-->>EV: graph change -> wake again
```

### Process-level information exchange between workers

In a deep exploration, many valuable observations (an error, a response fragment, a hidden parameter) appear inside one worker's **execution process** and may never become a formal fact. To avoid duplicated work and let workers along a chain stand on each other's shoulders, workers can **search other works' processes**:

- `search_all_worker_traces(q)`: keyword-search the **execution processes of this task's other works** (skipping its own intent's steps automatically); hits carry an `intent_id`;
- `list_worker_traces` / `get_worker_trace(intent_id, step_ids=[...])`: see which works have run, then fetch the full content of specific steps of one work for a detailed exchange.

So even when the exploration graph has no matching fact yet, later workers can reuse observations from other processes -- **information flows between workers at "execution process" granularity**, with unchanged boundaries (each worker still only works on the intent it claimed).

```mermaid
flowchart LR
  WA["worker A (intent #12)"] -->|"per-step activity"| ACT[("exploration graph · activity process store")]
  WB["worker B (intent #34)"] -->|"per-step activity"| ACT
  WC["worker C (intent #56)"] ==>|"1) search_all_worker_traces(q)"| ACT
  ACT ==>|"2) matched A/B steps (excluding self)"| WC
  WC ==>|"3) get_worker_trace(id, step_ids)"| ACT
  ACT ==>|"4) return the full process content"| WC
```

### planner shares a todolist across rounds → a stable attack chain

A real attack chain is usually a **multi-step sequence with dependencies** (e.g. find an injection point → harvest credentials → move laterally → escalate privileges), and dispatching all of it in parallel at once only creates chaos. The planner therefore holds a **per-task todolist shared across wakes**:

- the planner is event-driven -- any graph change wakes it, but **every wake is a brand-new session**; the shared todolist lets it **record a serial exploitation chain once** and then **dispatch intents step by step along the dependencies** in later rounds, instead of front-loading the whole chain in one round;
- each round dispatches an intent only for the next step whose prerequisites are done and whose facts already exist, updating the list as progress is made (marking steps satisfied by facts as complete).

```mermaid
flowchart TB
  subgraph TODO["shared todolist (per task · persists across wakes)"]
    direction LR
    T1["1 injection point [done]"]
    T2["2 harvest credentials [in progress]"]
    T3["3 lateral movement [waiting on prerequisite]"]
    T4["4 privilege escalation [waiting on prerequisite]"]
    T1 -. prerequisite met .-> T2 -.-> T3 -.-> T4
  end
  R1["round 1 wake: dispatch intent 1"] --> T1
  R2["round 2 (intent 1 produced a fact): dispatch intent 2"] --> T2
  R3["round 3 (intent 2 produced a fact): dispatch intent 3"] --> T3
```

So the attack chain still **advances stably, without repetition or wrong ordering** in an "event-driven + stateless session" environment -- this is what lets Obsidra autonomously complete multi-step exploitation chains.

---

## License and disclaimer

### Open-source license

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**; the full terms are in the [LICENSE](LICENSE) file at the repository root.

This means anyone may freely use, modify and distribute the project, but **derivative works must also be open-sourced under AGPL-3.0**; in particular, **if you modify the project and offer it to users over the network (e.g. deployed as an online service), you must also publish the complete corresponding source to those users**.

> ⚠️ **Important**: the license itself does not restrict what the software may be used for. The usage conditions and the disclaimer below are the operator's own statement to users and must be observed.

**Obsidra is an offensive-security platform. Run it only against systems you own or are explicitly authorized in writing to test.**

### Permitted scope of use

- Authorized penetration tests, bug bounty programs whose published policy covers the target, CTF environments, and your own assets;
- Lab and staging environments where you control both sides of the engagement.

### Prohibitions

- **Do not use this tool against any system you are not authorized to test**; a scope document or program policy is the only thing that makes a target legitimate;
- Do not exceed the authorized scope: an in-scope host does not authorize its neighbours, its third-party providers, or its users' accounts;
- Do not use this tool for unauthorized intrusion, data theft, extortion, denial of service or any destructive or criminal activity;
- Do not use this tool to act in violation of the laws and regulations of your country/region.

### Compliance responsibility

Users must themselves observe all laws and regulations of their country/region on cybersecurity, data protection and computer crime, and the terms of any program or engagement that authorizes their testing. **All legal liability and consequences arising from the use of this tool rest with the user.**

### Disclaimer

This project is provided "AS IS" without any express or implied warranty. The author and contributors accept no liability for any direct or indirect loss, data loss, system damage or legal dispute caused by using this tool (whether or not used properly). **Downloading, installing or using this project means you have read, understood and agreed to all the terms above.**
