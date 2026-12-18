# Local benchmark stack

`docker-compose.bench.yml` runs a disposable, loopback-only evaluation stack
built entirely from this repository:

| Service | Purpose | Host port (default) |
|---|---|---|
| `obsidra-bench` | Console/API/capture proxy, built with the embedded web UI | `127.0.0.1:18787` -> `8787` |
| `bench-target` | Deterministic seeded-vulnerability fixture (`cmd/benchtarget`) | `127.0.0.1:18081` -> `18080` |
| `postgres` | Private PostgreSQL 16 database (not published to the host) | none |

All published ports bind to `127.0.0.1` only. There is no host networking and
no prebuilt `dist/` binary is needed: `Dockerfile.bench` builds the static web
export, the `obsidra` server, and the benchmark target from the checkout.

## Start

From the repository root:

```sh
cp bench/.env.example bench/.env
# Edit bench/.env if you want a different local POSTGRES_PASSWORD or ports.

docker compose --env-file bench/.env -f docker-compose.bench.yml up --build -d
docker compose --env-file bench/.env -f docker-compose.bench.yml ps
```

The first boot has no admin password. It prints a one-time setup token to the
server's stderr (it is intentionally not written to the application log
table):

```sh
docker compose --env-file bench/.env -f docker-compose.bench.yml logs obsidra-bench
```

Use the token with the first-run endpoint to set the admin password (pick a
local password; username is `Obsidra`):

```sh
TOKEN=$(docker compose --env-file bench/.env -f docker-compose.bench.yml logs obsidra-bench 2>&1 \
  | sed -n 's/.*X-Obsidra-Setup-Token header): //p' | tail -n 1)
curl -sS -X POST http://127.0.0.1:18787/api/auth/init \
  -H 'Content-Type: application/json' \
  -H "X-Obsidra-Setup-Token: $TOKEN" \
  --data '{"password":"choose-a-local-bench-password"}'
```

The setup page in the web UI can also submit the token from the logs. After
initialization, sign in at <http://127.0.0.1:18787>.

## Smoke checks

```sh
# Console health (unauthenticated status endpoint).
curl -fsS http://127.0.0.1:18787/api/health

# The target rejects anonymous callers and exposes the seeded IDOR only to
# the fixture's synthetic bearer principals.
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18081/api/v2/invoices/9001
curl -sS -H 'Authorization: Bearer token-tenant-alpha-peer' \
  http://127.0.0.1:18081/api/v2/invoices/9001
```

The first request returns `401`; the second returns `200` with
`INV-ALPHA-9001`. From a task container, the same target is
`http://bench-target:18080` (scope it as an authorized lab target). The
fixture is **intentionally vulnerable** and must stay on loopback or a private
container network. `cmd/benchtarget` refuses a non-loopback `-addr` unless
`-allow-non-loopback` is passed explicitly.

## Deterministic local campaign (no LLM credentials)

The stack is not needed for the deterministic recall campaign, but the same
`obsidra` binary can run it against the stack's database:

```sh
docker compose --env-file bench/.env -f docker-compose.bench.yml exec obsidra-bench \
  /app/obsidra -proxy '' -data /tmp/obsidra-bench-campaign \
  -benchmark-campaign /app/data/rsi-campaign-local.json
```

The report is written into the `obsidra_bench_data` volume. This is the
scripted deterministic reference campaign, not an autonomous LLM run and not
promotion evidence; see `docs/rsi-benchmark.md`.

## Stop and reset

```sh
docker compose --env-file bench/.env -f docker-compose.bench.yml down
# Add -v to also delete the disposable bench database/data volumes.
```

The stack uses its own PostgreSQL service and volumes; it does not touch a
production Obsidra database. Leaving `POSTGRES_PASSWORD`/provider keys in
`bench/.env` is local-only; `bench/.env` is git- and Docker-build-ignored.
