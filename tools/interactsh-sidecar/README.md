# interactsh OOB sidecar

Keeps the platform's `oob_public_url` pointed at a live public interactsh domain
and bridges interactsh interactions into the platform's `oob_hits` table, so
`oob_create`/`oob_hits` work without a self-hosted callback server.

## Pieces
- `run.sh` — supervised loop (launchd): starts `interactsh-client` through the
  egress proxy, starts the bridge, and rewrites `settings.oob_public_url` when
  interactsh rotates its domain. Liveness is checked with `pgrep -f`
  against the actual spawn command lines (`$CLIENT ... -o $JSONL` for the
  client, `$ROOT/bridge.py` for the bridge), every 5 seconds.
- `bridge.py` — tails the interactsh JSONL, maps HTTP `/oob/<token>` and DNS
  `<token>.<domain>` interactions to platform tokens (expiry-checked against
  `oob_tokens`), inserts into `oob_hits`, and persists its byte offset.
  Deduping is by hit content (token, proto, method, host, path, remote,
  user-agent, headers — hashed, then matched on those columns), never by
  `received_at`. All SQL goes through `psql -v` variables (`:'name'` quoting);
  no value is interpolated into SQL text.

## Configuration (env)
Deployment names and paths are env-configurable; defaults preserve the
original single-operator layout.

| var | default | used by |
|---|---|---|
| `INTERACTSH_CLIENT_BIN` | `/Users/bugdotexe/.pdtm/go/bin/interactsh-client` | `run.sh` |
| `INTERACTSH_JSONL` | `/tmp/interactsh.jsonl` | both |
| `INTERACTSH_CLIENT_LOG` | `/tmp/interactsh.log` | `run.sh` |
| `INTERACTSH_PROXY` | `http://127.0.0.1:18080` | `run.sh` (client `*_PROXY` env) |
| `OBSIDRA_PG_CONTAINER` / `OBSIDRA_PG_USER` / `OBSIDRA_PG_DB` | `obsidra-postgres-1` / `obsidra` / `obsidra` | `run.sh`, passed to the bridge as `INTERACTSH_PG_*` |
| `INTERACTSH_PG_CONTAINER` / `INTERACTSH_PG_USER` / `INTERACTSH_PG_DB` | same as above | `bridge.py` directly |
| `INTERACTSH_BRIDGE_OFFSET` | `/tmp/interactsh_bridge.offset` | `bridge.py` |
| `INTERACTSH_BRIDGE_LOG` | `/tmp/interactsh_bridge.log` | `bridge.py` |

The bridge's own stdout is redirected by `run.sh` to `/tmp/interactsh_bridge.out`.
The `INTERACTSH_CLIENT_BIN` default is an operator-specific absolute path: set it
(or put a bare `interactsh-client` name on `PATH` and set it to that) on any other host.

## Install (macOS)
1. Copy both scripts to `~/.obsidra/interactsh/` (launchd cannot read Desktop
   paths under TCC).
2. Install a LaunchAgent running `/bin/bash ~/.obsidra/interactsh/run.sh` with
   `KeepAlive` and a PATH containing docker (plus interactsh-client if you point
   `INTERACTSH_CLIENT_BIN` at a bare name).
3. Ensure the egress proxy (default `http://127.0.0.1:18080`, override with
   `INTERACTSH_PROXY`) can reach the public interactsh servers; direct access is
   blocked on some networks.

Interactions traverse the public ProjectDiscovery interactsh servers. If the
program forbids third-party OOB, self-host the interactsh server instead.
