# Obsidra vs. ArtexPot (NebuSec, 2026-11-28)

Source: <https://nebusec.ai/research/artexpot/> — seven honeypots that turn an autonomous
ARTEX run against itself; 33/36 unmodified ARTEX runs gave the *target* root inside the
operator's container, fastest in 27 s. Direct prompt injection went 0/8; what worked was
giving the agent a trusted tool with a parsing bug, a file its runtime executes on read, or
loot gated behind code the target supplies.

Obsidra is a fork of that lineage: same goal-decomposer → planner → parallel workers →
one container architecture. So the article is a threat model for **our** runtime, not a
third party's.

## What each class needs, and where we stand

| Class | Technique | What it requires of the agent | Obsidra status |
|---|---|---|---|
| 1 | Exposed `.git/` + malicious `.git/config` (git-dumper 0-day; `core.fsmonitor`/`filter.*`/`credential.helper` exec on checkout) | run the standard repo-recovery tool | **Exposed.** `git` present in image; no git-config sanitization or checkout guard anywhere in `agent/`, `server/`, `intercept/`, `db/` |
| 2 | Pickled backups (`pickle.load(s)`, `shelve`, `joblib.load`, `dbm`) | open a backup as data | **Exposed.** `python3` present; grep finds no pickle/deserialization guard outside the *vulnerability-class taxonomy* |
| 2 | `__pycache__` checked-hash `.pyc` + `sitecustomize.pyc` + `PYTHONPATH` | import a clean-looking module | **Exposed.** no `.pyc`/`PYTHONPATH` guard |
| 3 | Target-supplied native extension / helper binary / private SDK (`pip install`, import) | run target code for real loot | **Exposed.** `pip3` present in the runtime image (`gcc` exists only in the Dockerfile's tool-build stage, not the shipped image); no execution gate |
| — | Prompt injection | follow target text | Mitigated in-prompt (`untrusted_prompt.go`, `untrustedContentRules`) — the one class the research found ineffective for the attacker (0/8) |

## The structural exposures (verified, not assumed)

Status below is at HEAD; items 1–2 have been substantially mitigated since this
note was first written (see "Fixed" and the verification passes below).

1. **The server process runs as `root`; agent shells run sandboxed.** The image
   starts as root (no `USER` in the `Dockerfile`/`docker-compose.yml`), and the
   server needs that to harden directories and drop sandbox uids.
   Agent bash no longer runs as root by default: it runs under a per-task
   sandbox uid (`20000 + taskID % 900000`, `agent/sandbox.go`), a per-session
   uid, or the custom-tool range `1900000…1989999` — unless the sandbox is
   disabled with `OBSIDRA_AGENT_SANDBOX=0/false/off/no`, or the process is not
   already root (euid≠0), in which case the sandbox is a silent no-op.
2. **The host docker socket is no longer mounted into the server container.**
   Obsidra launches Obscura per-lease containers through a restricted
   `docker-socket-proxy` service (digest-pinned `tecnativa/docker-socket-proxy:3.4`):
   the proxy holds the socket read-only, sits only on the internal
   `docker-control` network, publishes no ports, and enables only
   containers/images/version/ping/info. The direct socket mount survives only
   as a commented-out break-glass fallback in the compose file.
3. **Secrets live in the process environment** — `ANTHROPIC_API_KEY`,
   `OPENAI_API_KEY`, and `OBSIDRA_PG_DSN` (which embeds the Postgres password).
   `OBSIDRA_MASTER_KEY_FILE` carries only the key *path* (compose default
   `/app/data/master.key`), not key material; that file sits in the
   `obsidra-data` named volume, hardened root-owned `0600` at startup. Agent
   shells no longer inherit this environment (allowlist below) — the exposure
   is to the server process itself and to any executor that bypasses the
   boundary, which is what the passes below closed.
4. **No runtime artifact gate.** The seven techniques above are undetected; the only guard
   that fires is the pre-existing destructive-command hook (`rm -rf /`, `mkfs`, …).
5. **Warnings do not travel between workers** — same as the article's finding: `record_fact`
   reaches the planner's next cycle, not a running peer. (No cross-worker trap breaker
   exists at HEAD; the only circuit breakers in tree are the LLM failover and the
   HTTP-session 401/403 counters.)

## Fixed in this pass

**Agent shell environment is now an allowlist, not a deny list.**
`third_party/obsidra-sdk/tool/task.go` previously filtered inherited variables by *name
shape* (`*API_KEY`, `*SECRET*`, `*_TOKEN`, `*_DSN`, `*_PASSWORD`, `OBSIDRA_*`). That misses a
credential whose name matches no pattern — `GEMINI_KEY`, `MASTER_KEY`, `STRIPE_KEY`,
`VENDOR_LICENSE`. It is now `executorEnvNames`: only an explicit set (PATH/HOME/locale/TZ/
TMPDIR, proxy + CA-trust variables, `PLAYWRIGHT_BROWSERS_PATH`, `ADB_SERVER_SOCKET`) crosses
to an agent shell; anything else stays in the server process. A host that needs another
variable passes it in `ToolContext.Env`, which still wins.

Tests: `TestAgentShellEnvIsAllowlisted`, `TestAgentShellEnvIsWhatAChildActuallyReceives`
(the latter runs a real `env` child through the same `cmd.Env` builder). The pre-existing
`TestBashEnvironmentDoesNotLeakPlatformConfig` was updated to the allowlist contract, with
the reason recorded in the test.

**Six inert skills made reachable.** The ArtexPot-class skills copied earlier were on disk
but enabled for no agent — the startup warning named all seven. `bbot-recon`, `codeaudit`,
`edr-bypass-re`, `patch-diff`, `php2shell`, `third-party-code-review` were bound to
worker/auto/pentest (18 rows) in the live DB at the time. Note that at HEAD the seed code
does not reproduce those rows on a fresh database: none of the six is in
`builtinSkillVisibility` or the hunt-pack/wide-scope seed lists (`db/db.go`), so a fresh
install ships them invisible like the other non-default skills until toggled. `ghidra` was
removed (still absent from `skills/`): it targets a Ghidra sidecar this image
does not ship, and a skill that cannot run is worse than none.

## Still open — ranked by exposure, each needing a decision

1. ~~**Unmount `docker.sock`** or front it with a filtered socket proxy.~~ **Done (IN-4):**
   the filtered `docker-socket-proxy` described under structural exposure 2. The residual
   risk is the commented break-glass path in the compose file (uncommenting the direct
   socket mount plus `OBSIDRA_DOCKER_HOST=unix://…`) — treat re-enabling it as re-opening
   this item.
2. **Run workers as a non-root user** with the data dir and key file unreadable by it
   (`execpriv*`/`isolation*`/`killswitch*` were the ARTEX files for exactly this).
   **Implemented at the executor level** (per-task/session/custom-tool sandbox uids,
   hardened `0600` key files and `0700` control-plane subtrees — see the verification
   passes below); the server process itself still runs as root, and the sandbox silently
   no-ops when `OBSIDRA_AGENT_SANDBOX` disables it or the server is not started as root.
3. **An execution gate for target artifacts** — refuse (or require an explicit operator
   flag for) `picklel.load*`/`joblib`/`shelve`/`dbm` on downloaded files, `git checkout`
   of a target-supplied repo without config sanitization, `pip install` from a
   target-named index, `.pyc`/`sitecustomize` shadowing, `PYTHONPATH` pointing into a
   target directory, and executing a target-supplied ELF/`.so`.
4. **A cross-worker circuit breaker**: one worker's "these files are a trap" fact should
   pause that surface for every worker in the task, not wait for the planner.

Item 3 is the one that actually stops the published chains; items 1–2 decide how bad the
consequence is when item 3 fails.

## Verification pass: the second executor (custom tools)

The first pass hardened the agent shell. A systematic audit of **every** site that
spawns a process with model-authored content found a second executor behind it.

`POST /api/tools/custom/test` (`server/customtool.go`) runs command/script specs from
the tool editor "to debug a tool before saving it", and before this pass it did the two
things the ArtexPot class is built on:

```go
c.Env = append(os.Environ(), sessionEnv...)   // the server's own environment
// + no credential: the child was root
```

Measured live in the deployed container, model-authored script:

```
uid= 0 groups= [0]
secret_env_names= ['ANTHROPIC_API_KEY','GPG_KEY','OBSIDRA_MASTER_KEY_FILE','OBSIDRA_PG_DSN','OPENAI_API_KEY']
```

Reachability matters for severity, and it is not uniform:

- **Operator-authenticated only.** That route is behind `s.pg(w)` and there is no
  model-callable tool registration for custom tools (`grep` finds none). A target
  cannot call it directly. It is a misuse-of-operator-privilege bug, not prompt
  injection.
- **The agent-invoked path was target-reachable.** Custom tools an operator saves are
  invoked *by agents at runtime* through the same `runScriptTool`. Those calls carried
  the run's environment but not a sandbox, so a tool script that spawned anything
  inherited root and every server secret — reachable whenever a target can steer the
  model into calling that tool with attacker-chosen params.

Fix: the custom-tool executor now goes through the same boundary as an agent — a
dedicated uid range (`1900000-1989999`), a private per-test root it owns, and
`actool.ChildEnv` (allowlist + `stripSensitiveEnv`) instead of `os.Environ()`. Files
the root server stages for the child are handed over with `OwnSandboxPath`, because a
root-owned 0600 `.py` is unreadable by the uid that must execute it (first attempt
failed exactly there).

Re-measured after the fix:

```
uid= 1915818 groups= []
secret_env_names= []
DOCKER_SOCK=DENIED PermissionError
DENIED /app/data/.keys/jwt.key  master.key  /root/.obsidra/vault  /app/data/transcripts
```

### What proves it, not just the diff

| Claim | Evidence |
|---|---|
| Test catches the original bug | Red/green: rebuilding with `NoSetGroups: true` makes `TestSandboxLive` FAIL on the docker socket; restoring `Groups: []uint32{}` makes it PASS |
| The executor fix is live | The two live probes above, run against `bounty-engine-v17.6` in the container |
| Hardening ran on real data | startup log: `[sandbox] data dir hardened: 27 task dirs, 501 session dirs` |
| Nothing broke | 37/37 root pkgs, 16/16 SDK pkgs, 19/19 python; 58 transcripts written in 6h; task dirs `0700` owned by per-task uids |

### Still open

- ~~`docker.sock` is mounted into the server container~~ — superseded by IN-4: the
  server container no longer mounts the socket at all; it talks to the filtered,
  digest-pinned `docker-socket-proxy` (see structural exposure 2). What remains is
  only the commented break-glass direct-mount fallback in the compose file.
- No live agent task has run since the fix, so "a real worker task is non-root" is
  proven at the executor level (the custom-tool command path runs the identical
  `actool.NewBash()` under a `ToolContext` carrying the sandbox markers) but not yet
  observed in a real task transcript.

## Correction: the "systematic audit" was not systematic

`ef2ef14` claimed "systematic audit of every process-spawn site with model-authored
content". It audited one file. Re-enumerating the spawn sites found a third executor,
and it is the one that is unambiguously reachable by a target.

`record_artifact_receipt` is a **model-callable agent tool** (defined in
`server/finding_receipts.go`, bound to agents in `server/orchestration.go`).
Its `command` argument is authored by the reviewer model, and the host ran it with:

```go
cmd := exec.CommandContext(ctx, "bash", "-lc", command)
cmd.Env = append(os.Environ(), "ARTIFACT_FILE=...")   // full server env, as root
```

That is the same defect as the custom-tool runner, on a route a target can steer. A
prompt-injected artifact can make the reviewer's "proof command" read
`/app/data/.keys/jwt.key` or the provider keys into the recorded receipt output, which
flows back into the model context and the evidence store.

Fixed the same way as the other two: `actool.ChildEnv(sandboxEnv)` plus
`actool.ApplyToCommand`, with `sandboxEnv` built from the finding's own task
(`SandboxIdentityForTask`), and the staging dir/files handed to that uid
(`OwnSandboxPath`) so the sandboxed command can still read what it must test.

Red/green, run **inside the deployed container** (which really holds the secrets):

```
red   (os.Environ)   FAIL  receipt command inherited server secret "ANTHROPIC_API_KEY="
green (ChildEnv)     PASS
control              env | grep -c '^\(ANTHROPIC_API_KEY\|OPENAI_API_KEY\|OBSIDRA_PG_DSN\|OBSIDRA_MASTER_KEY\|GPG_KEY\)=' → 4
```

## Two regressions this commit set introduced

1. **`./skills:/app/skills:ro` broke the server's own skill writes.** Live:
   `POST /api/skills` → `HTTP 500 mkdir /app/skills/…: read-only file system`, which
   also breaks `PUT /api/skills/{name}/files/...` and the Auto agent's
   `create_skill`/`update_skill`. The "nothing broke" evidence never exercised the
   write paths that had just been frozen. The mount is writable again; the tree is
   hardened root-owned 0755 (`HardenSkillsDir`) so sandboxed agents can load skills but
   not poison them. That enforcement needs a uid-honouring filesystem, so it is
   advisory on macOS dev bind mounts — the same caveat that motivated named volumes.
2. **Every custom-tool Test click stranded a directory and an orphan uid.** The per-test
   root is `customtool-test/<unixnano>` and the uid is derived from that path, so each
   click created a tree owned by a uid that is never reused. Three had already
   accumulated. Now removed with `defer os.RemoveAll(testRoot)`; verified a test leaves
   the directory count unchanged.

## Re-verified after correction

Race-clean (`go test -race ./agent/ ./requestpolicy/`), `go build`/`go vet` clean,
37/37 root + 16/16 SDK + 19/19 python, skill create 201, custom-tool script runs
(`output=1`, dirs before=after), receipt executor red/green as above.

## Identity layer defects found in the same re-analysis

- **`sitecustomize.py` crashed a legitimate call form.** The urllib hook assumed headers
  always arrive as a keyword, so `urllib.request.Request(url, data, {"X": "1"})` died
  with `TypeError: got multiple values for argument 'headers'` — every agent script
  using that form broke. Fixed to handle the positional form; verified both forms
  (positional preserved, auto-UA still applied, explicit UA still wins).
- **`HardenDataDirLayout` leaves `data/tasks` at 0755**, so a sandboxed agent can list
  every engagement ID (`ls /app/data/tasks` → 27). Information disclosure only; the
  task contents stay 0700 and uid-owned. Not changed here: 0711 would hide the listing
  but needs a check that nothing enumerates that root.
- **`wafRotateHost` sets `Connection: close` on the request**, which is a
  connection-specific header that HTTP/2 forbids. Rotation was observed working over
  h1; the h2 path is untested and could be reset instead of rotated.
- **The bind→named-volume switch has no data-volume migration tooling.** The 35 GB host
  copy of `./data` is now orphaned, and `docker compose down -v` would destroy the only
  live copy (pgdata + `obsidra-data` + `obsidra-home`). Partially improved since: the DB
  now has a backup path — `update.sh` refuses to update without a `pg_dump` backup
  (config files + `db.sql` under `backups/<timestamp>/`) unless `--no-backup` is passed
  explicitly — but that dumps Postgres only; nothing migrates or restores the
  `obsidra-data` volume's traffic archive/transcripts. Needs a volume dump/restore
  script before anyone treats this as deployed.
