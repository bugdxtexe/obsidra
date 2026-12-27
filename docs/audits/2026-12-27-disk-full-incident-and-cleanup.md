# 2026-12-27 — disk-full outage, CPU root cause, data cleanup

Host `research` (194.163.129.217, 8 threads, 387 GB `/`) · Obsidra container `obsidra-obsidra-1`
· Postgres `obsidra-postgres-1`. Times are UTC.

## 1. Symptom

- The login page at `http://127.0.0.1:9087/login` hung on "Signing in…" (the page is static; the
  login POST could not reach the database).
- Load average 7–12 on 8 threads; `obsidra-obsidra-1` 165–680 % CPU; Postgres 30–380 %.
- `/` **387 GB used / 0 free (100 %)**.

## 2. Root causes

### 2.1 Disk — traffic SQLite WAL deadlock + unbounded raw-data retention

- Postgres died at 02:18:50 with `FATAL: could not extend file "base/16384/17918": No space left
  on device`; the container then exited (restart blocked by `no space left on device`), so
  Obsidra's queries failed with `lookup postgres on 127.0.0.11:53: server misbehaving`.
- The live grower was the traffic index: `traffic/_index/index.sqlite` **44.5 GiB** plus
  `index.sqlite-wal` **44–48 GiB**. `wal_autocheckpoint(0)` is set on purpose, and the
  checkpoint loop in `traffic/traffic.go` defers whenever `free < walBytes`. At 01:00:59 free was
  5 GB with WAL 36.5 GB; by 02:06:47 free was 842 MiB (WAL 39.6 GiB); at 02:12:17 free 272 MiB
  (WAL 40.1 GiB) — every tick logged `wal checkpoint deferred` and the WAL kept growing until
  the disk hit 0 and Postgres died.
- Accumulated bulk (root `du` of `/home/research` = 240 GB; the `research` user could not read
  the root-owned subdirs):
  - `/home/research/obsidra/data` **232 GB** — `traffic` 93 G (index 47.7 G + WAL 47 G),
    `sessions` 88 G, `tasks` 37–45 G, `.delete-staging.legacy-backup-20261218` 8.8 G,
    `transcripts` 3.6 G, `mobile` 2.0 G, `data` 1.0 G;
  - Postgres 73 GB — `llm_records` **68 GB** (135,858 rows; `raw_request` + `raw_response`
    kept for every LLM call, ~500 KB/row), `activity` 1.8 G, `side_question_sessions` 1.5 G,
    `intercept_pending` 454 M, `auth_matrix_cells` 447 M, `conversation_activities` 238 M,
    `server_logs` 192 M, `assets` 153 M, `audit_chain_log` 107 M, `llm_usage` 100 M;
  - containerd 14 G · `/var/log` 2.9 G (journal 2.5 G, `btmp` 199 M failed SSH logins) ·
    docker images 12.6 G (`obsidra:local` 7.45 G) · 4 exited `obsidra-warp-*` containers 2.2 G;
  - `/home/research` junk 54 G: `Hackerone/` 15 G (epicgames 7.0, dependency-confusion 6.4),
    `obsidra-incoming/` 9.6 G (≈100 old ~90 MB deploy binaries), `.cache` 8.4 G,
    `.local` 4.8 G, `ipharvest` 4.0 G, `backups` 2.9 G, `go` 1.7 G; `/tmp` 11 G.

### 2.2 CPU — paused tasks queried the DB once per second per worker loop

- On startup `server.go` calls `engine.Run(ctx, t)` for **every restored task**, paused or not
  (the paused-skip only covers goal seeding). The goroutine dump showed **38 complete sets** of
  engine loops — `plannerLoop ×38`, `reaperLoop ×38`, `targetStateLoop ×38`, `workerLoop ×114`
  — one set for each of the 38 non-terminal tasks, and all 38 were paused (29 `created` +
  9 `running`, `paused=true`).
- `workerLoop` called `snapshotFor(t)` **before** `IsPaused(t.ID)`. The production resolver is
  DB-backed: `snapshotFor` → `taskRuntimeAvailable` → `agentBindingProvider("planner"/"worker")`
  → `effectiveProfileForAgent` → `pg.GetAgentByKey()` → SQL on `agents`.
  114 paused worker loops × 2 lookups/s ≈ **228 queries/s**; Postgres showed `agents` at
  993,758 seq scans in ~1.5 h (~184/s) and `xact_commit` delta 1,123–1,407 per 5 s
  (~225–280 tx/s) with no task running. `plannerLoop.runRound` had the same ordering;
  `reaperLoop` already checked pause first.
- **Fixed in `7dd437d`** (`fix(engine): check pause before DB-backed agent resolver in task
  loops`): `IsPaused`/`IsDeleting` are checked before `snapshotFor` in `workerLoop` and
  `plannerLoop`; red/green tests in `server/engine_pause_poll_test.go`
  (`TestPausedWorkerLoopDoesNotResolveAgents` failed with 1 resolver call in 150 ms before the
  fix, passes after; `TestResumedWorkerLoopResolvesAgents` guards resume). Full `./server`
  suite passed (125.7 s, clean DB).
- Secondary CPU contributors (not fixed here):
  - `reapOrphanBrowserEnginesLoop` every 2 min runs `docker rm -f obsidra-engine-<leaseID>`
    for all expired `browser_leases` (108 expired; `released` 168). `docker rm -f` exits 0 for
    a missing container, so it logs `removed orphan engine container …` for containers that do
    not exist and retries the same 108 forever — 108 docker CLI spawns per tick (~0.11 s wall /
    ~0.22 s CPU each), 5,656 log lines in the 00:30–02:20 window.
  - Startup traffic-SQLite recovery of the 47 GB WAL / 44.5 GB index after an unclean shutdown
    (`previous WAL present at startup: 47004713352 bytes (recovering)`, FTS5 sync); an
    unclean `docker kill` skips the clean-shutdown marker and triggers the FTS integrity scan.
    `[traffic] failed to drain full-text outbox into pending … SQLITE_BUSY` every ~30 s while
    a write transaction holds the index.
  - Postgres WAL recovery after restart; the pre-existing `DELETE FROM llm_records` scan of
    68 GB (no index on `task_id`) took ~19 min at ~50 MB/s.

## 3. Cleanup executed (10:00–11:55 UTC)

| Step | Result |
|---|---|
| `/tmp` tmp dirs, old dumps/binaries; `/home/research` junk (`Hackerone/epicgames`, `Hackerone/dependency-confusion`, `obsidra-incoming` old binaries, `.cache`, `.local` old versions, `ipharvest`, `backups` dump, `go/pkg`) | freed ~45 GB → 342 GB used / 46 GB free |
| `docker rm` 4 exited `obsidra-warp-*`; `docker rmi` unused `<none>` image | freed ~2.5 GB |
| **29 BB Arena eval tasks** (76, 78, 81, 82, 100, 103–107, 111–117, 120–122, 124, 126–131, 135, 136) deleted via `DELETE /api/tasks/{id}` (`delete_assets`, `delete_files`, `delete_findings`; llm rows pre-deleted in one `DELETE FROM llm_records WHERE task_id IN (…)` → 65,968 rows) | task dirs ~600 MB, 125 arena conv dirs ~10 MB |
| `VACUUM FULL llm_records` | 68 GB → 36 GB (freed 32 GB; peak disk 96 % during the rewrite) |
| Remaining 44 tasks: API deletes then `TRUNCATE tasks CASCADE` | `tasks` 0 rows; DB 73 GB → 3.1 GB (activity, auth_matrix_cells, side_question_sessions, findings, scope, etc. cascaded) |
| `rm -rf /app/data/sessions/* /app/data/transcripts/*`; `DELETE FROM conversations` | 88 GB + 3.6 GB freed |
| `rm -rf /app/data/tasks/*`, `drafts/*`, `evidence/*`; `.delete-staging.legacy-backup-20261218` | 41 GB + leftovers freed |
| `DELETE /api/traffic/all` hung ~25 min in `_sqlite3Fts5StorageSync` (commit of the 885k-row delete); stopped `obsidra-obsidra-1`, removed `data/traffic/{_index,_blobs,_ca,_delete_staging,_task_auth_key}` (index 47.7 G + WAL 48.2 G + blobs 4.9 G), restarted | traffic store recreated empty (4 KB); no WAL recovery, no FTS scan; health 200 |

Final state: **`/` 39 GB used / 349 GB free (10 %)**; `/app/data` 2.8 GB; Postgres 3.1 GB;
`tasks` 0; load 2.4 and falling; `obsidra-obsidra-1` CPU 10 %, `obsidra-postgres-1` 0.17 %;
version `backup-pre-thread-index-20261225-28-g7dd437d-dirty`.

Note: this was a full data wipe — tasks, explorations, findings, LLM history, captured traffic,
sessions and conversations are gone.

## 4. Follow-ups

- Browser orphan cleanup: remember which lease ids were already attempted (or list
  `obsidra-engine-*` containers once per tick) instead of re-running `docker rm -f` for every
  expired lease every 2 minutes; only log `removed` when the container existed.
- Traffic WAL: the `free < walBytes` deferral cannot recover once the WAL exceeds free space.
  Needs a bounded checkpoint strategy (or a WAL-size cap / retention) so the index cannot grow
  to tens of GB; `POST /api/traffic/compact` (`{"full":true}`) is the manual reclaim path.
- No retention for `llm_records` raw bodies (68 GB), `sessions` (88 GB) or `tasks` (45 GB).
- `Engine.Run` still starts loops for paused tasks on restore (now cheap, but they still wake
  every second).
