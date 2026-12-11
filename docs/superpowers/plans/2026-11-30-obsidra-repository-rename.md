# Obsidra Repository Rename Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the live checkout to the canonical lowercase `obsidra` directory, remove remaining legacy product references, repair forensic provenance, and restore the live system without losing persistent state.

**Architecture:** Pause autonomous work through the product API, stop only the application service, perform a same-filesystem checkout rename, update the small tracked/documentation surface, regenerate provenance from the new root, then recreate and verify the application before resuming work. PostgreSQL and its named volume remain online throughout.

**Tech Stack:** Git, Go, Docker Compose, PostgreSQL, Markdown, Archify, Bash/Python verification.

**Spec:** `docs/superpowers/specs/2026-11-30-obsidra-repository-rename-design.md`

## Global Constraints

- Public brand text remains `Obsidra`; technical filesystem and repository identifiers are lowercase `obsidra`.
- Preserve Git history, current database, traffic, findings, task state, credentials, and named volumes.
- Stop or recreate only the application service; do not stop or recreate PostgreSQL.
- Pause the active task before stopping the application and resume it only after health and mounts verify.
- Never expose `.env` values, credentials, request bodies, or target names in logs or deliverables.
- The destination path must be verified absent immediately before the move.

## Review Focus

- A task becomes active again before the app container is healthy: resume only after health and mount checks.
- Compose silently creates a new project/volume after the directory rename: assert project label `obsidra` and the existing PostgreSQL volume.
- A bind mount still references the former checkout path: inspect both `/app/data` and `/app/skills` sources.
- Audit links or source citations break after path replacement: run local-link and line-range validation.
- The aggregate sidecar becomes stale after editing its Markdown receipt: regenerate and verify SHA-256 last.

---

### Task 1: Quiesce live autonomous work

**Files:**
- Read: `server/server.go:792,861,1135-1137,1315-1338`
- Read: `server/task_control.go:89-149`

**Interfaces:**
- Consumes: `POST /api/tasks/{id}/control` with `{"action":"pause"}`.
- Produces: persisted paused task with zero `running` intent nodes and a stopped application service.

- [ ] **Step 1: Recheck source/destination, Git status, Docker identity, and active task state**

Run read-only checks immediately before mutation. Expected: source checkout exists, destination does not, repository is clean apart from approved planning documents, project label is `obsidra`, PostgreSQL is healthy.

- [ ] **Step 2: Pause the active task through the control API**

Run: `POST http://127.0.0.1:8787/api/tasks/1960/control` with JSON action `pause`.
Expected: HTTP 200 and persisted `paused=true`.

- [ ] **Step 3: Wait for intent settlement**

Query only aggregate task state. Expected: task 1960 is paused and has zero intent nodes in `running` state.

- [ ] **Step 4: Stop only the application service**

Run from the source checkout: `docker compose stop obsidra`.
Expected: `obsidra-obsidra-1` stopped; `obsidra-postgres-1` remains running and healthy.

### Task 2: Rename checkout and product references

**Files:**
- Modify: `README.md`
- Modify: `skills/android-pentesting/NOTICE`
- Preserve: `go.mod`, `.env`, `docker-compose.yml`, `.git/`

**Interfaces:**
- Consumes: stopped application service and verified destination path.
- Produces: checkout at `/Users/bugdotexe/Desktop/rowena/obsidra` with correct brand/path copy.

- [ ] **Step 1: Verify the resolved move endpoints**

Expected source: the current checkout under `/Users/bugdotexe/Desktop/rowena`; expected target: `/Users/bugdotexe/Desktop/rowena/obsidra`; target absent; both on the same filesystem.

- [ ] **Step 2: Move the checkout atomically**

Use a direct same-filesystem move after printing and checking both absolute paths.
Expected: target is a Git work tree at the original HEAD; original directory no longer exists.

- [ ] **Step 3: Correct path-sensitive README commands**

Replace the four checkout examples with `cd obsidra`.

- [ ] **Step 4: Remove the legacy dual-brand marker from the Android skill NOTICE**

Keep attribution and license text unchanged; name the execution environment `Obsidra`.

### Task 3: Repair external audit and provenance artifacts

**Files:**
- Modify: `/Users/bugdotexe/Desktop/rowena/OBSIDRA-FORENSIC-AUDIT.md`
- Modify: `/Users/bugdotexe/Desktop/rowena/OBSIDRA-RUNTIME-AGGREGATES-20261130.md`
- Modify: `/Users/bugdotexe/Desktop/rowena/OBSIDRA-RUNTIME-AGGREGATES-20261130.sha256`
- Modify: `/Users/bugdotexe/Desktop/rowena/OBSIDRA-AB-EXPERIMENT.md`
- Regenerate: `/Users/bugdotexe/Desktop/rowena/.archify/obsidra-forensic-atlas-20261130-221000/*.html`
- Regenerate: `/Users/bugdotexe/Desktop/rowena/.archify/obsidra-forensic-atlas-20261130-221000/*.receipt.json`

**Interfaces:**
- Consumes: renamed checkout path and unchanged source revision.
- Produces: resolvable audit links, current repository-root provenance, and matching receipt digest.

- [ ] **Step 1: Replace repository-directory links and path examples**

Change only repository path components and labels; preserve historical findings, counts, dates, and source-line fragments.

- [ ] **Step 2: Regenerate all three Archify artifacts from the renamed repository root**

Run each existing candidate through `finalize` with browser checking and fresh evidence directories.
Expected: validation, delivery, integrity, and browser checks pass.

- [ ] **Step 3: Regenerate the runtime aggregate SHA-256 sidecar**

Hash the final receipt only after all receipt edits.
Expected: `shasum -a 256 -c` passes.

### Task 4: Restore and verify live runtime

**Files:**
- Read: `docker-compose.yml`
- Read: `.env` key `COMPOSE_PROJECT_NAME`

**Interfaces:**
- Consumes: renamed checkout and existing Compose project/database.
- Produces: healthy application container with renamed bind mounts and resumed task.

- [ ] **Step 1: Recreate only the application service from the renamed checkout**

Run: `docker compose up -d --force-recreate obsidra`.
Expected: the existing PostgreSQL container stays healthy; the application container belongs to project `obsidra`.

- [ ] **Step 2: Verify health and bind mounts**

Expected: `/api/health` returns HTTP 200 with service `obsidra`; Docker mount sources end in `/obsidra/data` and `/obsidra/skills`; no source contains the legacy directory.

- [ ] **Step 3: Resume task 1960**

Run the normal control API with action `resume`.
Expected: HTTP 200, persisted `paused=false`, and status running or queued according to the scheduler.

### Task 5: End-to-end verification

**Files:**
- Test: repository-wide Go tests
- Test: Markdown and provenance validation scripts

**Interfaces:**
- Consumes: all prior task outputs.
- Produces: verified rename with an auditable clean-state report.

- [ ] **Step 1: Scan current product and forensic content for unintended legacy references**

Exclude the approved migration spec/plan when interpreting historical migration wording. Expected: no operational path, product branding, audit link, Compose mount, or README command uses the former name.

- [ ] **Step 2: Validate local Markdown links and source-line citations**

Expected: zero missing links and zero out-of-range citations.

- [ ] **Step 3: Run focused and full tests**

Run the focused planner/completion/traffic tests, then `go test ./...`.
Expected: all commands exit zero.

- [ ] **Step 4: Check every Archify artifact**

Run `archify check --require-provenance` for all three HTML files.
Expected: `ok=true`, zero errors, zero warnings.

- [ ] **Step 5: Verify Git and runtime identity**

Expected: original HEAD remains in history; only intended tracked changes and plan/spec are present; remote still targets the Obsidra repository; application and PostgreSQL are healthy; task 1960 is not paused.
