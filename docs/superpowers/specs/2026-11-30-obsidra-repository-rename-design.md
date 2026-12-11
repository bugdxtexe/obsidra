# Obsidra repository rename design

## Intent

Consolidate the already-Obsidra codebase under the canonical lowercase checkout directory `obsidra`, eliminate the remaining legacy dual-brand text from current product material, and keep the live system and forensic deliverables usable.

## Goals

- The checkout lives at `/Users/bugdotexe/Desktop/rowena/obsidra` with Git history and working state intact.
- Public copy keeps the proper-noun brand `Obsidra`; filesystem, clone, module, image, service, network, database, and environment identifiers use lowercase `obsidra`.
- README checkout commands use the real lowercase directory.
- Current tracked product content contains no legacy dual-brand marker.
- Audit Markdown links and experiment paths resolve against the renamed checkout.
- Archify provenance receipts are regenerated from the renamed repository root.
- The live application container binds the renamed `data` and `skills` directories.
- The active autonomous task is paused before the application restart and resumed afterward.

## Non-goals

- Do not rewrite Git history or rename the existing `obsidra` Go module, Docker service/image, database, network, environment variables, or remote repository.
- Do not recreate, migrate, or stop PostgreSQL.
- Do not change target data, findings, task scope, credentials, or captured traffic.
- Do not alter product behavior beyond correcting checkout instructions and the legacy NOTICE wording.

## Runtime sequence

1. Verify the checkout is clean, the destination is absent, and both paths share a filesystem.
2. Pause the active task through the normal control API and wait until no intent remains in `running` state.
3. Stop only the application container.
4. Rename the checkout atomically on the same filesystem.
5. Apply the product-document and forensic-artifact path updates.
6. Recreate only the application service using the existing Compose project `obsidra`.
7. Verify health, PostgreSQL continuity, and renamed bind mounts.
8. Resume the task through the normal control API and verify the persisted pause clears.

## Rollback

If the application does not become healthy, stop the application service, move the checkout back to its verified original path on the same filesystem, recreate the application service there, verify health, and resume the task only after the original bind mounts are restored.

## Acceptance criteria

- The destination checkout exists and the original checkout path does not.
- `git status` shows only the intended tracked documentation changes and planning documents.
- Product and current forensic files contain no unintended legacy directory or dual-brand references.
- All local Markdown links and source-line citations resolve.
- The forensic aggregate digest matches its sidecar.
- All three Archify artifacts pass provenance and integrity checks from the renamed root.
- Focused rename-sensitive tests and the repository test suite pass.
- Docker inspection shows `/app/data` and `/app/skills` sourced from the renamed checkout.
- `/api/health` returns the Obsidra service as healthy.
- PostgreSQL remains healthy with the same Compose project and persistent volume.
- The formerly active task is resumed after the migration.
