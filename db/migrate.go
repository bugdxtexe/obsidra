package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"time"
)

// Schema versioning.
//
// schema.sql is written to be idempotent: every statement is guarded, so running it
// twice is harmless. That idempotency is not free. The file re-creates constraints,
// triggers and NOT NULL columns, and each of those takes an ACCESS EXCLUSIVE lock on
// its table. Re-running it on every open therefore blocks concurrent transactions in
// other processes on the same tables - it deadlocks them under load and adds a full
// table scan to every start.
//
// Versioning takes that lock out of steady state: the DDL runs only when the stored
// version is behind the version this binary carries. A second open takes the advisory
// lock, reads one row and performs no DDL at all.
//
// Bumping schemaVersion: change schema.sql in a way that matters to an existing
// database (a new column, constraint, index or trigger, or a data backfill) and bump
// schemaVersion. Even a new CREATE TABLE IF NOT EXISTS needs a bump: a database created
// before it must run the script once more to get the table.
// 85: self-hosted Browser API accounts, profiles and sessions.
// 84: idx_llm_records_task_id (per-task delete/archive without a 68 GB seq scan).
// 83: read-only Photon SMS inbox tables (sms_accounts, sms_messages, sms_task_bindings).
// 82: schema.sql now owns the full runtime schema: schema_migrations, llm_usage and llm_records (previously created only by Go startup helpers).
// 81: test_principals.vault_account_ref links traffic-observed principals to protected vault accounts.
const schemaVersion = 86 // 86: llm_profiles.compaction_threshold_tokens (per-profile long-run compaction trigger; 0 = automatic); 85: self-hosted Browser API accounts/profiles/sessions; 84: idx_llm_records_task_id (per-task delete/archive without a 68 GB seq scan); 83: read-only Photon SMS inbox tables; 80: browser_takeovers + browser_takeover_events (lease-scoped operator browser takeover); 79: coverage_frontier (proof-gated per-method/actor coverage frontier); 78: preserve primitive findings during schema pre-clean (v76->v77 migration) + schema comments; 77: app_research_states (program/app-family state carried across runs); 76: findings.status CHECK gains 'primitive' (proven but not-yet-reportable chain input); 75: finding_cvss (structured triage CVSS v3.1 record); 74: hypotheses.terminal_cause gains 'needs_source' (value-gated direction: closes as blocked, does not block variants, coordinates stay untested); 73: rsi_blindspots.source CHECK gains 'worker' so worker-originated blindspots keep truthful provenance (F-L13); 72: per-finding lesson outcome precedence (rsi_task_finding_outcomes) + rsi_lesson_usage.outcome_provisional so corrective dispositions replace prior outcomes without task-terminal noise or provisional adverse outcomes retiring lessons (F-L02/OPS-04); 71: dedicated rsi_lessons.feedback_baseline_at so extraction upserts and auto-retirement do not reset lesson feedback history (F-L01/F-L08); 70: critic review idempotency is mode-scoped (shadow/blocked reviews do not suppress a later on-mode review) + per-channel RSI alert delivery state; 69: schedules + alert rules/events + metric definitions + snapshot schedule/window metadata (Evolution Center/ops); 68: edge classification + risk tiers + cold acceptance binding + finding_critic_reviews + retest downgrade (hardening/critic/cold review); 67: lesson usage feedback + skill_routing_decisions + skill_usage.decision_id (lesson/skill closed-loop feedback); 66: experiment VOI + task budgets/reservations + rsi_experiment_outcomes (uncertainty-driven experiments and budgets); 65: memory lifecycle (fact supersession, rsi_memory_proposals, rsi_blindspots, kb_usage/retirement, legislation lifecycle, target learning scope); 64: rsi_shadow_evaluations + rsi_strategy_versions/targets/activations/rollbacks (shadow eval + rollback); 63: rsi_benchmark_runs + rsi_candidate_evidence_snapshots (verified benchmark evidence); 62: rsi_audit_log (shared RSI operator audit, append-only); 61: rsi_strategy_candidates + rsi_capability_snapshots (RSI evolution registry + capability snapshot, shadow-only); 60: findings.evidence_hint_node_id (evidence reconciliation provenance) + task_guard_policy sealed per-task guard snapshots (Biaz P1 port); 59: working_controls evidence-gated control memory + exploration_nodes.expires_at deterministic hint TTL; 58: dreamer lease gates use terminal-status set instead of DB status='running' (engine running state is in-memory; DB rows stay 'created' until terminal); 57: task_dreamer_state.enabled default true (dreamer on by default, self-provisioned claim); 56: chat bridges (chat_bridges/chat_bridge_chats/chat_bridge_approvals, P2-20 port from ARTEX); 47: integrity constraints (findings status/severity/verification/poe CHECKs + duplicate_of FK, audit_chain UNIQUE(prev_hash), exclusions UNIQUE, task_scope payload CHECK, goal_proofs/oob_hits/cold_reviews FKs, coverage-history outcome CHECK, escalation parent CHECK), pg_trgm + GIN indexes, sync-trigger provenance fix; 48: findings verification CHECK also allows legacy '' (unset, e.g. pre-column archive restores); 49: scheduler_events outbox table (SV-4); 50: scheduler_events.claimed_at claim lease (SV-4); 51: kb_entries experiential playbook table (P1 port from sapper-v2); 52: legislation_proposals automated KB drafts (P6); 53: llm_profiles session-affinity modes (ARTEX llmpolicy port: session_header_mode/session_recovery_mode/prompt_cache_key_mode, custom header backfilled to 'custom', otherwise 'auto'); 54: exploration_nodes.unclaim_token random claim fencing token (ARTEX P1-13 port: heartbeat/settlement fenced by per-claim token, nullable so pre-existing rows are unaffected); 55: dreamer memory consolidation tables (task_dreamer_batches/state/activity + lease-invalidation trigger, P1-16 port from ARTEX)
// 46: factory_metrics on task_reviews + evidence-gated target_learnings + finding_cold_reviews
// 45: hypotheses close/reopen lifecycle columns (close_reason, new_evidence, reopen_reason)
// 44: capability_gates + seeded_principals (generic authz provenance)
// 41: canonical_routes, canonical_inputs, test_principals, observed_objects, auth_matrix_cells, hypotheses

// 37: host-executed artifact receipts (finding_receipts)

// 36: materialized dependency closure (task_dependency_closure)

// 35: per-surface intent spend (auto out_of_budget)

// 34: surface verdict ledger (verified/not_confirmed/out_of_budget/blocked)

// 33: surface access-state ledger (gated/forbidden/not-routed evidence)

// 32: dependency accession contract (gateway/header/realm)

// 31: dependency edges + explicit scope exclusions

// 30: task_scope source=program (declared program assets imported with provenance)

// 29: observations dedupe key hashes shape (btree row limit)

// 28: findings.duplicate_of (structured duplicate link for triage)

// 27: task_scope_audit trigger (actor/source/reason for every scope mutation)

// schemaMigrationsDDL creates the version ledger. It is a plain CREATE TABLE IF NOT
// EXISTS, so it is safe to run before the version is known.
const schemaMigrationsDDL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version    BIGINT PRIMARY KEY,
	applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`

// migrationLockTimeout bounds how long DDL waits for a table lock before
// failing (DB-6): without it a migration either blocks every other process
// indefinitely behind ACCESS EXCLUSIVE locks or deadlocks into the retry loop.
// 30s is long enough for ordinary concurrent transactions to drain.
const migrationLockTimeout = "30s"

// schemaChecksum is the SHA-256 of the embedded schema.sql this binary
// carries (DB-6). Recording it per version makes an edited schema.sql without
// a version bump visible: the stored checksum for the current version will
// not match a binary whose schema.sql was edited silently.
func schemaChecksum() string {
	h := sha256.Sum256([]byte(schemaSQL))
	return hex.EncodeToString(h[:])
}

// ensureSchemaChecksumColumn adds the checksum column to a ledger created by
// an older binary. It checks information_schema first so the steady-state
// path (already at schemaVersion) performs no DDL at all.
func ensureSchemaChecksumColumn(ctx context.Context, conn *sql.Conn) error {
	var exists bool
	if err := conn.QueryRowContext(ctx, `
SELECT EXISTS (SELECT 1 FROM information_schema.columns
WHERE table_name='schema_migrations' AND column_name='checksum')`).Scan(&exists); err != nil {
		return fmt.Errorf("check schema_migrations.checksum: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := conn.ExecContext(ctx, `ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum TEXT NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("add schema_migrations.checksum: %w", err)
	}
	return nil
}

// applySchemaMigration runs the schema DDL only when the database is behind.
//
// The caller must already hold the schema-migration advisory lock (see
// withSchemaMigrationLock), so two instances can never apply at once. The version row
// is written only after the DDL succeeded, so a crash mid-apply leaves the version
// unchanged and the next open retries.
func applySchemaMigration(ctx context.Context, conn *sql.Conn) error {
	if _, err := conn.ExecContext(ctx, schemaMigrationsDDL); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	if err := ensureSchemaChecksumColumn(ctx, conn); err != nil {
		return err
	}
	var stored int
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(max(version), 0) FROM schema_migrations`).Scan(&stored); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if stored > schemaVersion {
		// DB-6 downgrade guard: a newer database than this binary understands
		// must fail loudly. Silently running an older schema over it (the old
		// stored>=version early-return) diverges the two silently.
		return fmt.Errorf("database schema version %d is newer than this binary's schema version %d: refusing to run (downgrade guard) — upgrade the binary or restore that database", stored, schemaVersion)
	}
	// DB-6: record/compare the schema.sql checksum for the version we run.
	// A mismatch at the SAME version means schema.sql was edited without a
	// bump (or the database was migrated by a different build). Running with
	// divergent DDL is schema drift: fail closed instead of warning and
	// continuing against columns/constraints this binary did not build.
	if stored == schemaVersion {
		var recorded string
		logDiscarded(fmt.Sprintf("migrate read recorded schema checksum version=%d", stored), conn.QueryRowContext(ctx, `SELECT COALESCE(checksum,'') FROM schema_migrations WHERE version=$1`, stored).Scan(&recorded))
		if recorded != "" && recorded != schemaChecksum() {
			return fmt.Errorf("schema checksum mismatch at version %d (stored %s…, binary %s…): schema.sql was modified without bumping schemaVersion or this database belongs to a different build; refusing to start with schema drift — restore the matching binary/database, or bump schemaVersion and migrate",
				stored, recorded[:minInt(12, len(recorded))], schemaChecksum()[:12])
		}
		return nil // steady state: no DDL, no table locks
	}
	// Bound lock waits for the whole migration on this pinned connection, then
	// restore the session default before the connection returns to the pool.
	if _, err := conn.ExecContext(ctx, `SET lock_timeout = '`+migrationLockTimeout+`'`); err != nil {
		return fmt.Errorf("set migration lock_timeout: %w", err)
	}
	defer func() {
		_, err := conn.ExecContext(context.Background(), `RESET lock_timeout`)
		logDiscarded("migrate RESET lock_timeout", err)
	}()
	if err := applySchemaWithRetry(ctx, conn, time.Sleep); err != nil {
		return err
	}
	// Data backfill that cannot be expressed in SQL: the technique cluster is derived in Go
	// from each row's class and technique, and rows written before the column existed carry
	// the ''. It runs inside the migration (under the advisory lock) so recall never reads a
	// half-clustered table.
	if _, err := BackfillHuntMemoryClusters(ctx, conn); err != nil {
		return fmt.Errorf("backfill hunt-memory clusters: %w", err)
	}
	// Old rows carry whole impact paragraphs in the name column; the backfill shortens them and
	// moves the original text into the summary (idempotent: only overlong names are selected).
	if _, err := BackfillTriageVerdicts(ctx, conn); err != nil {
		return fmt.Errorf("backfill triage verdict precedence: %w", err)
	}
	if n, err := BackfillFindingTitles(ctx, conn); err != nil {
		return fmt.Errorf("backfill finding titles: %w", err)
	} else if n > 0 {
		log.Printf("[migrate] shortened %d finding title(s) recorded before the title rule", n)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)`, schemaVersion, schemaChecksum()); err != nil {
		return fmt.Errorf("record schema version: %w", err)
	}
	return nil
}
