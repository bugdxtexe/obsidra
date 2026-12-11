package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"sync"
)

// Tamper-evident audit chain (schema.sql, audit_chain_log).
//
// Every tool-call decision that reaches a terminal status (allowed, denied, or
// an ask settled by a human, a timeout or the fatigue guard) is appended as an
// immutable link, hashed together with the link before it. VerifyAuditChain
// recomputes the whole chain, so an edited or deleted link is detectable even
// if the database-level trigger that forbids mutation is bypassed.
//
// The chain is a separate table from intercept_pending on purpose: pending rows
// are deleted in normal operation (task archival and deletion), and chaining
// over rows that are meant to disappear would make routine cleanup look exactly
// like tampering. audit_chain_log outlives the pending row it describes;
// pending_id is informational and carries no foreign key.

// chainGenesis is the fixed prev_hash of the first link ever appended.
const chainGenesis = "OBSIDRA-AUDIT-CHAIN-GENESIS"

// auditChainMu serializes every write that extends the chain within one
// process: read the tail hash, compute the next link, append it, as one
// critical section.
//
// DB-2: the mutex alone forks the chain when two replicas share a database
// (both read the same tail, both append with the same prev_hash). The real
// serialization point is now database-level: appendAuditChain takes
// pg_advisory_xact_lock(auditChainLockKey) inside the caller's transaction, so
// cross-process writers queue on the tail read, and the UNIQUE(prev_hash)
// index (schema v47) turns any residual race into a retryable 23505 instead
// of a permanently forked chain. The mutex stays as an in-process fast path.
var auditChainMu sync.Mutex

// auditChainLockKey is the pg_advisory_xact_lock key serializing chain appends
// across processes (see auditChainMu).
const auditChainLockKey int64 = 7337741011

// ChainLink is one immutable audit_chain_log row.
type ChainLink struct {
	ID             int64  `json:"id"`
	PendingID      int64  `json:"pending_id,omitempty"`
	TaskID         string `json:"task_id,omitempty"`
	AgentName      string `json:"agent_name"`
	ToolName       string `json:"tool_name"`
	InputDigest    string `json:"input_digest"`
	DecisionSource string `json:"decision_source"`
	Status         string `json:"status"`
	Reason         string `json:"reason"`
	PrevHash       string `json:"prev_hash"`
	Hash           string `json:"hash"`
}

// ChainVerifyResult is the outcome of VerifyAuditChain.
type ChainVerifyResult struct {
	OK       bool  `json:"ok"`
	Checked  int64 `json:"checked"`
	BrokenID int64 `json:"broken_id,omitempty"` // 0 when OK
}

// digestBytes is this package's input digest. It only has to be internally
// consistent; the intercept package has its own canonicalizing digest for model
// input and importing it here would be circular.
func digestBytes(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// chainHash hashes the previous link's hash together with this link's content.
// The NUL separator keeps ("a","bc") distinct from ("ab","c").
func chainHash(prevHash string, fields ...string) string {
	h := sha256.New()
	h.Write([]byte(prevHash))
	for _, f := range fields {
		h.Write([]byte{0})
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// appendAuditChain appends one link inside tx, so it commits atomically with
// whatever state transition the caller is making terminal. The caller must hold
// auditChainMu. pendingID == 0 is stored as NULL.
//
// DB-2: the advisory transaction lock is taken FIRST, before the tail read, so
// two replicas can never read the same tail concurrently — the second waits
// until the first commits (xact lock releases at commit/rollback).
func appendAuditChain(tx *sql.Tx, l ChainLink) error {
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, auditChainLockKey); err != nil {
		return err
	}
	var tail sql.NullString
	err := tx.QueryRow(`SELECT hash FROM audit_chain_log ORDER BY id DESC LIMIT 1`).Scan(&tail)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	prev := chainGenesis
	if tail.Valid && tail.String != "" {
		prev = tail.String
	}
	hash := chainHash(prev, l.ToolName, l.Status, l.Reason, l.AgentName, l.TaskID, l.InputDigest, l.DecisionSource)

	var pendingID *int64
	if l.PendingID != 0 {
		pendingID = &l.PendingID
	}
	var taskID *string
	if l.TaskID != "" {
		taskID = &l.TaskID
	}
	_, err = tx.Exec(`INSERT INTO audit_chain_log
		(pending_id, task_id, agent_name, tool_name, input_digest, decision_source, status, reason, prev_hash, hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		pendingID, taskID, l.AgentName, l.ToolName, l.InputDigest, l.DecisionSource, l.Status, l.Reason, prev, hash)
	return err
}

// AppendAuditChain appends one link in its own transaction, for a caller that is
// not already inside one for another reason.
//
// DB-2: retries a few times on 23505 (UNIQUE(prev_hash)) — with the advisory
// lock this should be unreachable, but a writer that somehow raced the tail
// read gets a fresh transaction and a fresh tail instead of a forked chain.
func (d *DB) AppendAuditChain(l ChainLink) error {
	auditChainMu.Lock()
	defer auditChainMu.Unlock()

	const maxAttempts = 5
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		tx, err := d.Begin()
		if err != nil {
			return err
		}
		if err := appendAuditChain(tx, l); err != nil {
			lastErr = err
			_ = tx.Rollback()
			if isUniqueViolation(err) && attempt+1 < maxAttempts {
				continue
			}
			return err
		}
		if err := tx.Commit(); err != nil {
			lastErr = err
			if isUniqueViolation(err) && attempt+1 < maxAttempts {
				continue
			}
			return err
		}
		return nil
	}
	return lastErr
}

// VerifyAuditChain walks every link in id order and recomputes it from its own
// persisted columns, reporting the first link whose stored hash no longer
// matches what its content and position imply. A deleted link shows up as a gap:
// the next surviving link's prev_hash no longer matches.
func (d *DB) VerifyAuditChain() (ChainVerifyResult, error) {
	rows, err := d.Query(`SELECT id, prev_hash, hash, tool_name, status, reason, agent_name,
		COALESCE(task_id, ''), input_digest, decision_source
		FROM audit_chain_log ORDER BY id`)
	if err != nil {
		return ChainVerifyResult{}, err
	}
	defer rows.Close()

	prev := chainGenesis
	var checked int64
	for rows.Next() {
		var id int64
		var storedPrev, storedHash, toolName, status, reason, agent, task, digest, source string
		if err := rows.Scan(&id, &storedPrev, &storedHash, &toolName, &status, &reason, &agent, &task, &digest, &source); err != nil {
			return ChainVerifyResult{}, err
		}
		if storedPrev != prev {
			return ChainVerifyResult{OK: false, Checked: checked, BrokenID: id}, nil
		}
		want := chainHash(prev, toolName, status, reason, agent, task, digest, source)
		if want != storedHash {
			return ChainVerifyResult{OK: false, Checked: checked, BrokenID: id}, nil
		}
		prev = storedHash
		checked++
	}
	if err := rows.Err(); err != nil {
		return ChainVerifyResult{}, err
	}
	return ChainVerifyResult{OK: true, Checked: checked}, nil
}
