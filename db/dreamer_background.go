package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const DreamerDailyPassLimit = 48

// DreamerPassInterval spaces normal reflection passes; failed passes back off
// further so a persistently broken profile does not burn the daily budget
// every five minutes (observed: task 77 failed 7+ consecutive passes).
const (
	DreamerPassInterval   = 10 * time.Minute
	DreamerFailureBackoff = 15 * time.Minute
)

// DreamerBlindspotPriority keeps Dreamer's speculative blindspot intents
// below the planner's routine priority 5: they are leads for the planner to
// weigh, not directives that jump the queue ahead of observed target work.
const DreamerBlindspotPriority = 4

// DreamerStartDelay is the minimum task age before Dreamer may claim its first
// pass. The opening minutes contain only goal/constraint/planning setup;
// reflecting then produces meta "records are incomplete/truncated" blindspots
// that get promoted ahead of the planner's real intents (task 78).
const DreamerStartDelay = 30 * time.Minute

type DreamerState struct {
	Enabled      bool       `json:"enabled"`
	Revision     int64      `json:"revision,string"`
	Cursor       int64      `json:"-"`
	PassesToday  int        `json:"passes_today"`
	InputTokens  int64      `json:"input_tokens"`
	OutputTokens int64      `json:"output_tokens"`
	LastError    string     `json:"last_error,omitempty"`
	LastRunAt    *time.Time `json:"last_run_at,omitempty"`
}

type DreamerClaim struct {
	TaskID        int64
	Revision      int64
	Cursor        int64
	Token         string
	ActivityIDs   []int64
	InputTokens   int
	OutputTokens  int
	Model         *LLMProfile
	ModelRevision int64
}

const dreamerProfileID = `COALESCE(t.active_llm_profile_id,t.llm_profile_id,(SELECT id FROM llm_profiles WHERE is_default LIMIT 1))`

// DreamerModel reads a concrete stored profile only for a currently active task.
// All reads honor the pass deadline; it never starts or repairs a task chain.
func (d *DB) DreamerModel(ctx context.Context, taskID int64) (*LLMProfile, int64, error) {
	var id sql.NullInt64
	var revision int64
	err := d.QueryRowContext(ctx, `SELECT `+dreamerProfileID+`,t.llm_chain_revision FROM tasks t
WHERE t.id=$1 AND t.status NOT IN ('done','failed','timeout') AND NOT t.paused AND NOT t.queued
AND t.deleted_at IS NULL AND t.archived_at IS NULL
AND (NOT EXISTS(SELECT 1 FROM task_llm_profiles c WHERE c.task_id=t.id)
OR EXISTS(SELECT 1 FROM task_llm_profiles c WHERE c.task_id=t.id AND c.profile_id=t.active_llm_profile_id AND c.status='ready'))`, taskID).Scan(&id, &revision)
	if err != nil || !id.Valid {
		return nil, revision, err
	}
	var p LLMProfile
	err = scanProfile(d.QueryRowContext(ctx, `SELECT `+profileColsKey+` FROM llm_profiles WHERE id=$1`, id.Int64), &p.APIKey, &p)
	if err != nil {
		return nil, revision, err
	}
	// Obsidra seals profile keys at rest; ARTEX stored them readable. Decrypt
	// like ProfileByID so the returned profile can build a provider, and so
	// the publish-time comparison compares plaintext on both sides.
	if p.APIKey, err = d.decryptStored(p.APIKey); err != nil {
		return nil, revision, err
	}
	return &p, revision, nil
}

const dreamerSettingsSQL = `SELECT COALESCE(s.enabled,true),COALESCE(s.revision,0),COALESCE(s.cursor_id,0),
CASE WHEN s.budget_day=CURRENT_DATE THEN s.passes_today ELSE 0 END,
COALESCE(s.input_tokens,0),COALESCE(s.output_tokens,0),COALESCE(s.last_error,''),s.last_run_at
FROM tasks t LEFT JOIN task_dreamer_state s ON s.task_id=t.id
WHERE t.id=$1 AND t.deleted_at IS NULL AND t.archived_at IS NULL`

func scanDreamerSettings(row *sql.Row) (DreamerState, error) {
	var s DreamerState
	err := row.Scan(&s.Enabled, &s.Revision, &s.Cursor, &s.PassesToday, &s.InputTokens, &s.OutputTokens, &s.LastError, &s.LastRunAt)
	return s, err
}

func (d *DB) DreamerSettings(ctx context.Context, taskID int64) (DreamerState, error) {
	return scanDreamerSettings(d.QueryRowContext(ctx, dreamerSettingsSQL, taskID))
}

func (d *DB) SetDreamerEnabled(ctx context.Context, taskID int64, enabled bool) error {
	_, err := d.SaveDreamerSettings(ctx, taskID, enabled, nil)
	return err
}

var ErrDreamerSettingsConflict = errors.New("Dreamer settings changed")

// Read the response before commit. An identical PUT must leave the lease,
// budget and last error untouched, including when retrying a lost response.
func (d *DB) SaveDreamerSettings(ctx context.Context, taskID int64, enabled bool, expected *int64) (DreamerState, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return DreamerState{}, err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO task_dreamer_state(task_id,enabled)
SELECT id,$2 FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL
AND (COALESCE($3::bigint,0)=0 OR EXISTS (SELECT 1 FROM task_dreamer_state WHERE task_id=$1)) FOR UPDATE
ON CONFLICT(task_id) DO UPDATE SET enabled=EXCLUDED.enabled,revision=task_dreamer_state.revision+1,
lease_token='',lease_until=NULL,last_error=''
WHERE task_dreamer_state.enabled IS DISTINCT FROM EXCLUDED.enabled
AND ($3 IS NULL OR task_dreamer_state.revision=$3)`, taskID, enabled, expected)
	if err != nil {
		return DreamerState{}, err
	}
	state, err := scanDreamerSettings(tx.QueryRowContext(ctx, dreamerSettingsSQL, taskID))
	if err != nil {
		return DreamerState{}, err
	}
	if state.Enabled != enabled {
		return DreamerState{}, ErrDreamerSettingsConflict
	}
	return state, tx.Commit()
}

// ClaimDreamerPass fences concurrent servers, bounds retry cadence and charges
// the attempt before a model call. A crashed process cannot bypass the budget.
func (d *DB) ClaimDreamerPass(ctx context.Context, taskID int64) (*DreamerClaim, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	c := &DreamerClaim{TaskID: taskID, Token: hex.EncodeToString(random[:])}
	// Self-provision the state row: with per-task enabled defaulting true,
	// the UPDATE below must not depend on a prior settings save having
	// created the row (ARTEX's opt-in flow created it via SaveDreamerSettings).
	// enabled is set explicitly: pre-existing databases keep the old column
	// DEFAULT false unless the v56 migration re-ran its ALTER.
	if _, ierr := d.ExecContext(ctx, `INSERT INTO task_dreamer_state(task_id,enabled) VALUES($1,true) ON CONFLICT(task_id) DO NOTHING`, taskID); ierr != nil {
		return nil, ierr
	}
	err := d.QueryRowContext(ctx, `UPDATE task_dreamer_state s SET lease_token=$2,lease_until=now()+interval '6 minutes',
next_at=now()+($5::bigint * interval '1 second'),passes_today=CASE WHEN budget_day=CURRENT_DATE THEN passes_today+1 ELSE 1 END,budget_day=CURRENT_DATE
FROM tasks t WHERE s.task_id=$1 AND t.id=s.task_id AND s.enabled AND t.status NOT IN ('done','failed','timeout') AND NOT t.paused AND NOT t.queued
AND t.deleted_at IS NULL AND t.archived_at IS NULL AND s.next_at<=now() AND (s.lease_until IS NULL OR s.lease_until<=now())
AND (s.budget_day<>CURRENT_DATE OR s.passes_today<$3)
AND t.created_at <= now()-($4::bigint * interval '1 second')
AND EXISTS(SELECT 1 FROM activity a WHERE a.exploration_id=t.exploration_id
AND COALESCE(a.kind,'') IN ('tool_use','tool_result','text','result')
AND COALESCE(a.worker,'') NOT IN ('goals','compactor','dreamer')
AND (COALESCE(a.worker,'')<>'planner' OR COALESCE(a.kind,'') IN ('tool_use','tool_result'))
AND COALESCE(a.tool,'') NOT IN ('record_fact','add_hint','add_intent','insert_assets','set_surface_verdict','record_coverage','record_capability','record_chain_checkpoint','report_finding','update_finding','prove_goal','steer_work','set_goals','set_constraints','propose_hypothesis')
AND NOT EXISTS(SELECT 1 FROM task_dreamer_activity seen WHERE seen.task_id=t.id AND seen.activity_id=a.id))
RETURNING s.revision,s.cursor_id`, taskID, c.Token, DreamerDailyPassLimit, int64(DreamerStartDelay/time.Second), int64(DreamerPassInterval/time.Second)).Scan(&c.Revision, &c.Cursor)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// DreamerWriteback is one published candidate promoted into the task's
// exploration graph: a fact node or an open intent node. The caller routes
// each candidate; publication inserts it only when the batch row was newly
// inserted, so a repeated input window cannot duplicate nodes.
type DreamerWriteback struct {
	Kind    string // KindFact or KindIntent
	Payload map[string]any
}

func payloadInt64(m map[string]any, key string) int64 {
	switch v := m[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}

func validateDreamerWritebacks(payload json.RawMessage, writebacks []DreamerWriteback) error {
	var batch struct {
		Proposals []struct {
			Text string `json:"text"`
		} `json:"proposals"`
	}
	// Shadow mode publishes the candidate batch with no graph writebacks; the
	// proposals are stored as pending rsi_memory_proposals instead.
	if len(writebacks) == 0 {
		return nil
	}
	if json.Unmarshal(payload, &batch) != nil || len(batch.Proposals) != len(writebacks) {
		return errors.New("Dreamer records do not match the candidate batch")
	}
	for i, wb := range writebacks {
		text, ok := wb.Payload["summary"].(string)
		if (wb.Kind != KindFact && wb.Kind != KindIntent) || !ok || text == "" || text != batch.Proposals[i].Text {
			return errors.New("invalid Dreamer record attribution")
		}
	}
	return nil
}

// insertDreamerWritebacks promotes published candidates into the task graph
// inside the publication transaction. Facts are confirmed; intents open and
// trace to the task's origin fact, mirroring the planner's top-level lineage.
// Priority 5 mirrors the record_fact and add_intent defaults.
func insertDreamerWritebacks(ctx context.Context, tx *sql.Tx, expID int64, writebacks []DreamerWriteback, recordIDs []int64) error {
	origin, originLookedUp := int64(0), false
	var taskID int64
	_ = tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE exploration_id=$1`, expID).Scan(&taskID)
	for i, wb := range writebacks {
		state := "open"
		if wb.Kind == KindFact {
			state = "confirmed"
		}
		priority := int64(5)
		if wb.Payload["dreamer_kind"] == "blindspot" {
			priority = DreamerBlindspotPriority // leads below planner default 5
		}
		payload := wb.Payload
		if payload == nil {
			payload = map[string]any{}
		}
		var supersede []int64
		var observedConflicts []int64
		claim := ""
		if wb.Kind == KindFact {
			// R2: relation writebacks suppressed by a rejected relation key must not
			// re-promote relation-text fact nodes each batch.
			if relKey := relationSuppressionKey(payload); relKey != "" {
				if rejected, rerr := rejectedProposalLikeTx(ctx, tx, taskID, relKey); rerr == nil && rejected {
					continue
				}
			}
			if s, ok := payload["summary"].(string); ok && strings.TrimSpace(s) != "" {
				claim = NormalizeClaimKey(s)
				if claim != "" {
					// Rejected fact claims never auto-reapply: skip the writeback
					// node (recordIDs[i] stays 0) and leave the proposal pending.
					if rejected, rerr := rejectedProposalLikeTx(ctx, tx, taskID, claim); rerr == nil && rejected {
						continue
					}
					payload["claim_key"] = claim
					// Observed/verified facts with the same claim are never
					// superseded; record a conflict edge instead (F9).
					orows, oerr := tx.QueryContext(ctx, `
SELECT id FROM exploration_nodes n
WHERE n.exploration_id=$1 AND n.kind='fact' AND n.state <> 'origin'
  AND COALESCE(n.payload->>'claim_key','')=$2
  AND COALESCE(n.payload->>'superseded_by','')=''
  AND COALESCE(n.payload->>'retracted','false')<>'true'
  AND COALESCE(n.payload->>'confidence','inferred') IN ('observed','verified')
ORDER BY n.id DESC LIMIT 4`, expID, claim)
					if oerr != nil {
						return oerr
					}
					for orows.Next() {
						var id int64
						if err := orows.Scan(&id); err != nil {
							orows.Close()
							return err
						}
						observedConflicts = append(observedConflicts, id)
					}
					orows.Close()
					if err := orows.Err(); err != nil {
						return err
					}
					if len(observedConflicts) > 0 {
						payload["conflicts_with"] = observedConflicts
					}
					// Only supersede inferred/unknown current facts; observed/verified
					// evidence is never overridden by Dreamer writebacks.
					rows, qerr := tx.QueryContext(ctx, `
SELECT id FROM exploration_nodes n
WHERE n.exploration_id=$1 AND n.kind='fact' AND n.state <> 'origin'
  AND COALESCE(n.payload->>'claim_key','')=$2
  AND COALESCE(n.payload->>'superseded_by','')=''
  AND COALESCE(n.payload->>'retracted','false')<>'true'
  AND COALESCE(n.payload->>'confidence','inferred') NOT IN ('observed','verified')
  AND NOT EXISTS (SELECT 1 FROM exploration_edges e WHERE e.exploration_id=n.exploration_id AND e.rel='supersedes' AND e.dst_id=n.id)
ORDER BY n.id DESC LIMIT 4`, expID, claim)
					if qerr != nil {
						return qerr
					}
					for rows.Next() {
						var id int64
						if err := rows.Scan(&id); err != nil {
							rows.Close()
							return err
						}
						supersede = append(supersede, id)
					}
					rows.Close()
					if err := rows.Err(); err != nil {
						return err
					}
					if len(supersede) > 0 {
						payload["supersedes"] = supersede
					}
				}
			}
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		var node int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES($1,$2,$3,$4,$5,'dreamer') RETURNING id`, expID, wb.Kind, string(raw), priority, state).Scan(&node); err != nil {
			return err
		}
		recordIDs[i] = node
		if wb.Kind == KindFact && len(observedConflicts) > 0 {
			for _, oldID := range observedConflicts {
				if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
VALUES($1,$2,$3,$4) ON CONFLICT (exploration_id,src_id,rel,dst_id) DO NOTHING`, expID, node, EdgeRelContradicts, oldID); err != nil {
					return err
				}
				if err := annotateFactPayloadTx(ctx, tx, oldID, map[string]any{
					"contradicted_by": appendUniqueInt64(existingPayloadField(ctx, tx, oldID, "contradicted_by"), node),
				}); err != nil {
					return err
				}
			}
		}
		if wb.Kind == KindFact && len(supersede) > 0 {
			now := time.Now().UTC()
			for _, oldID := range supersede {
				if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
VALUES($1,$2,'supersedes',$3) ON CONFLICT (exploration_id,src_id,rel,dst_id) DO NOTHING`, expID, node, oldID); err != nil {
					return err
				}
				if err := annotateFactPayloadTx(ctx, tx, oldID, map[string]any{
					"superseded_by": node, "superseded_at": now.Format(time.RFC3339),
				}); err != nil {
					return err
				}
			}
		}
		// F1 (slice-3 review): published relation writebacks never write edges
		// directly. Relation effects go through applyRelationProposalTx, which
		// validates current/non-retracted endpoints and confidence ranks; a
		// relation payload carried on a fact writeback is ignored here.
		if wb.Kind != KindIntent {
			continue
		}
		if !originLookedUp {
			originLookedUp = true
			err := tx.QueryRowContext(ctx, `SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1`, expID).Scan(&origin)
			if errors.Is(err, sql.ErrNoRows) {
				origin = 0
			} else if err != nil {
				return err
			}
		}
		if origin > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
VALUES($1,$2,$3,$4) ON CONFLICT (exploration_id,src_id,rel,dst_id) DO NOTHING`, expID, origin, RelDerivedFrom, node); err != nil {
				return err
			}
		}
	}
	return nil
}

// PublishDreamerPass atomically stores display artifacts, promotes each
// candidate of a newly stored batch into the task graph and advances the
// input cursor. The task and opt-in rows are locked against pause/delete/disable.
// The boolean indicates that COMMIT was attempted. A commit error may leave
// the outcome unknown, so accounting must check the lease before charging.
func (d *DB) PublishDreamerPass(ctx context.Context, c DreamerClaim, next int64, hash string, payload json.RawMessage, writebacks []DreamerWriteback) (bool, error) {
	if len(payload) > 0 || len(writebacks) > 0 {
		if err := validateDreamerBatch(c.TaskID, hash, payload); err != nil {
			return false, err
		}
		if err := validateDreamerWritebacks(payload, writebacks); err != nil {
			return false, err
		}
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var id, expID int64
	err = tx.QueryRowContext(ctx, `SELECT s.task_id,t.exploration_id FROM tasks t JOIN task_dreamer_state s ON s.task_id=t.id
WHERE t.id=$1 AND s.enabled AND s.revision=$2 AND s.lease_token=$3 AND s.lease_until>now()
AND t.status NOT IN ('done','failed','timeout') AND NOT t.paused AND NOT t.queued AND t.deleted_at IS NULL AND t.archived_at IS NULL
FOR UPDATE OF t,s`, c.TaskID, c.Revision, c.Token).Scan(&id, &expID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if c.Model != nil {
		var profileID sql.NullInt64
		var revision int64
		if err := tx.QueryRowContext(ctx, `SELECT `+dreamerProfileID+`,t.llm_chain_revision FROM tasks t WHERE t.id=$1`, c.TaskID).Scan(&profileID, &revision); err != nil {
			return false, err
		}
		if !profileID.Valid || profileID.Int64 != c.Model.ID || revision != c.ModelRevision {
			return false, nil
		}
		var current LLMProfile
		if err := scanProfile(tx.QueryRowContext(ctx, `SELECT `+profileColsKey+` FROM llm_profiles WHERE id=$1 FOR SHARE`, profileID.Int64), &current.APIKey, &current); err != nil {
			return false, err
		}
		if current.APIKey, err = d.decryptStored(current.APIKey); err != nil {
			return false, err
		}
		if current != *c.Model {
			return false, nil
		}
	}
	if len(payload) > 0 {
		var batchID int64
		err := tx.QueryRowContext(ctx, `INSERT INTO task_dreamer_batches(task_id,input_hash,payload) VALUES($1,$2,$3)
ON CONFLICT(task_id,input_hash) DO NOTHING RETURNING id`, c.TaskID, hash, string(payload)).Scan(&batchID)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil // repeated input window: batch already stored with its writebacks
		} else if err != nil {
			return false, err
		}
		// A repeated input window keeps the nodes written with its first
		// publication: write back only when this batch row was newly inserted.
		if err == nil && batchID > 0 {
			// Keep the audit trail on the immutable batch in proposal order.
			// Never infer the source of a record by matching free text.
			ids := make([]int64, len(writebacks))
			if len(writebacks) > 0 {
				if err := insertDreamerWritebacks(ctx, tx, expID, writebacks, ids); err != nil {
					return false, err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE task_dreamer_batches SET record_ids=$3
WHERE task_id=$1 AND input_hash=$2`, c.TaskID, hash, ids); err != nil {
					return false, err
				}
			}
			// Persist proposal rows and blindspots in both shadow and on modes.
			// Shadow leaves proposals pending; on auto-applies eligible fact/
			// relation proposals (never overriding observed/verified evidence).
			if err := storeDreamerMemoryProposalsTx(ctx, tx, c.TaskID, expID, batchID, payload, writebacks, ids); err != nil {
				return false, err
			}
			// Advice proposals also enter the RSI lesson library through the
			// existing admission path (lessons.go) — never a parallel store.
			// Shadow publications pass no writebacks and admit nothing.
			if len(writebacks) > 0 {
				if err := insertDreamerAdviceLessons(ctx, tx, c.TaskID, batchID, payload); err != nil {
					return false, err
				}
			}
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO task_dreamer_activity(task_id,activity_id)
SELECT $1,unnest($2::bigint[]) ON CONFLICT DO NOTHING`, c.TaskID, c.ActivityIDs); err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE task_dreamer_state SET cursor_id=GREATEST(cursor_id,$2),
input_tokens=input_tokens+$3,output_tokens=output_tokens+$4,
lease_token='',lease_until=NULL,last_error='',last_run_at=now() WHERE task_id=$1`, c.TaskID, next, max(c.InputTokens, 0), max(c.OutputTokens, 0)); err != nil {
		return false, err
	}
	if err = ctx.Err(); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// FinishDreamerAttempt accounts for rejected or canceled completions only.
// A successful completion already recorded its usage in the commit above.
func (d *DB) FinishDreamerAttempt(ctx context.Context, c DreamerClaim, code string) error {
	// If COMMIT lost its response, only charge a lease that is still held.
	// A committed transaction already cleared it and included the charge.
	res, err := d.ExecContext(ctx, `UPDATE task_dreamer_state SET input_tokens=input_tokens+$2,output_tokens=output_tokens+$3,
lease_until=CASE WHEN lease_token=$4 THEN NULL ELSE lease_until END,
last_error=CASE WHEN lease_token=$4 THEN $5 ELSE last_error END,
next_at=CASE WHEN lease_token=$4 AND $5<>'commit_unknown' THEN now()+($6::bigint * interval '1 second') ELSE next_at END,
lease_token=CASE WHEN lease_token=$4 THEN '' ELSE lease_token END
WHERE task_id=$1 AND ($5<>'commit_unknown' OR lease_token=$4)`, c.TaskID, max(c.InputTokens, 0), max(c.OutputTokens, 0), c.Token, code, int64(DreamerFailureBackoff/time.Second))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		if code == "commit_unknown" || (c.InputTokens <= 0 && c.OutputTokens <= 0) {
			return sql.ErrNoRows
		}
		return d.recordLateDreamerUsage(ctx, c.TaskID, max(c.InputTokens, 0), max(c.OutputTokens, 0))
	}
	return nil
}

// recordLateDreamerUsage charges usage whose lease row vanished (task deleted
// or archived) after FinishDreamerAttempt's UPDATE missed. ARTEX additionally
// folds usage for archived tasks into the archive aggregate stats; Obsidra's
// archive does not carry dreamer tables yet, so a missing state row reports
// ErrNoRows and the caller logs the loss instead of inventing a store.
func (d *DB) recordLateDreamerUsage(ctx context.Context, taskID int64, input, output int) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var updated int64
	err = tx.QueryRowContext(ctx, `UPDATE task_dreamer_state SET input_tokens=input_tokens+$2,output_tokens=output_tokens+$3
WHERE task_id=$1 RETURNING task_id`, taskID, input, output).Scan(&updated)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// insertDreamerAdviceLessons admits each "advice" proposal of a newly
// published batch as a caution lesson through the existing RSI admission
// primitives (upsertLessonQ: dedupe key, evidence gate, candidate status).
// ARTEX dreamer writes no lessons — its advice becomes an open intent — but
// Obsidra routes that advice additionally into the lesson library so a later
// task can be warned that its records were incomplete or conflicting. Only
// advice qualifies: candidate facts and relations are unverified claims and
// must never enter the library as if they were outcomes. Scope follows
// extraction: a task spanning several companies gains no new lesson.
func insertDreamerAdviceLessons(ctx context.Context, tx *sql.Tx, taskID, batchID int64, payload json.RawMessage) error {
	categoryID, companyIDs, err := taskLessonScopeQ(ctx, tx, taskID)
	if err != nil {
		return err
	}
	if len(companyIDs) > 1 {
		return nil
	}
	companyID := lessonExtractCompanyID(companyIDs)
	var batch struct {
		Proposals []struct {
			Kind     string `json:"kind"`
			Text     string `json:"text"`
			Evidence []struct {
				Quote string `json:"quote"`
			} `json:"evidence"`
		} `json:"proposals"`
	}
	if json.Unmarshal(payload, &batch) != nil {
		return errors.New("invalid Dreamer candidate batch")
	}
	// Advice that reaches publication passed the meta filter, so it describes
	// a target evidence/triage gap (e.g. a claimed exploit lacking proof), not
	// record-integrity noise. Use a cue that matches that meaning.
	const cue = "a target claim lacks recorded evidence or triage review (dreamer review)"
	for _, proposal := range batch.Proposals {
		if proposal.Kind != "advice" {
			continue
		}
		action := lessonText(proposal.Text, lessonActionMax)
		if action == "" {
			continue
		}
		// Operator rejection is durable: a rejected advice claim is never
		// re-admitted as lesson evidence by a later Dreamer batch. The proposal
		// storage path also skips creating the matching new proposal.
		rejected, rjerr := rejectedProposalLikeTx(ctx, tx, taskID, proposalSuppressionKey(MemoryProposalKindBlindspot, map[string]any{"text": proposal.Text}))
		if rjerr != nil {
			return rjerr
		}
		if rejected {
			continue
		}
		// Respect operator review/retirement: a lesson already retired is not
		// re-admitted by a later Dreamer advice proposal, and a blindspot the
		// operator dismissed/resolved for this proposal is not pushed back into
		// the lesson library.
		key := lessonDedupeKey("caution", categoryID, companyID, cue, action)
		var existingStatus string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM rsi_lessons WHERE dedupe_key=$1`, key).Scan(&existingStatus); err == nil && existingStatus == "retired" {
			continue
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var blindspotClosed bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM rsi_blindspots
WHERE task_id=$1 AND LOWER(summary)=LOWER($2) AND status IN ('dismissed','resolved'))`, taskID, strings.TrimSpace(proposal.Text)).Scan(&blindspotClosed); err == nil && blindspotClosed {
			continue
		} else if err != nil {
			return err
		}
		id, err := upsertLessonQ(ctx, tx, key, "caution", cue, action, categoryID, companyID)
		if err != nil {
			return err
		}
		detail := "dreamer advice; batch " + fmt.Sprint(batchID)
		if len(proposal.Evidence) > 0 && proposal.Evidence[0].Quote != "" {
			detail = "dreamer advice: " + proposal.Evidence[0].Quote
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail)
			VALUES($1,'dreamer',$2,$3)
			ON CONFLICT (lesson_id, source_kind, source_id) WHERE withdrawn_at IS NULL
			DO UPDATE SET detail=EXCLUDED.detail`,
			id, batchID, lessonText(detail, lessonDetailMax)); err != nil {
			return err
		}
	}
	return nil
}
