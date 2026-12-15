package intercept

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"obsidra/db"
)

var (
	ErrGuardPolicyMismatch = errors.New("guard policy snapshot mismatch: effective policy changed without a revision bump")
	ErrGuardPolicyInvalid  = errors.New("guard policy snapshot invalid")
)

// policyQueryer lets snapshot construction run either against the live DB or
// inside the sealing transaction, so all reads share one consistent snapshot.
type policyQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// BuildPolicySnapshot reads the current effective intercept configuration for
// one task and returns a canonical sealed snapshot. It never writes.
func (i *Interceptor) BuildPolicySnapshot(ctx context.Context, taskID string, revision, globalRev int64, source string) (PolicySnapshot, error) {
	if i == nil || i.db == nil {
		return PolicySnapshot{}, errors.New("interceptor database is unavailable")
	}
	return buildPolicySnapshotWith(ctx, i.db, taskID, revision, globalRev, source)
}

func policySetting(ctx context.Context, q policyQueryer, key string) (string, bool, error) {
	var raw sql.NullString
	err := q.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !raw.Valid {
		return "", false, nil
	}
	return raw.String, true, nil
}

func policySettingInt(ctx context.Context, q policyQueryer, key string, def int) (int, error) {
	raw, ok, err := policySetting(ctx, q, key)
	if err != nil || !ok {
		return def, err
	}
	n, perr := strconv.Atoi(strings.TrimSpace(raw))
	if perr != nil {
		return def, nil
	}
	return n, nil
}

func policySettingChoice(ctx context.Context, q policyQueryer, key, def string, allowed ...string) (string, error) {
	raw, ok, err := policySetting(ctx, q, key)
	if err != nil || !ok {
		return def, err
	}
	raw = strings.TrimSpace(raw)
	for _, a := range allowed {
		if raw == a {
			return raw, nil
		}
	}
	return def, nil
}

func policySettingBool(ctx context.Context, q policyQueryer, key string, def bool) (bool, error) {
	raw, ok, err := policySetting(ctx, q, key)
	if err != nil || !ok {
		return def, err
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes":
		return true, nil
	case "false", "0", "no":
		return false, nil
	default:
		return def, nil
	}
}

// buildPolicySnapshotWith builds the effective task policy through one
// queryer. Ensure calls it with the sealing transaction; reads then see a
// single consistent database state and cannot seal a hybrid policy.
func buildPolicySnapshotWith(ctx context.Context, q policyQueryer, taskID string, revision, globalRev int64, source string) (PolicySnapshot, error) {
	out := PolicySnapshot{
		Ruleset:        PolicyRuleset,
		SchemaVersion:  PolicySchemaVersion,
		TaskID:         taskID,
		Revision:       revision,
		GlobalRevision: globalRev,
		Source:         source,
		Rules:          []PolicyRule{},
		EnabledTools:   []string{},
		AssetRules:     []PolicyAssetRule{},
	}
	rows, err := q.QueryContext(ctx, `SELECT id,name,enabled,priority,match_target,match_type,pattern,action,message,timeout_enabled,timeout_seconds,timeout_action
		FROM intercept_rules ORDER BY priority DESC, id ASC`)
	if err != nil {
		return out, fmt.Errorf("list intercept rules: %w", err)
	}
	for rows.Next() {
		var r db.InterceptRule
		if err := rows.Scan(&r.ID, &r.Name, &r.Enabled, &r.Priority, &r.MatchTarget, &r.MatchType, &r.Pattern, &r.Action, &r.Message, &r.TimeoutEnabled, &r.TimeoutSeconds, &r.TimeoutAction); err != nil {
			rows.Close()
			return out, err
		}
		if !r.Enabled {
			continue
		}
		out.Rules = append(out.Rules, PolicyRule{
			ID: r.ID, Name: r.Name, Priority: r.Priority,
			MatchTarget: r.MatchTarget, MatchType: r.MatchType, Pattern: r.Pattern,
			Action: r.Action, Message: r.Message,
			TimeoutEnabled: r.TimeoutEnabled, TimeoutSeconds: r.TimeoutSeconds, TimeoutAction: r.TimeoutAction,
		})
	}
	if err := rows.Close(); err != nil {
		return out, err
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	var names []string
	if raw, ok, err := policySetting(ctx, q, "intercept_enabled_tools"); err != nil {
		return out, fmt.Errorf("read enabled intercept tools: %w", err)
	} else if ok {
		if json.Unmarshal([]byte(raw), &names) != nil {
			names = nil
		}
	}
	out.EnabledTools = mergeMandatoryTools(names)
	jc := JudgeConfig{
		Prompt:            DefaultJudgePrompt,
		TimeoutSeconds:    defaultJudgeTimeoutSecs,
		FailAction:        defaultJudgeFailAction,
		AskTimeoutSeconds: defaultJudgeAskTimeoutSecs,
		AskTimeoutAction:  defaultJudgeAskTimeoutAction,
	}
	if jc.Enabled, err = policySettingBool(ctx, q, settingJudgeEnabled, false); err != nil {
		return out, err
	}
	if pid, err := policySettingInt(ctx, q, settingJudgeProfileID, 0); err != nil {
		return out, err
	} else {
		jc.ProfileID = int64(pid)
	}
	if jc.TimeoutSeconds, err = policySettingInt(ctx, q, settingJudgeTimeoutSecs, jc.TimeoutSeconds); err != nil {
		return out, err
	}
	if jc.FailAction, err = policySettingChoice(ctx, q, settingJudgeFailAction, jc.FailAction, "allow", "ask", "deny"); err != nil {
		return out, err
	}
	if jc.AskTimeoutSeconds, err = policySettingInt(ctx, q, settingJudgeAskTimeoutSecs, jc.AskTimeoutSeconds); err != nil {
		return out, err
	}
	if jc.AskTimeoutAction, err = policySettingChoice(ctx, q, settingJudgeAskTimeoutAction, jc.AskTimeoutAction, "allow", "deny"); err != nil {
		return out, err
	}
	if raw, ok, err := policySetting(ctx, q, settingJudgePrompt); err != nil {
		return out, err
	} else if ok && strings.TrimSpace(raw) != "" {
		jc.Prompt = raw
	}
	if jc.TimeoutSeconds <= 0 {
		jc.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if jc.AskTimeoutSeconds <= 0 {
		jc.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	out.Judge = PolicyJudge{
		Enabled: jc.Enabled, ProfileID: jc.ProfileID, FailAction: jc.FailAction,
		TimeoutSeconds: jc.TimeoutSeconds, AskTimeoutSeconds: jc.AskTimeoutSeconds,
		AskTimeoutAction: jc.AskTimeoutAction, Prompt: EffectiveJudgePrompt(jc.Prompt),
	}
	arows, err := q.QueryContext(ctx, `SELECT id,enabled,kind,pattern,note FROM asset_intercept_rules ORDER BY id ASC`)
	if err != nil {
		return out, fmt.Errorf("list global asset rules: %w", err)
	}
	for arows.Next() {
		var id int64
		var enabled bool
		var kind, pattern, note string
		if err := arows.Scan(&id, &enabled, &kind, &pattern, &note); err != nil {
			arows.Close()
			return out, err
		}
		if !enabled {
			continue
		}
		out.AssetRules = append(out.AssetRules, PolicyAssetRule{ID: id, Scope: "global", Action: "block", Kind: kind, Pattern: pattern, Note: note})
	}
	if err := arows.Close(); err != nil {
		return out, err
	}
	if err := arows.Err(); err != nil {
		return out, err
	}
	if n, perr := strconv.ParseInt(taskID, 10, 64); perr == nil && n > 0 {
		trows, terr := q.QueryContext(ctx, `SELECT id,enabled,action,kind,pattern,note FROM task_intercept_rules WHERE task_id=$1 ORDER BY action, id`, n)
		if terr != nil {
			return out, fmt.Errorf("list task asset rules: %w", terr)
		}
		for trows.Next() {
			var id int64
			var enabled bool
			var action, kind, pattern, note string
			if err := trows.Scan(&id, &enabled, &action, &kind, &pattern, &note); err != nil {
				trows.Close()
				return out, err
			}
			if !enabled {
				continue
			}
			if action != "allow" {
				action = "block"
			}
			out.AssetRules = append(out.AssetRules, PolicyAssetRule{ID: id, Scope: "task", Action: action, Kind: kind, Pattern: pattern, Note: note})
		}
		if err := trows.Close(); err != nil {
			return out, err
		}
		if err := trows.Err(); err != nil {
			return out, err
		}
	}
	out.Seal()
	if err := out.Validate(taskID); err != nil {
		return out, fmt.Errorf("%w: %v", ErrGuardPolicyInvalid, err)
	}
	return out, nil
}

// EnsureTaskGuardPolicy returns the task's current sealed policy snapshot,
// lazily sealing the first revision and appending a live_update revision when
// the effective policy content differs and the global revision advanced.
//
// If effective content differs while the global revision did not advance, the
// change bypassed the official mutation paths (or a built-in default changed
// without a deployment reseal) and the call fails closed.
func (i *Interceptor) EnsureTaskGuardPolicy(ctx context.Context, taskID string) (PolicySnapshot, error) {
	var zero PolicySnapshot
	if i == nil || i.db == nil {
		return zero, errors.New("interceptor database is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	n, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || n <= 0 {
		return zero, ErrGuardPolicyInvalid
	}
	// Repeatable read pins every policy-table read in this transaction to one
	// consistent snapshot; a concurrent operator edit either lands wholly before
	// or after this seal, never as a hybrid rules/tools/judge snapshot.
	tx, err := i.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return zero, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, n); err != nil {
		return zero, err
	}
	globalRev, err := guardPolicyRevisionTx(ctx, tx)
	if err != nil {
		return zero, err
	}
	latest, err := latestGuardPolicyTx(ctx, tx, n)
	if err != nil {
		return zero, err
	}
	if latest == nil {
		snap, berr := buildPolicySnapshotWith(ctx, tx, taskID, 1, globalRev, PolicySourceSystemDefault)
		if berr != nil {
			return zero, berr
		}
		if ierr := insertGuardPolicyTx(ctx, tx, n, snap); ierr != nil {
			return zero, ierr
		}
		if cerr := tx.Commit(); cerr != nil {
			return zero, cerr
		}
		return snap, nil
	}
	var stored PolicySnapshot
	if err := json.Unmarshal(latest.Snapshot, &stored); err != nil {
		return zero, fmt.Errorf("%w: stored snapshot is unreadable: %v", ErrGuardPolicyInvalid, err)
	}
	if err := stored.Validate(taskID); err != nil {
		return zero, fmt.Errorf("%w: stored snapshot: %v", ErrGuardPolicyInvalid, err)
	}
	if latest.Digest != stored.Digest {
		return zero, fmt.Errorf("%w: stored digest does not match snapshot", ErrGuardPolicyInvalid)
	}
	// Compare effective content using the same revision/global_revision/source so
	// the digest difference reflects only behaviour-bearing policy fields.
	current, err := buildPolicySnapshotWith(ctx, tx, taskID, latest.Revision, latest.GlobalRevision, latest.Source)
	if err != nil {
		return zero, err
	}
	if current.Digest == latest.Digest {
		return stored, nil
	}
	if globalRev <= latest.GlobalRevision {
		return zero, ErrGuardPolicyMismatch
	}
	next, err := buildPolicySnapshotWith(ctx, tx, taskID, latest.Revision+1, globalRev, PolicySourceLiveUpdate)
	if err != nil {
		return zero, err
	}
	if ierr := insertGuardPolicyTx(ctx, tx, n, next); ierr != nil {
		return zero, ierr
	}
	if cerr := tx.Commit(); cerr != nil {
		return zero, cerr
	}
	return next, nil
}

func guardPolicyRevisionTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	var raw sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, db.GuardPolicyRevisionSetting).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || !raw.Valid || raw.String == "" {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, perr := strconv.ParseInt(raw.String, 10, 64)
	if perr != nil {
		return 0, nil
	}
	return n, nil
}

func latestGuardPolicyTx(ctx context.Context, tx *sql.Tx, taskID int64) (*db.GuardPolicyRecord, error) {
	var r db.GuardPolicyRecord
	err := tx.QueryRowContext(ctx, `SELECT task_id,revision,global_revision,digest,snapshot,source,sealed_at
		FROM task_guard_policy WHERE task_id=$1 ORDER BY revision DESC LIMIT 1`, taskID).
		Scan(&r.TaskID, &r.Revision, &r.GlobalRevision, &r.Digest, &r.Snapshot, &r.Source, &r.SealedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func insertGuardPolicyTx(ctx context.Context, tx *sql.Tx, taskID int64, snap PolicySnapshot) error {
	raw, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO task_guard_policy(task_id,revision,global_revision,digest,snapshot,source,sealed_at)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, taskID, snap.Revision, snap.GlobalRevision, snap.Digest, raw, snap.Source, time.Now().UTC())
	return err
}

// TaskGuardPolicyPrompt seals/validates the task's policy (resolving the task
// from its exploration id) and renders the agent-facing prompt block. An empty
// string means no task row was found; a seal/validation error is rendered as a
// fail-closed notice instead of silently omitting the policy.
func TaskGuardPolicyPrompt(ctx context.Context, d *db.DB, explorationID int64) string {
	if d == nil || explorationID <= 0 {
		return ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var taskID int64
	if err := d.QueryRowContext(ctx, `SELECT id FROM tasks WHERE exploration_id=$1`, explorationID).Scan(&taskID); err != nil {
		return ""
	}
	ic := New(d)
	snap, err := ic.EnsureTaskGuardPolicy(ctx, strconv.FormatInt(taskID, 10))
	if err != nil {
		return fmt.Sprintf("## Guard policy unavailable\nHost guard policy for task %d could not be sealed or validated (%v). Tool calls under the intercept layer fail closed until the operator repairs the policy; do not attempt to work around blocked calls.\n", taskID, err)
	}
	return snap.Prompt()
}
