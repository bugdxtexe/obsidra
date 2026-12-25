package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// AppResearchState is the program/app-family memory carried across runs. It is
// keyed by program identity + app fingerprint, never by the randomized hostname,
// so repeated assessments of the same application resume instead of starting
// from zero. TargetRevision guards against applying stale state after a deploy.
type AppResearchState struct {
	AppKey             string    `json:"app_key"`
	ProgramIdentity    string    `json:"program_identity,omitempty"`
	AppFingerprint     string    `json:"app_fingerprint,omitempty"`
	TargetRevision     string    `json:"target_revision,omitempty"`
	KnownRoutes        []string  `json:"known_routes,omitempty"`
	Parameters         []string  `json:"parameters,omitempty"`
	APIVersions        []string  `json:"api_versions,omitempty"`
	TestedAuthzCells   []string  `json:"tested_authz_cells,omitempty"`
	DeadEnds           []string  `json:"dead_ends,omitempty"`
	VerifiedPrimitives []string  `json:"verified_primitives,omitempty"`
	FailedEscalations  []string  `json:"failed_escalations,omitempty"`
	Frontier           []string  `json:"frontier,omitempty"`
	DecoyPatterns      []string  `json:"decoy_patterns,omitempty"`
	Notes              []string  `json:"notes,omitempty"`
	LastTaskID         int64     `json:"last_task_id,omitempty"`
	UpdatedAt          time.Time `json:"updated_at,omitempty"`
}

func (d *DB) GetAppResearchState(ctx context.Context, appKey string) (*AppResearchState, error) {
	if d == nil || strings.TrimSpace(appKey) == "" {
		return nil, nil
	}
	var raw []byte
	var last sql.NullInt64
	var updated time.Time
	err := d.QueryRowContext(ctx, `SELECT state, last_task_id, updated_at FROM app_research_states WHERE app_key=$1`, appKey).Scan(&raw, &last, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st AppResearchState
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &st); err != nil {
			return nil, err
		}
	}
	st.AppKey = appKey
	st.LastTaskID = 0
	if last.Valid {
		st.LastTaskID = last.Int64
	}
	st.UpdatedAt = updated
	return &st, nil
}

func mergeStringList(dst, add []string, max int) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(dst)+len(add))
	for _, s := range append(append([]string{}, dst...), add...) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if max > 0 && len(out) > max {
			out = out[len(out)-max:]
		}
	}
	return out
}

func mergeAppResearchState(old, in *AppResearchState) *AppResearchState {
	if old == nil {
		old = &AppResearchState{}
	}
	out := *old
	if in == nil {
		return &out
	}
	out.AppKey = strings.TrimSpace(in.AppKey)
	if out.AppKey == "" {
		out.AppKey = old.AppKey
	}
	if s := strings.TrimSpace(in.ProgramIdentity); s != "" {
		out.ProgramIdentity = s
	}
	if s := strings.TrimSpace(in.AppFingerprint); s != "" {
		out.AppFingerprint = s
	}
	if s := strings.TrimSpace(in.TargetRevision); s != "" {
		out.TargetRevision = s
	}
	if in.LastTaskID > 0 {
		out.LastTaskID = in.LastTaskID
	}
	out.KnownRoutes = mergeStringList(old.KnownRoutes, in.KnownRoutes, 300)
	out.Parameters = mergeStringList(old.Parameters, in.Parameters, 300)
	out.APIVersions = mergeStringList(old.APIVersions, in.APIVersions, 40)
	out.TestedAuthzCells = mergeStringList(old.TestedAuthzCells, in.TestedAuthzCells, 500)
	out.DeadEnds = mergeStringList(old.DeadEnds, in.DeadEnds, 300)
	out.VerifiedPrimitives = mergeStringList(old.VerifiedPrimitives, in.VerifiedPrimitives, 200)
	out.FailedEscalations = mergeStringList(old.FailedEscalations, in.FailedEscalations, 200)
	out.DecoyPatterns = mergeStringList(old.DecoyPatterns, in.DecoyPatterns, 100)
	out.Notes = mergeStringList(old.Notes, in.Notes, 100)
	if in.Frontier != nil {
		out.Frontier = mergeStringList(nil, in.Frontier, 100)
	} else {
		out.Frontier = mergeStringList(old.Frontier, nil, 100)
	}
	return &out
}

// UpsertAppResearchState merges one app-family update into durable state.
func (d *DB) UpsertAppResearchState(ctx context.Context, in *AppResearchState) error {
	if d == nil || in == nil || strings.TrimSpace(in.AppKey) == "" {
		return errors.New("app research state requires an app_key")
	}
	key := strings.TrimSpace(in.AppKey)
	copyIn := *in
	copyIn.AppKey = key
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	if _, err := tx.ExecContext(ctx, `INSERT INTO app_research_states(app_key,state,last_task_id,updated_at) VALUES($1,'{}'::jsonb,NULL,now()) ON CONFLICT (app_key) DO NOTHING`, key); err != nil {
		return err
	}
	var raw []byte
	var last sql.NullInt64
	var updated time.Time
	if err := tx.QueryRowContext(ctx, `SELECT state,last_task_id,updated_at FROM app_research_states WHERE app_key=$1 FOR UPDATE`, key).Scan(&raw, &last, &updated); err != nil {
		return err
	}
	old := &AppResearchState{AppKey: key}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, old); err != nil {
			return err
		}
	}
	old.AppKey = key
	old.LastTaskID = 0
	if last.Valid {
		old.LastTaskID = last.Int64
	}
	old.UpdatedAt = updated
	merged := mergeAppResearchState(old, &copyIn)
	raw, err = json.Marshal(merged)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE app_research_states SET
  state = $2::jsonb,
  last_task_id = COALESCE(NULLIF($3,0), last_task_id),
  updated_at = now()
WHERE app_key=$1`, key, string(raw), merged.LastTaskID); err != nil {
		return err
	}
	return tx.Commit()
}
