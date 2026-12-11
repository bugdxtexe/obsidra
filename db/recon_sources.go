package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ReconRun is the durable checkpoint for one synchronous source invocation.
type ReconRun struct {
	ID         int64          `json:"id"`
	TaskID     *int64         `json:"task_id,omitempty"`
	Source     string         `json:"source"`
	Target     string         `json:"target"`
	Status     string         `json:"status"`
	LastError  string         `json:"last_error"`
	Cursor     map[string]any `json:"cursor"`
	Counts     map[string]any `json:"counts"`
	StartedAt  *time.Time     `json:"started_at,omitempty"`
	FinishedAt *time.Time     `json:"finished_at,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
}

// Observation is a normalized candidate. seen_count counts distinct retained
// source evidence objects, so exact delivery and committed-page replays are no-ops.
type Observation struct {
	ID              int64            `json:"id"`
	TaskID          *int64           `json:"task_id,omitempty"`
	Kind            string           `json:"kind"`
	Canonical       string           `json:"canonical"`
	Method          string           `json:"method"`
	Attributes      map[string]any   `json:"attributes"`
	Sources         []map[string]any `json:"sources"`
	FirstSeen       time.Time        `json:"first_seen"`
	LastSeen        time.Time        `json:"last_seen"`
	SeenCount       int64            `json:"seen_count"`
	PromotedAssetID *int64           `json:"promoted_asset_id,omitempty"`
}

// ReconStore owns source checkpoints and normalized observations.
type ReconStore struct{ db *DB }

// Recon returns the recon store backed by d.
func (d *DB) Recon() *ReconStore { return &ReconStore{db: d} }

type reconRowScanner interface{ Scan(...any) error }
type reconQueryRower interface {
	QueryRow(string, ...any) *sql.Row
}

const reconRunColumns = `id, task_id, source, target, status, last_error,
cursor::text, counts::text, started_at, finished_at, created_at, updated_at`

const reconObservationColumns = `id, task_id, kind, canonical, method,
attributes::text, sources::text, first_seen, last_seen, seen_count, promoted_asset_id`

func reconInt64(value sql.NullInt64) *int64 {
	if !value.Valid {
		return nil
	}
	id := value.Int64
	return &id
}

func reconNullableID(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}

func decodeReconObject(raw string) (map[string]any, error) {
	value := map[string]any{}
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return nil, err
	}
	return value, nil
}

func decodeReconSources(raw string) ([]map[string]any, error) {
	value := []map[string]any{}
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return nil, err
	}
	return value, nil
}

func scanReconRun(scanner reconRowScanner) (ReconRun, error) {
	var run ReconRun
	var taskID sql.NullInt64
	var cursor, counts string
	var startedAt, finishedAt sql.NullTime
	if err := scanner.Scan(
		&run.ID, &taskID, &run.Source, &run.Target, &run.Status, &run.LastError,
		&cursor, &counts, &startedAt, &finishedAt, &run.CreatedAt, &run.UpdatedAt,
	); err != nil {
		return ReconRun{}, err
	}
	run.TaskID = reconInt64(taskID)
	if startedAt.Valid {
		value := startedAt.Time
		run.StartedAt = &value
	}
	if finishedAt.Valid {
		value := finishedAt.Time
		run.FinishedAt = &value
	}
	var err error
	if run.Cursor, err = decodeReconObject(cursor); err != nil {
		return ReconRun{}, fmt.Errorf("decode recon cursor: %w", err)
	}
	if run.Counts, err = decodeReconObject(counts); err != nil {
		return ReconRun{}, fmt.Errorf("decode recon counts: %w", err)
	}
	return run, nil
}

func scanReconObservation(scanner reconRowScanner) (Observation, error) {
	var obs Observation
	var taskID, assetID sql.NullInt64
	var attributes, sources string
	if err := scanner.Scan(
		&obs.ID, &taskID, &obs.Kind, &obs.Canonical, &obs.Method, &attributes,
		&sources, &obs.FirstSeen, &obs.LastSeen, &obs.SeenCount, &assetID,
	); err != nil {
		return Observation{}, err
	}
	obs.TaskID = reconInt64(taskID)
	obs.PromotedAssetID = reconInt64(assetID)
	var err error
	if obs.Attributes, err = decodeReconObject(attributes); err != nil {
		return Observation{}, fmt.Errorf("decode recon attributes: %w", err)
	}
	if obs.Sources, err = decodeReconSources(sources); err != nil {
		return Observation{}, fmt.Errorf("decode recon sources: %w", err)
	}
	return obs, nil
}

func marshalReconObject(value map[string]any) (string, error) {
	if value == nil {
		value = map[string]any{}
	}
	raw, err := json.Marshal(value)
	return string(raw), err
}

func marshalReconSources(value []map[string]any) (string, error) {
	if value == nil {
		value = []map[string]any{}
	}
	for _, source := range value {
		if source == nil {
			return "", errors.New("recon source metadata is incomplete")
		}
	}
	raw, err := json.Marshal(value)
	return string(raw), err
}

// Start creates a distinct invocation. Current retains the latest invocation,
// including its committed cursor after Finish, for an explicit resume decision.
func (s *ReconStore) Start(run ReconRun) (ReconRun, error) {
	if strings.TrimSpace(run.Source) == "" {
		return ReconRun{}, errors.New("recon start: source is required")
	}
	if strings.TrimSpace(run.Target) == "" {
		return ReconRun{}, errors.New("recon start: target is required")
	}
	if run.TaskID != nil && *run.TaskID <= 0 {
		return ReconRun{}, errors.New("recon start: invalid task id")
	}
	cursor, err := marshalReconObject(run.Cursor)
	if err != nil {
		return ReconRun{}, fmt.Errorf("recon start cursor: %w", err)
	}
	counts, err := marshalReconObject(run.Counts)
	if err != nil {
		return ReconRun{}, fmt.Errorf("recon start counts: %w", err)
	}
	if run.Status == "" {
		run.Status = "running"
	}
	startedAt := time.Now().UTC()
	if run.StartedAt != nil {
		startedAt = *run.StartedAt
	}
	insert := func() (ReconRun, error) {
		return scanReconRun(s.db.QueryRow(`INSERT INTO recon_source_runs(
 task_id,source,target,status,cursor,counts,last_error,started_at,finished_at)
VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9) RETURNING `+reconRunColumns,
			reconNullableID(run.TaskID), run.Source, run.Target, run.Status, cursor, counts,
			run.LastError, startedAt, run.FinishedAt,
		))
	}
	created, err := insert()
	if err == nil {
		return created, nil
	}
	if !isUniqueViolation(err) {
		return ReconRun{}, err
	}
	// DB-22: a crashed predecessor left an active (finished_at IS NULL) run
	// holding the partial-unique slot forever — every retry 23505'd. Supersede
	// only STALE active runs: an expired lease, or a never-claimed run started
	// long ago (5x ReconRunLease). A fresh active run still rejects the second
	// Start with the original unique violation — superseding a live owner
	// would fence its in-flight commits away. The superseded run's lease is
	// cleared; DB-3 fencing stops a still-live zombie owner from committing
	// against it afterwards.
	res, serr := s.db.Exec(`UPDATE recon_source_runs
SET status='superseded', finished_at=now(), lease_owner='', lease_until=NULL,
    last_error='superseded by a newer run'
WHERE task_id IS NOT DISTINCT FROM $1 AND source=$2 AND target=$3 AND finished_at IS NULL
  AND (lease_until < now()
       OR (lease_until IS NULL AND started_at < now() - interval '10 minutes'))`,
		reconNullableID(run.TaskID), run.Source, run.Target)
	if serr != nil {
		return ReconRun{}, fmt.Errorf("recon start supersede stale run: %w", serr)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ReconRun{}, err
	}
	return insert()
}

func (s *ReconStore) Current(taskID *int64, source, target string) (*ReconRun, error) {
	run, err := scanReconRun(s.db.QueryRow(`SELECT `+reconRunColumns+` FROM recon_source_runs
WHERE task_id IS NOT DISTINCT FROM $1 AND source=$2 AND target=$3 ORDER BY id DESC LIMIT 1`,
		reconNullableID(taskID), source, target))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("recon current: %w", err)
	}
	return &run, nil
}

func (s *ReconStore) Finish(run ReconRun) error {
	if run.ID <= 0 {
		return errors.New("recon finish: invalid run id")
	}
	if run.Status == "" {
		run.Status = "done"
	}
	finishedAt := time.Now().UTC()
	if run.FinishedAt != nil {
		finishedAt = *run.FinishedAt
	}
	// CommitBatch serializes on the same row lock. Finish is terminal bookkeeping only;
	// a stale caller snapshot must never overwrite the latest committed checkpoint.
	res, err := s.db.Exec(`UPDATE recon_source_runs
SET status=$2,last_error=$3,finished_at=$4
WHERE id=$1`, run.ID, run.Status, run.LastError, finishedAt)
	if err != nil {
		return fmt.Errorf("recon finish: %w", err)
	}
	if count, err := res.RowsAffected(); err != nil || count != 1 {
		return errors.New("recon finish: run was not updated")
	}
	return nil
}

// ErrReconLeaseLost is returned when a fenced commit/finish finds the run's
// lease owned by someone else or expired (DB-3): the caller is a stale owner
// (its process paused past the lease, or the run was superseded/took over)
// and must stop instead of writing.
var ErrReconLeaseLost = errors.New("recon run lease no longer held by this owner")

// reconLeaseValid is the pure DB-3 fencing predicate: the caller owns the
// lease and it has not expired. An unclaimed run (leaseOwner == "") never
// validates for a fenced write — claim first.
func reconLeaseValid(owner, leaseOwner string, leaseUntil, now time.Time) bool {
	if owner == "" || leaseOwner == "" || owner != leaseOwner {
		return false
	}
	return leaseUntil.After(now)
}

// FinishFenced is Finish plus DB-3 lease fencing: the run must still be
// leased to owner (lease_until > now) and unfinished, else ErrReconLeaseLost.
// The recon runner (traffic lane) should call this with its ClaimRun owner.
func (s *ReconStore) FinishFenced(run ReconRun, owner string) error {
	if run.ID <= 0 {
		return errors.New("recon finish: invalid run id")
	}
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return errors.New("recon finish: owner is required for a fenced finish")
	}
	if run.Status == "" {
		run.Status = "done"
	}
	finishedAt := time.Now().UTC()
	if run.FinishedAt != nil {
		finishedAt = *run.FinishedAt
	}
	res, err := s.db.Exec(`UPDATE recon_source_runs
SET status=$2,last_error=$3,finished_at=$4
WHERE id=$1 AND lease_owner=$5 AND lease_until > now() AND finished_at IS NULL`,
		run.ID, run.Status, run.LastError, finishedAt, owner)
	if err != nil {
		return fmt.Errorf("recon finish: %w", err)
	}
	if count, err := res.RowsAffected(); err != nil || count != 1 {
		return ErrReconLeaseLost
	}
	return nil
}

func upsertReconObservation(q reconQueryRower, obs Observation) (Observation, error) {
	if strings.TrimSpace(obs.Kind) == "" {
		return Observation{}, errors.New("recon upsert: kind is required")
	}
	if strings.TrimSpace(obs.Canonical) == "" {
		return Observation{}, errors.New("recon upsert: canonical identity is required")
	}
	if obs.TaskID != nil && *obs.TaskID <= 0 {
		return Observation{}, errors.New("recon upsert: invalid task id")
	}
	attributes, err := marshalReconObject(obs.Attributes)
	if err != nil {
		return Observation{}, fmt.Errorf("recon upsert attributes: %w", err)
	}
	sources, err := marshalReconSources(obs.Sources)
	if err != nil {
		return Observation{}, fmt.Errorf("recon upsert sources: %w", err)
	}
	if obs.FirstSeen.IsZero() {
		obs.FirstSeen = time.Now().UTC()
	}
	if obs.LastSeen.IsZero() {
		obs.LastSeen = obs.FirstSeen
	}
	if obs.LastSeen.Before(obs.FirstSeen) {
		return Observation{}, errors.New("recon upsert: timestamps are inconsistent")
	}
	return scanReconObservation(q.QueryRow(`INSERT INTO recon_observations(
 task_id,kind,canonical,method,attributes,sources,first_seen,last_seen,seen_count)
VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,
 GREATEST(jsonb_array_length(recon_merge_source_evidence('[]'::jsonb,$6::jsonb)),1))
ON CONFLICT (COALESCE(task_id,0),kind,canonical,COALESCE(method,'')) DO UPDATE SET
 attributes=recon_observations.attributes || EXCLUDED.attributes,
 sources=recon_merge_source_evidence(recon_observations.sources,EXCLUDED.sources),
 first_seen=LEAST(recon_observations.first_seen,EXCLUDED.first_seen),
 last_seen=GREATEST(recon_observations.last_seen,EXCLUDED.last_seen),
 -- seen_count counts what was observed: it grows by the incoming evidence that is
 -- not already stored, so replaying the SAME capture does not inflate it while a new
 -- capture does. Deriving it from the stored array alone would cap it at the storage
 -- bound, and accumulating blindly would let a replay count twice.
 seen_count=recon_observations.seen_count + (
   SELECT COUNT(*) FROM (
     SELECT DISTINCT value FROM jsonb_array_elements(EXCLUDED.sources)
     EXCEPT
     SELECT value FROM jsonb_array_elements(recon_observations.sources)
   ) fresh_evidence)
RETURNING `+reconObservationColumns,
		reconNullableID(obs.TaskID), obs.Kind, obs.Canonical, obs.Method,
		attributes, sources, obs.FirstSeen, obs.LastSeen,
	))
}

func (s *ReconStore) Upsert(obs Observation) (Observation, error) {
	return upsertReconObservation(s.db, obs)
}

// CommitBatch locks an unfinished run and writes all observations and the next
// checkpoint in one transaction. Invalid or late rows leave evidence and cursor unchanged.
//
// Deprecated unfenced form: it cannot tell a stale owner (paused past its
// lease, run taken over or superseded) from the current lease holder. The
// recon runner should migrate to CommitBatchFenced (DB-3, traffic lane); this
// form remains for compatibility and performs no lease check.
func (s *ReconStore) CommitBatch(runID int64, observations []Observation, nextCursor, counts map[string]any) error {
	return s.commitBatch(runID, "", observations, nextCursor, counts)
}

// CommitBatchFenced is CommitBatch with DB-3 lease fencing: the run's
// lease_owner must equal owner and lease_until must be in the future,
// checked under the row lock inside the same transaction, else
// ErrReconLeaseLost and nothing is written.
func (s *ReconStore) CommitBatchFenced(runID int64, owner string, observations []Observation, nextCursor, counts map[string]any) error {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return errors.New("recon commit: owner is required for a fenced commit")
	}
	return s.commitBatch(runID, owner, observations, nextCursor, counts)
}

func (s *ReconStore) commitBatch(runID int64, owner string, observations []Observation, nextCursor, counts map[string]any) error {
	if runID <= 0 {
		return errors.New("recon commit: invalid run id")
	}
	cursor, err := marshalReconObject(nextCursor)
	if err != nil {
		return fmt.Errorf("recon commit cursor: %w", err)
	}
	countsRaw, err := marshalReconObject(counts)
	if err != nil {
		return fmt.Errorf("recon commit counts: %w", err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("recon commit begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	var runTaskID sql.NullInt64
	var finishedAt sql.NullTime
	var leaseOwner string
	var leaseUntil sql.NullTime
	if err := tx.QueryRow(`SELECT task_id,finished_at,lease_owner,lease_until FROM recon_source_runs WHERE id=$1 FOR UPDATE`, runID).Scan(&runTaskID, &finishedAt, &leaseOwner, &leaseUntil); err != nil {
		return fmt.Errorf("recon commit run: %w", err)
	}
	if finishedAt.Valid {
		return errors.New("recon commit: run is already finished")
	}
	if owner != "" {
		until := time.Time{}
		if leaseUntil.Valid {
			until = leaseUntil.Time
		}
		if !reconLeaseValid(owner, leaseOwner, until, time.Now()) {
			return ErrReconLeaseLost
		}
	}
	for _, obs := range observations {
		if !observationTaskMatches(obs.TaskID, runTaskID) {
			return errors.New("recon commit: observation task does not match run")
		}
		if _, err := upsertReconObservation(tx, obs); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE recon_source_runs SET cursor=$2::jsonb,counts=$3::jsonb WHERE id=$1`, runID, cursor, countsRaw); err != nil {
		return fmt.Errorf("recon commit checkpoint: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("recon commit: %w", err)
	}
	return nil
}

func observationTaskMatches(taskID *int64, runTaskID sql.NullInt64) bool {
	if taskID == nil {
		return !runTaskID.Valid
	}
	return runTaskID.Valid && *taskID == runTaskID.Int64
}

func (s *ReconStore) ListObservations(taskID *int64, kind string) ([]Observation, error) {
	rows, err := s.db.Query(`SELECT `+reconObservationColumns+` FROM recon_observations
WHERE task_id IS NOT DISTINCT FROM $1 AND ($2='' OR kind=$2) ORDER BY id`, reconNullableID(taskID), kind)
	if err != nil {
		return nil, fmt.Errorf("recon list observations: %w", err)
	}
	defer rows.Close()
	out := []Observation{}
	for rows.Next() {
		obs, err := scanReconObservation(rows)
		if err != nil {
			return nil, fmt.Errorf("recon list observations: %w", err)
		}
		out = append(out, obs)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("recon list observations: %w", err)
	}
	return out, nil
}

func (s *ReconStore) LinkPromotedAsset(observationID, assetID int64) error {
	if observationID <= 0 || assetID <= 0 {
		return errors.New("recon link: invalid observation or asset id")
	}
	res, err := s.db.Exec(`UPDATE recon_observations SET promoted_asset_id=$2 WHERE id=$1`, observationID, assetID)
	if err != nil {
		return fmt.Errorf("recon link promoted asset: %w", err)
	}
	if count, err := res.RowsAffected(); err != nil || count != 1 {
		return errors.New("recon link: observation was not updated")
	}
	return nil
}

// ReconRunLease is how long one claim on a source run is valid before another process may
// take the run over. It must comfortably exceed a single page fetch.
const ReconRunLease = 2 * time.Minute

// ClaimRun takes the lease on a run for owner. It succeeds when the run is unclaimed, the
// caller already holds it, or the previous holder's lease EXPIRED (the crashed-process
// case, which is the point of a lease rather than a long transaction). It reports false
// when a live holder owns the run: that is a refusal to run the same source concurrently,
// not an error.
func (s *ReconStore) ClaimRun(id int64, owner string, lease time.Duration) (bool, error) {
	if id <= 0 {
		return false, errors.New("recon claim: invalid run id")
	}
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return false, errors.New("recon claim: owner is required")
	}
	if lease <= 0 {
		return false, errors.New("recon claim: lease must be positive")
	}
	res, err := s.db.Exec(`UPDATE recon_source_runs
SET lease_owner=$2, lease_until=now()+make_interval(secs=>$3::double precision)
WHERE id=$1 AND finished_at IS NULL
  AND (lease_owner='' OR lease_owner=$2 OR lease_until IS NULL OR lease_until <= now())`,
		id, owner, lease.Seconds())
	if err != nil {
		return false, fmt.Errorf("recon claim: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("recon claim: %w", err)
	}
	return affected == 1, nil
}

// RenewRunLease extends a held lease. Losing the lease mid-run is reported so the caller
// can stop instead of writing to a run another process now owns.
func (s *ReconStore) RenewRunLease(id int64, owner string, lease time.Duration) error {
	if id <= 0 || strings.TrimSpace(owner) == "" || lease <= 0 {
		return errors.New("recon renew: invalid lease")
	}
	res, err := s.db.Exec(`UPDATE recon_source_runs
SET lease_until=now()+make_interval(secs=>$3::double precision)
WHERE id=$1 AND lease_owner=$2 AND finished_at IS NULL`, id, strings.TrimSpace(owner), lease.Seconds())
	if err != nil {
		return fmt.Errorf("recon renew: %w", err)
	}
	if affected, err := res.RowsAffected(); err != nil || affected != 1 {
		return errors.New("recon renew: the run lease is no longer held")
	}
	return nil
}

// ReleaseRunLease clears the claim. A finished run keeps an empty owner so the row states
// plainly that nobody holds it.
func (s *ReconStore) ReleaseRunLease(id int64, owner string) error {
	if id <= 0 || strings.TrimSpace(owner) == "" {
		return errors.New("recon release: invalid lease")
	}
	_, err := s.db.Exec(`UPDATE recon_source_runs
SET lease_owner='', lease_until=NULL
WHERE id=$1 AND lease_owner=$2`, id, strings.TrimSpace(owner))
	if err != nil {
		return fmt.Errorf("recon release: %w", err)
	}
	return nil
}
