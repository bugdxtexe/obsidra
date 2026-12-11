package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// =====================================================================
// Bounty program layer (schema.sql section G)
//
// One row per program per platform, its current scope, the history of what
// changed between polls, the public stats series, and the per-platform poll
// state. The poll orchestration itself lives in server/programpoll.go; this file
// only reads and writes.
// =====================================================================

// BountyProgram is one row of bounty_programs.
type BountyProgram struct {
	ID                 int64           `json:"id"`
	Platform           string          `json:"platform"`
	Handle             string          `json:"handle"`
	ExternalID         string          `json:"external_id,omitempty"`
	Name               string          `json:"name"`
	State              string          `json:"state,omitempty"`
	SubmissionState    string          `json:"submission_state,omitempty"`
	OffersBounties     bool            `json:"offers_bounties"`
	OpenScope          bool            `json:"open_scope"`
	Private            bool            `json:"private"`
	Invited            bool            `json:"invited"`
	StartedAcceptingAt *time.Time      `json:"started_accepting_at,omitempty"`
	Policy             string          `json:"-"`
	PolicyHash         string          `json:"-"`
	BountyTable        json.RawMessage `json:"bounty_table,omitempty"`
	Stats              json.RawMessage `json:"stats,omitempty"`
	StatsCapturedAt    *time.Time      `json:"stats_captured_at,omitempty"`
	HuntScore          *int            `json:"huntscore,omitempty"`
	HuntScoreFactors   json.RawMessage `json:"huntscore_factors,omitempty"`
	CompanyID          *int64          `json:"company_id,omitempty"`
	FirstSeenAt        time.Time       `json:"first_seen_at"`
	LastSeenAt         time.Time       `json:"last_seen_at"`
	ScopesSyncedAt     *time.Time      `json:"scopes_synced_at,omitempty"`
	LastChangeAt       *time.Time      `json:"last_change_at,omitempty"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
	// Baseline is true for a program found while its platform was first being indexed:
	// new to this instance, not newly announced.
	Baseline bool `json:"baseline"`
	// ScopeEmptyReads counts consecutive empty first scope reads (internal bookkeeping).
	ScopeEmptyReads int `json:"-"`
}

// ProgramScopeRow is one row of program_scope: an in-scope asset, active while
// RemovedAt is nil.
type ProgramScopeRow struct {
	ID                    int64      `json:"id"`
	ProgramID             int64      `json:"program_id"`
	ExternalID            string     `json:"external_id,omitempty"`
	AssetType             string     `json:"asset_type"`
	Identifier            string     `json:"identifier"`
	EligibleForBounty     bool       `json:"eligible_for_bounty"`
	EligibleForSubmission bool       `json:"eligible_for_submission"`
	MaxSeverity           string     `json:"max_severity,omitempty"`
	Instruction           string     `json:"instruction,omitempty"`
	PlatformCreatedAt     *time.Time `json:"platform_created_at,omitempty"`
	PlatformUpdatedAt     *time.Time `json:"platform_updated_at,omitempty"`
	FirstSeenAt           time.Time  `json:"first_seen_at"`
	LastSeenAt            time.Time  `json:"last_seen_at"`
	RemovedAt             *time.Time `json:"removed_at,omitempty"`
	// AddedAt is the best-known time the asset was really added; nil means it existed
	// before tracking and its age is unknown. AddedSource says where AddedAt came from.
	AddedAt     *time.Time `json:"added_at"`
	AddedSource string     `json:"added_source"`
	// MissingCount is internal bookkeeping for two-strike removal.
	MissingCount int `json:"-"`
}

// ProgramEvent is one history row.
type ProgramEvent struct {
	ID         int64           `json:"id"`
	ProgramID  int64           `json:"program_id"`
	Kind       string          `json:"kind"`
	Summary    string          `json:"summary"`
	Payload    json.RawMessage `json:"payload,omitempty"`
	OccurredAt time.Time       `json:"occurred_at"`
	// Baseline events anchor the history (tracking started, scope baseline) and are not news.
	Baseline bool `json:"baseline,omitempty"`
}

// ProgramEventWithProgram carries the owning program for the global history feed.
type ProgramEventWithProgram struct {
	ProgramEvent
	ProgramHandle string `json:"program_handle"`
	ProgramName   string `json:"program_name"`
	Platform      string `json:"platform"`
}

// ProgramStatsPoint is one captured stats snapshot.
type ProgramStatsPoint struct {
	CapturedAt time.Time       `json:"captured_at"`
	Payload    json.RawMessage `json:"payload"`
}

// ProgramPollState is the per-platform poll bookkeeping shown on the Programs page.
type ProgramPollState struct {
	Platform            string     `json:"platform"`
	Enabled             bool       `json:"enabled"`
	PollIntervalSeconds int        `json:"poll_interval_seconds"`
	CredentialHint      string     `json:"credential_hint,omitempty"`
	LastStartedAt       *time.Time `json:"last_started_at,omitempty"`
	LastFinishedAt      *time.Time `json:"last_finished_at,omitempty"`
	LastOK              *bool      `json:"last_ok,omitempty"`
	LastError           string     `json:"last_error,omitempty"`
	ProgramsSeen        int        `json:"programs_seen"`
	ScopesSeen          int        `json:"scopes_seen"`
	ChangesSeen         int        `json:"changes_seen"`
	NextPollAt          *time.Time `json:"next_poll_at,omitempty"`
	// BaselinedAt is when the platform's first complete listing was stored; programs found
	// before it are baseline programs. Nil while the platform has never been indexed.
	BaselinedAt *time.Time `json:"baselined_at,omitempty"`
	// CredentialExpiresAt is when the source's credential is expected to stop working,
	// when the platform says so. Nil when unknown.
	CredentialExpiresAt *time.Time `json:"credential_expires_at,omitempty"`
}

// ProgramBoardRow is one program on the hunt board with its fresh scope counts.
type ProgramBoardRow struct {
	BountyProgram
	FreshScope       int `json:"fresh_scope"`
	FreshBountyScope int `json:"fresh_bounty_scope"`
	TotalScope       int `json:"total_scope"`
	// FreshAssets is filled by the board handler for the rows it returns; it is
	// never empty-nil on the wire.
	FreshAssets []FreshAsset `json:"fresh_assets"`
}

// ProgramCounts summarises the program inventory for the page header.
type ProgramCounts struct {
	Total   int `json:"total"`
	Private int `json:"private"`
	Invites int `json:"invites"`
	Open    int `json:"open"`
	Paused  int `json:"paused"`
	Closed  int `json:"closed"`
	// NewPrograms24/7 count programs announced inside the window: launched on the
	// platform inside it, or discovered here after the platform was first indexed.
	// Programs found while a platform was being indexed never count by discovery.
	NewPrograms24 int `json:"new_programs_24h"`
	NewPrograms7  int `json:"new_programs_7d"`
	// Changed24 counts programs with a real (non-baseline) change event in 24 hours.
	Changed24 int `json:"changed_24h"`
	// FreshScope24/7 count active assets with a known add date inside the window.
	FreshScope24 int `json:"fresh_scope_24h"`
	FreshScope7  int `json:"fresh_scope_7d"`
}

// ProgramFilter selects programs for the list endpoint.
type ProgramFilter struct {
	Platform        string
	Query           string
	SubmissionState string
	BountiesOnly    bool
	LinkedOnly      bool
	// FreshOnly keeps programs with at least one really-added asset in the last 7 days.
	FreshOnly bool
	Sort      string // "recent_change" | "name" | "score" | "newest" | "fresh"
	Limit     int
	Offset    int
}

const bountyProgramColumns = `id,platform,handle,COALESCE(external_id,''),name,COALESCE(state,''),
	COALESCE(submission_state,''),offers_bounties,open_scope,private,invited,started_accepting_at,
	policy,policy_hash,bounty_table,stats,stats_captured_at,huntscore,huntscore_factors,company_id,
	first_seen_at,last_seen_at,scopes_synced_at,last_change_at,created_at,updated_at,baseline,scope_empty_reads`

type rowScanner interface{ Scan(dest ...any) error }

func scanBountyProgram(sc rowScanner) (BountyProgram, error) {
	var p BountyProgram
	err := scanBountyProgramWith(sc, &p)
	return p, err
}

// scanBountyProgramWith scans the shared program columns into p, then any extra
// destinations a caller appended to the select list.
func scanBountyProgramWith(sc rowScanner, p *BountyProgram, extra ...any) error {
	var started, statsAt, synced, changed sql.NullTime
	var score sql.NullInt64
	var company sql.NullInt64
	var bountyTable, stats, factors []byte
	dest := []any{&p.ID, &p.Platform, &p.Handle, &p.ExternalID, &p.Name, &p.State,
		&p.SubmissionState, &p.OffersBounties, &p.OpenScope, &p.Private, &p.Invited, &started,
		&p.Policy, &p.PolicyHash, &bountyTable, &stats, &statsAt, &score, &factors, &company,
		&p.FirstSeenAt, &p.LastSeenAt, &synced, &changed, &p.CreatedAt, &p.UpdatedAt, &p.Baseline,
		&p.ScopeEmptyReads}
	if err := sc.Scan(append(dest, extra...)...); err != nil {
		return err
	}
	if started.Valid {
		t := started.Time
		p.StartedAcceptingAt = &t
	}
	if statsAt.Valid {
		t := statsAt.Time
		p.StatsCapturedAt = &t
	}
	if synced.Valid {
		t := synced.Time
		p.ScopesSyncedAt = &t
	}
	if changed.Valid {
		t := changed.Time
		p.LastChangeAt = &t
	}
	if score.Valid {
		v := int(score.Int64)
		p.HuntScore = &v
	}
	if company.Valid {
		v := company.Int64
		p.CompanyID = &v
	}
	p.BountyTable = jsonOrNil(bountyTable)
	p.Stats = jsonOrNil(stats)
	p.HuntScoreFactors = jsonOrNil(factors)
	return nil
}

func jsonOrNil(b []byte) json.RawMessage {
	if len(b) == 0 {
		return nil
	}
	return json.RawMessage(b)
}

// UpsertBountyProgram returns the program id, creating the row on first sight.
// Only identity fields are written: the poll result is applied by
// UpdateProgramAfterPoll so an upsert can never wipe stored history.
func (d *DB) UpsertBountyProgram(p *BountyProgram) (id int64, created bool, err error) {
	err = d.QueryRow(`SELECT id FROM bounty_programs WHERE platform = $1 AND handle = $2`, p.Platform, p.Handle).Scan(&id)
	if err == nil {
		// HackenProof's directory listing supplies only the slug. Its display name
		// arrives later through get_program_info and UpdateProgramAfterPoll, so an
		// identity upsert must leave that enriched name alone.
		_, uerr := d.Exec(`UPDATE bounty_programs SET external_id = COALESCE(NULLIF($2,''), external_id),
			name = CASE WHEN $4 = 'hackenproof' THEN name ELSE $3 END, last_seen_at = now() WHERE id = $1`, id, p.ExternalID, p.Name, p.Platform)
		return id, false, uerr
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	err = d.QueryRow(`INSERT INTO bounty_programs (platform, handle, external_id, name, baseline)
		VALUES ($1, $2, $3, $4, $5) RETURNING id`, p.Platform, p.Handle, p.ExternalID, p.Name, p.Baseline).Scan(&id)
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// ProgramPollUpdate is the state written after one successful program read.
// A nil BountyTable or Stats leaves the stored value alone, because not every
// poll fetches them.
type ProgramPollUpdate struct {
	ExternalID         string
	Name               string
	State              string
	SubmissionState    string
	OffersBounties     bool
	OpenScope          bool
	Private            bool
	Invited            bool
	StartedAcceptingAt *time.Time
	Policy             string
	PolicyHash         string
	BountyTable        json.RawMessage
	Stats              json.RawMessage
	StatsCapturedAt    *time.Time
	ScopesSynced       bool
	Changed            bool
	// PlatformChangedAt is when the platform itself says the program last changed
	// (Bugcrowd's newest brief version, HackerOne's newest scope update). Nil when the
	// platform reports nothing, in which case only an observed change moves the column.
	PlatformChangedAt *time.Time
	// ScopeEmptyReads replaces the stored counter when non-nil.
	ScopeEmptyReads *int
}

// UpdateProgramAfterPoll writes one poll result.
func (d *DB) UpdateProgramAfterPoll(id int64, u ProgramPollUpdate) error {
	return execUpdateProgramAfterPoll(context.Background(), d, id, u)
}

type contextExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func execUpdateProgramAfterPoll(ctx context.Context, ex contextExecer, id int64, u ProgramPollUpdate) error {
	_, err := ex.ExecContext(ctx, `
UPDATE bounty_programs SET
    external_id = COALESCE(NULLIF($2,''), external_id),
    name = $3,
    state = $4,
    submission_state = $5,
    offers_bounties = $6,
    open_scope = $7,
    private = $8,
    invited = $9,
    started_accepting_at = COALESCE($10, started_accepting_at),
    policy = $11,
    policy_hash = $12,
    bounty_table = COALESCE(NULLIF($13,''), bounty_table::text)::jsonb,
    stats = COALESCE(NULLIF($14,''), stats::text)::jsonb,
    stats_captured_at = COALESCE($15, stats_captured_at),
    scopes_synced_at = CASE WHEN $16 THEN now() ELSE scopes_synced_at END,
    -- The platform's own date wins over anything this instance infers: a local diff can be
    -- triggered by our own bookkeeping (re-dating an asset), and writing now() then claims
    -- the program changed today when its newest published version is a week old.
    last_change_at = CASE
        WHEN $19::timestamptz IS NOT NULL THEN GREATEST(COALESCE(last_change_at, $19::timestamptz), $19::timestamptz)
        WHEN $17 THEN now()
        ELSE last_change_at END,
    scope_empty_reads = COALESCE($18, scope_empty_reads),
    last_seen_at = now()
WHERE id = $1`,
		id, u.ExternalID, u.Name, u.State, u.SubmissionState, u.OffersBounties, u.OpenScope,
		u.Private, u.Invited, u.StartedAcceptingAt, u.Policy, u.PolicyHash,
		stringBytes(u.BountyTable), stringBytes(u.Stats), u.StatsCapturedAt, u.ScopesSynced, u.Changed, u.ScopeEmptyReads,
		u.PlatformChangedAt)
	return err
}

func stringBytes(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	return string(raw)
}

// GetBountyProgram loads one program by id.
func (d *DB) GetBountyProgram(id int64) (*BountyProgram, error) {
	row := d.QueryRow(`SELECT `+bountyProgramColumns+` FROM bounty_programs WHERE id = $1`, id)
	p, err := scanBountyProgram(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrBountyProgramNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ErrBountyProgramNotFound is returned when a program id does not exist.
var ErrBountyProgramNotFound = errors.New("bounty program not found")

// GetBountyProgramByHandle loads one program by platform + handle.
func (d *DB) GetBountyProgramByHandle(platform, handle string) (*BountyProgram, error) {
	row := d.QueryRow(`SELECT `+bountyProgramColumns+` FROM bounty_programs WHERE platform = $1 AND handle = $2`, platform, handle)
	p, err := scanBountyProgram(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrBountyProgramNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ListBountyPrograms returns programs matching the filter.
func (d *DB) ListBountyPrograms(f ProgramFilter) ([]BountyProgram, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	order := "last_change_at DESC NULLS LAST, name ASC"
	switch f.Sort {
	case "name":
		order = "name ASC"
	case "score":
		order = "huntscore DESC NULLS LAST, name ASC"
	case "newest":
		order = "first_seen_at DESC, name ASC"
	case "fresh":
		order = "COALESCE(f.fresh_count, 0) DESC, f.newest_at DESC NULLS LAST, name ASC"
	}
	// Really-added assets in the last 7 days per program, joined once for the sort and
	// the filter. first_seen_at is never used here: see program_scope.added_at.
	rows, err := d.Query(`SELECT `+bountyProgramColumnsQualified+` FROM bounty_programs p
		LEFT JOIN (
			SELECT program_id, count(*) AS fresh_count, max(added_at) AS newest_at
			FROM program_scope
			WHERE removed_at IS NULL AND added_at >= now() - interval '7 days'
			GROUP BY program_id
		) f ON f.program_id = p.id
		WHERE ($1 = '' OR p.platform = $1)
		  AND ($2 = '' OR p.name ILIKE '%' || $2 || '%' ESCAPE '\' OR p.handle ILIKE '%' || $2 || '%' ESCAPE '\')
		  AND ($3 = '' OR p.submission_state = $3)
		  AND (NOT $4 OR p.offers_bounties)
		  AND (NOT $5 OR p.company_id IS NOT NULL)
		  AND (NOT $6 OR COALESCE(f.fresh_count, 0) > 0)
		ORDER BY `+qualifyOrder(order)+` LIMIT $7 OFFSET $8`,
		f.Platform, escapeLikePattern(strings.TrimSpace(f.Query)), f.SubmissionState, f.BountiesOnly, f.LinkedOnly, f.FreshOnly, f.Limit, f.Offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BountyProgram
	for rows.Next() {
		p, err := scanBountyProgram(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// qualifyOrder prefixes the bounty_programs columns of an ORDER BY with the p alias, so
// they stay unambiguous next to the joined fresh-asset aggregate.
func qualifyOrder(order string) string {
	for _, col := range []string{"last_change_at", "huntscore", "first_seen_at", "name"} {
		order = strings.ReplaceAll(order, col+" ", "p."+col+" ")
	}
	order = strings.ReplaceAll(order, "p.p.", "p.")
	return order
}

// ProgramScopeAggregate is a program's scope counts for list and detail payloads.
type ProgramScopeAggregate struct {
	Total    int
	Fresh    int
	NewestAt *time.Time
}

// ProgramScopeAggregates returns active scope counts for several programs in one query:
// the total, the assets really added since the cutoff, and the newest add date.
func (d *DB) ProgramScopeAggregates(ids []int64, freshSince time.Time) (map[int64]ProgramScopeAggregate, error) {
	out := make(map[int64]ProgramScopeAggregate, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT program_id, count(*), count(*) FILTER (WHERE added_at >= $2), max(added_at)
		FROM program_scope WHERE removed_at IS NULL AND program_id = ANY($1) GROUP BY program_id`, ids, freshSince)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var a ProgramScopeAggregate
		var newest sql.NullTime
		if err := rows.Scan(&id, &a.Total, &a.Fresh, &newest); err != nil {
			return nil, err
		}
		if newest.Valid {
			t := newest.Time
			a.NewestAt = &t
		}
		out[id] = a
	}
	return out, rows.Err()
}

// RecentlyRemovedScope returns entries removed since a time, newest removal first.
func (d *DB) RecentlyRemovedScope(programID int64, since time.Time, limit int) ([]ProgramScopeRow, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT `+programScopeColumns+` FROM program_scope
		WHERE program_id = $1 AND removed_at IS NOT NULL AND removed_at >= $2
		ORDER BY removed_at DESC, id DESC LIMIT $3`, programID, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProgramScopeRows(rows)
}

// ProgramsByPlatform returns every stored program of one platform, keyed by the
// caller on handle. The poller loads this once per round instead of querying per
// program.
func (d *DB) ProgramsByPlatform(platform string) ([]BountyProgram, error) {
	rows, err := d.Query(`SELECT `+bountyProgramColumns+` FROM bounty_programs WHERE platform = $1 ORDER BY id`, platform)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BountyProgram
	for rows.Next() {
		p, err := scanBountyProgram(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ProgramCounts summarises the inventory. Every "new" figure is derived from a real
// date: first_seen_at only counts for programs discovered after their platform was
// indexed, because the first listing reports every existing program as just seen.
func (d *DB) ProgramCounts() (ProgramCounts, error) {
	var c ProgramCounts
	err := d.QueryRow(`SELECT count(*),
		count(*) FILTER (WHERE private),
		count(*) FILTER (WHERE invited),
		count(*) FILTER (WHERE submission_state = 'open'),
		count(*) FILTER (WHERE submission_state = 'paused'),
		count(*) FILTER (WHERE submission_state = 'closed'),
		count(*) FILTER (WHERE started_accepting_at > now() - interval '24 hours'
			OR (NOT baseline AND first_seen_at > now() - interval '24 hours')),
		count(*) FILTER (WHERE started_accepting_at > now() - interval '7 days'
			OR (NOT baseline AND first_seen_at > now() - interval '7 days'))
		FROM bounty_programs`).Scan(&c.Total, &c.Private, &c.Invites, &c.Open, &c.Paused, &c.Closed,
		&c.NewPrograms24, &c.NewPrograms7)
	if err != nil {
		return c, err
	}
	if err := d.QueryRow(`SELECT count(DISTINCT program_id) FROM program_events
		WHERE NOT baseline AND occurred_at > now() - interval '24 hours'`).Scan(&c.Changed24); err != nil {
		return c, err
	}
	err = d.QueryRow(`SELECT
		count(*) FILTER (WHERE added_at > now() - interval '24 hours'),
		count(*) FILTER (WHERE added_at > now() - interval '7 days')
		FROM program_scope WHERE removed_at IS NULL AND added_at IS NOT NULL`).Scan(&c.FreshScope24, &c.FreshScope7)
	return c, err
}

// ListProgramScope returns the stored scope of one program, newest first.
func (d *DB) ListProgramScope(programID int64, includeRemoved bool) ([]ProgramScopeRow, error) {
	rows, err := d.Query(`SELECT `+programScopeColumns+`
		FROM program_scope
		WHERE program_id = $1 AND ($2 OR removed_at IS NULL)
		ORDER BY added_at DESC NULLS LAST, identifier ASC, id ASC`, programID, includeRemoved)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProgramScopeRows(rows)
}

// programScopeColumns is the column list every program_scope read shares, in the order
// scanProgramScopeRows expects.
const programScopeColumns = `id, program_id, COALESCE(external_id,''), asset_type, identifier,
	eligible_for_bounty, eligible_for_submission, COALESCE(max_severity,''), COALESCE(instruction,''),
	platform_created_at, platform_updated_at, first_seen_at, last_seen_at, removed_at,
	added_at, added_source, missing_count`

type rowsScanner interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
}

func scanProgramScopeRows(rows rowsScanner) ([]ProgramScopeRow, error) {
	// Never nil: an empty scope must reach the API as [], not null.
	out := make([]ProgramScopeRow, 0)
	for rows.Next() {
		var r ProgramScopeRow
		var created, updated, removed, added sql.NullTime
		if err := rows.Scan(&r.ID, &r.ProgramID, &r.ExternalID, &r.AssetType, &r.Identifier,
			&r.EligibleForBounty, &r.EligibleForSubmission, &r.MaxSeverity, &r.Instruction,
			&created, &updated, &r.FirstSeenAt, &r.LastSeenAt, &removed,
			&added, &r.AddedSource, &r.MissingCount); err != nil {
			return nil, err
		}
		if added.Valid {
			t := added.Time
			r.AddedAt = &t
		}
		if created.Valid {
			t := created.Time
			r.PlatformCreatedAt = &t
		}
		if updated.Valid {
			t := updated.Time
			r.PlatformUpdatedAt = &t
		}
		if removed.Valid {
			t := removed.Time
			r.RemovedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// InsertProgramEvent records one history entry. dedupe makes repeated polls
// idempotent; the returned bool reports whether the row was new.
func (d *DB) InsertProgramEvent(programID int64, kind, summary string, payload json.RawMessage, dedupe string) (bool, error) {
	res, err := d.Exec(`INSERT INTO program_events (program_id, kind, summary, payload, dedupe)
		VALUES ($1, $2, $3, NULLIF($4,'')::jsonb, $5)
		ON CONFLICT (program_id, dedupe) DO NOTHING`,
		programID, kind, summary, stringBytes(payload), dedupe)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, nil
	}
	return n > 0, nil
}

// ProgramEventQuery selects rows of one program's history.
type ProgramEventQuery struct {
	Limit    int
	BeforeID int64
	// Kind filters by event kind; several kinds may be given comma separated.
	Kind string
	// IncludeBaseline also returns the events that only anchor the history (tracking
	// started, scope baseline).
	IncludeBaseline bool
}

// splitKinds turns "a, b" into ["a","b"], dropping blanks. The result is never nil:
// a nil slice reaches PostgreSQL as NULL, cardinality(NULL) is NULL, and a filter
// written as "empty or contains" then silently rejects every row.
func splitKinds(kind string) []string {
	out := []string{}
	for _, part := range strings.Split(kind, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// ListProgramEvents returns one program's news, newest first. Baseline events are left
// out: use QueryProgramEvents to include them.
func (d *DB) ListProgramEvents(programID int64, limit int, beforeID int64, kind string) ([]ProgramEvent, error) {
	return d.QueryProgramEvents(programID, ProgramEventQuery{Limit: limit, BeforeID: beforeID, Kind: kind})
}

// QueryProgramEvents returns one program's history, newest first.
func (d *DB) QueryProgramEvents(programID int64, q ProgramEventQuery) ([]ProgramEvent, error) {
	limit := q.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	kinds := splitKinds(q.Kind)
	rows, err := d.Query(`SELECT id, program_id, kind, summary, payload, occurred_at, baseline
		FROM program_events
		WHERE program_id = $1 AND ($2 = 0 OR id < $2)
		  AND (cardinality($3::text[]) = 0 OR kind = ANY($3::text[]))
		  AND ($4 OR NOT baseline)
		ORDER BY id DESC LIMIT $5`, programID, q.BeforeID, kinds, q.IncludeBaseline, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ProgramEvent, 0)
	for rows.Next() {
		var e ProgramEvent
		var payload []byte
		if err := rows.Scan(&e.ID, &e.ProgramID, &e.Kind, &e.Summary, &payload, &e.OccurredAt, &e.Baseline); err != nil {
			return nil, err
		}
		e.Payload = jsonOrNil(payload)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListRecentProgramEvents returns the global news feed across programs, newest first.
// Baseline events are never news and are left out.
func (d *DB) ListRecentProgramEvents(limit int, beforeID int64, kind, platform string) ([]ProgramEventWithProgram, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	kinds := splitKinds(kind)
	rows, err := d.Query(`SELECT e.id, e.program_id, e.kind, e.summary, e.payload, e.occurred_at, e.baseline,
		p.handle, p.name, p.platform
		FROM program_events e JOIN bounty_programs p ON p.id = e.program_id
		WHERE ($1 = 0 OR e.id < $1) AND (cardinality($2::text[]) = 0 OR e.kind = ANY($2::text[]))
		  AND ($3 = '' OR p.platform = $3) AND NOT e.baseline
		ORDER BY e.id DESC LIMIT $4`, beforeID, kinds, platform, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ProgramEventWithProgram, 0)
	for rows.Next() {
		var e ProgramEventWithProgram
		var payload []byte
		if err := rows.Scan(&e.ID, &e.ProgramID, &e.Kind, &e.Summary, &payload, &e.OccurredAt, &e.Baseline,
			&e.ProgramHandle, &e.ProgramName, &e.Platform); err != nil {
			return nil, err
		}
		e.Payload = jsonOrNil(payload)
		out = append(out, e)
	}
	return out, rows.Err()
}

// SaveProgramStatsPoint appends one stats snapshot for the charts.
func (d *DB) SaveProgramStatsPoint(programID int64, payload json.RawMessage) error {
	_, err := d.Exec(`INSERT INTO program_stats_history (program_id, payload) VALUES ($1, NULLIF($2,'')::jsonb)`,
		programID, stringBytes(payload))
	return err
}

// ProgramStatsSeries returns the captured stats, newest first.
func (d *DB) ProgramStatsSeries(programID int64, limit int) ([]ProgramStatsPoint, error) {
	if limit <= 0 || limit > 500 {
		limit = 90
	}
	rows, err := d.Query(`SELECT captured_at, payload FROM program_stats_history
		WHERE program_id = $1 ORDER BY captured_at DESC LIMIT $2`, programID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProgramStatsPoint
	for rows.Next() {
		var p ProgramStatsPoint
		var payload []byte
		if err := rows.Scan(&p.CapturedAt, &payload); err != nil {
			return nil, err
		}
		p.Payload = jsonOrNil(payload)
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetProgramPollState returns the poll state of one platform, with defaults when
// the platform has never been polled.
func (d *DB) GetProgramPollState(platform string) (ProgramPollState, error) {
	st := ProgramPollState{Platform: platform, Enabled: true, PollIntervalSeconds: 1200}
	var started, finished, next sql.NullTime
	var lastOK sql.NullBool
	var baselined, expires sql.NullTime
	err := d.QueryRow(`SELECT enabled, poll_interval_seconds, credential_hint, last_started_at,
		last_finished_at, last_ok, last_error, programs_seen, scopes_seen, changes_seen, next_poll_at,
		baselined_at, credential_expires_at
		FROM program_poll_state WHERE platform = $1`, platform).
		Scan(&st.Enabled, &st.PollIntervalSeconds, &st.CredentialHint, &started, &finished,
			&lastOK, &st.LastError, &st.ProgramsSeen, &st.ScopesSeen, &st.ChangesSeen, &next, &baselined, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if started.Valid {
		t := started.Time
		st.LastStartedAt = &t
	}
	if finished.Valid {
		t := finished.Time
		st.LastFinishedAt = &t
	}
	if lastOK.Valid {
		v := lastOK.Bool
		st.LastOK = &v
	}
	if next.Valid {
		t := next.Time
		st.NextPollAt = &t
	}
	if baselined.Valid {
		t := baselined.Time
		st.BaselinedAt = &t
	}
	if expires.Valid {
		t := expires.Time
		st.CredentialExpiresAt = &t
	}
	return st, nil
}

// SetProgramPollBaselined records that a platform's first complete listing is stored.
// It only ever sets the timestamp once: programs found before it are baseline
// programs, and moving it later would make them look new.
func (d *DB) SetProgramPollBaselined(platform string, at time.Time) error {
	_, err := d.Exec(`INSERT INTO program_poll_state(platform, baselined_at) VALUES ($1, $2)
		ON CONFLICT (platform) DO UPDATE SET baselined_at = COALESCE(program_poll_state.baselined_at, EXCLUDED.baselined_at)`,
		platform, at)
	return err
}

// SaveProgramPollState upserts the poll state.
func (d *DB) SaveProgramPollState(st ProgramPollState) error {
	_, err := d.Exec(`INSERT INTO program_poll_state
		(platform, enabled, poll_interval_seconds, credential_hint, last_started_at, last_finished_at,
		 last_ok, last_error, programs_seen, scopes_seen, changes_seen, next_poll_at, credential_expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		ON CONFLICT (platform) DO UPDATE SET
			enabled = EXCLUDED.enabled,
			poll_interval_seconds = EXCLUDED.poll_interval_seconds,
			credential_hint = EXCLUDED.credential_hint,
			last_started_at = EXCLUDED.last_started_at,
			last_finished_at = EXCLUDED.last_finished_at,
			last_ok = EXCLUDED.last_ok,
			last_error = EXCLUDED.last_error,
			programs_seen = EXCLUDED.programs_seen,
			scopes_seen = EXCLUDED.scopes_seen,
			changes_seen = EXCLUDED.changes_seen,
			next_poll_at = EXCLUDED.next_poll_at,
			credential_expires_at = EXCLUDED.credential_expires_at`,
		st.Platform, st.Enabled, st.PollIntervalSeconds, st.CredentialHint, st.LastStartedAt,
		st.LastFinishedAt, st.LastOK, st.LastError, st.ProgramsSeen, st.ScopesSeen, st.ChangesSeen, st.NextPollAt,
		st.CredentialExpiresAt)
	return err
}

// SetProgramScopeError parks one program's scope read until the deadline. The
// poller sets it when the brief document is unavailable, so a batch of gated
// programs cannot occupy every scope slot.
func (d *DB) SetProgramScopeError(programID int64, until time.Time) error {
	_, err := d.Exec(`UPDATE bounty_programs SET scope_error_until = $2 WHERE id = $1`, programID, until)
	return err
}

// ClearProgramScopeError makes a program eligible for a scope read again after a
// successful document read.
func (d *DB) ClearProgramScopeError(programID int64) error {
	_, err := d.Exec(`UPDATE bounty_programs SET scope_error_until = NULL WHERE id = $1`, programID)
	return err
}

// ProgramBoard ranks programs by freshly added scope since the window start.
// A limit of 0 or less returns every program, which the score recompute uses.
func (d *DB) ProgramBoard(platform string, since time.Time, limit int) ([]ProgramBoardRow, error) {
	if limit < 0 {
		limit = 0
	}
	// Fresh means really added inside the window: added_at, never first_seen_at. The
	// latter is when this instance first read an asset, so the first poll of any
	// program would report its entire existing scope as new.
	query := `SELECT ` + bountyProgramColumnsQualified + `,
		COUNT(s.id) FILTER (WHERE s.removed_at IS NULL AND s.added_at >= $2) AS fresh_count,
		COUNT(s.id) FILTER (WHERE s.removed_at IS NULL AND s.added_at >= $2 AND s.eligible_for_bounty) AS fresh_bounty_count,
		COUNT(s.id) FILTER (WHERE s.removed_at IS NULL) AS total_count
		FROM bounty_programs p LEFT JOIN program_scope s ON s.program_id = p.id
		WHERE ($1 = '' OR p.platform = $1)
		GROUP BY p.id
		ORDER BY fresh_count DESC, fresh_bounty_count DESC, p.name ASC`
	args := []any{platform, since}
	if limit > 0 {
		query += ` LIMIT $3`
		args = append(args, limit)
	}
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProgramBoardRow
	for rows.Next() {
		var r ProgramBoardRow
		if err := scanBountyProgramWith(rows, &r.BountyProgram, &r.FreshScope, &r.FreshBountyScope, &r.TotalScope); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// bountyProgramColumnsQualified is the same column list as bountyProgramColumns,
// qualified with the p alias for queries that join program_scope (which has its
// own external_id and would otherwise make the reference ambiguous).
const bountyProgramColumnsQualified = `p.id,p.platform,p.handle,COALESCE(p.external_id,''),p.name,COALESCE(p.state,''),
	COALESCE(p.submission_state,''),p.offers_bounties,p.open_scope,p.private,p.invited,p.started_accepting_at,
	p.policy,p.policy_hash,p.bounty_table,p.stats,p.stats_captured_at,p.huntscore,p.huntscore_factors,p.company_id,
	p.first_seen_at,p.last_seen_at,p.scopes_synced_at,p.last_change_at,p.created_at,p.updated_at,p.baseline,p.scope_empty_reads`

// SetProgramCompany links (or unlinks) a program to a company.
func (d *DB) SetProgramCompany(programID int64, companyID *int64) error {
	_, err := d.Exec(`UPDATE bounty_programs SET company_id = $2 WHERE id = $1`, programID, companyID)
	return err
}

// SetProgramHuntScore stores the computed score and factor breakdown.
func (d *DB) SetProgramHuntScore(programID int64, score int, factors json.RawMessage) error {
	_, err := d.Exec(`UPDATE bounty_programs SET huntscore = $2, huntscore_factors = NULLIF($3,'')::jsonb WHERE id = $1`,
		programID, score, stringBytes(factors))
	return err
}

// ProgramsDueForScopeSync returns the programs whose scope should be re-read now.
//
// A program is due once it has gone longer than its tier's interval without a read:
// hot (open and paying), warm (open) and cold (everything else). Programs never read
// come first; the rest are ordered by how overdue they are relative to their own tier,
// so a hot program that is twice overdue goes before a cold one that is barely due. The
// poller takes a bounded slice per round, so under load detection latency grows
// gracefully instead of the round failing.
func (d *DB) ProgramsDueForScopeSync(platform string, now time.Time, hot, warm, cold time.Duration, limit int) ([]BountyProgram, error) {
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	rows, err := d.Query(`SELECT `+bountyProgramColumns+` FROM (
		SELECT *, CASE WHEN submission_state = 'open' AND offers_bounties THEN $3::float8
		               WHEN submission_state = 'open' THEN $4::float8
		               ELSE $5::float8 END AS tier_seconds
		FROM bounty_programs WHERE platform = $1) t
		WHERE (scopes_synced_at IS NULL
		   OR EXTRACT(EPOCH FROM ($2::timestamptz - scopes_synced_at)) >= tier_seconds)
		  -- Invited programs are listed but never scope-read until accepted, and a
		  -- program whose document is unavailable waits out its backoff: both would
		  -- otherwise sort first (scopes_synced_at is null) on every round.
		  AND NOT invited
		  AND (scope_error_until IS NULL OR scope_error_until <= $2::timestamptz)
		ORDER BY (scopes_synced_at IS NULL) DESC,
		         EXTRACT(EPOCH FROM ($2::timestamptz - scopes_synced_at)) / tier_seconds DESC NULLS LAST,
		         huntscore DESC NULLS LAST, id
		LIMIT $6`, platform, now, hot.Seconds(), warm.Seconds(), cold.Seconds(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BountyProgram
	for rows.Next() {
		p, err := scanBountyProgram(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ProgramDateQuality counts, per added_source, how many scope rows carry a date from
// that source for one platform ("" = every platform). The hunt board reads freshness
// from added_at, so this is the honest answer to "why is the board empty": an undated
// corpus is not a quiet one.
func (d *DB) ProgramDateQuality(platform string) (map[string]int, int, error) {
	rows, err := d.Query(`
SELECT COALESCE(NULLIF(s.added_source,''),'unknown') AS source, count(*)
FROM program_scope s JOIN bounty_programs p ON p.id = s.program_id
WHERE s.removed_at IS NULL AND ($1 = '' OR p.platform = $1)
GROUP BY 1`, platform)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var source string
		var n int
		if err := rows.Scan(&source, &n); err != nil {
			return nil, 0, err
		}
		out[source] = n
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	var programs int
	if err := d.QueryRow(`SELECT count(*) FROM bounty_programs WHERE ($1 = '' OR platform = $1)`, platform).Scan(&programs); err != nil {
		return nil, 0, err
	}
	return out, programs, nil
}

// ProgramsWithUndatedScope lists programs on a platform that still have scope rows with no
// date, newest listing first. A bounded backfill walks these to date them from the
// platform's own version history without re-reading their scope.
func (d *DB) ProgramsWithUndatedScope(platform string, limit int) ([]BountyProgram, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT `+bountyProgramColumns+`
FROM bounty_programs p
WHERE p.platform = $1
  AND EXISTS (SELECT 1 FROM program_scope s WHERE s.program_id = p.id AND s.added_at IS NULL)
ORDER BY p.id
LIMIT $2`, platform, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BountyProgram{}
	for rows.Next() {
		p, err := scanBountyProgram(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DateUndatedScope records an upper-bound date for every still-undated scope row of one
// program. Returns how many rows were dated.
func (d *DB) DateUndatedScope(programID int64, at time.Time, source string) (int64, error) {
	res, err := d.Exec(`UPDATE program_scope SET added_at = $2, added_source = $3
WHERE program_id = $1 AND added_at IS NULL`, programID, at, source)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
