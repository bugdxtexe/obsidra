package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// RSI Evolution Center / operating cadence (US7 / schema v69): idempotent
// schedules + window-keyed snapshots, deduplicated alerts with cooldown/retry,
// versioned metric definitions + derived KPIs with insufficient-data semantics,
// automation pause state and dashboard composition.

var (
	ErrScheduleInvalid = errors.New("invalid schedule")
	ErrAlertInvalid    = errors.New("invalid alert input")
	ErrAlertDisabled   = errors.New("alert rule is disabled")
)

const (
	scheduleKindCapabilitySnapshot = "capability_snapshot"
	scheduleKindAlertEval          = "alert_eval"
	scheduleKindMetricRecompute    = "metric_recompute"
)

var atTimeRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// RSISchedule is one operating-cadence schedule.
type RSISchedule struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Kind       string     `json:"kind"`
	Cadence    string     `json:"cadence"`
	AtTime     string     `json:"at_time"`
	DayOfWeek  int        `json:"day_of_week"`
	Timezone   string     `json:"timezone"`
	WindowDays int        `json:"window_days"`
	Enabled    bool       `json:"enabled"`
	LastRunAt  *time.Time `json:"last_run_at,omitempty"`
	NextRunAt  *time.Time `json:"next_run_at,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
	CreatedBy  string     `json:"created_by,omitempty"`
	UpdatedBy  string     `json:"updated_by,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

// RSIScheduleInput is validated schedule input for create/update.
type RSIScheduleInput struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Cadence    string `json:"cadence"`
	AtTime     string `json:"at_time"`
	DayOfWeek  int    `json:"day_of_week"`
	Timezone   string `json:"timezone"`
	WindowDays int    `json:"window_days"`
	Enabled    bool   `json:"enabled"`
}

func validateScheduleInput(in *RSIScheduleInput) error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > 120 {
		return fmt.Errorf("%w: name must be 1..120 characters", ErrScheduleInvalid)
	}
	in.Kind = strings.TrimSpace(in.Kind)
	if in.Kind == "" {
		in.Kind = scheduleKindCapabilitySnapshot
	}
	switch in.Kind {
	case scheduleKindCapabilitySnapshot, scheduleKindAlertEval, scheduleKindMetricRecompute:
	default:
		return fmt.Errorf("%w: kind must be capability_snapshot, alert_eval or metric_recompute", ErrScheduleInvalid)
	}
	in.Cadence = strings.ToLower(strings.TrimSpace(in.Cadence))
	if in.Cadence == "" {
		in.Cadence = "daily"
	}
	if in.Cadence != "daily" && in.Cadence != "weekly" {
		return fmt.Errorf("%w: cadence must be daily or weekly", ErrScheduleInvalid)
	}
	if in.AtTime == "" {
		in.AtTime = "00:00"
	}
	if !atTimeRE.MatchString(in.AtTime) {
		return fmt.Errorf("%w: at_time must be HH:MM (00:00-23:59)", ErrScheduleInvalid)
	}
	if in.DayOfWeek < 0 || in.DayOfWeek > 6 {
		return fmt.Errorf("%w: day_of_week must be 0..6", ErrScheduleInvalid)
	}
	in.Timezone = strings.TrimSpace(in.Timezone)
	if in.Timezone == "" {
		in.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(in.Timezone); err != nil {
		return fmt.Errorf("%w: unknown timezone %q", ErrScheduleInvalid, in.Timezone)
	}
	if in.WindowDays == 0 {
		in.WindowDays = 1
	}
	if in.WindowDays < 1 || in.WindowDays > 90 {
		return fmt.Errorf("%w: window_days must be 1..90", ErrScheduleInvalid)
	}
	return nil
}

func parseAtTime(at string) (hour, min int) {
	var h, m int
	fmt.Sscanf(at, "%02d:%02d", &h, &m)
	return h, m
}

// ComputeNextRun returns the next occurrence strictly after now in the
// schedule's timezone (daily at_time; weekly on day_of_week at_time).
func ComputeNextRun(cadence, atTime, timezone string, dayOfWeek int, now time.Time) (time.Time, error) {
	loc, err := time.LoadLocation(timezone)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: unknown timezone %q", ErrScheduleInvalid, timezone)
	}
	if timezone == "" {
		loc = time.UTC
	}
	h, m := parseAtTime(atTime)
	localNow := now.In(loc)
	cand := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), h, m, 0, 0, loc)
	if cadence == "weekly" {
		delta := (dayOfWeek - int(localNow.Weekday()) + 7) % 7
		cand = cand.AddDate(0, 0, delta)
	}
	if !cand.After(localNow) {
		if cadence == "weekly" {
			cand = cand.AddDate(0, 0, 7)
		} else {
			cand = cand.AddDate(0, 0, 1)
		}
	}
	return cand.UTC(), nil
}

// ScheduleWindowKey returns the idempotency key for one scheduled occurrence:
// YYYY-MM-DD for daily, ISO week YYYY-Www for weekly, in the schedule timezone.
func ScheduleWindowKey(cadence string, t time.Time, timezone string) string {
	loc, err := time.LoadLocation(timezone)
	if err != nil || timezone == "" {
		loc = time.UTC
	}
	local := t.In(loc)
	if cadence == "weekly" {
		y, w := local.ISOWeek()
		return fmt.Sprintf("%04d-W%02d", y, w)
	}
	return local.Format("2006-01-02")
}

const scheduleCols = `id,name,kind,cadence,at_time,day_of_week,timezone,window_days,enabled,last_run_at,next_run_at,last_error,created_by,updated_by,created_at,updated_at`

func scanSchedule(sc interface{ Scan(...any) error }) (RSISchedule, error) {
	var s RSISchedule
	var lastRun, nextRun sql.NullTime
	err := sc.Scan(&s.ID, &s.Name, &s.Kind, &s.Cadence, &s.AtTime, &s.DayOfWeek, &s.Timezone, &s.WindowDays, &s.Enabled,
		&lastRun, &nextRun, &s.LastError, &s.CreatedBy, &s.UpdatedBy, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return s, err
	}
	if lastRun.Valid {
		t := lastRun.Time
		s.LastRunAt = &t
	}
	if nextRun.Valid {
		t := nextRun.Time
		s.NextRunAt = &t
	}
	return s, nil
}

// scheduleAuditSummary is the bounded, secret-free snapshot recorded in
// schedule create/update/delete audits. It includes every security-relevant
// schedule field so an operator can reconstruct dispatch behavior changes.
func scheduleAuditSummary(s RSISchedule) map[string]any {
	return map[string]any{
		"name": s.Name, "kind": s.Kind, "cadence": s.Cadence, "at_time": s.AtTime,
		"day_of_week": s.DayOfWeek, "timezone": s.Timezone, "window_days": s.WindowDays,
		"enabled": s.Enabled, "last_error": s.LastError,
	}
}

// CreateRSISchedule validates and inserts a schedule with computed next_run_at.
func (d *DB) CreateRSISchedule(ctx context.Context, in RSIScheduleInput, actor string) (RSISchedule, error) {
	if d == nil {
		return RSISchedule{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateScheduleInput(&in); err != nil {
		return RSISchedule{}, err
	}
	actor = defaultActor(actor)
	next, err := ComputeNextRun(in.Cadence, in.AtTime, in.Timezone, in.DayOfWeek, time.Now())
	if err != nil {
		return RSISchedule{}, err
	}
	var id int64
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return RSISchedule{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := tx.QueryRowContext(ctx, `INSERT INTO rsi_schedules(name,kind,cadence,at_time,day_of_week,timezone,window_days,enabled,next_run_at,created_by,updated_by)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10) RETURNING id`,
		in.Name, in.Kind, in.Cadence, in.AtTime, in.DayOfWeek, in.Timezone, in.WindowDays, in.Enabled, next, actor).Scan(&id); err != nil {
		return RSISchedule{}, err
	}
	sch, err := scanSchedule(tx.QueryRowContext(ctx, `SELECT `+scheduleCols+` FROM rsi_schedules WHERE id=$1`, id))
	if err != nil {
		return RSISchedule{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{Actor: actor, Action: "schedule.create", ObjectKind: "schedule", ObjectID: fmt.Sprintf("%d", id), After: scheduleAuditSummary(sch)}); err != nil {
		return RSISchedule{}, err
	}
	if err := tx.Commit(); err != nil {
		return RSISchedule{}, err
	}
	return sch, nil
}

// GetRSISchedule returns one schedule.
func (d *DB) GetRSISchedule(ctx context.Context, id int64) (RSISchedule, error) {
	sch, err := scanSchedule(d.QueryRowContext(ctx, `SELECT `+scheduleCols+` FROM rsi_schedules WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return RSISchedule{}, sql.ErrNoRows
	}
	return sch, err
}

// UpdateRSISchedule replaces a schedule's fields and recomputes next_run_at.
func (d *DB) UpdateRSISchedule(ctx context.Context, id int64, in RSIScheduleInput, actor string) (RSISchedule, error) {
	if d == nil {
		return RSISchedule{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateScheduleInput(&in); err != nil {
		return RSISchedule{}, err
	}
	actor = defaultActor(actor)
	next, err := ComputeNextRun(in.Cadence, in.AtTime, in.Timezone, in.DayOfWeek, time.Now())
	if err != nil {
		return RSISchedule{}, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return RSISchedule{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	old, err := scanSchedule(tx.QueryRowContext(ctx, `SELECT `+scheduleCols+` FROM rsi_schedules WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return RSISchedule{}, sql.ErrNoRows
	}
	if err != nil {
		return RSISchedule{}, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE rsi_schedules SET name=$2,kind=$3,cadence=$4,at_time=$5,day_of_week=$6,timezone=$7,window_days=$8,enabled=$9,next_run_at=$10,updated_by=$11,last_error=CASE WHEN $9 THEN last_error ELSE '' END WHERE id=$1`,
		id, in.Name, in.Kind, in.Cadence, in.AtTime, in.DayOfWeek, in.Timezone, in.WindowDays, in.Enabled, next, actor)
	if err != nil {
		return RSISchedule{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return RSISchedule{}, sql.ErrNoRows
	}
	sch, err := scanSchedule(tx.QueryRowContext(ctx, `SELECT `+scheduleCols+` FROM rsi_schedules WHERE id=$1`, id))
	if err != nil {
		return RSISchedule{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{Actor: actor, Action: "schedule.update", ObjectKind: "schedule", ObjectID: fmt.Sprintf("%d", id), Before: scheduleAuditSummary(old), After: scheduleAuditSummary(sch)}); err != nil {
		return RSISchedule{}, err
	}
	if err := tx.Commit(); err != nil {
		return RSISchedule{}, err
	}
	return sch, nil
}

// DeleteRSISchedule removes a schedule (snapshots keep schedule_id NULL via FK).
func (d *DB) DeleteRSISchedule(ctx context.Context, id int64, actor string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	old, err := scanSchedule(tx.QueryRowContext(ctx, `SELECT `+scheduleCols+` FROM rsi_schedules WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return sql.ErrNoRows
	}
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM rsi_schedules WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{Actor: defaultActor(actor), Action: "schedule.delete", ObjectKind: "schedule", ObjectID: fmt.Sprintf("%d", id), Before: scheduleAuditSummary(old), After: map[string]any{"deleted": true}}); err != nil {
		return err
	}
	return tx.Commit()
}

// ListRSISchedules lists schedules ordered by id.
func (d *DB) ListRSISchedules(ctx context.Context, limit int) ([]RSISchedule, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.QueryContext(ctx, `SELECT `+scheduleCols+` FROM rsi_schedules ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RSISchedule{}
	for rows.Next() {
		s, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// DueRSISchedules returns enabled schedules whose next_run_at is due at now.
func (d *DB) DueRSISchedules(ctx context.Context, now time.Time, limit int) ([]RSISchedule, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := d.QueryContext(ctx, `SELECT `+scheduleCols+` FROM rsi_schedules WHERE enabled AND next_run_at IS NOT NULL AND next_run_at <= $1 ORDER BY next_run_at ASC, id ASC LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RSISchedule{}
	for rows.Next() {
		s, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ScheduleRunResult summarizes one RunSchedule call.
type ScheduleRunResult struct {
	ScheduleID       int64            `json:"schedule_id"`
	Kind             string           `json:"kind,omitempty"`
	WindowKey        string           `json:"window_key"`
	SnapshotID       int64            `json:"snapshot_id,omitempty"`
	Created          bool             `json:"created"`
	Skipped          bool             `json:"skipped,omitempty"`
	Error            string           `json:"error,omitempty"`
	AlertEvents      []RSIAlertEvent  `json:"alert_events,omitempty"`
	AlertEventsFired int              `json:"alert_events_fired,omitempty"`
	KPIs             []RSIMetricValue `json:"kpis,omitempty"`
	RanAt            time.Time        `json:"ran_at"`
}

// RunSchedule executes one enabled schedule according to its kind:
// capability_snapshot creates at most one snapshot per (schedule_id, window_key)
// even across restarts/retries; alert_eval evaluates enabled alert rules;
// metric_recompute recomputes derived KPIs for the schedule's lookback window
// without persisting a snapshot. Failures record last_error and advance
// next_run_at; automation pause suppresses runs.
func (d *DB) RunSchedule(ctx context.Context, id int64, now time.Time, actor string) (ScheduleRunResult, error) {
	res := ScheduleRunResult{ScheduleID: id, RanAt: now.UTC()}
	if d == nil {
		return res, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sch, err := d.GetRSISchedule(ctx, id)
	if err != nil {
		return res, err
	}
	res.Kind = sch.Kind
	if res.Kind == "" {
		res.Kind = scheduleKindCapabilitySnapshot
	}
	res.WindowKey = ScheduleWindowKey(sch.Cadence, now, sch.Timezone)
	next, nerr := ComputeNextRun(sch.Cadence, sch.AtTime, sch.Timezone, sch.DayOfWeek, now)
	if nerr != nil {
		return res, nerr
	}
	if !sch.Enabled {
		res.Skipped = true
		return res, nil
	}
	if paused, perr := d.RSIAutomationPaused(ctx); perr != nil {
		res.Skipped = true
		res.Error = "pause state unreadable; non-safety automation suppressed"
		return res, nil
	} else if paused {
		res.Skipped = true
		if _, uerr := d.ExecContext(ctx, `UPDATE rsi_schedules SET next_run_at=$2 WHERE id=$1`, id, next); uerr != nil {
			logDiscarded("RunSchedule advance paused next_run_at", uerr)
		}
		return res, nil
	}
	fail := func(cause error) (ScheduleRunResult, error) {
		res.Error = cause.Error()
		if len(res.Error) > 500 {
			res.Error = res.Error[:500]
		}
		// A failure stays due for the next scheduler tick (bounded by the tick
		// interval, not a tight loop) so transient DB/compute errors retry
		// instead of skipping a full daily/weekly cadence.
		retryAt := now.UTC()
		if _, uerr := d.ExecContext(ctx, `UPDATE rsi_schedules SET last_run_at=$2, next_run_at=$3, last_error=$4, updated_by=$5 WHERE id=$1`, id, now.UTC(), retryAt, res.Error, defaultActor(actor)); uerr != nil {
			logDiscarded("RunSchedule record failure", uerr)
		}
		if _, aerr := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: defaultActor(actor), Action: "schedule.failed", ObjectKind: "schedule", ObjectID: fmt.Sprintf("%d", id), Reason: res.Error, After: map[string]any{"window_key": res.WindowKey}}); aerr != nil {
			logDiscarded("RunSchedule record failure audit", aerr)
		}
		return res, cause
	}
	windowEnd := now.UTC()
	windowStart := windowEnd.Add(-time.Duration(sch.WindowDays) * 24 * time.Hour)
	recordRun := func(after map[string]any) error {
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback() //nolint:errcheck
		if _, err := tx.ExecContext(ctx, `UPDATE rsi_schedules SET last_run_at=$2, next_run_at=$3, last_error='', updated_by=$4 WHERE id=$1`, id, now.UTC(), next, defaultActor(actor)); err != nil {
			return err
		}
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: defaultActor(actor), Action: "schedule.run", ObjectKind: "schedule", ObjectID: fmt.Sprintf("%d", id), After: after,
		}); err != nil {
			return err
		}
		return tx.Commit()
	}
	switch sch.Kind {
	case scheduleKindAlertEval:
		fired, err := d.EvaluateAlertRules(ctx, now.UTC(), "schedule:"+sch.Name)
		if err != nil {
			return fail(fmt.Errorf("evaluate alert rules: %w", err))
		}
		res.AlertEvents = fired
		res.AlertEventsFired = len(fired)
		if err := recordRun(map[string]any{
			"kind": scheduleKindAlertEval, "window_key": res.WindowKey, "alert_events_fired": len(fired),
		}); err != nil {
			return fail(fmt.Errorf("record alert schedule run: %w", err))
		}
		return res, nil
	case scheduleKindMetricRecompute:
		kpis, err := d.ComputeDerivedKPIs(ctx, windowStart, windowEnd)
		if err != nil {
			return fail(fmt.Errorf("recompute derived KPIs: %w", err))
		}
		res.KPIs = kpis
		if err := recordRun(map[string]any{
			"kind": scheduleKindMetricRecompute, "window_key": res.WindowKey, "kpi_count": len(kpis),
		}); err != nil {
			return fail(fmt.Errorf("record metric schedule run: %w", err))
		}
		return res, nil
	case scheduleKindCapabilitySnapshot, "":
		// Handled below.
	default:
		return fail(fmt.Errorf("unsupported schedule kind %q", sch.Kind))
	}
	metrics, err := d.ComputeCapabilitySnapshot(ctx, windowStart, windowEnd, "schedule:"+sch.Name)
	if err != nil {
		return fail(fmt.Errorf("compute capability snapshot: %w", err))
	}
	raw, err := json.Marshal(metrics)
	if err != nil {
		return fail(err)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return fail(fmt.Errorf("begin capability snapshot transaction: %w", err))
	}
	defer tx.Rollback() //nolint:errcheck
	var snapID int64
	err = tx.QueryRowContext(ctx, `INSERT INTO rsi_capability_snapshots(window_start,window_end,generated_by,metrics,schedule_id,window_key,trigger)
VALUES($1,$2,$3,$4,$5,$6,'schedule')
ON CONFLICT (schedule_id, window_key) WHERE schedule_id IS NOT NULL AND window_key <> '' DO NOTHING
RETURNING id`, windowStart, windowEnd, "schedule:"+sch.Name, string(raw), sch.ID, res.WindowKey).Scan(&snapID)
	if errors.Is(err, sql.ErrNoRows) {
		// Already created for this window (restart/retry/idempotent replay): return the existing snapshot, no duplicate.
		if qerr := tx.QueryRowContext(ctx, `SELECT id FROM rsi_capability_snapshots WHERE schedule_id=$1 AND window_key=$2`, sch.ID, res.WindowKey).Scan(&snapID); qerr != nil {
			_ = tx.Rollback()
			return fail(fmt.Errorf("read replayed capability snapshot: %w", qerr))
		}
		res.SnapshotID = snapID
		res.Created = false
		if _, err := tx.ExecContext(ctx, `UPDATE rsi_schedules SET last_run_at=$2, next_run_at=$3, last_error='', updated_by=$4 WHERE id=$1`, id, now.UTC(), next, defaultActor(actor)); err != nil {
			_ = tx.Rollback()
			return fail(fmt.Errorf("record replayed schedule run: %w", err))
		}
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: defaultActor(actor), Action: "schedule.run", ObjectKind: "schedule", ObjectID: fmt.Sprintf("%d", id),
			After: map[string]any{"kind": scheduleKindCapabilitySnapshot, "window_key": res.WindowKey, "snapshot_id": snapID, "trigger": "schedule", "created": false, "replayed": true},
		}); err != nil {
			_ = tx.Rollback()
			return fail(fmt.Errorf("record replayed schedule run audit: %w", err))
		}
		if err := tx.Commit(); err != nil {
			return fail(fmt.Errorf("commit replayed schedule run: %w", err))
		}
		return res, nil
	}
	if err != nil {
		_ = tx.Rollback()
		return fail(fmt.Errorf("persist capability snapshot: %w", err))
	}
	if _, err := tx.ExecContext(ctx, `UPDATE rsi_schedules SET last_run_at=$2, next_run_at=$3, last_error='', updated_by=$4 WHERE id=$1`, id, now.UTC(), next, defaultActor(actor)); err != nil {
		_ = tx.Rollback()
		return fail(fmt.Errorf("record capability schedule run: %w", err))
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: defaultActor(actor), Action: "schedule.run", ObjectKind: "schedule", ObjectID: fmt.Sprintf("%d", id),
		After: map[string]any{"kind": scheduleKindCapabilitySnapshot, "window_key": res.WindowKey, "snapshot_id": snapID, "trigger": "schedule"},
	}); err != nil {
		_ = tx.Rollback()
		return fail(fmt.Errorf("record capability schedule run audit: %w", err))
	}
	if err := tx.Commit(); err != nil {
		return fail(fmt.Errorf("commit capability snapshot: %w", err))
	}
	res.SnapshotID = snapID
	res.Created = true
	return res, nil
}

// RunDueSchedules runs every enabled due schedule once at now.
func (d *DB) RunDueSchedules(ctx context.Context, now time.Time, actor string) ([]ScheduleRunResult, error) {
	due, err := d.DueRSISchedules(ctx, now, 20)
	if err != nil {
		return nil, err
	}
	out := make([]ScheduleRunResult, 0, len(due))
	for _, sch := range due {
		res, rerr := d.RunSchedule(ctx, sch.ID, now, actor)
		if rerr != nil {
			res.Error = rerr.Error()
		}
		out = append(out, res)
	}
	return out, nil
}

// --- Alerts ---

// RSIAlertRule is one alert rule.
type RSIAlertRule struct {
	ID              int64           `json:"id"`
	Name            string          `json:"name"`
	Kind            string          `json:"kind"`
	Severity        string          `json:"severity"`
	Config          json.RawMessage `json:"config"`
	CooldownSeconds int             `json:"cooldown_seconds"`
	ChannelIDs      []int64         `json:"channel_ids"`
	Enabled         bool            `json:"enabled"`
	CreatedBy       string          `json:"created_by,omitempty"`
	UpdatedBy       string          `json:"updated_by,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

// RSIAlertRuleInput is validated alert rule input.
type RSIAlertRuleInput struct {
	Name            string         `json:"name"`
	Kind            string         `json:"kind"`
	Severity        string         `json:"severity"`
	Config          map[string]any `json:"config"`
	CooldownSeconds int            `json:"cooldown_seconds"`
	ChannelIDs      []int64        `json:"channel_ids"`
	Enabled         bool           `json:"enabled"`
}

var validAlertKinds = map[string]bool{
	"capability_drop": true, "rollback": true, "evaluation_regressed": true,
	"budget_exhausted": true, "schedule_failed": true, "task_failed": true,
}

func alertConfigNumber(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, false
		}
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	}
	return 0, false
}

func alertConfigInt(v any) (int, bool) {
	f, ok := alertConfigNumber(v)
	if !ok || f != math.Trunc(f) {
		return 0, false
	}
	return int(f), true
}

// validateAlertRuleConfig enforces per-kind alert config schema so every
// accepted key has evaluator semantics (OPS-11). Legacy rows already stored
// with inert keys stay readable; only new writes are refused.
func validateAlertRuleConfig(kind string, cfg map[string]any) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("%w: config must be a JSON object <= 8KB", ErrAlertInvalid)
	}
	normalized := map[string]any{}
	if err := json.Unmarshal(raw, &normalized); err != nil {
		return fmt.Errorf("%w: config must be a JSON object <= 8KB", ErrAlertInvalid)
	}
	for k, v := range normalized {
		switch k {
		case "metric":
			if kind == "evaluation_regressed" {
				return fmt.Errorf("%w: config key %q is unsupported for kind %s", ErrAlertInvalid, k, kind)
			}
			s, ok := v.(string)
			if !ok || strings.TrimSpace(s) == "" || utf8.RuneCountInString(strings.TrimSpace(s)) > 128 {
				return fmt.Errorf("%w: config.metric must be a non-empty string <=128 chars", ErrAlertInvalid)
			}
		case "window_minutes":
			n, ok := alertConfigInt(v)
			if !ok || n < 1 || n > 1440 {
				return fmt.Errorf("%w: config.window_minutes must be an integer in 1..1440", ErrAlertInvalid)
			}
		case "reason":
			s, ok := v.(string)
			s = strings.TrimSpace(s)
			if !ok || s == "" || utf8.RuneCountInString(s) > 300 {
				return fmt.Errorf("%w: config.reason must be a non-empty string <=300 chars", ErrAlertInvalid)
			}
		case "threshold":
			switch kind {
			case "capability_drop", "evaluation_regressed":
				f, ok := alertConfigNumber(v)
				if !ok || f <= 0 || f > 1 {
					return fmt.Errorf("%w: config.threshold must be a number in (0,1]", ErrAlertInvalid)
				}
			default:
				n, ok := alertConfigInt(v)
				if !ok || n < 1 || n > 1000 {
					return fmt.Errorf("%w: config.threshold must be an integer in 1..1000 for kind %s", ErrAlertInvalid, kind)
				}
			}
		case "max_drop":
			if kind != "capability_drop" {
				return fmt.Errorf("%w: config key %q is unsupported for kind %s", ErrAlertInvalid, k, kind)
			}
			f, ok := alertConfigNumber(v)
			if !ok || f <= 0 || f > 1 {
				return fmt.Errorf("%w: config.max_drop must be a number in (0,1]", ErrAlertInvalid)
			}
		case "min_samples":
			if kind != "evaluation_regressed" {
				return fmt.Errorf("%w: config key %q is unsupported for kind %s", ErrAlertInvalid, k, kind)
			}
			n, ok := alertConfigInt(v)
			if !ok || n < 1 {
				return fmt.Errorf("%w: config.min_samples must be an integer >= 1", ErrAlertInvalid)
			}
		case "max_error_rate":
			if kind != "evaluation_regressed" {
				return fmt.Errorf("%w: config key %q is unsupported for kind %s", ErrAlertInvalid, k, kind)
			}
			f, ok := alertConfigNumber(v)
			if !ok || f < 0 || f > 1 {
				return fmt.Errorf("%w: config.max_error_rate must be a number in [0,1]", ErrAlertInvalid)
			}
		case "min_verified_findings":
			if kind != "evaluation_regressed" {
				return fmt.Errorf("%w: config key %q is unsupported for kind %s", ErrAlertInvalid, k, kind)
			}
			n, ok := alertConfigInt(v)
			if !ok || n < 1 {
				return fmt.Errorf("%w: config.min_verified_findings must be an integer >= 1", ErrAlertInvalid)
			}
		default:
			return fmt.Errorf("%w: unsupported config key %q", ErrAlertInvalid, k)
		}
	}
	return nil
}

type alertRuleConfig struct {
	windowMinutes          int
	metric                 string
	hasMetric              bool
	maxDrop                float64
	hasMaxDrop             bool
	threshold              float64
	hasThreshold           bool
	minSamples             float64
	hasMinSamples          bool
	maxErrorRate           float64
	hasMaxErrorRate        bool
	minVerifiedFindings    float64
	hasMinVerifiedFindings bool
	reason                 string
}

// parseAlertRuleConfig is deliberately lenient for legacy rows: invalid or
// inapplicable values are ignored here because new writes are rejected by
// validateAlertRuleConfig.
func parseAlertRuleConfig(raw json.RawMessage) alertRuleConfig {
	cfg := alertRuleConfig{windowMinutes: 60, metric: "findings_created", maxDrop: 0.2}
	if len(raw) == 0 {
		return cfg
	}
	m := map[string]any{}
	if json.Unmarshal(raw, &m) != nil {
		return cfg
	}
	if v, ok := alertConfigNumber(m["window_minutes"]); ok && v >= 1 && v <= 1440 {
		cfg.windowMinutes = int(v)
	}
	if s, ok := m["metric"].(string); ok && strings.TrimSpace(s) != "" {
		cfg.metric = strings.TrimSpace(s)
		cfg.hasMetric = true
	}
	if v, ok := alertConfigNumber(m["max_drop"]); ok && v > 0 && v <= 1 {
		cfg.maxDrop = v
		cfg.hasMaxDrop = true
	}
	if v, ok := alertConfigNumber(m["threshold"]); ok {
		cfg.threshold = v
		cfg.hasThreshold = true
	}
	// capability_drop: threshold aliases max_drop when max_drop is absent.
	if !cfg.hasMaxDrop && cfg.hasThreshold && cfg.threshold > 0 && cfg.threshold <= 1 {
		cfg.maxDrop = cfg.threshold
	}
	if v, ok := alertConfigNumber(m["min_samples"]); ok && v > 0 {
		cfg.minSamples = v
		cfg.hasMinSamples = true
	}
	if v, ok := alertConfigNumber(m["max_error_rate"]); ok && v >= 0 && v <= 1 {
		cfg.maxErrorRate = v
		cfg.hasMaxErrorRate = true
	}
	if v, ok := alertConfigNumber(m["min_verified_findings"]); ok && v >= 1 {
		cfg.minVerifiedFindings = v
		cfg.hasMinVerifiedFindings = true
	}
	if s, ok := m["reason"].(string); ok && strings.TrimSpace(s) != "" {
		cfg.reason = strings.TrimSpace(s)
	}
	return cfg
}

// alertMetricNumber walks a decoded metrics object with a fixed key path.
func alertMetricNumber(m map[string]any, path ...string) (float64, bool) {
	var cur any = m
	for _, key := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return 0, false
		}
		cur, ok = mm[key]
		if !ok {
			return 0, false
		}
	}
	return alertConfigNumber(cur)
}

// evaluationRegressedQualifies applies the optional evidence gates configured
// on an evaluation_regressed rule. A configured gate whose evidence is missing
// fails closed (does not alert).
func evaluationRegressedQualifies(cfg alertRuleConfig, rawMetrics []byte) bool {
	if !cfg.hasMinSamples && !cfg.hasMaxErrorRate && !cfg.hasMinVerifiedFindings && !cfg.hasThreshold {
		return true
	}
	m := map[string]any{}
	if len(rawMetrics) > 0 {
		if json.Unmarshal(rawMetrics, &m) != nil {
			return false
		}
	}
	if cfg.hasMinSamples {
		cases, ok := alertMetricNumber(m, "samples", "cases")
		if !ok || cases < cfg.minSamples {
			return false
		}
	}
	if cfg.hasMaxErrorRate {
		cases, okCases := alertMetricNumber(m, "samples", "cases")
		fails, okFails := alertMetricNumber(m, "failures", "candidate")
		if !okCases || !okFails || cases <= 0 || fails/cases > cfg.maxErrorRate {
			return false
		}
	}
	if cfg.hasMinVerifiedFindings {
		vf, ok := alertMetricNumber(m, "samples", "verified_findings")
		if !ok {
			vf, ok = alertMetricNumber(m, "candidate", "verified_findings")
		}
		if !ok || vf < cfg.minVerifiedFindings {
			return false
		}
	}
	if cfg.hasThreshold {
		delta, ok := alertMetricNumber(m, "delta", "acceptance_rate")
		if !ok || delta > -cfg.threshold {
			return false
		}
	}
	return true
}

func validateAlertRuleInput(in *RSIAlertRuleInput) error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > 120 {
		return fmt.Errorf("%w: name must be 1..120 characters", ErrAlertInvalid)
	}
	in.Kind = strings.TrimSpace(in.Kind)
	if !validAlertKinds[in.Kind] {
		return fmt.Errorf("%w: unknown alert kind %q", ErrAlertInvalid, in.Kind)
	}
	in.Severity = strings.ToLower(strings.TrimSpace(in.Severity))
	if in.Severity == "" {
		in.Severity = "warning"
	}
	if in.Severity != "info" && in.Severity != "warning" && in.Severity != "critical" {
		return fmt.Errorf("%w: severity must be info, warning or critical", ErrAlertInvalid)
	}
	if in.CooldownSeconds < 0 || in.CooldownSeconds > 86400 {
		return fmt.Errorf("%w: cooldown_seconds must be 0..86400", ErrAlertInvalid)
	}
	if len(in.ChannelIDs) > 20 {
		return fmt.Errorf("%w: at most 20 channel ids", ErrAlertInvalid)
	}
	for _, id := range in.ChannelIDs {
		if id <= 0 {
			return fmt.Errorf("%w: channel ids must be positive", ErrAlertInvalid)
		}
	}
	if in.Config == nil {
		in.Config = map[string]any{}
	}
	raw, err := json.Marshal(in.Config)
	if err != nil || len(raw) > 8<<10 {
		return fmt.Errorf("%w: config must be a JSON object <= 8KB", ErrAlertInvalid)
	}
	if err := validateAlertRuleConfig(in.Kind, in.Config); err != nil {
		return err
	}
	return nil
}

const alertRuleCols = `id,name,kind,severity,config,cooldown_seconds,channel_ids,enabled,created_by,updated_by,created_at,updated_at`

func scanAlertRule(sc interface{ Scan(...any) error }) (RSIAlertRule, error) {
	var r RSIAlertRule
	var cfg []byte
	var chans []byte
	err := sc.Scan(&r.ID, &r.Name, &r.Kind, &r.Severity, &cfg, &r.CooldownSeconds, &chans, &r.Enabled, &r.CreatedBy, &r.UpdatedBy, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return r, err
	}
	r.Config = json.RawMessage(cfg)
	r.ChannelIDs = parseInt64Array(chans)
	return r, nil
}

// alertRuleAuditSummary is the bounded snapshot recorded in alert-rule
// create/update/delete audits. Config values are already allowlisted scalar
// threshold/annotation fields (channel webhook URLs/tokens live on the channel
// row, not here); channel routing is recorded as ids only.
func alertRuleAuditSummary(r RSIAlertRule) map[string]any {
	cfg := map[string]any{}
	if len(r.Config) > 0 {
		logDiscarded("alert rule audit config decode", json.Unmarshal(r.Config, &cfg))
	}
	channels := r.ChannelIDs
	if channels == nil {
		channels = []int64{}
	}
	return map[string]any{
		"name": r.Name, "kind": r.Kind, "severity": r.Severity, "config": cfg,
		"cooldown_seconds": r.CooldownSeconds, "channel_ids": channels, "enabled": r.Enabled,
	}
}

// CreateRSIAlertRule validates and inserts an alert rule.
func (d *DB) CreateRSIAlertRule(ctx context.Context, in RSIAlertRuleInput, actor string) (RSIAlertRule, error) {
	if d == nil {
		return RSIAlertRule{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateAlertRuleInput(&in); err != nil {
		return RSIAlertRule{}, err
	}
	actor = defaultActor(actor)
	cfg, _ := json.Marshal(in.Config)
	var id int64
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return RSIAlertRule{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := tx.QueryRowContext(ctx, `INSERT INTO rsi_alert_rules(name,kind,severity,config,cooldown_seconds,channel_ids,enabled,created_by,updated_by)
VALUES($1,$2,$3,$4::jsonb,$5,$6,$7,$8,$8) RETURNING id`,
		in.Name, in.Kind, in.Severity, string(cfg), in.CooldownSeconds, int64ArrayLiteral(in.ChannelIDs), in.Enabled, actor).Scan(&id); err != nil {
		return RSIAlertRule{}, err
	}
	r, err := scanAlertRule(tx.QueryRowContext(ctx, `SELECT `+alertRuleCols+` FROM rsi_alert_rules WHERE id=$1`, id))
	if err != nil {
		return RSIAlertRule{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{Actor: actor, Action: "alert_rule.create", ObjectKind: "alert_rule", ObjectID: fmt.Sprintf("%d", id), After: alertRuleAuditSummary(r)}); err != nil {
		return RSIAlertRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return RSIAlertRule{}, err
	}
	return r, nil
}

// GetRSIAlertRule returns one rule.
func (d *DB) GetRSIAlertRule(ctx context.Context, id int64) (RSIAlertRule, error) {
	r, err := scanAlertRule(d.QueryRowContext(ctx, `SELECT `+alertRuleCols+` FROM rsi_alert_rules WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return RSIAlertRule{}, sql.ErrNoRows
	}
	return r, err
}

// UpdateRSIAlertRule replaces a rule's fields.
func (d *DB) UpdateRSIAlertRule(ctx context.Context, id int64, in RSIAlertRuleInput, actor string) (RSIAlertRule, error) {
	if d == nil {
		return RSIAlertRule{}, fmt.Errorf("no database")
	}
	if err := validateAlertRuleInput(&in); err != nil {
		return RSIAlertRule{}, err
	}
	actor = defaultActor(actor)
	cfg, _ := json.Marshal(in.Config)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return RSIAlertRule{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	old, err := scanAlertRule(tx.QueryRowContext(ctx, `SELECT `+alertRuleCols+` FROM rsi_alert_rules WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return RSIAlertRule{}, sql.ErrNoRows
	}
	if err != nil {
		return RSIAlertRule{}, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE rsi_alert_rules SET name=$2,kind=$3,severity=$4,config=$5::jsonb,cooldown_seconds=$6,channel_ids=$7,enabled=$8,updated_by=$9 WHERE id=$1`,
		id, in.Name, in.Kind, in.Severity, string(cfg), in.CooldownSeconds, int64ArrayLiteral(in.ChannelIDs), in.Enabled, actor)
	if err != nil {
		return RSIAlertRule{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return RSIAlertRule{}, sql.ErrNoRows
	}
	r, err := scanAlertRule(tx.QueryRowContext(ctx, `SELECT `+alertRuleCols+` FROM rsi_alert_rules WHERE id=$1`, id))
	if err != nil {
		return RSIAlertRule{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{Actor: actor, Action: "alert_rule.update", ObjectKind: "alert_rule", ObjectID: fmt.Sprintf("%d", id), Before: alertRuleAuditSummary(old), After: alertRuleAuditSummary(r)}); err != nil {
		return RSIAlertRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return RSIAlertRule{}, err
	}
	return r, nil
}

// DeleteRSIAlertRule removes a rule (events cascade).
func (d *DB) DeleteRSIAlertRule(ctx context.Context, id int64, actor string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	old, err := scanAlertRule(tx.QueryRowContext(ctx, `SELECT `+alertRuleCols+` FROM rsi_alert_rules WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return sql.ErrNoRows
	}
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM rsi_alert_rules WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{Actor: defaultActor(actor), Action: "alert_rule.delete", ObjectKind: "alert_rule", ObjectID: fmt.Sprintf("%d", id), Before: alertRuleAuditSummary(old), After: map[string]any{"deleted": true}}); err != nil {
		return err
	}
	return tx.Commit()
}

// ListRSIAlertRules lists rules ordered by id.
func (d *DB) ListRSIAlertRules(ctx context.Context, limit int) ([]RSIAlertRule, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.QueryContext(ctx, `SELECT `+alertRuleCols+` FROM rsi_alert_rules ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RSIAlertRule{}
	for rows.Next() {
		r, err := scanAlertRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RSIAlertEvent is one firing/resolved alert event.
type RSIAlertEvent struct {
	ID                 int64           `json:"id"`
	RuleID             int64           `json:"rule_id"`
	DedupeKey          string          `json:"dedupe_key"`
	Severity           string          `json:"severity"`
	Status             string          `json:"status"`
	Context            json.RawMessage `json:"context"`
	FirstFiredAt       time.Time       `json:"first_fired_at"`
	LastFiredAt        time.Time       `json:"last_fired_at"`
	ResolvedAt         *time.Time      `json:"resolved_at,omitempty"`
	NotificationStatus string          `json:"notification_status"`
	NotificationError  string          `json:"notification_error,omitempty"`
	DeliveryAttempts   int             `json:"delivery_attempts"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

const alertEventCols = `id,rule_id,dedupe_key,severity,status,context,first_fired_at,last_fired_at,resolved_at,notification_status,notification_error,delivery_attempts,created_at,updated_at`

func scanAlertEvent(sc interface{ Scan(...any) error }) (RSIAlertEvent, error) {
	var e RSIAlertEvent
	var ctxRaw []byte
	var resolved sql.NullTime
	err := sc.Scan(&e.ID, &e.RuleID, &e.DedupeKey, &e.Severity, &e.Status, &ctxRaw, &e.FirstFiredAt, &e.LastFiredAt, &resolved, &e.NotificationStatus, &e.NotificationError, &e.DeliveryAttempts, &e.CreatedAt, &e.UpdatedAt)
	if err != nil {
		return e, err
	}
	e.Context = json.RawMessage(ctxRaw)
	if resolved.Valid {
		t := resolved.Time
		e.ResolvedAt = &t
	}
	return e, nil
}

// allowlistedAlertContext keeps only allowlisted scalar keys, truncates strings,
// and never stores raw target payloads/secrets.
var allowlistedAlertContext = map[string]bool{
	"task_id": true, "finding_id": true, "evaluation_id": true, "rollback_id": true,
	"schedule_id": true, "metric": true, "value": true, "threshold": true, "reason": true, "status": true, "count": true, "source_id": true,
}

// normalizeAlertSourceID accepts only non-negative integer source ids (int
// types, integral floats or numeric strings). A malformed source_id is dropped
// at write time so it can never poison the watermark cast at read time.
func normalizeAlertSourceID(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return int64(x), true
		}
	case int64:
		if x >= 0 {
			return x, true
		}
	case float64:
		if x >= 0 && x == math.Trunc(x) && x <= float64(math.MaxInt64) {
			return int64(x), true
		}
	case json.Number:
		if n, err := strconv.ParseInt(x.String(), 10, 64); err == nil && n >= 0 {
			return n, true
		}
	case string:
		s := strings.TrimSpace(x)
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= 0 {
			return n, true
		}
	}
	return 0, false
}

// SanitizeAlertContext filters/truncates an alert context map.
func SanitizeAlertContext(in map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range in {
		if !allowlistedAlertContext[k] {
			continue
		}
		if k == "source_id" {
			if n, ok := normalizeAlertSourceID(v); ok {
				out[k] = n
			}
			continue
		}
		switch x := v.(type) {
		case string:
			if utf8.RuneCountInString(x) > 300 {
				x = string([]rune(x)[:300])
			}
			out[k] = x
		case bool, int, int64, float64:
			out[k] = x
		case json.Number:
			out[k] = x.String()
		}
	}
	return out
}

// FireAlertEvent fires (or suppresses within cooldown) an alert event. The
// dedupe key scopes one firing event per rule; a cooldown suppresses re-firing
// until resolved/cooldown elapses. Returns suppressed=true when an existing
// firing event was kept because it is still within cooldown.
func (d *DB) FireAlertEvent(ctx context.Context, ruleID int64, dedupeKey string, contextMap map[string]any, now time.Time, actor string) (RSIAlertEvent, bool, error) {
	if d == nil {
		return RSIAlertEvent{}, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dedupeKey = strings.TrimSpace(dedupeKey)
	if ruleID <= 0 || dedupeKey == "" || utf8.RuneCountInString(dedupeKey) > 200 {
		return RSIAlertEvent{}, false, fmt.Errorf("%w: rule_id and dedupe_key (<=200 chars) are required", ErrAlertInvalid)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return RSIAlertEvent{}, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	var enabled bool
	var severity string
	var cooldown int
	var kind string
	if err := tx.QueryRowContext(ctx, `SELECT enabled,severity,cooldown_seconds,kind FROM rsi_alert_rules WHERE id=$1 FOR UPDATE`, ruleID).Scan(&enabled, &severity, &cooldown, &kind); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return RSIAlertEvent{}, false, sql.ErrNoRows
		}
		return RSIAlertEvent{}, false, err
	}
	if !enabled {
		return RSIAlertEvent{}, false, ErrAlertDisabled
	}
	sanitized := SanitizeAlertContext(contextMap)
	sanitized["kind"] = kind
	ctxJSON, _ := json.Marshal(sanitized)
	var existing RSIAlertEvent
	var ctxRaw []byte
	var resolved sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT `+alertEventCols+` FROM rsi_alert_events WHERE rule_id=$1 AND dedupe_key=$2 AND status='firing' FOR UPDATE`, ruleID, dedupeKey).Scan(
		&existing.ID, &existing.RuleID, &existing.DedupeKey, &existing.Severity, &existing.Status, &ctxRaw, &existing.FirstFiredAt, &existing.LastFiredAt, &resolved, &existing.NotificationStatus, &existing.NotificationError, &existing.DeliveryAttempts, &existing.CreatedAt, &existing.UpdatedAt)
	if err == nil {
		existing.Context = json.RawMessage(ctxRaw)
		// Within cooldown: suppress (keep event; no new notification attempt).
		if cooldown > 0 && now.Sub(existing.LastFiredAt) < time.Duration(cooldown)*time.Second {
			if err := tx.Commit(); err != nil {
				return RSIAlertEvent{}, false, err
			}
			return existing, true, nil
		}
		// After cooldown: refresh the existing firing event (single firing event per dedupe key).
		// F4: a refire starts a fresh delivery cycle, so attempts reset too and the
		// 10-attempt cap cannot leave a pending event unretryable.
		if _, err := tx.ExecContext(ctx, `UPDATE rsi_alert_events SET severity=$2, context=$3::jsonb, last_fired_at=$4, notification_status='pending', notification_error='', delivery_attempts=0, updated_at=now() WHERE id=$1`, existing.ID, severity, string(ctxJSON), now.UTC()); err != nil {
			return RSIAlertEvent{}, false, err
		}
		// A refire starts a fresh notification cycle: forget which channels
		// accepted the previous cycle so every configured channel is notified
		// again for the new burst.
		if _, err := tx.ExecContext(ctx, `DELETE FROM rsi_alert_event_deliveries WHERE event_id=$1`, existing.ID); err != nil {
			return RSIAlertEvent{}, false, err
		}
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{Actor: defaultActor(actor), Action: "alert.fired", ObjectKind: "alert_event", ObjectID: fmt.Sprintf("%d", existing.ID), After: map[string]any{"rule_id": ruleID, "dedupe_key": dedupeKey, "refired": true}}); err != nil {
			return RSIAlertEvent{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return RSIAlertEvent{}, false, err
		}
		ev, gerr := d.GetAlertEvent(ctx, existing.ID)
		return ev, false, gerr
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return RSIAlertEvent{}, false, err
	}
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO rsi_alert_events(rule_id,dedupe_key,severity,status,context,first_fired_at,last_fired_at)
VALUES($1,$2,$3,'firing',$4::jsonb,$5,$5) RETURNING id`, ruleID, dedupeKey, severity, string(ctxJSON), now.UTC()).Scan(&id)
	if err != nil {
		return RSIAlertEvent{}, false, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{Actor: defaultActor(actor), Action: "alert.fired", ObjectKind: "alert_event", ObjectID: fmt.Sprintf("%d", id), After: map[string]any{"rule_id": ruleID, "dedupe_key": dedupeKey, "severity": severity}}); err != nil {
		return RSIAlertEvent{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return RSIAlertEvent{}, false, err
	}
	ev, gerr := d.GetAlertEvent(ctx, id)
	return ev, false, gerr
}

// GetAlertEvent returns one alert event.
func (d *DB) GetAlertEvent(ctx context.Context, id int64) (RSIAlertEvent, error) {
	e, err := scanAlertEvent(d.QueryRowContext(ctx, `SELECT `+alertEventCols+` FROM rsi_alert_events WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return RSIAlertEvent{}, sql.ErrNoRows
	}
	return e, err
}

// ListAlertEvents lists alert events newest-first, optionally filtered by
// status/rule.
func (d *DB) ListAlertEvents(ctx context.Context, status string, ruleID int64, limit int, beforeID int64) ([]RSIAlertEvent, bool, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	where := []string{"1=1"}
	args := []any{}
	if status != "" {
		if status != "firing" && status != "resolved" {
			return nil, false, fmt.Errorf("%w: status must be firing or resolved", ErrAlertInvalid)
		}
		args = append(args, status)
		where = append(where, fmt.Sprintf("status=$%d", len(args)))
	}
	if ruleID > 0 {
		args = append(args, ruleID)
		where = append(where, fmt.Sprintf("rule_id=$%d", len(args)))
	}
	if beforeID > 0 {
		args = append(args, beforeID)
		where = append(where, fmt.Sprintf("id < $%d", len(args)))
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT `+alertEventCols+` FROM rsi_alert_events WHERE %s ORDER BY id DESC LIMIT $%d`, strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []RSIAlertEvent{}
	for rows.Next() {
		e, err := scanAlertEvent(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// ResolveAlertEvent marks a firing event resolved with audit.
func (d *DB) ResolveAlertEvent(ctx context.Context, id int64, reason, actor string) (RSIAlertEvent, error) {
	if d == nil {
		return RSIAlertEvent{}, fmt.Errorf("no database")
	}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > 300 {
		reason = string([]rune(reason)[:300])
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return RSIAlertEvent{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM rsi_alert_events WHERE id=$1 FOR UPDATE`, id).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return RSIAlertEvent{}, sql.ErrNoRows
		}
		return RSIAlertEvent{}, err
	}
	if status != "resolved" {
		if _, err := tx.ExecContext(ctx, `UPDATE rsi_alert_events SET status='resolved', resolved_at=now(), updated_at=now(), notification_status=CASE WHEN notification_status='pending' THEN 'skipped' ELSE notification_status END WHERE id=$1`, id); err != nil {
			return RSIAlertEvent{}, err
		}
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{Actor: defaultActor(actor), Action: "alert.resolved", ObjectKind: "alert_event", ObjectID: fmt.Sprintf("%d", id), Reason: reason}); err != nil {
			return RSIAlertEvent{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return RSIAlertEvent{}, err
	}
	return d.GetAlertEvent(ctx, id)
}

const alertEventDeliveryCols = `event_id,channel_id,status,attempts,last_error,updated_at`

// RSIAlertEventDelivery is one channel's durable delivery state for an alert
// event. A channel with status 'sent' has already accepted the event and must
// not be sent it again when the event's other channels are retried.
type RSIAlertEventDelivery struct {
	EventID   int64     `json:"event_id"`
	ChannelID int64     `json:"channel_id"`
	Status    string    `json:"status"`
	Attempts  int       `json:"attempts"`
	LastError string    `json:"last_error,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

func scanAlertEventDelivery(sc interface{ Scan(...any) error }) (RSIAlertEventDelivery, error) {
	var d RSIAlertEventDelivery
	err := sc.Scan(&d.EventID, &d.ChannelID, &d.Status, &d.Attempts, &d.LastError, &d.UpdatedAt)
	return d, err
}

// ListAlertEventDeliveries returns the per-channel delivery states for one
// alert event, ordered by channel id.
func (d *DB) ListAlertEventDeliveries(ctx context.Context, eventID int64) ([]RSIAlertEventDelivery, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if eventID <= 0 {
		return nil, fmt.Errorf("%w: event_id must be positive", ErrAlertInvalid)
	}
	rows, err := d.QueryContext(ctx, `SELECT `+alertEventDeliveryCols+` FROM rsi_alert_event_deliveries WHERE event_id=$1 ORDER BY channel_id ASC`, eventID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RSIAlertEventDelivery{}
	for rows.Next() {
		delivery, err := scanAlertEventDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, delivery)
	}
	return out, rows.Err()
}

// RecordAlertChannelDelivery upserts one channel's outcome for an alert event,
// incrementing that channel's attempt count atomically. Errors are trimmed and
// bounded to 500 runes like MarkAlertDelivery; a sent row clears last_error.
func (d *DB) RecordAlertChannelDelivery(ctx context.Context, eventID, channelID int64, status, errMsg string) (RSIAlertEventDelivery, error) {
	if d == nil {
		return RSIAlertEventDelivery{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if eventID <= 0 || channelID <= 0 {
		return RSIAlertEventDelivery{}, fmt.Errorf("%w: event_id and channel_id must be positive", ErrAlertInvalid)
	}
	switch status {
	case "sent", "failed", "skipped":
	default:
		return RSIAlertEventDelivery{}, fmt.Errorf("%w: channel delivery status must be sent, failed or skipped", ErrAlertInvalid)
	}
	errMsg = strings.TrimSpace(errMsg)
	if status == "sent" {
		errMsg = ""
	}
	if utf8.RuneCountInString(errMsg) > 500 {
		errMsg = string([]rune(errMsg)[:500])
	}
	got, err := scanAlertEventDelivery(d.QueryRowContext(ctx, `
INSERT INTO rsi_alert_event_deliveries(event_id,channel_id,status,attempts,last_error,updated_at)
VALUES($1,$2,$3,1,$4,now())
ON CONFLICT (event_id,channel_id) DO UPDATE
SET status=EXCLUDED.status, attempts=rsi_alert_event_deliveries.attempts+1, last_error=EXCLUDED.last_error, updated_at=now()
RETURNING `+alertEventDeliveryCols, eventID, channelID, status, errMsg))
	if err != nil {
		return RSIAlertEventDelivery{}, err
	}
	return got, nil
}

// MarkAlertDelivery records one delivery attempt outcome (sent/failed) with
// bounded error text; used by channel delivery and retry paths. The attempt
// counter is capped at 10. An event still pending at the cap (for example after
// RetryAlertEvent moved attempts from 9 to 10) can be finalized once: the
// counter stays clamped at 10 and the row leaves the pending queue.
func (d *DB) MarkAlertDelivery(ctx context.Context, eventID int64, status, errMsg string) (RSIAlertEvent, error) {
	if d == nil {
		return RSIAlertEvent{}, fmt.Errorf("no database")
	}
	if status != "sent" && status != "failed" && status != "pending" && status != "skipped" {
		return RSIAlertEvent{}, fmt.Errorf("%w: notification status must be sent, failed, pending or skipped", ErrAlertInvalid)
	}
	errMsg = strings.TrimSpace(errMsg)
	if utf8.RuneCountInString(errMsg) > 500 {
		errMsg = string([]rune(errMsg)[:500])
	}
	// F4/H5: enforce the delivery-attempt cap atomically for all delivery updates,
	// while still allowing a pending event at the cap to be finalized exactly
	// once without pushing delivery_attempts above 10.
	res, err := d.ExecContext(ctx, `UPDATE rsi_alert_events SET notification_status=$2, notification_error=$3, delivery_attempts=LEAST(delivery_attempts+1, 10), updated_at=now()
WHERE id=$1 AND (delivery_attempts < 10 OR (delivery_attempts = 10 AND notification_status='pending'))`, eventID, status, errMsg)
	if err != nil {
		return RSIAlertEvent{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var attempts int
		qerr := d.QueryRowContext(ctx, `SELECT delivery_attempts FROM rsi_alert_events WHERE id=$1`, eventID).Scan(&attempts)
		if errors.Is(qerr, sql.ErrNoRows) {
			return RSIAlertEvent{}, sql.ErrNoRows
		}
		if qerr != nil {
			return RSIAlertEvent{}, qerr
		}
		if attempts >= 10 {
			return RSIAlertEvent{}, fmt.Errorf("%w: delivery attempt cap reached (10)", ErrAlertInvalid)
		}
	}
	return d.GetAlertEvent(ctx, eventID)
}

// RetryAlertEvent retries notification delivery for an alert event, resetting
// notification state to pending with bounded attempts and audit.
func (d *DB) RetryAlertEvent(ctx context.Context, eventID int64, actor string) (RSIAlertEvent, error) {
	if d == nil {
		return RSIAlertEvent{}, fmt.Errorf("no database")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return RSIAlertEvent{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var status string
	var attempts int
	if err := tx.QueryRowContext(ctx, `SELECT status, delivery_attempts FROM rsi_alert_events WHERE id=$1 FOR UPDATE`, eventID).Scan(&status, &attempts); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return RSIAlertEvent{}, sql.ErrNoRows
		}
		return RSIAlertEvent{}, err
	}
	if status == "resolved" {
		return RSIAlertEvent{}, fmt.Errorf("%w: resolved alert cannot be retried", ErrAlertInvalid)
	}
	if attempts >= 10 {
		return RSIAlertEvent{}, fmt.Errorf("%w: delivery attempt cap reached (10)", ErrAlertInvalid)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE rsi_alert_events SET notification_status='pending', notification_error='', delivery_attempts=delivery_attempts+1, updated_at=now() WHERE id=$1`, eventID); err != nil {
		return RSIAlertEvent{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{Actor: defaultActor(actor), Action: "alert.retry", ObjectKind: "alert_event", ObjectID: fmt.Sprintf("%d", eventID), After: map[string]any{"delivery_attempts": attempts + 1}}); err != nil {
		return RSIAlertEvent{}, err
	}
	if err := tx.Commit(); err != nil {
		return RSIAlertEvent{}, err
	}
	return d.GetAlertEvent(ctx, eventID)
}

// --- Metric definitions and derived KPIs ---

// RSIMetricDefinition is one versioned metric definition.
type RSIMetricDefinition struct {
	MetricKey   string    `json:"metric_key"`
	DisplayName string    `json:"display_name"`
	Description string    `json:"description"`
	Numerator   string    `json:"numerator"`
	Denominator string    `json:"denominator"`
	WindowRule  string    `json:"window_rule"`
	Version     int       `json:"version"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

var seededMetricDefinitions = []RSIMetricDefinition{
	{MetricKey: "cost_per_verified_finding", DisplayName: "Cost per verified finding", Description: "Consumed cost ledger USD in the window divided by verified findings created in the window.", Numerator: "sum(consumed budget_reservations.amount where kind='cost_usd')", Denominator: "count(findings where verification_status='verified')", WindowRule: "window"},
	{MetricKey: "calibration_brier", DisplayName: "Calibration residual (MAE)", Description: "Mean absolute calibration residual over settled experiment outcomes in the window (lower is better).", Numerator: "sum(abs(calibration_signal))", Denominator: "count(settled rsi_experiment_outcomes)", WindowRule: "window"},
	{MetricKey: "benchmark_lift", DisplayName: "Benchmark lift (acceptance delta)", Description: "Mean acceptance-rate delta across completed shadow evaluations with delta metrics in the window.", Numerator: "sum(metrics.delta.acceptance_rate)", Denominator: "count(completed shadow evaluations with numeric delta)", WindowRule: "window"},
	{MetricKey: "shadow_acceptance_rate", DisplayName: "Shadow acceptance rate", Description: "Improved completed shadow evaluations divided by all completed shadow evaluations in the window.", Numerator: "count(verdict='improved')", Denominator: "count(completed shadow evaluations)", WindowRule: "window"},
	{MetricKey: "lesson_hit_rate", DisplayName: "Lesson hit rate", Description: "Lesson usage rows marked used divided by all lesson usage rows in the window.", Numerator: "count(rsi_lesson_usage where used)", Denominator: "count(rsi_lesson_usage)", WindowRule: "window"},
}

// SeedMetricDefinitions upserts the seeded definitions idempotently (new
// definitions inserted; version stays at latest seeded version).
func (d *DB) SeedMetricDefinitions(ctx context.Context) error {
	if d == nil {
		return fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for _, def := range seededMetricDefinitions {
		ver := def.Version
		if ver <= 0 {
			ver = 1
		}
		if _, err := d.ExecContext(ctx, `INSERT INTO rsi_metric_definitions(metric_key,display_name,description,numerator,denominator,window_rule,version)
VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (metric_key) DO NOTHING`, def.MetricKey, def.DisplayName, def.Description, def.Numerator, def.Denominator, def.WindowRule, ver); err != nil {
			return err
		}
	}
	return nil
}

// ListMetricDefinitions lists definitions ordered by metric_key.
func (d *DB) ListMetricDefinitions(ctx context.Context) ([]RSIMetricDefinition, error) {
	rows, err := d.QueryContext(ctx, `SELECT metric_key,display_name,description,numerator,denominator,window_rule,version,created_at,updated_at FROM rsi_metric_definitions ORDER BY metric_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RSIMetricDefinition{}
	for rows.Next() {
		var m RSIMetricDefinition
		if err := rows.Scan(&m.MetricKey, &m.DisplayName, &m.Description, &m.Numerator, &m.Denominator, &m.WindowRule, &m.Version, &m.CreatedAt, &m.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// RSIMetricValue is a computed KPI with explicit status.
type RSIMetricValue struct {
	MetricKey   string    `json:"metric_key"`
	DisplayName string    `json:"display_name"`
	Value       *float64  `json:"value"`
	Numerator   float64   `json:"numerator"`
	Denominator float64   `json:"denominator"`
	Status      string    `json:"status"` // ok | insufficient_data | partial
	Reason      string    `json:"reason,omitempty"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	Version     int       `json:"version"`
}

func metricPtr(v float64) *float64 { return &v }

// ComputeDerivedKPIs computes the seeded KPIs over [from,to) with explicit
// ok|partial|insufficient_data semantics (never zero-filled as if real).
func (d *DB) ComputeDerivedKPIs(ctx context.Context, from, to time.Time) ([]RSIMetricValue, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if to.IsZero() {
		to = time.Now().UTC()
	}
	if from.IsZero() {
		from = to.Add(-24 * time.Hour)
	}
	if !to.After(from) {
		return nil, fmt.Errorf("window_end must be after window_start")
	}
	defs, err := d.ListMetricDefinitions(ctx)
	if err != nil {
		return nil, err
	}
	if len(defs) == 0 {
		if err := d.SeedMetricDefinitions(ctx); err != nil {
			return nil, err
		}
		defs, err = d.ListMetricDefinitions(ctx)
		if err != nil {
			return nil, err
		}
	}
	byKey := map[string]RSIMetricDefinition{}
	for _, def := range defs {
		byKey[def.MetricKey] = def
	}
	vals := []RSIMetricValue{}
	mk := func(key string, num, den float64, status, reason string) {
		def := byKey[key]
		mv := RSIMetricValue{MetricKey: key, DisplayName: def.DisplayName, Numerator: roundTo(num, 6), Denominator: den, Status: status, Reason: reason, WindowStart: from.UTC(), WindowEnd: to.UTC(), Version: def.Version}
		if status == "ok" || status == "partial" {
			if den > 0 {
				v := roundTo(num/den, 6)
				mv.Value = metricPtr(v)
			}
		}
		vals = append(vals, mv)
	}
	// cost_per_verified_finding
	var verified int
	var cost, costRows float64
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE verification_status='verified' AND created_at >= $1 AND created_at < $2`, from, to).Scan(&verified); err != nil {
		return nil, fmt.Errorf("cost_per_verified_finding findings query: %w", err)
	}
	if err := d.QueryRowContext(ctx, `SELECT COALESCE(SUM(amount),0), COUNT(*) FROM budget_reservations WHERE kind='cost_usd' AND state='consumed' AND settled_at >= $1 AND settled_at < $2`, from, to).Scan(&cost, &costRows); err != nil {
		return nil, fmt.Errorf("cost_per_verified_finding cost query: %w", err)
	}
	if verified == 0 {
		mk("cost_per_verified_finding", cost, 0, "insufficient_data", "no verified findings in window")
	} else if costRows == 0 {
		// F3 (slice-7 review): never fabricate a 0 value when cost ledger data is
		// missing; keep the denominator and omit the value with an explicit reason.
		mk("cost_per_verified_finding", cost, float64(verified), "partial", "no consumed cost ledger rows in window; value unavailable")
		vals[len(vals)-1].Value = nil
	} else {
		mk("cost_per_verified_finding", cost, float64(verified), "ok", "")
	}
	// calibration_brier
	var calSum, calN float64
	if err := d.QueryRowContext(ctx, `SELECT COALESCE(SUM(ABS(calibration_signal)),0), COUNT(*) FROM rsi_experiment_outcomes WHERE status='settled' AND settled_at >= $1 AND settled_at < $2`, from, to).Scan(&calSum, &calN); err != nil {
		return nil, fmt.Errorf("calibration_brier query: %w", err)
	}
	if calN == 0 {
		mk("calibration_brier", 0, 0, "insufficient_data", "no settled experiment outcomes in window")
	} else {
		mk("calibration_brier", calSum, calN, "ok", "")
	}
	// benchmark_lift
	var liftSum, liftN, completedEval float64
	if err := d.QueryRowContext(ctx, `SELECT
  COALESCE(SUM(CASE WHEN jsonb_typeof(metrics->'delta'->'acceptance_rate')='number' THEN (metrics->'delta'->>'acceptance_rate')::double precision ELSE 0 END),0),
  COUNT(*) FILTER (WHERE jsonb_typeof(metrics->'delta'->'acceptance_rate')='number'),
  COUNT(*)
FROM rsi_shadow_evaluations WHERE status='completed' AND COALESCE(completed_at,created_at) >= $1 AND COALESCE(completed_at,created_at) < $2`, from, to).Scan(&liftSum, &liftN, &completedEval); err != nil {
		return nil, fmt.Errorf("benchmark_lift query: %w", err)
	}
	switch {
	case liftN == 0:
		mk("benchmark_lift", 0, 0, "insufficient_data", "no completed shadow evaluations with delta acceptance_rate in window")
	case liftN < completedEval:
		mk("benchmark_lift", liftSum, liftN, "partial", "some completed evaluations lack delta acceptance_rate")
	default:
		mk("benchmark_lift", liftSum, liftN, "ok", "")
	}
	// shadow_acceptance_rate
	var improved, completed float64
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE verdict='improved'), COUNT(*) FROM rsi_shadow_evaluations WHERE status='completed' AND COALESCE(completed_at,created_at) >= $1 AND COALESCE(completed_at,created_at) < $2`, from, to).Scan(&improved, &completed); err != nil {
		return nil, fmt.Errorf("shadow_acceptance_rate query: %w", err)
	}
	if completed == 0 {
		mk("shadow_acceptance_rate", 0, 0, "insufficient_data", "no completed shadow evaluations in window")
	} else {
		mk("shadow_acceptance_rate", improved, completed, "ok", "")
	}
	// lesson_hit_rate
	var usedRows, totalRows float64
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE used), COUNT(*) FROM rsi_lesson_usage WHERE last_seen_at >= $1 AND last_seen_at < $2`, from, to).Scan(&usedRows, &totalRows); err != nil {
		return nil, fmt.Errorf("lesson_hit_rate query: %w", err)
	}
	if totalRows == 0 {
		mk("lesson_hit_rate", 0, 0, "insufficient_data", "no lesson usage exposures in window")
	} else {
		mk("lesson_hit_rate", usedRows, totalRows, "ok", "")
	}
	// Deterministic order matches seeded definition keys.
	order := []string{"benchmark_lift", "calibration_brier", "cost_per_verified_finding", "lesson_hit_rate", "shadow_acceptance_rate"}
	sortMetricValues(vals, order)
	return vals, nil
}

func sortMetricValues(vals []RSIMetricValue, order []string) {
	rank := map[string]int{}
	for i, k := range order {
		rank[k] = i
	}
	for i := 1; i < len(vals); i++ {
		for j := i; j > 0; j-- {
			a, b := vals[j-1], vals[j]
			ra, oka := rank[a.MetricKey]
			if !oka {
				ra = 999
			}
			rb, okb := rank[b.MetricKey]
			if !okb {
				rb = 999
			}
			if ra <= rb {
				break
			}
			vals[j-1], vals[j] = vals[j], vals[j-1]
		}
	}
}

// --- Automation pause + dashboard ---

// RSIAutomationPaused reads the persisted pause switch; a read error is
// returned so callers fail closed (suppress non-safety automation).
func (d *DB) RSIAutomationPaused(ctx context.Context) (bool, error) {
	if d == nil {
		return true, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var raw string
	err := d.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, SettingRSIAutomationPaused).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	return ParseRSIAutomationPaused(raw), nil
}

// EvolutionDashboard is the composite Evolution Center payload.
type EvolutionDashboard struct {
	GeneratedAt  time.Time             `json:"generated_at"`
	WindowStart  time.Time             `json:"window_start"`
	WindowEnd    time.Time             `json:"window_end"`
	Automation   map[string]any        `json:"automation"`
	Snapshots    []CapabilitySnapshot  `json:"snapshots"`
	KPIs         []RSIMetricValue      `json:"kpis"`
	RiskTiers    RiskTierProjection    `json:"risk_tiers"`
	Schedules    []RSISchedule         `json:"schedules"`
	AlertRules   []RSIAlertRule        `json:"alert_rules"`
	FiringAlerts []RSIAlertEvent       `json:"firing_alerts"`
	MetricDefs   []RSIMetricDefinition `json:"metric_definitions"`
	RecentAudit  []RSIAuditRow         `json:"recent_audit"`
	Counts       map[string]int        `json:"counts"`
}

// EvolutionDashboardData composes the dashboard from stored records; it never
// fabricates values (missing data yields explicit empty lists/insufficient KPIs).
func (d *DB) EvolutionDashboardData(ctx context.Context, from, to time.Time) (EvolutionDashboard, error) {
	if d == nil {
		return EvolutionDashboard{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if to.IsZero() {
		to = time.Now().UTC()
	}
	if from.IsZero() {
		from = to.Add(-24 * time.Hour)
	}
	if err := d.SeedMetricDefinitions(ctx); err != nil {
		return EvolutionDashboard{}, err
	}
	dash := EvolutionDashboard{GeneratedAt: time.Now().UTC(), WindowStart: from.UTC(), WindowEnd: to.UTC()}
	paused, perr := d.RSIAutomationPaused(ctx)
	auto := map[string]any{"paused": paused, "pause_read_error": ""}
	if perr != nil {
		auto["paused"] = true
		auto["pause_read_error"] = "pause state unreadable; automation fails closed"
	}
	if raw, ok, err := d.GetSetting(SettingRSIDreamerMode); err == nil {
		mode := "off"
		if ok && raw != "" {
			mode = NormalizeRSIDreamerMode(raw)
		}
		auto["dreamer_mode"] = mode
	}
	if raw, ok, err := d.GetSetting(SettingRSICriticMode); err == nil {
		mode := "shadow"
		if ok && raw != "" {
			mode = NormalizeRSICriticMode(raw)
		}
		auto["critic_mode"] = mode
	}
	dash.Automation = auto
	snaps, err := d.ListCapabilitySnapshots(ctx, 10)
	if err != nil {
		return dash, err
	}
	dash.Snapshots = snaps
	kpis, err := d.ComputeDerivedKPIs(ctx, from, to)
	if err != nil {
		return dash, err
	}
	dash.KPIs = kpis
	risk, err := d.RiskTierProjection(ctx)
	if err != nil {
		return dash, err
	}
	dash.RiskTiers = risk
	scheds, err := d.ListRSISchedules(ctx, 50)
	if err != nil {
		return dash, err
	}
	dash.Schedules = scheds
	rules, err := d.ListRSIAlertRules(ctx, 50)
	if err != nil {
		return dash, err
	}
	dash.AlertRules = rules
	firing, _, err := d.ListAlertEvents(ctx, "firing", 0, 20, 0)
	if err != nil {
		return dash, err
	}
	// F5: dashboard summarizes firing alerts without free-text notification errors.
	for i := range firing {
		firing[i].NotificationError = ""
	}
	dash.FiringAlerts = firing
	defs, err := d.ListMetricDefinitions(ctx)
	if err != nil {
		return dash, err
	}
	dash.MetricDefs = defs
	audits, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{Limit: 20})
	if err != nil {
		return dash, err
	}
	dash.RecentAudit = audits
	// F10: counts are true SQL counts, not capped page lengths.
	counts := map[string]int{}
	for key, table := range map[string]string{"schedules": "rsi_schedules", "alert_rules": "rsi_alert_rules", "snapshots": "rsi_capability_snapshots"} {
		var c int
		if qerr := d.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&c); qerr != nil {
			return dash, qerr
		}
		counts[key] = c
	}
	{
		var c int
		if qerr := d.QueryRowContext(ctx, `SELECT count(*) FROM rsi_alert_events WHERE status='firing'`).Scan(&c); qerr != nil {
			return dash, qerr
		}
		counts["firing_alerts"] = c
	}
	for _, k := range []string{"rsi_strategy_candidates", "rsi_benchmark_runs", "rsi_shadow_evaluations", "rsi_memory_proposals", "rsi_blindspots", "kb_entries", "legislation_proposals"} {
		var n int
		if qerr := d.QueryRowContext(ctx, `SELECT count(*) FROM `+k).Scan(&n); qerr == nil {
			counts[k] = n
		}
	}
	dash.Counts = counts
	return dash, nil
}

var _ = math.Abs

// ValidateAlertRuleInputForHTTP exposes alert-rule validation without writing
// (used by handlers to return 400 before the no-DB 503 check).
func ValidateAlertRuleInputForHTTP(in RSIAlertRuleInput) error {
	cp := in
	return validateAlertRuleInput(&cp)
}

// EvaluateAlertRules evaluates every enabled alert rule against durable sources
// (audit rows, completed regressed shadow evaluations, failed tasks, capability
// snapshots) and fires coalesced events for new matches. Sources are tracked by
// their monotonic source id stored in the event context (`source_id`), so a
// source fires at most once per rule even after resolve/restart; multiple new
// sources for one rule coalesce into a single burst event whose context carries
// `count` and the highest `source_id`. Rule cooldown suppresses new bursts until
// the cooldown elapses. While automation is paused, or when the pause state is
// unreadable, evaluation is suppressed (fail closed). Delivery is performed by
// the server alert-delivery worker via rule channel_ids.
func (d *DB) EvaluateAlertRules(ctx context.Context, now time.Time, actor string) ([]RSIAlertEvent, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	paused, perr := d.RSIAutomationPaused(ctx)
	if perr != nil {
		return nil, fmt.Errorf("pause state unreadable; alert evaluation suppressed: %w", perr)
	}
	if paused {
		return nil, nil
	}
	rules, err := d.ListEnabledAlertRules(ctx)
	if err != nil {
		return nil, err
	}
	var fired []RSIAlertEvent
	var ruleErrs []error
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		ruleFired, rerr := d.evaluateAlertRule(ctx, rule, now, actor)
		if rerr != nil {
			// One bad rule/row must not abort independent rules in the same tick:
			// log/aggregate the error, keep evaluating the rest, and surface the
			// partial failure to the caller afterward.
			logDiscarded("evaluate alert rule", rerr)
			ruleErrs = append(ruleErrs, fmt.Errorf("alert rule %d: %w", rule.ID, rerr))
			continue
		}
		fired = append(fired, ruleFired...)
	}
	return fired, errors.Join(ruleErrs...)
}

// evaluateAlertRule evaluates one enabled rule and returns only the events it
// newly fired. It is isolated per rule so a malformed row or transient error
// in one rule cannot block later rules.
func (d *DB) evaluateAlertRule(ctx context.Context, rule RSIAlertRule, now time.Time, actor string) ([]RSIAlertEvent, error) {
	cfg := parseAlertRuleConfig(rule.Config)
	windowMinutes := cfg.windowMinutes
	// Source watermark: highest numeric source_id already recorded for this
	// rule/kind. Guard the cast so legacy malformed context values read as 0
	// instead of aborting evaluation.
	var maxProcessed int64
	if qerr := d.QueryRowContext(ctx, `SELECT COALESCE(MAX(CASE
  WHEN COALESCE(context->>'source_id','') ~ '^[0-9]{1,19}$'
   AND (context->>'source_id')::numeric <= 9223372036854775807
  THEN (context->>'source_id')::bigint ELSE 0 END),0)
FROM rsi_alert_events WHERE rule_id=$1 AND context->>'kind'=$2`, rule.ID, rule.Kind).Scan(&maxProcessed); qerr != nil {
		return nil, qerr
	}
	// Cooldown: suppress new bursts while the latest firing event is still
	// inside its cooldown window (sources wait and coalesce for the next burst).
	var lastFired sql.NullTime
	if qerr := d.QueryRowContext(ctx, `SELECT last_fired_at FROM rsi_alert_events WHERE rule_id=$1 AND status='firing' ORDER BY last_fired_at DESC, id DESC LIMIT 1`, rule.ID).Scan(&lastFired); qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
		return nil, qerr
	}
	// Sources that arrive while a cooldown suppresses evaluation must still
	// be found once firing is allowed again. A cooldown can outlast the
	// configured window (or a tick/restart can delay the next pass), so the
	// lookback reaches back to the previous firing, not merely now-window.
	lookback := now.UTC().Add(-time.Duration(windowMinutes) * time.Minute)
	if lastFired.Valid && rule.CooldownSeconds > 0 && lastFired.Time.Before(lookback) {
		lookback = lastFired.Time
	}
	if lastFired.Valid && rule.CooldownSeconds > 0 && now.Sub(lastFired.Time) < time.Duration(rule.CooldownSeconds)*time.Second {
		return nil, nil
	}

	type candidate struct {
		sourceID int64
		ctx      map[string]any
	}
	var cands []candidate
	switch rule.Kind {
	case "rollback":
		rows, qerr := d.QueryContext(ctx, `SELECT id, action, object_id, reason FROM rsi_audit_log
WHERE action IN ('strategy.rollback','strategy.rollback.failed') AND created_at >= $1 AND id > $2 ORDER BY id ASC LIMIT 20`, lookback, maxProcessed)
		if qerr != nil {
			return nil, qerr
		}
		for rows.Next() {
			var id int64
			var action, obj, reason string
			if err := rows.Scan(&id, &action, &obj, &reason); err != nil {
				rows.Close()
				return nil, err
			}
			c := map[string]any{"status": action, "reason": reason}
			if rid, perr := strconvParseInt64(obj); perr == nil && rid > 0 {
				c["rollback_id"] = rid
			}
			cands = append(cands, candidate{sourceID: id, ctx: c})
		}
		rows.Close()
	case "evaluation_regressed":
		// Completion-order watermark: an older-created evaluation may complete
		// after a newer one. Track completion time in microseconds (same shape
		// as task_failed) instead of the creation/row id.
		rows, qerr := d.QueryContext(ctx, `SELECT id, candidate_id, metrics,
  (EXTRACT(EPOCH FROM COALESCE(completed_at,created_at)) * 1000000)::bigint
FROM rsi_shadow_evaluations
WHERE status='completed' AND verdict='regressed'
  AND COALESCE(completed_at,created_at) >= $1
  AND (EXTRACT(EPOCH FROM COALESCE(completed_at,created_at)) * 1000000)::bigint > $2
ORDER BY COALESCE(completed_at,created_at) ASC, id ASC LIMIT 20`, lookback, maxProcessed)
		if qerr != nil {
			return nil, qerr
		}
		for rows.Next() {
			var id, cid int64
			var metricsRaw []byte
			var sourceID int64
			if err := rows.Scan(&id, &cid, &metricsRaw, &sourceID); err != nil {
				rows.Close()
				return nil, err
			}
			if !evaluationRegressedQualifies(cfg, metricsRaw) {
				continue
			}
			cands = append(cands, candidate{sourceID: sourceID, ctx: map[string]any{"evaluation_id": id, "metric": "verdict", "reason": "shadow evaluation regressed", "status": "regressed"}})
		}
		rows.Close()
	case "schedule_failed":
		rows, qerr := d.QueryContext(ctx, `SELECT id, object_id, reason FROM rsi_audit_log WHERE action='schedule.failed' AND created_at >= $1 AND id > $2 ORDER BY id ASC LIMIT 20`, lookback, maxProcessed)
		if qerr != nil {
			return nil, qerr
		}
		for rows.Next() {
			var id int64
			var obj, reason string
			if err := rows.Scan(&id, &obj, &reason); err != nil {
				rows.Close()
				return nil, err
			}
			c := map[string]any{"reason": reason, "status": "failed"}
			if sid, perr := strconvParseInt64(obj); perr == nil && sid > 0 {
				c["schedule_id"] = sid
			}
			cands = append(cands, candidate{sourceID: id, ctx: c})
		}
		rows.Close()
	case "budget_exhausted":
		rows, qerr := d.QueryContext(ctx, `SELECT id, object_id, reason FROM rsi_audit_log WHERE action='budget.exhausted' AND created_at >= $1 AND id > $2 ORDER BY id ASC LIMIT 20`, lookback, maxProcessed)
		if qerr != nil {
			return nil, qerr
		}
		for rows.Next() {
			var id int64
			var obj, reason string
			if err := rows.Scan(&id, &obj, &reason); err != nil {
				rows.Close()
				return nil, err
			}
			c := map[string]any{"reason": reason, "status": "budget_exhausted"}
			if tid, perr := strconvParseInt64(obj); perr == nil && tid > 0 {
				c["task_id"] = tid
			}
			cands = append(cands, candidate{sourceID: id, ctx: c})
		}
		rows.Close()
	case "task_failed":
		// A failure is new when its completion/failure time is inside the
		// window, not when the task was created: long-running tasks often
		// fail much later. Use the completion time in microseconds as the
		// watermark so a lower-id task failing after a higher-id task is
		// not skipped either.
		rows, qerr := d.QueryContext(ctx, `
SELECT id, COALESCE(name,''), (EXTRACT(EPOCH FROM COALESCE(completed_at, updated_at)) * 1000000)::bigint
FROM tasks
WHERE status='failed'
  AND COALESCE(completed_at, updated_at) >= $1
  AND (EXTRACT(EPOCH FROM COALESCE(completed_at, updated_at)) * 1000000)::bigint > $2
ORDER BY COALESCE(completed_at, updated_at) ASC, id ASC LIMIT 20`, lookback, maxProcessed)
		if qerr != nil {
			return nil, qerr
		}
		for rows.Next() {
			var id int64
			var name string
			var sourceID int64
			if err := rows.Scan(&id, &name, &sourceID); err != nil {
				rows.Close()
				return nil, err
			}
			cands = append(cands, candidate{sourceID: sourceID, ctx: map[string]any{"task_id": id, "status": "failed", "reason": "task failed"}})
		}
		rows.Close()
	case "capability_drop":
		srows, qerr := d.QueryContext(ctx, `SELECT id, window_end, metrics FROM rsi_capability_snapshots ORDER BY window_end DESC, id DESC LIMIT 2`)
		if qerr != nil {
			return nil, qerr
		}
		type snap struct {
			id     int64
			end    time.Time
			values map[string]float64
		}
		var snaps []snap
		for srows.Next() {
			var id int64
			var end time.Time
			var raw []byte
			if err := srows.Scan(&id, &end, &raw); err != nil {
				srows.Close()
				return nil, err
			}
			vals := map[string]float64{}
			var m map[string]any
			if json.Unmarshal(raw, &m) == nil {
				for k, v := range m {
					if f, ok := v.(float64); ok {
						vals[k] = f
					}
				}
			}
			snaps = append(snaps, snap{id: id, end: end, values: vals})
		}
		srows.Close()
		if err := srows.Err(); err != nil {
			return nil, err
		}
		if len(snaps) == 2 {
			latest, prev := snaps[0], snaps[1]
			cur, okCur := latest.values[cfg.metric]
			oldV, okOld := prev.values[cfg.metric]
			if okCur && okOld && oldV > 0 && latest.id > maxProcessed && !latest.end.Before(lookback) {
				drop := (oldV - cur) / oldV
				if drop >= cfg.maxDrop {
					cands = append(cands, candidate{
						sourceID: latest.id,
						ctx: map[string]any{
							"metric": cfg.metric, "value": cur, "threshold": cfg.maxDrop, "status": "capability_drop",
							"reason": fmt.Sprintf("capability metric %s dropped from %.4g to %.4g", cfg.metric, oldV, cur),
						},
					})
				}
			}
		}
	default:
		return nil, nil
	}
	// Non-capability/non-evaluation kinds: threshold is the minimum number of
	// matching sources in the burst (default 1 = unchanged).
	if rule.Kind != "capability_drop" && rule.Kind != "evaluation_regressed" && cfg.hasThreshold {
		minCount := int(math.Ceil(cfg.threshold))
		if minCount < 1 {
			minCount = 1
		}
		if minCount > 1 && len(cands) < minCount {
			return nil, nil
		}
	}
	if len(cands) == 0 {
		return nil, nil
	}
	// Coalesce every new source for this rule/kind into one burst event.
	merged := map[string]any{}
	for k, v := range cands[0].ctx {
		merged[k] = v
	}
	maxID := cands[0].sourceID
	for _, c := range cands[1:] {
		if c.sourceID > maxID {
			maxID = c.sourceID
		}
	}
	merged["count"] = len(cands)
	merged["source_id"] = maxID
	if cfg.hasMetric && rule.Kind != "capability_drop" {
		if _, exists := merged["metric"]; !exists {
			merged["metric"] = cfg.metric
		}
	}
	if cfg.reason != "" {
		base, _ := merged["reason"].(string)
		if strings.TrimSpace(base) == "" {
			merged["reason"] = cfg.reason
		} else {
			merged["reason"] = strings.TrimSpace(base) + " — " + cfg.reason
		}
	}
	dedupe := fmt.Sprintf("%s:burst:%d", rule.Kind, maxID)
	ev, suppressed, ferr := d.FireAlertEvent(ctx, rule.ID, dedupe, merged, now, actor)
	if ferr != nil {
		if errors.Is(ferr, ErrAlertDisabled) || errors.Is(ferr, ErrAlertInvalid) {
			return nil, nil
		}
		return nil, ferr
	}
	if !suppressed {
		return []RSIAlertEvent{ev}, nil
	}
	return nil, nil
}

func strconvParseInt64(s string) (int64, error) {
	var n int64
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	return n, err
}

// ListEnabledAlertRules returns every enabled alert rule (bounded to 1000) for
// alert evaluation so rules beyond the newest API page are not silently skipped.
func (d *DB) ListEnabledAlertRules(ctx context.Context) ([]RSIAlertRule, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+alertRuleCols+` FROM rsi_alert_rules WHERE enabled ORDER BY id ASC LIMIT 1000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RSIAlertRule{}
	for rows.Next() {
		r, err := scanAlertRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListPendingAlertEvents returns alert events awaiting channel delivery, oldest
// first (T116). A retry resets notification_status to pending; the delivery worker
// claims at most limit events per tick. Only rows at or below the 10-attempt cap
// are returned because MarkAlertDelivery can only finalize those; a pending row
// above the cap must never be picked up and re-delivered on every tick.
func (d *DB) ListPendingAlertEvents(ctx context.Context, limit int) ([]RSIAlertEvent, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := d.QueryContext(ctx, `SELECT `+alertEventCols+` FROM rsi_alert_events WHERE notification_status='pending' AND delivery_attempts <= 10 ORDER BY id ASC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RSIAlertEvent{}
	for rows.Next() {
		e, err := scanAlertEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// alertDeliveryClaimLockBase namespaces per-event delivery-claim advisory locks
// away from the task reservation locks (which use small positive task ids).
const alertDeliveryClaimLockBase int64 = 0x5253490000000000

// AlertDeliveryClaim is one in-flight delivery claim over a pending alert
// event. While the claim is held, other server processes calling
// ClaimPendingAlertEvent for the same event get nil (not claimed) and skip it
// this tick. Release must be called (defer) when delivery finishes; closing the
// pinned connection also releases the session-level advisory lock.
type AlertDeliveryClaim struct {
	Event RSIAlertEvent
	conn  *sql.Conn
	key   int64
}

// ClaimPendingAlertEvent atomically claims one pending event for delivery using
// a session-level PostgreSQL advisory lock held on a dedicated connection. It
// re-checks pending status/attempt cap after acquiring the lock so an event
// already finalized, retried, or resolved is not delivered twice. A nil claim
// with nil error means another process holds the claim (or the event is no
// longer pending): the caller should skip it this tick.
func (d *DB) ClaimPendingAlertEvent(ctx context.Context, eventID int64) (*AlertDeliveryClaim, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if eventID <= 0 {
		return nil, nil
	}
	conn, err := d.Conn(ctx)
	if err != nil {
		return nil, err
	}
	key := alertDeliveryClaimLockBase + eventID
	var locked bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&locked); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !locked {
		// Another process owns the claim for this event.
		_ = conn.Close()
		return nil, nil
	}
	releaseConn := func() {
		if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, key); err != nil {
			logDiscarded(fmt.Sprintf("release alert delivery claim %d", eventID), err)
		}
		_ = conn.Close()
	}
	ev, err := scanAlertEvent(conn.QueryRowContext(ctx, `SELECT `+alertEventCols+` FROM rsi_alert_events WHERE id=$1 AND notification_status='pending' AND delivery_attempts <= 10`, eventID))
	if errors.Is(err, sql.ErrNoRows) {
		releaseConn()
		return nil, nil
	}
	if err != nil {
		releaseConn()
		return nil, err
	}
	return &AlertDeliveryClaim{Event: ev, conn: conn, key: key}, nil
}

// Release unlocks and returns the pinned claim connection. It is safe to call
// more than once and uses a fresh context so shutdown/cancellation cannot leak
// the advisory lock into the connection pool.
func (c *AlertDeliveryClaim) Release(ctx context.Context) {
	if c == nil || c.conn == nil {
		return
	}
	if _, err := c.conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, c.key); err != nil {
		logDiscarded(fmt.Sprintf("release alert delivery claim for event %d", c.Event.ID), err)
	}
	_ = c.conn.Close()
	c.conn = nil
}
