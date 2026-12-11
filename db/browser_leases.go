package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Browser lease statuses. A lease holds its (engine, profile) pair for the
// task while it is non-terminal (active, awaiting_approval, degraded or
// blocked); expired, released and failed are terminal and free the pair for a
// fresh acquire. blocked is an approval-timeout outcome, never a disproval:
// the lease stays held and can ask again.
const (
	BrowserLeaseStatusActive           = "active"
	BrowserLeaseStatusAwaitingApproval = "awaiting_approval"
	BrowserLeaseStatusDegraded         = "degraded"
	BrowserLeaseStatusBlocked          = "blocked"
	BrowserLeaseStatusExpired          = "expired"
	BrowserLeaseStatusReleased         = "released"
	BrowserLeaseStatusFailed           = "failed"
)

// BrowserLeaseStatusTerminal reports whether status is terminal for the lease
// row. Terminal statuses free the (engine, profile) pair for a fresh acquire
// and never return to a non-terminal status, so a terminal lease cannot be
// revived into holding a profile again.
func BrowserLeaseStatusTerminal(status string) bool {
	switch status {
	case BrowserLeaseStatusExpired, BrowserLeaseStatusReleased, BrowserLeaseStatusFailed:
		return true
	}
	return false
}

func browserLeaseStatusValid(status string) bool {
	switch status {
	case BrowserLeaseStatusActive, BrowserLeaseStatusAwaitingApproval, BrowserLeaseStatusDegraded,
		BrowserLeaseStatusBlocked, BrowserLeaseStatusExpired, BrowserLeaseStatusReleased, BrowserLeaseStatusFailed:
		return true
	}
	return false
}

var (
	ErrBrowserLeaseNotFound          = errors.New("browser lease: lease not found")
	ErrBrowserLeaseOwnerMismatch     = errors.New("browser lease: lease is owned by another owner")
	ErrBrowserLeaseAlreadyHeld       = errors.New("browser lease: profile already holds a non-terminal lease for this task")
	ErrBrowserLeaseInvalid           = errors.New("browser lease: invalid lease input")
	ErrBrowserLeaseStatusInvalid     = errors.New("browser lease: status is invalid")
	ErrBrowserLeaseTerminal          = errors.New("browser lease: lease is terminal")
	ErrBrowserLeaseOperationMismatch = errors.New("browser lease: pending approval does not match this operation")
	ErrBrowserLeaseEndpointKey       = errors.New("browser lease: endpoint metadata key is not allowed")
)

// BrowserLease is one held browser backend: an engine plus profile pair, owned
// by one supervisor worker and scoped to one task. Endpoint is structural
// metadata about the control channels (ports, paths, transport); bearer tokens
// never enter this row. They live in process RAM while a session is live and
// in the 0600 supervisor.json sidecar under ArtifactRoot for crash custody,
// which is excluded from archives by design.
type BrowserLease struct {
	ID                int64          `json:"id"`
	TaskID            int64          `json:"task_id"`
	IntentID          *int64         `json:"intent_id,omitempty"`
	FindingID         *int64         `json:"finding_id,omitempty"`
	AccountID         *int64         `json:"account_id,omitempty"`
	Engine            string         `json:"engine"`
	ProfilePath       string         `json:"profile_path"`
	Owner             string         `json:"owner"`
	ProxyPolicy       string         `json:"proxy_policy"`
	UAPolicy          string         `json:"ua_policy"`
	Status            string         `json:"status"`
	AwaitingOperation string         `json:"awaiting_operation"`
	ExpiresAt         *time.Time     `json:"expires_at,omitempty"`
	ArtifactRoot      string         `json:"artifact_root"`
	Endpoint          map[string]any `json:"endpoint"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

// BrowserLeaseStore owns browser lease rows.
type BrowserLeaseStore struct{ db *DB }

// BrowserLeases returns the browser lease store backed by d.
func (d *DB) BrowserLeases() *BrowserLeaseStore { return &BrowserLeaseStore{db: d} }

const browserLeaseColumns = `id, task_id, intent_id, finding_id, account_id, engine, profile_path,
owner, proxy_policy, ua_policy, status, awaiting_operation, expires_at, artifact_root,
endpoint::text, created_at, updated_at`

// browserLeaseEndpointForbiddenKey matches endpoint metadata key names that
// suggest a credential.
var browserLeaseEndpointForbiddenKey = regexp.MustCompile(`(?i)(token|secret|bearer|password|passwd|pwd|credential|api[-_]?key)`)

// browserLeaseEndpointForbiddenValue matches credential shapes inside string
// VALUES: a bearer or authorization header value, a credential carried as a
// URL query/fragment parameter (`?token=...`, `#token=...`), or password
// userinfo in a URL (`scheme://user:pass@host`). Key-name checks alone let
// all of these through under an innocuous key such as "url" (DB-17).
var browserLeaseEndpointForbiddenValue = regexp.MustCompile(`(?i)(bearer\s+\S+|authorization\s*:|[#?&](token|access[-_]?token|refresh[-_]?token|api[-_]?key|secret|password|passwd|pwd|credential|auth[-_]?token)[^=&\s]*=|://[^/\s:]+:[^/\s@]+@)`)

// browserLeaseEndpointAllowed walks one endpoint value and rejects
// credential-shaped key names at any depth, plus credential-shaped string
// values. A rejected value is never echoed into the error, so a canary token
// cannot leak through the rejection itself. The same rules are enforced by
// the schema CHECK (browser_lease_endpoint_keys_allowed), so neither the
// store nor an archive restore can write them into the column.
func browserLeaseEndpointAllowed(value any) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, nested := range typed {
			if browserLeaseEndpointForbiddenKey.MatchString(key) {
				return fmt.Errorf("%w: %q", ErrBrowserLeaseEndpointKey, key)
			}
			if err := browserLeaseEndpointAllowed(nested); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range typed {
			if err := browserLeaseEndpointAllowed(item); err != nil {
				return err
			}
		}
	case string:
		if browserLeaseEndpointForbiddenValue.MatchString(typed) {
			return fmt.Errorf("%w: value contains a credential", ErrBrowserLeaseEndpointKey)
		}
	}
	return nil
}

type browserLeaseScanner interface{ Scan(...any) error }

func browserLeaseInt64(value sql.NullInt64) *int64 {
	if !value.Valid {
		return nil
	}
	id := value.Int64
	return &id
}

func browserLeaseNullableID(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}

func browserLeaseNullableTime(value *time.Time) any {
	if value == nil {
		return nil
	}
	return *value
}

func browserLeaseCheckOptionalID(name string, value *int64) error {
	if value != nil && *value <= 0 {
		return fmt.Errorf("%w: %s must be a positive id", ErrBrowserLeaseInvalid, name)
	}
	return nil
}

func scanBrowserLease(scanner browserLeaseScanner) (BrowserLease, error) {
	var lease BrowserLease
	var intentID, findingID, accountID sql.NullInt64
	var expiresAt sql.NullTime
	var endpoint string
	if err := scanner.Scan(
		&lease.ID, &lease.TaskID, &intentID, &findingID, &accountID,
		&lease.Engine, &lease.ProfilePath, &lease.Owner, &lease.ProxyPolicy, &lease.UAPolicy,
		&lease.Status, &lease.AwaitingOperation, &expiresAt, &lease.ArtifactRoot,
		&endpoint, &lease.CreatedAt, &lease.UpdatedAt,
	); err != nil {
		return BrowserLease{}, err
	}
	lease.IntentID = browserLeaseInt64(intentID)
	lease.FindingID = browserLeaseInt64(findingID)
	lease.AccountID = browserLeaseInt64(accountID)
	if expiresAt.Valid {
		expires := expiresAt.Time
		lease.ExpiresAt = &expires
	}
	lease.Endpoint = map[string]any{}
	if err := json.Unmarshal([]byte(endpoint), &lease.Endpoint); err != nil {
		return BrowserLease{}, fmt.Errorf("decode browser lease endpoint: %w", err)
	}
	return lease, nil
}

func browserLeaseUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// Acquire records one held lease. The (task, engine, profile) pair is unique
// among non-terminal leases: acquiring a pair a live lease already holds fails
// with ErrBrowserLeaseAlreadyHeld, while a terminal lease frees the pair for a
// fresh acquire.
func (s *BrowserLeaseStore) Acquire(lease BrowserLease) (BrowserLease, error) {
	lease.Engine = strings.TrimSpace(lease.Engine)
	lease.ProfilePath = strings.TrimSpace(lease.ProfilePath)
	lease.Owner = strings.TrimSpace(lease.Owner)
	lease.AwaitingOperation = strings.TrimSpace(lease.AwaitingOperation)
	if lease.TaskID <= 0 {
		return BrowserLease{}, fmt.Errorf("%w: task id is required", ErrBrowserLeaseInvalid)
	}
	if lease.Engine == "" {
		return BrowserLease{}, fmt.Errorf("%w: engine is required", ErrBrowserLeaseInvalid)
	}
	if lease.ProfilePath == "" {
		return BrowserLease{}, fmt.Errorf("%w: profile path is required", ErrBrowserLeaseInvalid)
	}
	if lease.Owner == "" {
		return BrowserLease{}, fmt.Errorf("%w: owner is required", ErrBrowserLeaseInvalid)
	}
	if err := browserLeaseCheckOptionalID("intent id", lease.IntentID); err != nil {
		return BrowserLease{}, err
	}
	if err := browserLeaseCheckOptionalID("finding id", lease.FindingID); err != nil {
		return BrowserLease{}, err
	}
	if err := browserLeaseCheckOptionalID("account id", lease.AccountID); err != nil {
		return BrowserLease{}, err
	}
	if lease.Status == "" {
		lease.Status = BrowserLeaseStatusActive
	}
	if !browserLeaseStatusValid(lease.Status) {
		return BrowserLease{}, fmt.Errorf("%w: %q", ErrBrowserLeaseStatusInvalid, lease.Status)
	}
	if lease.AwaitingOperation != "" && lease.Status != BrowserLeaseStatusAwaitingApproval {
		return BrowserLease{}, fmt.Errorf("%w: a pending operation requires status %s", ErrBrowserLeaseInvalid, BrowserLeaseStatusAwaitingApproval)
	}
	if lease.Status == BrowserLeaseStatusAwaitingApproval && lease.AwaitingOperation == "" {
		return BrowserLease{}, fmt.Errorf("%w: awaiting approval requires the pending operation id", ErrBrowserLeaseInvalid)
	}
	if err := browserLeaseEndpointAllowed(lease.Endpoint); err != nil {
		return BrowserLease{}, err
	}
	if lease.Endpoint == nil {
		lease.Endpoint = map[string]any{}
	}
	endpoint, err := json.Marshal(lease.Endpoint)
	if err != nil {
		return BrowserLease{}, fmt.Errorf("browser lease acquire endpoint: %w", err)
	}
	stored, err := scanBrowserLease(s.db.QueryRow(`INSERT INTO browser_leases(
 task_id,intent_id,finding_id,account_id,engine,profile_path,owner,proxy_policy,ua_policy,
 status,awaiting_operation,expires_at,artifact_root,endpoint)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb)
RETURNING `+browserLeaseColumns,
		lease.TaskID, browserLeaseNullableID(lease.IntentID), browserLeaseNullableID(lease.FindingID),
		browserLeaseNullableID(lease.AccountID), lease.Engine, lease.ProfilePath, lease.Owner,
		lease.ProxyPolicy, lease.UAPolicy, lease.Status, lease.AwaitingOperation,
		browserLeaseNullableTime(lease.ExpiresAt), lease.ArtifactRoot, string(endpoint)))
	if err != nil {
		if browserLeaseUniqueViolation(err) {
			return BrowserLease{}, ErrBrowserLeaseAlreadyHeld
		}
		return BrowserLease{}, fmt.Errorf("browser lease acquire: %w", err)
	}
	return stored, nil
}

// browserLeaseOwnerState explains why an owner-scoped update matched no row:
// the lease is missing, or it belongs to another owner. It returns the current
// status so callers can report terminal or approval states precisely.
func (s *BrowserLeaseStore) browserLeaseOwnerState(id int64, owner, action string) (string, error) {
	var status, currentOwner string
	err := s.db.QueryRow(`SELECT status, owner FROM browser_leases WHERE id=$1`, id).Scan(&status, &currentOwner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("%w: lease %d", ErrBrowserLeaseNotFound, id)
	}
	if err != nil {
		return "", fmt.Errorf("browser lease %s: %w", action, err)
	}
	if currentOwner != owner {
		return "", fmt.Errorf("%w: lease %d is owned by %q", ErrBrowserLeaseOwnerMismatch, id, currentOwner)
	}
	return status, nil
}

// browserLeaseDetail reads the honest annotation of the latest transition.
func (s *BrowserLeaseStore) browserLeaseDetail(id int64) (string, error) {
	var detail string
	if err := s.db.QueryRow(`SELECT last_detail FROM browser_leases WHERE id=$1`, id).Scan(&detail); err != nil {
		return "", err
	}
	return detail, nil
}

// Renew extends a live lease's TTL. The owner must match and the TTL must be
// positive; a terminal lease cannot be renewed back to life.
func (s *BrowserLeaseStore) Renew(id int64, owner string, ttl time.Duration) error {
	if id <= 0 {
		return fmt.Errorf("%w: lease id is required", ErrBrowserLeaseInvalid)
	}
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return fmt.Errorf("%w: owner is required", ErrBrowserLeaseInvalid)
	}
	if ttl <= 0 {
		return fmt.Errorf("%w: ttl must be positive", ErrBrowserLeaseInvalid)
	}
	res, err := s.db.Exec(`UPDATE browser_leases
SET expires_at=now()+make_interval(secs=>$3::double precision)
WHERE id=$1 AND owner=$2 AND status NOT IN ('expired','released','failed')`, id, owner, ttl.Seconds())
	if err != nil {
		return fmt.Errorf("browser lease renew: %w", err)
	}
	if count, err := res.RowsAffected(); err == nil && count == 1 {
		return nil
	}
	status, stateErr := s.browserLeaseOwnerState(id, owner, "renew")
	if stateErr != nil {
		return stateErr
	}
	return fmt.Errorf("%w: lease %d is %s and cannot be renewed", ErrBrowserLeaseTerminal, id, status)
}

// Release marks the lease released. The owner must match. Releasing an already
// released lease is a no-op, and release never deletes the row or its artifact
// root; cleanup of the profile directory is the supervisor's explicit decision.
func (s *BrowserLeaseStore) Release(id int64, owner string) error {
	if id <= 0 {
		return fmt.Errorf("%w: lease id is required", ErrBrowserLeaseInvalid)
	}
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return fmt.Errorf("%w: owner is required", ErrBrowserLeaseInvalid)
	}
	// Only a non-terminal lease is released. Releasing a `failed` or `expired` lease
	// used to overwrite the honest record of how it ended with a bland "released",
	// which is the one thing the status ladder exists to preserve (SetStatus already
	// guards this; Release did not).
	res, err := s.db.Exec(`UPDATE browser_leases
SET status='released', awaiting_operation=''
WHERE id=$1 AND owner=$2 AND status <> ALL(ARRAY['expired','failed'])`, id, owner)
	if err != nil {
		return fmt.Errorf("browser lease release: %w", err)
	}
	if count, err := res.RowsAffected(); err == nil && count == 1 {
		return nil
	}
	status, stateErr := s.browserLeaseOwnerState(id, owner, "release")
	if stateErr != nil {
		return stateErr
	}
	// The lease already ended some other way - the engine failed, or it expired. The
	// release still succeeds (closing a session whose engine died is normal), but the
	// record of HOW it ended moves into the annotation instead of being erased: a
	// `failed` lease quietly rewritten to `released` loses the only trace that the
	// engine could not be kept alive.
	if status == BrowserLeaseStatusFailed || status == BrowserLeaseStatusExpired {
		detail, _ := s.browserLeaseDetail(id)
		annotation := "released after " + status
		if trimmed := strings.TrimSpace(detail); trimmed != "" {
			annotation += ": " + trimmed
		}
		if _, err := s.db.Exec(`UPDATE browser_leases
SET status='released', awaiting_operation='', last_detail=$3
WHERE id=$1 AND owner=$2`, id, owner, annotation); err != nil {
			return fmt.Errorf("browser lease release: %w", err)
		}
		return nil
	}
	if BrowserLeaseStatusTerminal(status) {
		return nil // already released: idempotent
	}
	return fmt.Errorf("browser lease release: lease %d was removed while releasing", id)
}

// ReapExpired marks every non-terminal lease whose TTL has passed as expired
// and returns their ids in ascending order. It never deletes rows and never
// touches artifact roots: expired leases keep their resumable artifacts and
// checkpoints for a later recovery or explicit cleanup.
func (s *BrowserLeaseStore) ReapExpired(now time.Time) ([]int64, error) {
	rows, err := s.db.Query(`UPDATE browser_leases
SET status='expired', awaiting_operation=''
WHERE status IN ('active','awaiting_approval','degraded','blocked')
  AND expires_at IS NOT NULL AND expires_at < $1
RETURNING id`, now)
	if err != nil {
		return nil, fmt.Errorf("browser lease reap: %w", err)
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("browser lease reap: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("browser lease reap: %w", err)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids, nil
}

// Recover reads one lease for its owner. A same-process reattach uses the row
// as the source of truth while the caller holds the RAM bearers; after a
// restart the row is returned honestly, including a terminal status left by a
// crashed run. The honest restart-from-checkpoint marker is the caller's
// recovery report: this store never revives another owner's profile and never
// fabricates liveness for a dead session.
func (s *BrowserLeaseStore) Recover(id int64, owner string) (BrowserLease, error) {
	if id <= 0 {
		return BrowserLease{}, fmt.Errorf("%w: lease id is required", ErrBrowserLeaseInvalid)
	}
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return BrowserLease{}, fmt.Errorf("%w: owner is required", ErrBrowserLeaseInvalid)
	}
	lease, err := scanBrowserLease(s.db.QueryRow(`SELECT `+browserLeaseColumns+` FROM browser_leases WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return BrowserLease{}, fmt.Errorf("%w: lease %d", ErrBrowserLeaseNotFound, id)
	}
	if err != nil {
		return BrowserLease{}, fmt.Errorf("browser lease recover: %w", err)
	}
	if lease.Owner != owner {
		return BrowserLease{}, fmt.Errorf("%w: lease %d is owned by %q", ErrBrowserLeaseOwnerMismatch, id, lease.Owner)
	}
	return lease, nil
}

// SetStatus moves a lease to another status. detail is the honest annotation
// persisted with the transition; for awaiting_approval it carries the pending
// operation id, which is stored in awaiting_operation. Moving to any other
// status clears a pending operation, and a terminal lease never returns to a
// non-terminal status, so terminal rows cannot be revived into holding a
// profile again.
//
// SetStatus is owner-neutral for compatibility with its existing server
// callers (approval flow in server/browser_policy.go, session tool in
// server/browser_tools.go), which do not currently pass the lease owner.
// New callers that hold an owner must use SetStatusOwned instead (DB-17).
func (s *BrowserLeaseStore) SetStatus(id int64, status, detail string) error {
	return s.setStatus(id, "", false, status, detail)
}

// SetStatusOwned is SetStatus with an owner predicate: only the lease owner
// may move the lease, mirroring Renew/Release/Recover. A mismatched owner
// fails with ErrBrowserLeaseOwnerMismatch and leaves the row untouched, and
// an empty owner is refused outright (DB-17).
func (s *BrowserLeaseStore) SetStatusOwned(id int64, owner, status, detail string) error {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return fmt.Errorf("%w: owner is required", ErrBrowserLeaseInvalid)
	}
	return s.setStatus(id, owner, true, status, detail)
}

func (s *BrowserLeaseStore) setStatus(id int64, owner string, enforceOwner bool, status, detail string) error {
	if id <= 0 {
		return fmt.Errorf("%w: lease id is required", ErrBrowserLeaseInvalid)
	}
	status = strings.TrimSpace(status)
	if !browserLeaseStatusValid(status) {
		return fmt.Errorf("%w: %q", ErrBrowserLeaseStatusInvalid, status)
	}
	awaiting := ""
	if status == BrowserLeaseStatusAwaitingApproval {
		awaiting = strings.TrimSpace(detail)
		if awaiting == "" {
			return fmt.Errorf("%w: awaiting approval requires the pending operation id", ErrBrowserLeaseInvalid)
		}
	}
	query := `UPDATE browser_leases
SET status=$2, awaiting_operation=$3, last_detail=$4
WHERE id=$1
  AND (status NOT IN ('expired','released','failed') OR $2 IN ('expired','released','failed'))`
	args := []any{id, status, awaiting, detail}
	if enforceOwner {
		query += ` AND owner=$5`
		args = append(args, owner)
	}
	res, err := s.db.Exec(query, args...)
	if err != nil {
		return fmt.Errorf("browser lease status: %w", err)
	}
	if count, err := res.RowsAffected(); err == nil && count == 1 {
		return nil
	}
	if enforceOwner {
		current, stateErr := s.browserLeaseOwnerState(id, owner, "status")
		if stateErr != nil {
			return stateErr
		}
		return fmt.Errorf("%w: lease %d is %s and cannot return to %s", ErrBrowserLeaseTerminal, id, current, status)
	}
	var current string
	err = s.db.QueryRow(`SELECT status FROM browser_leases WHERE id=$1`, id).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: lease %d", ErrBrowserLeaseNotFound, id)
	}
	if err != nil {
		return fmt.Errorf("browser lease status: %w", err)
	}
	return fmt.Errorf("%w: lease %d is %s and cannot return to %s", ErrBrowserLeaseTerminal, id, current, status)
}

// ConsumeApproval clears one pending approval and returns the lease to
// active, so an approval authorizes exactly one new invocation. The operation
// id must match the stored pending operation exactly; any mismatch, or a
// lease that is not awaiting approval, fails closed with the lease untouched.
// The check is owner-neutral: the approval flow, not the lease owner, calls it.
func (s *BrowserLeaseStore) ConsumeApproval(leaseID int64, operationID string) error {
	if leaseID <= 0 {
		return fmt.Errorf("%w: lease id is required", ErrBrowserLeaseInvalid)
	}
	operationID = strings.TrimSpace(operationID)
	if operationID == "" {
		return fmt.Errorf("%w: operation id is required", ErrBrowserLeaseInvalid)
	}
	res, err := s.db.Exec(`UPDATE browser_leases
SET status='active', awaiting_operation=''
WHERE id=$1 AND status='awaiting_approval' AND awaiting_operation=$2`, leaseID, operationID)
	if err != nil {
		return fmt.Errorf("browser lease consume approval: %w", err)
	}
	if count, err := res.RowsAffected(); err == nil && count == 1 {
		return nil
	}
	var status, awaiting string
	err = s.db.QueryRow(`SELECT status, awaiting_operation FROM browser_leases WHERE id=$1`, leaseID).
		Scan(&status, &awaiting)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: lease %d", ErrBrowserLeaseNotFound, leaseID)
	}
	if err != nil {
		return fmt.Errorf("browser lease consume approval: %w", err)
	}
	return fmt.Errorf("%w: lease %d is %s awaiting %q", ErrBrowserLeaseOperationMismatch, leaseID, status, awaiting)
}
