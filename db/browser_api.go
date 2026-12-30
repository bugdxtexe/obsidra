package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Self-hosted Browser API persistence. The HTTP/CDP data plane lives in the
// browserapi package; this file owns only durable account, profile and
// single-active-session state.
const (
	BrowserAPIProxyModeNone        = "none"
	BrowserAPIProxyModeCustomProxy = "custom_proxy"
	BrowserAPIProxyModeInherit     = "inherit"

	BrowserAPISessionStarting = "starting"
	BrowserAPISessionActive   = "active"
	BrowserAPISessionEnded    = "ended"
	BrowserAPISessionExpired  = "expired"
	BrowserAPISessionFailed   = "failed"
)

var (
	ErrBrowserAPINotFound      = errors.New("browser api: not found")
	ErrBrowserAPIProfileLocked = errors.New("browser api: profile locked")
	ErrBrowserAPIInvalid       = errors.New("browser api: invalid input")
	ErrBrowserAPIConflict      = errors.New("browser api: conflict")
)

var browserAPIProfileIDRe = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

// BrowserAPIProxy is the durable shape of a custom HTTP/HTTPS/SOCKS5 proxy.
// Passwords are accepted by the control API and stored in the profile row; API
// views redact them before returning.
type BrowserAPIProxy struct {
	Type     string `json:"type"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Login    string `json:"login,omitempty"`
	Password string `json:"password,omitempty"`
}

// IsZero reports whether no proxy settings are present.
func (p BrowserAPIProxy) IsZero() bool {
	return strings.TrimSpace(p.Type) == "" && strings.TrimSpace(p.Host) == "" && p.Port == 0 &&
		strings.TrimSpace(p.Login) == "" && p.Password == ""
}

// BrowserAPIAccount is one browser login. The CDP password is derived from the
// server key and PasswordNonce; only the nonce is stored.
type BrowserAPIAccount struct {
	ID            int64           `json:"id"`
	Login         string          `json:"login"`
	PasswordNonce string          `json:"-"`
	Name          string          `json:"name"`
	ProxyMode     string          `json:"proxy_mode"`
	CustomProxy   BrowserAPIProxy `json:"custom_proxy"`
	Status        string          `json:"status"`
	ProfilesCount int             `json:"profiles_count"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// BrowserAPIProfile is one independent persistent browser identity.
type BrowserAPIProfile struct {
	ID              int64           `json:"id"`
	AccountID       int64           `json:"account_id"`
	ProfileID       string          `json:"profile_id"`
	Name            string          `json:"name"`
	IsDefault       bool            `json:"is_default"`
	ProxyMode       string          `json:"proxy_mode"`
	CustomProxy     BrowserAPIProxy `json:"custom_proxy"`
	Country         string          `json:"country"`
	Timezone        string          `json:"timezone"`
	Geolocation     string          `json:"geolocation"`
	FingerprintSeed *int64          `json:"fingerprint_seed,omitempty"`
	Platform        string          `json:"platform"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
	LastUsedAt      *time.Time      `json:"last_used_at,omitempty"`
	CDPBytesIn      int64           `json:"cdp_bytes_in"`
	CDPBytesOut     int64           `json:"cdp_bytes_out"`
	RequestCount    int64           `json:"request_count"`
}

// BrowserAPISession is one live or historical CDP session. A live session is
// the durable profile lock: the partial unique index permits only one row per
// profile in starting/active.
type BrowserAPISession struct {
	ID            int64      `json:"id"`
	AccountID     int64      `json:"account_id"`
	ProfileRowID  int64      `json:"profile_row_id"`
	ProfileKey    string     `json:"profile_id"`
	ContainerName string     `json:"container_name"`
	Status        string     `json:"status"`
	ClientAddr    string     `json:"client_addr"`
	StartedAt     time.Time  `json:"started_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	EndedAt       *time.Time `json:"ended_at,omitempty"`
	CDPBytesIn    int64      `json:"cdp_bytes_in"`
	CDPBytesOut   int64      `json:"cdp_bytes_out"`
	RequestCount  int64      `json:"request_count"`
	LastError     string     `json:"last_error"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// BrowserAPIStore owns Browser API account, profile and session rows.
type BrowserAPIStore struct{ db *DB }

// BrowserAPI returns the Browser API store backed by d.
func (d *DB) BrowserAPI() *BrowserAPIStore { return &BrowserAPIStore{db: d} }

func browserAPIProxyJSON(p BrowserAPIProxy) ([]byte, error) {
	if p.IsZero() {
		return []byte("{}"), nil
	}
	return json.Marshal(p)
}

func decodeBrowserAPIProxy(raw []byte) BrowserAPIProxy {
	var p BrowserAPIProxy
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			logDiscarded("decode browser api proxy", err)
		}
	}
	return p
}

func browserAPIProxyModeValid(mode string) bool {
	switch mode {
	case BrowserAPIProxyModeNone, BrowserAPIProxyModeCustomProxy, BrowserAPIProxyModeInherit:
		return true
	}
	return false
}

func browserAPIAccountProxyModeValid(mode string) bool {
	return mode == BrowserAPIProxyModeNone || mode == BrowserAPIProxyModeCustomProxy
}

func browserAPINormalizeName(name string) string {
	name = strings.TrimSpace(name)
	if len(name) > 200 {
		name = name[:200]
	}
	return name
}

func browserAPIUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func browserAPIForeignKeyViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

const browserAPIAccountColumns = `id, login, password_nonce, name, proxy_mode,
custom_proxy::text, status, created_at, updated_at`

func scanBrowserAPIAccount(scanner interface{ Scan(...any) error }, withCount bool) (BrowserAPIAccount, error) {
	var a BrowserAPIAccount
	var proxy string
	var err error
	if withCount {
		err = scanner.Scan(&a.ID, &a.Login, &a.PasswordNonce, &a.Name, &a.ProxyMode, &proxy, &a.Status,
			&a.CreatedAt, &a.UpdatedAt, &a.ProfilesCount)
	} else {
		err = scanner.Scan(&a.ID, &a.Login, &a.PasswordNonce, &a.Name, &a.ProxyMode, &proxy, &a.Status,
			&a.CreatedAt, &a.UpdatedAt)
	}
	if err != nil {
		return BrowserAPIAccount{}, err
	}
	a.CustomProxy = decodeBrowserAPIProxy([]byte(proxy))
	return a, nil
}

// CreateBrowserAPIAccount inserts a browser login. login and passwordNonce are
// generated by the caller; no plaintext CDP password reaches this store.
func (s *BrowserAPIStore) CreateBrowserAPIAccount(ctx context.Context, login, passwordNonce, name, proxyMode string, custom BrowserAPIProxy) (BrowserAPIAccount, error) {
	login = strings.TrimSpace(login)
	passwordNonce = strings.TrimSpace(passwordNonce)
	if login == "" || passwordNonce == "" {
		return BrowserAPIAccount{}, fmt.Errorf("%w: login and password nonce are required", ErrBrowserAPIInvalid)
	}
	if proxyMode == "" {
		proxyMode = BrowserAPIProxyModeNone
	}
	if !browserAPIAccountProxyModeValid(proxyMode) {
		return BrowserAPIAccount{}, fmt.Errorf("%w: invalid account proxy mode %q", ErrBrowserAPIInvalid, proxyMode)
	}
	proxyJSON, err := browserAPIProxyJSON(custom)
	if err != nil {
		return BrowserAPIAccount{}, fmt.Errorf("%w: encode custom proxy", ErrBrowserAPIInvalid)
	}
	row := s.db.QueryRowContext(ctx, `
INSERT INTO browser_api_accounts (login, password_nonce, name, proxy_mode, custom_proxy)
VALUES ($1, $2, $3, $4, $5::jsonb)
RETURNING `+browserAPIAccountColumns, login, passwordNonce, browserAPINormalizeName(name), proxyMode, string(proxyJSON))
	account, err := scanBrowserAPIAccount(row, false)
	if browserAPIUniqueViolation(err) {
		return BrowserAPIAccount{}, fmt.Errorf("%w: browser login already exists", ErrBrowserAPIConflict)
	}
	return account, err
}

// GetBrowserAPIAccount returns one account by numeric row id.
func (s *BrowserAPIStore) GetBrowserAPIAccount(ctx context.Context, id int64) (BrowserAPIAccount, error) {
	if id <= 0 {
		return BrowserAPIAccount{}, fmt.Errorf("%w: account id is required", ErrBrowserAPIInvalid)
	}
	row := s.db.QueryRowContext(ctx, `
SELECT `+browserAPIAccountColumns+`,
       (SELECT count(*) FROM browser_api_profiles p WHERE p.account_id=a.id)
FROM browser_api_accounts a WHERE id=$1`, id)
	account, err := scanBrowserAPIAccount(row, true)
	if errors.Is(err, sql.ErrNoRows) {
		return BrowserAPIAccount{}, ErrBrowserAPINotFound
	}
	return account, err
}

// GetBrowserAPIAccountByLogin returns the account used to authenticate a CDP
// connection.
func (s *BrowserAPIStore) GetBrowserAPIAccountByLogin(ctx context.Context, login string) (BrowserAPIAccount, error) {
	login = strings.TrimSpace(login)
	if login == "" {
		return BrowserAPIAccount{}, ErrBrowserAPINotFound
	}
	row := s.db.QueryRowContext(ctx, `
SELECT `+browserAPIAccountColumns+`,
       (SELECT count(*) FROM browser_api_profiles p WHERE p.account_id=a.id)
FROM browser_api_accounts a WHERE login=$1`, login)
	account, err := scanBrowserAPIAccount(row, true)
	if errors.Is(err, sql.ErrNoRows) {
		return BrowserAPIAccount{}, ErrBrowserAPINotFound
	}
	return account, err
}

// ListBrowserAPIAccounts returns all browser logins in creation order.
func (s *BrowserAPIStore) ListBrowserAPIAccounts(ctx context.Context) ([]BrowserAPIAccount, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT `+browserAPIAccountColumns+`,
       (SELECT count(*) FROM browser_api_profiles p WHERE p.account_id=a.id)
FROM browser_api_accounts a ORDER BY a.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]BrowserAPIAccount, 0)
	for rows.Next() {
		a, err := scanBrowserAPIAccount(rows, true)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateBrowserAPIAccount updates the editable account settings.
func (s *BrowserAPIStore) UpdateBrowserAPIAccount(ctx context.Context, id int64, name, proxyMode string, custom BrowserAPIProxy) (BrowserAPIAccount, error) {
	if id <= 0 {
		return BrowserAPIAccount{}, fmt.Errorf("%w: account id is required", ErrBrowserAPIInvalid)
	}
	if !browserAPIAccountProxyModeValid(proxyMode) {
		return BrowserAPIAccount{}, fmt.Errorf("%w: invalid account proxy mode %q", ErrBrowserAPIInvalid, proxyMode)
	}
	proxyJSON, err := browserAPIProxyJSON(custom)
	if err != nil {
		return BrowserAPIAccount{}, fmt.Errorf("%w: encode custom proxy", ErrBrowserAPIInvalid)
	}
	row := s.db.QueryRowContext(ctx, `
UPDATE browser_api_accounts
SET name=$2, proxy_mode=$3, custom_proxy=$4::jsonb
WHERE id=$1
RETURNING `+browserAPIAccountColumns, id, browserAPINormalizeName(name), proxyMode, string(proxyJSON))
	account, err := scanBrowserAPIAccount(row, false)
	if errors.Is(err, sql.ErrNoRows) {
		return BrowserAPIAccount{}, ErrBrowserAPINotFound
	}
	return account, err
}

// SetBrowserAPIPasswordNonce rotates the derived CDP password.
func (s *BrowserAPIStore) SetBrowserAPIPasswordNonce(ctx context.Context, id int64, nonce string) error {
	nonce = strings.TrimSpace(nonce)
	if id <= 0 || nonce == "" {
		return fmt.Errorf("%w: account id and password nonce are required", ErrBrowserAPIInvalid)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE browser_api_accounts SET password_nonce=$2 WHERE id=$1`, id, nonce)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrBrowserAPINotFound
	}
	return nil
}

// DeleteBrowserAPIAccount removes one browser login and cascades its profiles
// and session history. Callers must refuse deletion while a session is live.
func (s *BrowserAPIStore) DeleteBrowserAPIAccount(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM browser_api_accounts WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrBrowserAPINotFound
	}
	return nil
}

const browserAPIProfileColumns = `id, account_id, profile_id, name, is_default, proxy_mode,
custom_proxy::text, country, timezone, geolocation, fingerprint_seed, platform,
created_at, updated_at, last_used_at, cdp_bytes_in, cdp_bytes_out, request_count`

func scanBrowserAPIProfile(scanner interface{ Scan(...any) error }) (BrowserAPIProfile, error) {
	var p BrowserAPIProfile
	var proxy string
	var seed sql.NullInt64
	var lastUsed sql.NullTime
	if err := scanner.Scan(&p.ID, &p.AccountID, &p.ProfileID, &p.Name, &p.IsDefault, &p.ProxyMode,
		&proxy, &p.Country, &p.Timezone, &p.Geolocation, &seed, &p.Platform,
		&p.CreatedAt, &p.UpdatedAt, &lastUsed, &p.CDPBytesIn, &p.CDPBytesOut, &p.RequestCount); err != nil {
		return BrowserAPIProfile{}, err
	}
	p.CustomProxy = decodeBrowserAPIProxy([]byte(proxy))
	if seed.Valid {
		v := seed.Int64
		p.FingerprintSeed = &v
	}
	if lastUsed.Valid {
		v := lastUsed.Time
		p.LastUsedAt = &v
	}
	return p, nil
}

func validateBrowserAPIProfileInput(p BrowserAPIProfile) error {
	if p.AccountID <= 0 {
		return fmt.Errorf("%w: account id is required", ErrBrowserAPIInvalid)
	}
	if !browserAPIProfileIDRe.MatchString(p.ProfileID) {
		return fmt.Errorf("%w: profileId must be 1-64 letters, digits or underscores", ErrBrowserAPIInvalid)
	}
	if !browserAPIProxyModeValid(p.ProxyMode) {
		return fmt.Errorf("%w: invalid profile proxy mode %q", ErrBrowserAPIInvalid, p.ProxyMode)
	}
	return nil
}

// CreateBrowserAPIProfile inserts a profile. A default profile clears the
// previous default in the same transaction.
func (s *BrowserAPIStore) CreateBrowserAPIProfile(ctx context.Context, p BrowserAPIProfile) (BrowserAPIProfile, error) {
	if err := validateBrowserAPIProfileInput(p); err != nil {
		return BrowserAPIProfile{}, err
	}
	proxyJSON, err := browserAPIProxyJSON(p.CustomProxy)
	if err != nil {
		return BrowserAPIProfile{}, fmt.Errorf("%w: encode custom proxy", ErrBrowserAPIInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return BrowserAPIProfile{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if p.IsDefault {
		if _, err := tx.ExecContext(ctx, `UPDATE browser_api_profiles SET is_default=false WHERE account_id=$1`, p.AccountID); err != nil {
			return BrowserAPIProfile{}, err
		}
	}
	row := tx.QueryRowContext(ctx, `
INSERT INTO browser_api_profiles
    (account_id, profile_id, name, is_default, proxy_mode, custom_proxy, country, timezone, geolocation, fingerprint_seed, platform)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11)
RETURNING `+browserAPIProfileColumns, p.AccountID, p.ProfileID, browserAPINormalizeName(p.Name), p.IsDefault,
		p.ProxyMode, string(proxyJSON), strings.TrimSpace(p.Country), strings.TrimSpace(p.Timezone),
		strings.TrimSpace(p.Geolocation), p.FingerprintSeed, strings.TrimSpace(p.Platform))
	created, err := scanBrowserAPIProfile(row)
	if browserAPIUniqueViolation(err) {
		return BrowserAPIProfile{}, fmt.Errorf("%w: profileId already exists in this account", ErrBrowserAPIConflict)
	}
	if browserAPIForeignKeyViolation(err) {
		return BrowserAPIProfile{}, ErrBrowserAPINotFound
	}
	if err != nil {
		return BrowserAPIProfile{}, err
	}
	if err := tx.Commit(); err != nil {
		return BrowserAPIProfile{}, err
	}
	return created, nil
}

// GetBrowserAPIProfileByProfileID returns one profile by its public profileId.
func (s *BrowserAPIStore) GetBrowserAPIProfileByProfileID(ctx context.Context, accountID int64, profileID string) (BrowserAPIProfile, error) {
	if accountID <= 0 || strings.TrimSpace(profileID) == "" {
		return BrowserAPIProfile{}, ErrBrowserAPINotFound
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+browserAPIProfileColumns+`
FROM browser_api_profiles WHERE account_id=$1 AND profile_id=$2`, accountID, strings.TrimSpace(profileID))
	p, err := scanBrowserAPIProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return BrowserAPIProfile{}, ErrBrowserAPINotFound
	}
	return p, err
}

// GetBrowserAPIProfileByRowID returns one profile by its numeric row id.
func (s *BrowserAPIStore) GetBrowserAPIProfileByRowID(ctx context.Context, id int64) (BrowserAPIProfile, error) {
	if id <= 0 {
		return BrowserAPIProfile{}, ErrBrowserAPINotFound
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+browserAPIProfileColumns+`
FROM browser_api_profiles WHERE id=$1`, id)
	p, err := scanBrowserAPIProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return BrowserAPIProfile{}, ErrBrowserAPINotFound
	}
	return p, err
}

// GetDefaultBrowserAPIProfile returns the account's default profile, or the
// oldest remaining profile when no default flag survived.
func (s *BrowserAPIStore) GetDefaultBrowserAPIProfile(ctx context.Context, accountID int64) (BrowserAPIProfile, error) {
	if accountID <= 0 {
		return BrowserAPIProfile{}, ErrBrowserAPINotFound
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+browserAPIProfileColumns+`
FROM browser_api_profiles WHERE account_id=$1 ORDER BY is_default DESC, id ASC LIMIT 1`, accountID)
	p, err := scanBrowserAPIProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return BrowserAPIProfile{}, ErrBrowserAPINotFound
	}
	return p, err
}

// ListBrowserAPIProfiles returns all profiles of an account in creation order.
func (s *BrowserAPIStore) ListBrowserAPIProfiles(ctx context.Context, accountID int64) ([]BrowserAPIProfile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+browserAPIProfileColumns+`
FROM browser_api_profiles WHERE account_id=$1 ORDER BY id`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]BrowserAPIProfile, 0)
	for rows.Next() {
		p, err := scanBrowserAPIProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpdateBrowserAPIProfile updates the editable profile settings. A running
// session keeps the settings it was launched with until it ends.
func (s *BrowserAPIStore) UpdateBrowserAPIProfile(ctx context.Context, p BrowserAPIProfile) (BrowserAPIProfile, error) {
	if p.ID <= 0 || p.AccountID <= 0 {
		return BrowserAPIProfile{}, fmt.Errorf("%w: profile row id and account id are required", ErrBrowserAPIInvalid)
	}
	if !browserAPIProxyModeValid(p.ProxyMode) {
		return BrowserAPIProfile{}, fmt.Errorf("%w: invalid profile proxy mode %q", ErrBrowserAPIInvalid, p.ProxyMode)
	}
	proxyJSON, err := browserAPIProxyJSON(p.CustomProxy)
	if err != nil {
		return BrowserAPIProfile{}, fmt.Errorf("%w: encode custom proxy", ErrBrowserAPIInvalid)
	}
	row := s.db.QueryRowContext(ctx, `
UPDATE browser_api_profiles
SET name=$3, proxy_mode=$4, custom_proxy=$5::jsonb, country=$6, timezone=$7,
    geolocation=$8, fingerprint_seed=$9, platform=$10
WHERE id=$1 AND account_id=$2
RETURNING `+browserAPIProfileColumns, p.ID, p.AccountID, browserAPINormalizeName(p.Name), p.ProxyMode,
		string(proxyJSON), strings.TrimSpace(p.Country), strings.TrimSpace(p.Timezone),
		strings.TrimSpace(p.Geolocation), p.FingerprintSeed, strings.TrimSpace(p.Platform))
	updated, err := scanBrowserAPIProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return BrowserAPIProfile{}, ErrBrowserAPINotFound
	}
	return updated, err
}

// DeleteBrowserAPIProfile removes a profile. Callers must refuse while a
// session is live; the partial unique index also prevents a live session row
// from being orphaned by an accidental delete in practice.
func (s *BrowserAPIStore) DeleteBrowserAPIProfile(ctx context.Context, accountID, rowID int64) error {
	if accountID <= 0 || rowID <= 0 {
		return ErrBrowserAPINotFound
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM browser_api_profiles WHERE id=$1 AND account_id=$2`, rowID, accountID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrBrowserAPINotFound
	}
	// If the default was deleted and other profiles remain, promote the oldest.
	if _, err := s.db.ExecContext(ctx, `
UPDATE browser_api_profiles SET is_default=true
WHERE id = (
    SELECT id FROM browser_api_profiles WHERE account_id=$1 ORDER BY id LIMIT 1
) AND NOT EXISTS (
    SELECT 1 FROM browser_api_profiles WHERE account_id=$1 AND is_default=true
)`, accountID); err != nil {
		logDiscarded("promote default browser api profile", err)
	}
	return nil
}

const browserAPISessionColumns = `s.id, s.account_id, s.profile_id, COALESCE(p.profile_id, ''),
s.container_name, s.status, s.client_addr, s.started_at, s.expires_at, s.ended_at,
s.cdp_bytes_in, s.cdp_bytes_out, s.request_count, s.last_error, s.updated_at`

func scanBrowserAPISession(scanner interface{ Scan(...any) error }) (BrowserAPISession, error) {
	var sess BrowserAPISession
	var ended sql.NullTime
	if err := scanner.Scan(&sess.ID, &sess.AccountID, &sess.ProfileRowID, &sess.ProfileKey,
		&sess.ContainerName, &sess.Status, &sess.ClientAddr, &sess.StartedAt, &sess.ExpiresAt,
		&ended, &sess.CDPBytesIn, &sess.CDPBytesOut, &sess.RequestCount, &sess.LastError, &sess.UpdatedAt); err != nil {
		return BrowserAPISession{}, err
	}
	if ended.Valid {
		v := ended.Time
		sess.EndedAt = &v
	}
	return sess, nil
}

// AcquireBrowserAPISession atomically claims the single live session slot for
// a profile. A second claim returns ErrBrowserAPIProfileLocked.
func (s *BrowserAPIStore) AcquireBrowserAPISession(ctx context.Context, accountID, profileRowID int64, containerName, clientAddr string, expiresAt time.Time) (BrowserAPISession, error) {
	if accountID <= 0 || profileRowID <= 0 || strings.TrimSpace(containerName) == "" {
		return BrowserAPISession{}, fmt.Errorf("%w: account, profile and container are required", ErrBrowserAPIInvalid)
	}
	if expiresAt.IsZero() {
		return BrowserAPISession{}, fmt.Errorf("%w: expiry is required", ErrBrowserAPIInvalid)
	}
	row := s.db.QueryRowContext(ctx, `
INSERT INTO browser_api_sessions (account_id, profile_id, container_name, status, client_addr, expires_at)
VALUES ($1, $2, $3, 'starting', $4, $5)
RETURNING id, account_id, profile_id, '', container_name, status, client_addr, started_at,
          expires_at, ended_at, cdp_bytes_in, cdp_bytes_out, request_count, last_error, updated_at`,
		accountID, profileRowID, strings.TrimSpace(containerName), clientAddr, expiresAt)
	sess, err := scanBrowserAPISession(row)
	if browserAPIUniqueViolation(err) {
		return BrowserAPISession{}, ErrBrowserAPIProfileLocked
	}
	if browserAPIForeignKeyViolation(err) {
		return BrowserAPISession{}, ErrBrowserAPINotFound
	}
	return sess, err
}

// MarkBrowserAPISessionActive transitions a started session to active.
func (s *BrowserAPIStore) MarkBrowserAPISessionActive(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE browser_api_sessions SET status='active' WHERE id=$1 AND status='starting'`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrBrowserAPINotFound
	}
	return nil
}

// FinishBrowserAPISession marks a live session terminal and rolls its CDP
// counters into the profile totals in one transaction. Repeating the call is
// a no-op because the UPDATE only matches starting/active rows.
func (s *BrowserAPIStore) FinishBrowserAPISession(ctx context.Context, id int64, status string, bytesIn, bytesOut, requests int64, lastErr string) error {
	switch status {
	case BrowserAPISessionEnded, BrowserAPISessionExpired, BrowserAPISessionFailed:
	default:
		return fmt.Errorf("%w: invalid terminal session status %q", ErrBrowserAPIInvalid, status)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var accountID, profileRowID int64
	err = tx.QueryRowContext(ctx, `
UPDATE browser_api_sessions
SET status=$2, ended_at=now(), cdp_bytes_in=$3, cdp_bytes_out=$4, request_count=$5,
    last_error=$6, updated_at=now()
WHERE id=$1 AND status IN ('starting','active')
RETURNING account_id, profile_id`, id, status, bytesIn, bytesOut, requests, strings.TrimSpace(lastErr)).Scan(&accountID, &profileRowID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
UPDATE browser_api_profiles
SET cdp_bytes_in=cdp_bytes_in+$3, cdp_bytes_out=cdp_bytes_out+$4,
    request_count=request_count+$5, last_used_at=now()
WHERE id=$2 AND account_id=$1`, accountID, profileRowID, bytesIn, bytesOut, requests)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// ListLiveBrowserAPISessions returns sessions that still hold a profile lock.
func (s *BrowserAPIStore) ListLiveBrowserAPISessions(ctx context.Context) ([]BrowserAPISession, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+browserAPISessionColumns+`
FROM browser_api_sessions s LEFT JOIN browser_api_profiles p ON p.id=s.profile_id
WHERE s.status IN ('starting','active') ORDER BY s.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]BrowserAPISession, 0)
	for rows.Next() {
		sess, err := scanBrowserAPISession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// ListBrowserAPISessions returns recent sessions, newest first.
func (s *BrowserAPIStore) ListBrowserAPISessions(ctx context.Context, limit int) ([]BrowserAPISession, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+browserAPISessionColumns+`
FROM browser_api_sessions s LEFT JOIN browser_api_profiles p ON p.id=s.profile_id
ORDER BY s.id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]BrowserAPISession, 0)
	for rows.Next() {
		sess, err := scanBrowserAPISession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// CountLiveBrowserAPISessions reports how many profile locks are currently held.
func (s *BrowserAPIStore) CountLiveBrowserAPISessions(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM browser_api_sessions WHERE status IN ('starting','active')`).Scan(&n)
	return n, err
}
