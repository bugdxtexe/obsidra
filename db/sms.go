package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrSMSAccountNotFound = errors.New("sms account not found")
	ErrSMSAccountBusy     = errors.New("sms account is leased by another task")
	ErrSMSAccountDisabled = errors.New("sms account is disabled")
	ErrSMSAccountConflict = errors.New("an sms account with this project_id and resource_id already exists")
)

// SMSAccount is a provider-owned inbound SMS number (Photon read-only).
type SMSAccount struct {
	ID            int64      `json:"id"`
	Provider      string     `json:"provider"`
	Label         string     `json:"label"`
	PhoneE164     string     `json:"phone_e164"`
	ProjectID     string     `json:"project_id"`
	ResourceID    string     `json:"resource_id"`
	Enabled       bool       `json:"enabled"`
	LastSyncAt    *time.Time `json:"last_sync_at,omitempty"`
	LastSyncError string     `json:"last_sync_error,omitempty"`
	BoundTaskID   *int64     `json:"bound_task_id,omitempty"`
	BoundUntil    *time.Time `json:"bound_until,omitempty"`
	CreatedAt     time.Time  `json:"-"`
	UpdatedAt     time.Time  `json:"-"`
}

// SMSMessage is one cached inbound message. Body holds plaintext in Go values;
// it is encrypted at rest in PostgreSQL when a master key is configured.
type SMSMessage struct {
	ID                int64      `json:"id"`
	AccountID         int64      `json:"account_id"`
	ProviderMsgID     string     `json:"message_id"`
	Platform          string     `json:"platform"`
	Direction         string     `json:"direction"`
	Sender            string     `json:"sender"`
	Recipient         string     `json:"recipient"`
	Body              string     `json:"body"`
	ContentType       string     `json:"content_type"`
	Status            string     `json:"status"`
	ThreadID          string     `json:"thread_id,omitempty"`
	ProviderCreatedAt *time.Time `json:"provider_created_at,omitempty"`
	ReceivedAt        *time.Time `json:"received_at,omitempty"`
	FetchedAt         time.Time  `json:"fetched_at,omitempty"`
}

// SMSAccountBinding is one active or historical task lease on an SMS account.
type SMSAccountBinding struct {
	ID         int64      `json:"id"`
	AccountID  int64      `json:"account_id"`
	TaskID     int64      `json:"task_id"`
	Owner      string     `json:"owner"`
	ExpiresAt  time.Time  `json:"expires_at"`
	ReleasedAt *time.Time `json:"released_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// SMSMessageFilter narrows a message list. BodyContains is applied after
// decryption because message bodies are sealed at rest.
type SMSMessageFilter struct {
	SenderContains string
	BodyContains   string
	AfterID        int64
}

// ReleaseExpiredSMSBindings marks expired active leases released so the partial
// unique index (one active binding per account) cannot block a fresh claim.
func (d *DB) ReleaseExpiredSMSBindings(ctx context.Context) error {
	_, err := d.ExecContext(ctx, `UPDATE sms_task_bindings
SET released_at=now(), updated_at=now()
WHERE released_at IS NULL AND expires_at <= now()`)
	return err
}

func scanSMSAccount(sc interface{ Scan(...any) error }) (*SMSAccount, error) {
	var a SMSAccount
	var lastSync, boundUntil sql.NullTime
	var boundTask sql.NullInt64
	if err := sc.Scan(&a.ID, &a.Provider, &a.Label, &a.PhoneE164, &a.ProjectID, &a.ResourceID,
		&a.Enabled, &lastSync, &a.LastSyncError, &a.CreatedAt, &a.UpdatedAt, &boundTask, &boundUntil); err != nil {
		return nil, err
	}
	if lastSync.Valid {
		v := lastSync.Time
		a.LastSyncAt = &v
	}
	if boundTask.Valid {
		v := boundTask.Int64
		a.BoundTaskID = &v
	}
	if boundUntil.Valid {
		v := boundUntil.Time
		a.BoundUntil = &v
	}
	return &a, nil
}

const smsAccountCols = `a.id, a.provider, a.label, a.phone_e164, a.project_id, a.resource_id,
	a.enabled, a.last_sync_at, a.last_sync_error, a.created_at, a.updated_at,
	b.task_id, b.expires_at`

const smsAccountFrom = `FROM sms_accounts a
LEFT JOIN sms_task_bindings b ON b.account_id = a.id AND b.released_at IS NULL`

// ListSMSAccounts returns every account with its current lease (if any).
func (d *DB) ListSMSAccounts(ctx context.Context) ([]*SMSAccount, error) {
	if err := d.ReleaseExpiredSMSBindings(ctx); err != nil {
		return nil, err
	}
	rows, err := d.QueryContext(ctx, `SELECT `+smsAccountCols+` `+smsAccountFrom+` ORDER BY a.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*SMSAccount
	for rows.Next() {
		a, err := scanSMSAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetSMSAccount reads one account and its current lease.
func (d *DB) GetSMSAccount(ctx context.Context, id int64) (*SMSAccount, error) {
	if id <= 0 {
		return nil, ErrSMSAccountNotFound
	}
	if err := d.ReleaseExpiredSMSBindings(ctx); err != nil {
		return nil, err
	}
	a, err := scanSMSAccount(d.QueryRowContext(ctx, `SELECT `+smsAccountCols+` `+smsAccountFrom+` WHERE a.id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSMSAccountNotFound
	}
	return a, err
}

// SaveSMSAccount inserts or updates a provider number. Provider coordinates are
// unique per provider so duplicate rows cannot split one number's inbox.
func (d *DB) SaveSMSAccount(ctx context.Context, a *SMSAccount) error {
	if a == nil {
		return fmt.Errorf("sms account is required")
	}
	a.Provider = strings.TrimSpace(a.Provider)
	if a.Provider == "" {
		a.Provider = "photon"
	}
	a.Label = strings.TrimSpace(a.Label)
	a.PhoneE164 = strings.TrimSpace(a.PhoneE164)
	a.ProjectID = strings.TrimSpace(a.ProjectID)
	a.ResourceID = strings.TrimSpace(a.ResourceID)
	if a.Label == "" || a.ProjectID == "" || a.ResourceID == "" {
		return fmt.Errorf("label, project_id and resource_id are required")
	}
	if a.ID == 0 {
		err := d.QueryRowContext(ctx, `INSERT INTO sms_accounts(provider,label,phone_e164,project_id,resource_id,enabled)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
			a.Provider, a.Label, a.PhoneE164, a.ProjectID, a.ResourceID, a.Enabled).Scan(&a.ID)
		if isUniqueViolation(err) {
			return ErrSMSAccountConflict
		}
		return err
	}
	res, err := d.ExecContext(ctx, `UPDATE sms_accounts
SET label=$2, phone_e164=$3, project_id=$4, resource_id=$5, enabled=$6
WHERE id=$1`, a.ID, a.Label, a.PhoneE164, a.ProjectID, a.ResourceID, a.Enabled)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrSMSAccountConflict
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrSMSAccountNotFound
	}
	return nil
}

// DeleteSMSAccount removes an account; messages and bindings cascade.
func (d *DB) DeleteSMSAccount(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM sms_accounts WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrSMSAccountNotFound
	}
	return nil
}

// UpdateSMSSyncState records the latest sync outcome. last_sync_at is a success
// watermark: failed attempts only set last_sync_error so incremental syncs never
// skip messages that arrived around a failure.
func (d *DB) UpdateSMSSyncState(ctx context.Context, id int64, at time.Time, errMsg string) error {
	errMsg = strings.TrimSpace(errMsg)
	if runes := []rune(errMsg); len(runes) > 800 {
		errMsg = string(runes[:800])
	}
	if errMsg != "" {
		_, err := d.ExecContext(ctx, `UPDATE sms_accounts SET last_sync_error=$2 WHERE id=$1`, id, errMsg)
		return err
	}
	_, err := d.ExecContext(ctx, `UPDATE sms_accounts SET last_sync_at=$2, last_sync_error='' WHERE id=$1`, id, at)
	return err
}

// UpsertSMSMessages stores provider messages idempotently. Bodies are sealed at
// rest through the DB master-key helper (unchanged when encryption is off).
func (d *DB) UpsertSMSMessages(ctx context.Context, accountID int64, msgs []SMSMessage) (int, error) {
	if accountID <= 0 {
		return 0, ErrSMSAccountNotFound
	}
	if len(msgs) == 0 {
		return 0, nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	count := 0
	for _, m := range msgs {
		msgID := strings.TrimSpace(m.ProviderMsgID)
		if msgID == "" {
			continue
		}
		body := m.Body
		if body != "" {
			sealed, serr := d.encryptStored(body)
			if serr != nil {
				return 0, fmt.Errorf("encrypt sms body: %w", serr)
			}
			body = sealed
		}
		direction := m.Direction
		if direction == "" {
			direction = "received"
		}
		platform := m.Platform
		if platform == "" {
			platform = "sms"
		}
		contentType := m.ContentType
		if contentType == "" {
			contentType = "text"
		}
		_, ierr := tx.ExecContext(ctx, `
INSERT INTO sms_messages(account_id, provider_msg_id, platform, direction, sender, recipient, body,
  content_type, status, thread_id, provider_created_at, received_at, fetched_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now())
ON CONFLICT (account_id, provider_msg_id) DO UPDATE SET
  platform=EXCLUDED.platform,
  direction=EXCLUDED.direction,
  sender=COALESCE(NULLIF(EXCLUDED.sender,''), sms_messages.sender),
  recipient=COALESCE(NULLIF(EXCLUDED.recipient,''), sms_messages.recipient),
  body=COALESCE(NULLIF(EXCLUDED.body,''), sms_messages.body),
  content_type=EXCLUDED.content_type,
  status=EXCLUDED.status,
  thread_id=EXCLUDED.thread_id,
  provider_created_at=COALESCE(EXCLUDED.provider_created_at, sms_messages.provider_created_at),
  received_at=COALESCE(EXCLUDED.received_at, sms_messages.received_at),
  fetched_at=now()`,
			accountID, msgID, platform, direction, m.Sender, m.Recipient, body,
			contentType, m.Status, m.ThreadID, m.ProviderCreatedAt, m.ReceivedAt)
		if ierr != nil {
			return 0, ierr
		}
		count++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}

func (d *DB) scanSMSMessage(sc interface{ Scan(...any) error }) (*SMSMessage, error) {
	var m SMSMessage
	var created, received, fetched sql.NullTime
	var body string
	if err := sc.Scan(&m.ID, &m.AccountID, &m.ProviderMsgID, &m.Platform, &m.Direction,
		&m.Sender, &m.Recipient, &body, &m.ContentType, &m.Status, &m.ThreadID,
		&created, &received, &fetched); err != nil {
		return nil, err
	}
	plain, err := d.decryptStored(body)
	if err != nil {
		return nil, fmt.Errorf("decrypt sms body: %w", err)
	}
	m.Body = plain
	if created.Valid {
		v := created.Time
		m.ProviderCreatedAt = &v
	}
	if received.Valid {
		v := received.Time
		m.ReceivedAt = &v
	}
	if fetched.Valid {
		m.FetchedAt = fetched.Time
	}
	return &m, nil
}

const smsMessageCols = `id, account_id, provider_msg_id, platform, direction, sender, recipient, body,
	content_type, status, thread_id, provider_created_at, received_at, fetched_at`

// ListSMSMessages returns cached messages newest-first, optionally filtered by
// sender and body substring. Body filtering happens after decryption.
func (d *DB) ListSMSMessages(ctx context.Context, accountID int64, filter SMSMessageFilter, limit int) ([]SMSMessage, error) {
	if accountID <= 0 {
		return nil, ErrSMSAccountNotFound
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	args := []any{accountID}
	where := `WHERE account_id=$1`
	if filter.AfterID > 0 {
		args = append(args, filter.AfterID)
		where += fmt.Sprintf(` AND id > $%d`, len(args))
	}
	if sender := strings.TrimSpace(filter.SenderContains); sender != "" {
		args = append(args, "%"+sender+"%")
		where += fmt.Sprintf(` AND sender ILIKE $%d`, len(args))
	}
	order := `ORDER BY COALESCE(received_at, provider_created_at, fetched_at) DESC NULLS LAST, id DESC`
	if filter.AfterID > 0 {
		order = `ORDER BY id DESC`
	}
	out := make([]SMSMessage, 0, limit)
	bodyFilter := strings.TrimSpace(filter.BodyContains)

	// Body text is encrypted at rest, so it cannot be filtered in SQL. When no
	// body filter is requested, a single bounded query is enough. When a body
	// filter is requested, page through decrypted rows until `limit` matches are
	// found; a hard scan cap keeps a sparse filter from reading forever, and
	// hitting it is reported instead of silently returning an empty inbox.
	if bodyFilter == "" {
		args = append(args, limit)
		rows, err := d.QueryContext(ctx, `SELECT `+smsMessageCols+` FROM sms_messages `+where+` `+order+
			fmt.Sprintf(` LIMIT $%d`, len(args)), args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			m, serr := d.scanSMSMessage(rows)
			if serr != nil {
				return nil, serr
			}
			out = append(out, *m)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return out, nil
	}

	const (
		bodyScanPageSize = 200
		bodyScanMaxRows  = 10000
	)
	needle := strings.ToLower(bodyFilter)
	scanned := 0
	for {
		pageArgs := append([]any(nil), args...)
		pageArgs = append(pageArgs, bodyScanPageSize, scanned)
		pageQuery := `SELECT ` + smsMessageCols + ` FROM sms_messages ` + where + ` ` + order +
			fmt.Sprintf(` LIMIT $%d OFFSET $%d`, len(pageArgs)-1, len(pageArgs))
		rows, err := d.QueryContext(ctx, pageQuery, pageArgs...)
		if err != nil {
			return nil, err
		}
		pageRows := 0
		for rows.Next() {
			pageRows++
			scanned++
			m, serr := d.scanSMSMessage(rows)
			if serr != nil {
				rows.Close()
				return nil, serr
			}
			if !strings.Contains(strings.ToLower(m.Body), needle) {
				continue
			}
			out = append(out, *m)
			if len(out) >= limit {
				rows.Close()
				return out, nil
			}
		}
		rerr := rows.Err()
		rows.Close()
		if rerr != nil {
			return nil, rerr
		}
		if pageRows < bodyScanPageSize {
			return out, nil
		}
		if scanned >= bodyScanMaxRows {
			return nil, fmt.Errorf("body filter scanned %d messages without reaching %d matches; narrow sender_contains or inspect the messages view", bodyScanMaxRows, limit)
		}
	}
}

// GetSMSMessageByProviderID reads one message by Photon's message id.
func (d *DB) GetSMSMessageByProviderID(ctx context.Context, accountID int64, msgID string) (*SMSMessage, error) {
	msgID = strings.TrimSpace(msgID)
	if accountID <= 0 || msgID == "" {
		return nil, sql.ErrNoRows
	}
	m, err := d.scanSMSMessage(d.QueryRowContext(ctx, `SELECT `+smsMessageCols+` FROM sms_messages WHERE account_id=$1 AND provider_msg_id=$2`, accountID, msgID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sql.ErrNoRows
	}
	return m, err
}

// LatestSMSMessageID returns the highest local row id cached for an account (0
// when empty); sms_inbox wait uses it as the watermark for new messages.
func (d *DB) LatestSMSMessageID(ctx context.Context, accountID int64) (int64, error) {
	var id sql.NullInt64
	if err := d.QueryRowContext(ctx, `SELECT MAX(id) FROM sms_messages WHERE account_id=$1`, accountID).Scan(&id); err != nil {
		return 0, err
	}
	if id.Valid {
		return id.Int64, nil
	}
	return 0, nil
}

// ClaimSMSAccount leases one account to one task. A task already holding the
// lease renews it; another task gets ErrSMSAccountBusy. The per-account
// advisory lock plus partial unique index make concurrent claims deterministic.
func (d *DB) ClaimSMSAccount(ctx context.Context, accountID, taskID int64, owner string, ttl time.Duration) (*SMSAccountBinding, error) {
	if accountID <= 0 || taskID <= 0 {
		return nil, fmt.Errorf("account_id and task context are required")
	}
	if ttl <= 0 {
		ttl = 6 * time.Hour
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1)::bigint)`, fmt.Sprintf("obsidra:sms:task:%d", taskID)); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1)::bigint)`, fmt.Sprintf("obsidra:sms:account:%d", accountID)); err != nil {
		return nil, err
	}
	var enabled bool
	err = tx.QueryRowContext(ctx, `SELECT enabled FROM sms_accounts WHERE id=$1 FOR UPDATE`, accountID).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSMSAccountNotFound
	}
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, ErrSMSAccountDisabled
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sms_task_bindings SET released_at=now(), updated_at=now()
WHERE account_id=$1 AND released_at IS NULL AND expires_at <= now()`, accountID); err != nil {
		return nil, err
	}
	var b SMSAccountBinding
	var released sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT id, account_id, task_id, owner, expires_at, released_at, created_at
FROM sms_task_bindings WHERE account_id=$1 AND released_at IS NULL FOR UPDATE`, accountID).
		Scan(&b.ID, &b.AccountID, &b.TaskID, &b.Owner, &b.ExpiresAt, &released, &b.CreatedAt)
	if err == nil {
		if b.TaskID != taskID {
			return nil, ErrSMSAccountBusy
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sms_task_bindings SET released_at=now(), updated_at=now()
WHERE task_id=$1 AND account_id<>$2 AND released_at IS NULL`, taskID, accountID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sms_task_bindings
SET owner=$2, expires_at=now() + make_interval(secs => $3), updated_at=now() WHERE id=$1`, b.ID, owner, ttl.Seconds()); err != nil {
			return nil, err
		}
		b.Owner = owner
		b.ExpiresAt = time.Now().Add(ttl)
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return &b, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// One task holds at most one account lease: switching numbers releases the
	// previous account so another task can claim it.
	if _, err := tx.ExecContext(ctx, `UPDATE sms_task_bindings SET released_at=now(), updated_at=now()
WHERE task_id=$1 AND account_id<>$2 AND released_at IS NULL`, taskID, accountID); err != nil {
		return nil, err
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO sms_task_bindings(account_id, task_id, owner, expires_at)
VALUES ($1,$2,$3, now() + make_interval(secs => $4))
RETURNING id, account_id, task_id, owner, expires_at, released_at, created_at`,
		accountID, taskID, owner, ttl.Seconds()).
		Scan(&b.ID, &b.AccountID, &b.TaskID, &b.Owner, &b.ExpiresAt, &released, &b.CreatedAt)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &b, nil
}

// TouchSMSBinding renews the caller's active lease and reports whether a live
// lease was actually found (false if it expired or was released meanwhile).
func (d *DB) TouchSMSBinding(ctx context.Context, accountID, taskID int64, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = 6 * time.Hour
	}
	res, err := d.ExecContext(ctx, `UPDATE sms_task_bindings
SET expires_at=now() + make_interval(secs => $3), updated_at=now()
WHERE account_id=$1 AND task_id=$2 AND released_at IS NULL AND expires_at > now()`, accountID, taskID, ttl.Seconds())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SMSAccountBoundToTask reports whether the task still owns a live lease on the
// account. Reads re-check this after provider sync so an operator release or
// expiry mid-operation cannot leak another task's inbox.
func (d *DB) SMSAccountBoundToTask(ctx context.Context, accountID, taskID int64) (bool, error) {
	if accountID <= 0 || taskID <= 0 {
		return false, nil
	}
	var bound bool
	err := d.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM sms_task_bindings
		WHERE account_id=$1 AND task_id=$2 AND released_at IS NULL AND expires_at > now()
	)`, accountID, taskID).Scan(&bound)
	return bound, err
}

// ReleaseSMSBinding releases one task's active lane on an account (if present).
func (d *DB) ReleaseSMSBinding(ctx context.Context, accountID, taskID int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE sms_task_bindings SET released_at=now(), updated_at=now()
WHERE account_id=$1 AND task_id=$2 AND released_at IS NULL`, accountID, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ReleaseSMSBindingsForTask releases every active binding held by a task.
func (d *DB) ReleaseSMSBindingsForTask(ctx context.Context, taskID int64) (int64, error) {
	if taskID <= 0 {
		return 0, nil
	}
	res, err := d.ExecContext(ctx, `UPDATE sms_task_bindings SET released_at=now(), updated_at=now()
WHERE task_id=$1 AND released_at IS NULL`, taskID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ReleaseSMSBindingOnAccount is the operator-side release of whichever task
// currently holds an account's lease.
func (d *DB) ReleaseSMSBindingOnAccount(ctx context.Context, accountID int64) (int64, error) {
	if accountID <= 0 {
		return 0, nil
	}
	res, err := d.ExecContext(ctx, `UPDATE sms_task_bindings SET released_at=now(), updated_at=now()
WHERE account_id=$1 AND released_at IS NULL`, accountID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ActiveSMSBindingForTask returns the task's newest active account binding.
func (d *DB) ActiveSMSBindingForTask(ctx context.Context, taskID int64) (*SMSAccount, error) {
	if taskID <= 0 {
		return nil, ErrSMSAccountNotFound
	}
	if err := d.ReleaseExpiredSMSBindings(ctx); err != nil {
		return nil, err
	}
	a, err := scanSMSAccount(d.QueryRowContext(ctx, `SELECT `+smsAccountCols+` `+smsAccountFrom+`
WHERE a.enabled AND b.task_id=$1 AND b.released_at IS NULL AND b.expires_at > now()
ORDER BY b.id DESC LIMIT 1`, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSMSAccountNotFound
	}
	return a, err
}
