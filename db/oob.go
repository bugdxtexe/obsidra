package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// OOB (out-of-band) collaboration.
//
// The proof for a blind vulnerability is not in the response: it is that the target
// called back. A token is minted per attempt, embedded in a payload, and every request
// that arrives on the public callback path is recorded against the task that minted it.
// Without this, blind SSRF/XXE/RCE can only be reported on suspicion.

// OOBToken is one minted callback token.
type OOBToken struct {
	Token     string     `json:"token"`
	TaskID    int64      `json:"task_id"`
	Purpose   string     `json:"purpose,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// OOBHit is one recorded callback.
type OOBHit struct {
	ID         int64             `json:"id"`
	Token      string            `json:"token"`
	TaskID     int64             `json:"task_id"`
	Proto      string            `json:"proto"`
	Method     string            `json:"method,omitempty"`
	Host       string            `json:"host,omitempty"`
	Path       string            `json:"path,omitempty"`
	RemoteAddr string            `json:"remote_addr,omitempty"`
	UserAgent  string            `json:"user_agent,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	ReceivedAt time.Time         `json:"received_at"`
}

// ErrOOBTokenUnknown is returned when a token does not exist (or expired). Callers
// answer the callback identically for unknown tokens so the endpoint is not an oracle.
var ErrOOBTokenUnknown = errors.New("oob: unknown or expired token")

// NewOOBToken mints a token for a task, optionally expiring. 16 random bytes make the
// token unguessable: a target that could enumerate it would let anyone inject evidence
// into the task.
func (d *DB) NewOOBToken(ctx context.Context, taskID int64, purpose string, ttl time.Duration) (*OOBToken, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	tok := &OOBToken{Token: hex.EncodeToString(raw), TaskID: taskID, Purpose: purpose}
	if ttl > 0 {
		exp := time.Now().Add(ttl)
		tok.ExpiresAt = &exp
	}
	if err := d.QueryRowContext(ctx, `
INSERT INTO oob_tokens (token, task_id, purpose, expires_at) VALUES ($1,$2,$3,$4)
RETURNING created_at`, tok.Token, tok.TaskID, tok.Purpose, tok.ExpiresAt).Scan(&tok.CreatedAt); err != nil {
		return nil, err
	}
	return tok, nil
}

// ResolveOOBToken returns the token row when it exists and has not expired.
func (d *DB) ResolveOOBToken(ctx context.Context, token string) (*OOBToken, error) {
	var t OOBToken
	var expires sql.NullTime
	err := d.QueryRowContext(ctx, `
SELECT token, task_id, purpose, created_at, expires_at FROM oob_tokens WHERE token=$1`, token).
		Scan(&t.Token, &t.TaskID, &t.Purpose, &t.CreatedAt, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrOOBTokenUnknown
	}
	if err != nil {
		return nil, err
	}
	if expires.Valid {
		t.ExpiresAt = &expires.Time
		if time.Now().After(expires.Time) {
			return nil, ErrOOBTokenUnknown
		}
	}
	return &t, nil
}

// RecordOOBHit stores one callback against the token's task. The task id is read from
// the token row, never from the caller, so a hit cannot be filed under another task.
func (d *DB) RecordOOBHit(ctx context.Context, token string, hit OOBHit) (*OOBHit, error) {
	headers, err := json.Marshal(hit.Headers)
	if err != nil {
		return nil, err
	}
	if hit.Proto == "" {
		hit.Proto = "http"
	}
	err = d.QueryRowContext(ctx, `
INSERT INTO oob_hits (token, task_id, proto, method, host, path, remote_addr, user_agent, headers, body)
SELECT $1, t.task_id, $2, $3, $4, $5, $6, $7, $8::jsonb, $9
FROM oob_tokens t
WHERE t.token = $1 AND (t.expires_at IS NULL OR t.expires_at > now())
RETURNING id, task_id, received_at`,
		token, hit.Proto, hit.Method, hit.Host, hit.Path, hit.RemoteAddr, hit.UserAgent, string(headers), hit.Body).
		Scan(&hit.ID, &hit.TaskID, &hit.ReceivedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrOOBTokenUnknown
	}
	if err != nil {
		return nil, err
	}
	hit.Token = token
	return &hit, nil
}

// ListOOBHits returns a task's callbacks, newest first, optionally limited to one token
// and to hits newer than afterID. afterID is what makes "wait for a new hit" cheap: the
// caller keeps the highest id it has seen.
// OOBSelfTestUserAgent is the user agent oob_create sends when it probes the
// configured callback URL once to check that hits are actually recorded by
// this deployment. Hits carrying it are never shown as target callbacks.
const OOBSelfTestUserAgent = "obsidra-oob-selftest"

func (d *DB) ListOOBHits(ctx context.Context, taskID int64, token string, afterID int64, limit int) ([]OOBHit, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, token, task_id, proto, method, host, path, remote_addr, user_agent, headers, body, received_at
FROM oob_hits
WHERE task_id=$1 AND ($2='' OR token=$2) AND id > $3
ORDER BY id DESC LIMIT $4`, taskID, token, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OOBHit{}
	dec := decodeDiscarder{op: "ListOOBHits headers"}
	for rows.Next() {
		var h OOBHit
		var headers []byte
		if err := rows.Scan(&h.ID, &h.Token, &h.TaskID, &h.Proto, &h.Method, &h.Host, &h.Path,
			&h.RemoteAddr, &h.UserAgent, &headers, &h.Body, &h.ReceivedAt); err != nil {
			return nil, err
		}
		if len(headers) > 0 {
			dec.note(json.Unmarshal(headers, &h.Headers))
		}
		out = append(out, h)
	}
	dec.flush()
	return out, rows.Err()
}
