package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Analysis statuses. A record is pending while a run holds it, analyzed when a
// run finished with full coverage, degraded when a run finished with partial
// coverage, and failed when a file-level failure prevented coverage. Degraded
// and failed are honest outcomes; they never masquerade as success.
const (
	JSStatusPending  = "pending"
	JSStatusAnalyzed = "analyzed"
	JSStatusDegraded = "degraded"
	JSStatusFailed   = "failed"
)

// JSFile is the durable identity of one captured JavaScript body. The raw body
// lives in protected storage; this row persists only the pointer, size, content
// hash and representative capture metadata. Duplicate captures of the same body
// under one task collapse onto a single row keyed by (task_id, sha256).
type JSFile struct {
	ID          int64          `json:"id"`
	TaskID      *int64         `json:"task_id,omitempty"`
	URL         string         `json:"url"`
	ContentType string         `json:"content_type"`
	SHA256      string         `json:"sha256"`
	Path        string         `json:"path"`
	Bytes       int64          `json:"bytes"`
	Status      int            `json:"status"`
	Metadata    map[string]any `json:"metadata"`
	// URLs lists every URL this body was captured from, newest upsert included. One
	// body is often served under several names; URL keeps the most recent one for
	// compatibility, URLs is the set.
	URLs       []string  `json:"urls"`
	CapturedAt time.Time `json:"captured_at"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// JSAnalysisRecord is one analyzer-version result for one file, keyed by
// (file_id, analyzer, version). Candidate, chunk, secret and sink payloads are
// the public-safe analyzer output: secret findings carry kind, source,
// file:line and a fingerprint, never the value itself.
type JSAnalysisRecord struct {
	ID             int64            `json:"id"`
	FileID         int64            `json:"file_id"`
	Analyzer       string           `json:"analyzer"`
	Version        string           `json:"version"`
	Status         string           `json:"status"`
	Candidates     []map[string]any `json:"candidates"`
	Chunks         []string         `json:"chunks"`
	SecretFindings []map[string]any `json:"secret_findings"`
	Sinks          []map[string]any `json:"sinks"`
	Warnings       []string         `json:"warnings"`
	Counts         map[string]any   `json:"counts"`
	Metadata       map[string]any   `json:"metadata"`
	Error          string           `json:"error"`
	StartedAt      *time.Time       `json:"started_at,omitempty"`
	FinishedAt     *time.Time       `json:"finished_at,omitempty"`
	CreatedAt      time.Time        `json:"created_at"`
	UpdatedAt      time.Time        `json:"updated_at"`
}

// JSStore owns captured JavaScript file identity and per-analyzer results.
type JSStore struct{ db *DB }

// JavaScript returns the JS store backed by d.
func (d *DB) JavaScript() *JSStore { return &JSStore{db: d} }

var jsFileSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

const jsFileColumns = `id, task_id, url, content_type, sha256, path, bytes, status,
metadata::text, urls::text, captured_at, created_at, updated_at`

const jsRecordColumns = `id, file_id, analyzer, version, status, candidates::text, chunks::text,
secret_findings::text, sinks::text, warnings::text, counts::text, metadata::text, error,
started_at, finished_at, created_at, updated_at`

type jsRowScanner interface{ Scan(...any) error }

func jsNullableTaskID(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}

func jsTaskID(value sql.NullInt64) *int64 {
	if !value.Valid {
		return nil
	}
	id := value.Int64
	return &id
}

func jsTime(value sql.NullTime) *time.Time {
	if !value.Valid {
		return nil
	}
	t := value.Time
	return &t
}

func jsMarshalObject(value map[string]any) (string, error) {
	if value == nil {
		value = map[string]any{}
	}
	raw, err := json.Marshal(value)
	return string(raw), err
}

func jsMarshalObjects(value []map[string]any) (string, error) {
	if value == nil {
		value = []map[string]any{}
	}
	raw, err := json.Marshal(value)
	return string(raw), err
}

func jsMarshalStrings(value []string) (string, error) {
	if value == nil {
		value = []string{}
	}
	raw, err := json.Marshal(value)
	return string(raw), err
}

func jsDecodeObject(raw string) (map[string]any, error) {
	value := map[string]any{}
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return nil, err
	}
	return value, nil
}

func jsDecodeObjects(raw string) ([]map[string]any, error) {
	value := []map[string]any{}
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return nil, err
	}
	return value, nil
}

func jsDecodeStrings(raw string) ([]string, error) {
	value := []string{}
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return nil, err
	}
	return value, nil
}

func scanJSFile(scanner jsRowScanner) (JSFile, error) {
	var file JSFile
	var taskID sql.NullInt64
	var metadata, urls string
	if err := scanner.Scan(
		&file.ID, &taskID, &file.URL, &file.ContentType, &file.SHA256, &file.Path,
		&file.Bytes, &file.Status, &metadata, &urls, &file.CapturedAt, &file.CreatedAt, &file.UpdatedAt,
	); err != nil {
		return JSFile{}, err
	}
	if urls != "" {
		if err := json.Unmarshal([]byte(urls), &file.URLs); err != nil {
			return JSFile{}, fmt.Errorf("js store: file aliases: %w", err)
		}
	}
	file.TaskID = jsTaskID(taskID)
	var err error
	if file.Metadata, err = jsDecodeObject(metadata); err != nil {
		return JSFile{}, fmt.Errorf("decode JS file metadata: %w", err)
	}
	return file, nil
}

func scanJSRecord(scanner jsRowScanner) (JSAnalysisRecord, error) {
	var record JSAnalysisRecord
	var startedAt, finishedAt sql.NullTime
	var candidates, chunks, secrets, sinks, warnings, counts, metadata string
	if err := scanner.Scan(
		&record.ID, &record.FileID, &record.Analyzer, &record.Version, &record.Status,
		&candidates, &chunks, &secrets, &sinks, &warnings, &counts, &metadata, &record.Error,
		&startedAt, &finishedAt, &record.CreatedAt, &record.UpdatedAt,
	); err != nil {
		return JSAnalysisRecord{}, err
	}
	record.StartedAt = jsTime(startedAt)
	record.FinishedAt = jsTime(finishedAt)
	var err error
	if record.Candidates, err = jsDecodeObjects(candidates); err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("decode JS analysis candidates: %w", err)
	}
	if record.Chunks, err = jsDecodeStrings(chunks); err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("decode JS analysis chunks: %w", err)
	}
	if record.SecretFindings, err = jsDecodeObjects(secrets); err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("decode JS analysis secret findings: %w", err)
	}
	if record.Sinks, err = jsDecodeObjects(sinks); err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("decode JS analysis sinks: %w", err)
	}
	if record.Warnings, err = jsDecodeStrings(warnings); err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("decode JS analysis warnings: %w", err)
	}
	if record.Counts, err = jsDecodeObject(counts); err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("decode JS analysis counts: %w", err)
	}
	if record.Metadata, err = jsDecodeObject(metadata); err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("decode JS analysis metadata: %w", err)
	}
	return record, nil
}

// PutFile records one captured body. Re-putting the same (task, sha256) is
// idempotent: the representative URL refreshes, a known protected pointer and
// byte count never regress, and metadata merges additively with incoming keys
// winning. Identity columns are never rewritten.
func (s *JSStore) PutFile(file JSFile) (JSFile, error) {
	sha := strings.ToLower(strings.TrimSpace(file.SHA256))
	if !jsFileSHA256Pattern.MatchString(sha) {
		return JSFile{}, errors.New("js store: file content hash is required")
	}
	if strings.TrimSpace(file.URL) == "" {
		return JSFile{}, errors.New("js store: representative url is required")
	}
	if file.TaskID != nil && *file.TaskID <= 0 {
		return JSFile{}, errors.New("js store: invalid task id")
	}
	if file.Bytes < 0 {
		return JSFile{}, errors.New("js store: invalid byte count")
	}
	metadata, err := jsMarshalObject(file.Metadata)
	if err != nil {
		return JSFile{}, fmt.Errorf("js store file metadata: %w", err)
	}
	capturedAt := time.Now().UTC()
	if !file.CapturedAt.IsZero() {
		capturedAt = file.CapturedAt
	}
	return scanJSFile(s.db.QueryRow(`INSERT INTO js_files(
 task_id,url,content_type,sha256,path,bytes,status,metadata,urls,captured_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,jsonb_build_array($2::text),$9)
ON CONFLICT (COALESCE(task_id,0), sha256) DO UPDATE SET
 url=EXCLUDED.url,
 -- Union the alias list instead of replacing it, so a body served under several
 -- URLs keeps all of them. DISTINCT preserves first-seen order poorly but keeps the
 -- set stable, which is what consumers need.
 urls=(
   SELECT jsonb_agg(DISTINCT value ORDER BY value)
   FROM jsonb_array_elements(js_files.urls || EXCLUDED.urls)
 ),
 content_type=COALESCE(NULLIF(EXCLUDED.content_type,''),js_files.content_type),
 path=COALESCE(NULLIF(EXCLUDED.path,''),js_files.path),
 bytes=GREATEST(js_files.bytes,EXCLUDED.bytes),
 status=EXCLUDED.status,
 metadata=js_files.metadata || EXCLUDED.metadata,
 captured_at=GREATEST(js_files.captured_at,EXCLUDED.captured_at)
RETURNING `+jsFileColumns,
		jsNullableTaskID(file.TaskID), file.URL, file.ContentType, sha, file.Path,
		file.Bytes, file.Status, metadata, capturedAt,
	))
}

// PutRecord writes one analyzer result. Re-putting the same
// (file_id, analyzer, version) reprocesses exactly once: the row is updated in
// place, never duplicated. Status must be one of the four analysis statuses.
func (s *JSStore) PutRecord(record JSAnalysisRecord) (JSAnalysisRecord, error) {
	if record.FileID <= 0 {
		return JSAnalysisRecord{}, errors.New("js store: record file id is required")
	}
	if strings.TrimSpace(record.Analyzer) == "" {
		return JSAnalysisRecord{}, errors.New("js store: record analyzer is required")
	}
	switch record.Status {
	case JSStatusPending, JSStatusAnalyzed, JSStatusDegraded, JSStatusFailed:
	default:
		return JSAnalysisRecord{}, errors.New("js store: record status is invalid")
	}
	candidates, err := jsMarshalObjects(record.Candidates)
	if err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("js store record candidates: %w", err)
	}
	chunks, err := jsMarshalStrings(record.Chunks)
	if err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("js store record chunks: %w", err)
	}
	secrets, err := jsMarshalObjects(record.SecretFindings)
	if err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("js store record secret findings: %w", err)
	}
	sinks, err := jsMarshalObjects(record.Sinks)
	if err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("js store record sinks: %w", err)
	}
	warnings, err := jsMarshalStrings(record.Warnings)
	if err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("js store record warnings: %w", err)
	}
	counts, err := jsMarshalObject(record.Counts)
	if err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("js store record counts: %w", err)
	}
	metadata, err := jsMarshalObject(record.Metadata)
	if err != nil {
		return JSAnalysisRecord{}, fmt.Errorf("js store record metadata: %w", err)
	}
	return scanJSRecord(s.db.QueryRow(`INSERT INTO js_analysis_records(
 file_id,analyzer,version,status,candidates,chunks,secret_findings,sinks,warnings,counts,metadata,error,started_at,finished_at)
VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7::jsonb,$8::jsonb,$9::jsonb,$10::jsonb,$11::jsonb,$12,$13,$14)
ON CONFLICT (file_id,analyzer,version) DO UPDATE SET
 status=EXCLUDED.status,
 candidates=EXCLUDED.candidates,
 chunks=EXCLUDED.chunks,
 secret_findings=EXCLUDED.secret_findings,
 sinks=EXCLUDED.sinks,
 warnings=EXCLUDED.warnings,
 counts=EXCLUDED.counts,
 metadata=CASE
   WHEN COALESCE(js_analysis_records.metadata,'{}'::jsonb) ? 'deep_re' OR COALESCE(js_analysis_records.metadata,'{}'::jsonb) ? 'deep_re_failed' THEN
     COALESCE(EXCLUDED.metadata,'{}'::jsonb) || jsonb_strip_nulls(jsonb_build_object(
       'deep_re', COALESCE(EXCLUDED.metadata->'deep_re', js_analysis_records.metadata->'deep_re'),
       'deep_re_failed', COALESCE(EXCLUDED.metadata->'deep_re_failed', js_analysis_records.metadata->'deep_re_failed')))
   ELSE EXCLUDED.metadata
 END,
 error=EXCLUDED.error,
 started_at=EXCLUDED.started_at,
 finished_at=EXCLUDED.finished_at
RETURNING `+jsRecordColumns,
		record.FileID, record.Analyzer, record.Version, record.Status, candidates, chunks,
		secrets, sinks, warnings, counts, metadata, record.Error, record.StartedAt, record.FinishedAt,
	))
}

// Files lists file identities for one task, or global rows when taskID is nil.
func (s *JSStore) Files(taskID *int64) ([]JSFile, error) {
	rows, err := s.db.Query(`SELECT `+jsFileColumns+` FROM js_files
WHERE task_id IS NOT DISTINCT FROM $1 ORDER BY id`, jsNullableTaskID(taskID))
	if err != nil {
		return nil, fmt.Errorf("js store files: %w", err)
	}
	defer rows.Close()
	out := []JSFile{}
	for rows.Next() {
		file, err := scanJSFile(rows)
		if err != nil {
			return nil, fmt.Errorf("js store files: %w", err)
		}
		out = append(out, file)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("js store files: %w", err)
	}
	return out, nil
}

// Records lists every analyzer result retained for one file.
func (s *JSStore) Records(fileID int64) ([]JSAnalysisRecord, error) {
	if fileID <= 0 {
		return nil, errors.New("js store: record file id is required")
	}
	rows, err := s.db.Query(`SELECT `+jsRecordColumns+` FROM js_analysis_records WHERE file_id=$1 ORDER BY id`, fileID)
	if err != nil {
		return nil, fmt.Errorf("js store records: %w", err)
	}
	defer rows.Close()
	out := []JSAnalysisRecord{}
	for rows.Next() {
		record, err := scanJSRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("js store records: %w", err)
		}
		out = append(out, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("js store records: %w", err)
	}
	return out, nil
}
