package traffic

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ArchiveSnapshot is the portable traffic subset embedded in one task archive.
// Large content-addressed bodies are copied alongside this manifest rather than
// base64-encoded, preserving deduplication and allowing the tar writer to stream.
type ArchiveSnapshot struct {
	Version   int               `json:"version"`
	Exchanges []ArchiveExchange `json:"exchanges"`
	Blobs     []string          `json:"blobs"`
}

type ArchiveExchange struct {
	ID          string `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	ReqLen      int    `json:"req_len"`
	RespLen     int    `json:"resp_len"`
	ReqHead     string `json:"req_head"`
	ReqBody     []byte `json:"req_body,omitempty"`
	ReqBlob     string `json:"req_blob,omitempty"`
	RespHead    string `json:"resp_head"`
	RespBody    []byte `json:"resp_body,omitempty"`
	RespBlob    string `json:"resp_blob,omitempty"`
	ReqUA       string `json:"req_ua,omitempty"`
	TaskID      int64  `json:"task_id,omitempty"`
	DurationMS  int64  `json:"duration_ms,omitempty"`
	// StreamMessages preserves WebSocket/SSE payloads for stream exchanges;
	// ordinary HTTP exchanges leave this empty. PayloadBlob entries are copied
	// through the same content-addressed blob list as request/response bodies.
	StreamMessages []ArchiveStreamMessage `json:"stream_messages,omitempty"`
}

// ArchiveStreamMessage is one bounded WebSocket/SSE message in a portable
// traffic snapshot. Payload is the stored preview (or full inline payload);
// PayloadBlob is the content-addressed hash for an oversized payload.
type ArchiveStreamMessage struct {
	Seq         int64  `json:"seq"`
	TS          int64  `json:"ts"`
	Direction   string `json:"direction"`
	Kind        int    `json:"kind"`
	Event       string `json:"event,omitempty"`
	EventID     string `json:"event_id,omitempty"`
	Retry       int    `json:"retry,omitempty"`
	Size        int    `json:"size"`
	Payload     []byte `json:"payload,omitempty"`
	PayloadBlob string `json:"payload_blob,omitempty"`
	Truncated   bool   `json:"truncated,omitempty"`
}

// ExportHosts writes an exact-host snapshot to dir. TR-19: the writer lock
// covers only the SQLite snapshot (rows, bodies, blob hashes, legacy paths);
// blob bytes and legacy files are read after releasing it — blobs are
// content-addressed and read under the TR-8 index flock so a concurrent GC
// cannot unlink one mid-read.
func (t *Traffic) ExportHosts(hosts []string, dir string) (int64, error) {
	if t == nil || len(hosts) == 0 {
		return 0, nil
	}
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		return 0, err
	}
	unique := uniqueArchiveHosts(hosts)
	placeholders := make([]string, len(unique))
	args := make([]any, len(unique))
	for i, host := range unique {
		placeholders[i] = "?"
		args[i] = host
	}

	snapshot := ArchiveSnapshot{Version: 1}
	blobData := map[string][]byte{}
	legacyPaths := map[string]string{} // exchange ID -> legacy rel path (read outside wmu)
	blobs := map[string]struct{}{}
	if err := func() error {
		t.wmu.Lock()
		defer t.wmu.Unlock()

		rows, err := t.db.Query(`SELECT id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,COALESCE(req_ua,''),COALESCE(task_id,0),COALESCE(duration_ms,0)
FROM exchanges WHERE host IN (`+strings.Join(placeholders, ",")+`) ORDER BY ts,id`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item ArchiveExchange
			var legacyPath string
			if err := rows.Scan(&item.ID, &item.TS, &item.Host, &item.Method, &item.URLTemplate,
				&item.URL, &item.Status, &item.ContentType, &item.ReqLen, &item.RespLen, &legacyPath, &item.ReqUA,
				&item.TaskID, &item.DurationMS); err != nil {
				return err
			}
			var reqBlob, respBlob sql.NullString
			err := t.db.QueryRow(`SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob
FROM exchange_bodies WHERE id=?`, item.ID).Scan(&item.ReqHead, &item.ReqBody, &reqBlob, &item.RespHead, &item.RespBody, &respBlob)
			if errors.Is(err, sql.ErrNoRows) && strings.TrimSpace(legacyPath) != "" {
				legacyPaths[item.ID] = legacyPath // files read after unlock (TR-19)
			} else if err != nil {
				return err
			}
			item.ReqBlob, item.RespBlob = reqBlob.String, respBlob.String
			for _, hash := range []string{item.ReqBlob, item.RespBlob} {
				if hash != "" {
					blobs[hash] = struct{}{}
				}
			}
			streamRows, serr := t.db.Query(`SELECT seq,ts,direction,kind,event,event_id,retry,size,payload,COALESCE(payload_blob,''),truncated
FROM stream_messages WHERE exchange_id=? ORDER BY seq`, item.ID)
			if serr != nil {
				return serr
			}
			for streamRows.Next() {
				var msg ArchiveStreamMessage
				var truncated int
				if err := streamRows.Scan(&msg.Seq, &msg.TS, &msg.Direction, &msg.Kind, &msg.Event, &msg.EventID,
					&msg.Retry, &msg.Size, &msg.Payload, &msg.PayloadBlob, &truncated); err != nil {
					streamRows.Close()
					return err
				}
				msg.Truncated = truncated != 0
				if msg.PayloadBlob != "" {
					blobs[msg.PayloadBlob] = struct{}{}
				}
				item.StreamMessages = append(item.StreamMessages, msg)
			}
			if serr := streamRows.Err(); serr != nil {
				streamRows.Close()
				return serr
			}
			streamRows.Close()
			snapshot.Exchanges = append(snapshot.Exchanges, item)
		}
		return rows.Err()
	}(); err != nil {
		return 0, err
	}

	// Legacy .http files (outside wmu, TR-19), path-validated (TR-21).
	for i := range snapshot.Exchanges {
		item := &snapshot.Exchanges[i]
		legacyPath, ok := legacyPaths[item.ID]
		if !ok {
			continue
		}
		if !filepath.IsLocal(legacyPath) {
			return 0, fmt.Errorf("traffic: invalid legacy path %q for exchange %s", legacyPath, item.ID)
		}
		req, readErr := os.ReadFile(filepath.Join(t.dir, legacyPath, "request.http"))
		if readErr != nil && !os.IsNotExist(readErr) {
			return 0, readErr
		}
		resp, readErr := os.ReadFile(filepath.Join(t.dir, legacyPath, "response.http"))
		if readErr != nil && !os.IsNotExist(readErr) {
			return 0, readErr
		}
		// Legacy request.http/response.http files hold the whole raw message
		// (head, blank line, body). Store them the same way current rows are
		// stored — head and body separately — otherwise the body sits inside
		// req_head, req_body stays empty and a re-imported exchange fails the
		// evidence length/checksum check (body read 0 bytes, expected req_len).
		reqHead, reqBody, err := splitLegacyHTTPMessage(req)
		if err != nil {
			return 0, fmt.Errorf("traffic: split legacy request for %s: %w", item.ID, err)
		}
		respHead, respBody, err := splitLegacyHTTPMessage(resp)
		if err != nil {
			return 0, fmt.Errorf("traffic: split legacy response for %s: %w", item.ID, err)
		}
		item.ReqHead, item.ReqBody = reqHead, reqBody
		item.RespHead, item.RespBody = respHead, respBody
	}

	// Blob bytes (outside wmu, under the cross-instance flock, TR-8/19).
	if len(blobs) > 0 {
		lock, _ := acquireIndexLock(t.dir)
		if lock != nil {
			defer lock.unlock()
		}
		for hash := range blobs {
			source, err := t.blobPath(hash)
			if err != nil {
				return 0, err
			}
			data, err := os.ReadFile(source)
			if err != nil {
				return 0, err
			}
			blobData[hash] = data
			snapshot.Blobs = append(snapshot.Blobs, hash)
		}
	}

	sort.Strings(snapshot.Blobs)
	for _, hash := range snapshot.Blobs {
		if err := os.WriteFile(filepath.Join(dir, "blobs", hash+".bin"), blobData[hash], 0o600); err != nil {
			return 0, err
		}
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), raw, 0o600); err != nil {
		return 0, err
	}
	return int64(len(snapshot.Exchanges)), nil
}

// Import bounds (TR-20). Vars (not consts) so tests can shrink them;
// production defaults are generous but finite: an archive is a snapshot of
// one task's traffic, and an unbounded manifest/blob is a disk-fill vector.
var (
	importMaxExchanges     = 500000
	importMaxManifestBytes = int64(256 << 20)
	importMaxBlobBytes     = int64(2 << 30)
)

// ImportArchive imports only missing exchange IDs. Current hot rows always win,
// and repeated restore attempts are safe after a partial external failure.
// TR-20: manifest/blob sizes are capped, every exchange's blob references are
// validated against the snapshot's blob list BEFORE anything is inserted,
// blob hashing/copying happens outside the writer lock, and imported blobs
// are owner-only (0600 in 0700 dirs, matching the recorder).
func (t *Traffic) ImportArchive(dir string) (int64, error) {
	if t == nil {
		return 0, nil
	}
	manifestPath := filepath.Join(dir, "traffic.json")
	if info, err := os.Stat(manifestPath); err == nil && info.Size() > importMaxManifestBytes {
		return 0, fmt.Errorf("traffic archive manifest too large (%d bytes, cap %d)", info.Size(), importMaxManifestBytes)
	}
	raw, err := os.ReadFile(manifestPath)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if int64(len(raw)) > importMaxManifestBytes {
		return 0, fmt.Errorf("traffic archive manifest too large (%d bytes, cap %d)", len(raw), importMaxManifestBytes)
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return 0, err
	}
	if snapshot.Version != 1 {
		return 0, fmt.Errorf("unsupported traffic archive version %d", snapshot.Version)
	}
	if len(snapshot.Exchanges) > importMaxExchanges {
		return 0, fmt.Errorf("traffic archive has %d exchanges, cap %d", len(snapshot.Exchanges), importMaxExchanges)
	}
	if len(snapshot.Blobs) > importMaxExchanges {
		return 0, fmt.Errorf("traffic archive has %d blobs, cap %d", len(snapshot.Blobs), importMaxExchanges)
	}
	// Backward compatibility for archives written before the legacy split:
	// their req_head/resp_head still contain the whole raw message and the
	// body fields are empty. Recover the body only when its length exactly
	// matches the recorded req_len/resp_len, so a genuine head is never
	// rewritten speculatively.
	for i := range snapshot.Exchanges {
		item := &snapshot.Exchanges[i]
		item.ReqHead, item.ReqBody = repairLegacyArchiveMessage(item.ReqHead, item.ReqBody, item.ReqLen)
		item.RespHead, item.RespBody = repairLegacyArchiveMessage(item.RespHead, item.RespBody, item.RespLen)
	}
	blobSet := make(map[string]struct{}, len(snapshot.Blobs))
	for _, hash := range snapshot.Blobs {
		if !blobHashRe.MatchString(hash) {
			return 0, fmt.Errorf("invalid archived traffic blob %q", hash)
		}
		blobSet[hash] = struct{}{}
	}
	// Validate every exchange's blob references against the snapshot BEFORE
	// copying or inserting anything (TR-20): a phantom reference must not
	// create dangling blob_refs rows.
	for _, item := range snapshot.Exchanges {
		for _, hash := range []string{item.ReqBlob, item.RespBlob} {
			if hash == "" {
				continue
			}
			if !blobHashRe.MatchString(hash) {
				return 0, fmt.Errorf("exchange %s: invalid blob hash %q", item.ID, hash)
			}
			if _, ok := blobSet[hash]; !ok {
				return 0, fmt.Errorf("exchange %s: blob %s not listed in archive snapshot", item.ID, hash)
			}
		}
		for _, msg := range item.StreamMessages {
			if msg.PayloadBlob == "" {
				continue
			}
			if !blobHashRe.MatchString(msg.PayloadBlob) {
				return 0, fmt.Errorf("exchange %s: invalid stream message blob hash %q", item.ID, msg.PayloadBlob)
			}
			if _, ok := blobSet[msg.PayloadBlob]; !ok {
				return 0, fmt.Errorf("exchange %s: stream message blob %s not listed in archive snapshot", item.ID, msg.PayloadBlob)
			}
		}
	}
	// Blob copy + hash verification OUTSIDE the writer lock (TR-20).
	for _, hash := range snapshot.Blobs {
		source := filepath.Join(dir, "blobs", hash+".bin")
		if info, err := os.Stat(source); err != nil {
			return 0, err
		} else if info.Size() > importMaxBlobBytes {
			return 0, fmt.Errorf("traffic blob %s too large (%d bytes, cap %d)", hash, info.Size(), importMaxBlobBytes)
		}
		data, err := os.ReadFile(source)
		if err != nil {
			return 0, err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != hash {
			return 0, fmt.Errorf("traffic blob checksum mismatch: %s", hash)
		}
		destination := filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash+".bin")
		if _, err := os.Stat(destination); os.IsNotExist(err) {
			if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
				return 0, err
			}
			if err := os.WriteFile(destination, data, 0o600); err != nil {
				return 0, err
			}
		}
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	tx, err := t.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var imported int64
	for _, item := range snapshot.Exchanges {
		res, err := tx.Exec(`INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,req_ua,task_id,duration_ms)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?,?,?)`, item.ID, item.TS, item.Host, item.Method, item.URLTemplate,
			item.URL, item.Status, item.ContentType, item.ReqLen, item.RespLen, item.ReqUA, item.TaskID, item.DurationMS)
		if err != nil {
			return imported, err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`, item.ID, item.ReqHead, item.ReqBody, nullIfEmpty(item.ReqBlob),
			item.RespHead, item.RespBody, nullIfEmpty(item.RespBlob)); err != nil {
			return imported, err
		}
		for _, hash := range []string{item.ReqBlob, item.RespBlob} {
			if hash != "" {
				if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, item.ID); err != nil {
					return imported, err
				}
			}
		}
		for _, msg := range item.StreamMessages {
			if _, err := tx.Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, item.ID, msg.Seq, msg.TS, msg.Direction, msg.Kind, msg.Event, msg.EventID,
				msg.Retry, msg.Size, msg.Payload, nullIfEmpty(msg.PayloadBlob), boolInt(msg.Truncated)); err != nil {
				return imported, err
			}
			if msg.PayloadBlob != "" {
				if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, msg.PayloadBlob, item.ID); err != nil {
					return imported, err
				}
			}
		}
		if t.fts {
			var rowID int64
			if err := tx.QueryRow(`SELECT rowid FROM exchanges WHERE id=?`, item.ID).Scan(&rowID); err != nil {
				return imported, err
			}
			reqText := ""
			if reqDec := t.decodeStoredBody(item.ReqHead, item.ReqBody, item.ReqBlob, maxIndexBody); len(reqDec) > 0 &&
				!isBinaryBody(headerValueFromStoredHead(item.ReqHead, "Content-Type"), reqDec) {
				reqText = string(reqDec)
			}
			respText := ""
			if respDec := t.decodeStoredBody(item.RespHead, item.RespBody, item.RespBlob, maxIndexBody); len(respDec) > 0 &&
				!isBinaryBody(item.ContentType, respDec) &&
				!isBinaryBody(headerValueFromStoredHead(item.RespHead, "Content-Type"), respDec) {
				respText = string(respDec)
			}
			content := strings.Join([]string{item.URL, item.ReqHead, reqText, item.RespHead, respText}, "\n")
			if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowID, content); err != nil {
				return imported, err
			}
		}
		imported++
	}
	if err := tx.Commit(); err != nil {
		return imported, err
	}
	if imported > 0 {
		t.invalidateCount()
	}
	return imported, nil
}

func uniqueArchiveHosts(hosts []string) []string {
	seen := make(map[string]struct{}, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}

// splitLegacyHTTPMessage splits a legacy whole-message .http file into the
// stored head (including its final newline, matching current rows) and body.
// The same blank-line rule as splitLegacyEvidence is used so readers and
// exports agree on where the body starts.
func splitLegacyHTTPMessage(raw []byte) (string, []byte, error) {
	if len(raw) == 0 {
		return "", nil, nil
	}
	head, rest, err := splitLegacyEvidence(bytes.NewReader(raw))
	if err != nil {
		return "", nil, err
	}
	body, err := io.ReadAll(rest)
	if err != nil {
		return "", nil, err
	}
	return head, body, nil
}

// repairLegacyArchiveMessage recovers a body that an older exporter left
// inside the head field. It only acts when the trailing bytes after the
// blank-line separator have exactly the recorded length.
func repairLegacyArchiveMessage(head string, body []byte, expectedLen int) (string, []byte) {
	if len(body) != 0 || expectedLen <= 0 || len(head) <= expectedLen {
		return head, body
	}
	splitHead, splitBody, err := splitLegacyHTTPMessage([]byte(head))
	if err != nil || len(splitBody) != expectedLen {
		return head, body
	}
	return splitHead, splitBody
}
