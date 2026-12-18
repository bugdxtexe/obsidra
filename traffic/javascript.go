package traffic

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const javascriptSniffBytes = 8 * 1024

var javascriptExtensions = map[string]struct{}{
	".js": {}, ".mjs": {}, ".cjs": {}, ".map": {},
}

var javascriptMIMETypes = map[string]struct{}{
	"application/javascript":   {},
	"application/x-javascript": {},
	"application/ecmascript":   {},
	"text/javascript":          {},
	"text/ecmascript":          {},
}

// JSRecord identifies one captured JavaScript source. Duplicate bodies retain
// separate source records while sharing SHA256 and Path.
type JSRecord struct {
	ID          string `json:"id"`
	URL         string `json:"url"`
	ContentType string `json:"content_type"`
	SHA256      string `json:"sha256"`
	Path        string `json:"path"`
	Status      int    `json:"status"`
	Bytes       int64  `json:"bytes"`
	TS          int64  `json:"ts"`
}

// JavaScript returns metadata and streamed hashes for captured JavaScript.
// It does not create files or expose response bodies. Results are ordered
// newest-first; callers that need lossless incremental pagination use
// ExportJavaScriptScopedPage.
func (t *Traffic) JavaScript(ctx context.Context, limit int) ([]JSRecord, error) {
	records, _, err := t.collectJavaScript(ctx, limit, "", false, nil, 0, JavaScriptCursor{}, false)
	return records, err
}

// ExportJavaScript copies captured JavaScript into a protected task directory.
// Each response is consumed and its destination file closed inside ReadEvidence,
// so neither evidence readers nor the traffic writer lock escape this method.
func (t *Traffic) ExportJavaScript(ctx context.Context, limit int, dir string) ([]JSRecord, error) {
	records, _, err := t.collectJavaScript(ctx, limit, dir, true, nil, 0, JavaScriptCursor{}, false)
	return records, err
}

// ExportJavaScriptScoped is ExportJavaScript bounded to one task's world: only
// exchanges whose host is inside hostSuffixes (empty = no host bound) and captured
// at or after sinceTS (0 = no time bound) are candidates. Without this a task on a
// shared recorder analyzes other tasks' JavaScript (and, after a lab restart, the
// PREVIOUS task's poisoned responses on the same hostname).
func (t *Traffic) ExportJavaScriptScoped(ctx context.Context, limit int, dir string, hostSuffixes []string, sinceTS int64) ([]JSRecord, error) {
	records, _, err := t.collectJavaScript(ctx, limit, dir, true, hostSuffixes, sinceTS, JavaScriptCursor{}, false)
	return records, err
}

// JavaScriptCursor is a stable resume position in the recorder's (ts,id)
// ordering. A zero value means "start at the supplied sinceTS floor".
type JavaScriptCursor struct {
	TS int64
	ID string
}

func (c JavaScriptCursor) isSet() bool { return c.TS > 0 || c.ID != "" }

// jsHostScopeSQL builds a LABEL-BOUNDED host predicate for a task's domain
// suffixes. The previous `host LIKE '%suffix'` matched unrelated registrable
// names sharing a suffix (`notin.scope.test`, `notexample.com`) and could even
// import foreign bodies into the protected task directory when a caller did
// not post-filter. A host is in scope only when it equals the suffix or is a
// true subdomain of it (`%.suffix`). Suffixes containing SQL LIKE wildcards are
// refused rather than interpreted, so an unusual scope row cannot broaden the
// export.
func jsHostScopeSQL(hostSuffixes []string) (string, []any) {
	var parts []string
	var args []any
	for _, raw := range hostSuffixes {
		s := strings.ToLower(strings.TrimSpace(raw))
		s = strings.TrimSuffix(strings.TrimPrefix(s, "."), ".")
		if s == "" || strings.ContainsAny(s, "%_*/\\") {
			continue
		}
		parts = append(parts, `(lower(host) = ? OR lower(host) LIKE '%.' || ?)`)
		args = append(args, s, s)
	}
	if len(parts) == 0 {
		return "", nil
	}
	return "(" + strings.Join(parts, ` OR `) + ")", args
}

// JavaScriptPage is one bounded incremental export pass plus the position of
// the last exchange it examined. Callers must persist Cursor only when err is
// nil: an error leaves their previous cursor intact so an unseen candidate is
// never skipped.
type JavaScriptPage struct {
	Records []JSRecord
	Cursor  JavaScriptCursor
}

// ExportJavaScriptScopedPage exports a bounded, oldest-first page of in-scope
// JavaScript candidates after the (ts,id) cursor. The stable ordering lets a
// caller drain older bundles across cycles without a descending timestamp
// watermark skipping past them. It returns an error (and no usable cursor) if
// the page cannot be read completely; the caller must not advance its cursor
// on error.
func (t *Traffic) ExportJavaScriptScopedPage(ctx context.Context, limit int, dir string, hostSuffixes []string, sinceTS int64, after JavaScriptCursor) (JavaScriptPage, error) {
	records, cursor, err := t.collectJavaScript(ctx, limit, dir, true, hostSuffixes, sinceTS, after, true)
	if err != nil {
		return JavaScriptPage{}, err
	}
	return JavaScriptPage{Records: records, Cursor: cursor}, nil
}

// javascriptCandidateSQL is a SQL superset of isJavaScriptCandidate. Candidate
// filtering must happen before the LIMIT so a burst of newer JSON/HTML cannot
// starve older JS bundles; Go still applies isJavaScriptCandidate to every
// returned row. The suffix patterns include query/fragment forms and do not
// match ".json" (the suffix must end the URL or be followed by ? or #).
const javascriptCandidateSQL = `(COALESCE(lower(url),'') LIKE '%.js' OR COALESCE(lower(url),'') LIKE '%.js?%' OR COALESCE(lower(url),'') LIKE '%.js#%'
 OR COALESCE(lower(url),'') LIKE '%.mjs' OR COALESCE(lower(url),'') LIKE '%.mjs?%' OR COALESCE(lower(url),'') LIKE '%.mjs#%'
 OR COALESCE(lower(url),'') LIKE '%.cjs' OR COALESCE(lower(url),'') LIKE '%.cjs?%' OR COALESCE(lower(url),'') LIKE '%.cjs#%'
 OR COALESCE(lower(url),'') LIKE '%.map' OR COALESCE(lower(url),'') LIKE '%.map?%' OR COALESCE(lower(url),'') LIKE '%.map#%'
 OR COALESCE(lower(content_type),'') LIKE '%javascript%' OR COALESCE(lower(content_type),'') LIKE '%ecmascript%')`

// maxScopedExchangeCursor returns the newest exchange in the scope/time range.
// Incremental pages use it as a fallback when the filtered query matched no
// candidate at all, so the next cycle does not rescan the same empty range.
func (t *Traffic) maxScopedExchangeCursor(ctx context.Context, hostSuffixes []string, sinceTS int64) (JavaScriptCursor, error) {
	query := `SELECT ts,id FROM exchanges`
	var conds []string
	var args []any
	if hostScope, hostArgs := jsHostScopeSQL(hostSuffixes); hostScope != "" {
		conds = append(conds, hostScope)
		args = append(args, hostArgs...)
	}
	if sinceTS > 0 {
		conds = append(conds, `ts >= ?`)
		args = append(args, sinceTS)
	}
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, ` AND `)
	}
	query += ` ORDER BY ts DESC,id DESC LIMIT 1`
	rows, err := t.db.QueryContext(ctx, query, args...)
	if err != nil {
		if ctx.Err() != nil {
			return JavaScriptCursor{}, ctx.Err()
		}
		return JavaScriptCursor{}, errors.New("traffic javascript: query exchange cursor boundary")
	}
	defer rows.Close()
	var cursor JavaScriptCursor
	if rows.Next() {
		if err := rows.Scan(&cursor.TS, &cursor.ID); err != nil {
			return JavaScriptCursor{}, errors.New("traffic javascript: read exchange cursor boundary")
		}
	}
	if err := rows.Err(); err != nil {
		if ctx.Err() != nil {
			return JavaScriptCursor{}, ctx.Err()
		}
		return JavaScriptCursor{}, errors.New("traffic javascript: read exchange cursor boundary")
	}
	return cursor, nil
}

func (t *Traffic) collectJavaScript(ctx context.Context, limit int, dir string, export bool, hostSuffixes []string, sinceTS int64, after JavaScriptCursor, ascending bool) ([]JSRecord, JavaScriptCursor, error) {
	if t == nil || t.db == nil {
		return nil, JavaScriptCursor{}, errors.New("traffic javascript: recording storage is unavailable")
	}
	if limit <= 0 {
		limit = 100
	}
	if export {
		if err := prepareJavaScriptDestination(dir); err != nil {
			return nil, JavaScriptCursor{}, err
		}
	}

	query := `SELECT id,url,content_type,status,ts FROM exchanges`
	var conds []string
	var args []any
	if hostScope, hostArgs := jsHostScopeSQL(hostSuffixes); hostScope != "" {
		conds = append(conds, hostScope)
		args = append(args, hostArgs...)
	}
	if sinceTS > 0 {
		conds = append(conds, `ts >= ?`)
		args = append(args, sinceTS)
	}
	conds = append(conds, javascriptCandidateSQL)
	if ascending && after.isSet() {
		conds = append(conds, `(ts > ? OR (ts = ? AND id > ?))`)
		args = append(args, after.TS, after.TS, after.ID)
	}
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, ` AND `)
	}
	// TR-9: bound the candidate scan. Candidate filtering now runs in SQL, so
	// the sweep is spent on JS candidates rather than unrelated JSON/API
	// traffic. Ascending pages resume from the cursor after the last examined
	// candidate, so a capped sweep cannot permanently lose older bundles.
	sweep := limit * 8
	if sweep < limit {
		sweep = limit
	}
	if sweep > 10000 {
		sweep = 10000
	}
	if ascending {
		query += ` ORDER BY ts ASC,id ASC LIMIT ?`
	} else {
		query += ` ORDER BY ts DESC,id DESC LIMIT ?`
	}
	args = append(args, sweep)
	rows, err := t.db.QueryContext(ctx, query, args...)
	if err != nil {
		if ctx.Err() != nil {
			return nil, JavaScriptCursor{}, ctx.Err()
		}
		return nil, JavaScriptCursor{}, errors.New("traffic javascript: query exchange index")
	}
	var candidates []JSRecord
	var lastQueried JavaScriptCursor
	for rows.Next() {
		var record JSRecord
		if err := rows.Scan(&record.ID, &record.URL, &record.ContentType, &record.Status, &record.TS); err != nil {
			rows.Close()
			return nil, JavaScriptCursor{}, errors.New("traffic javascript: read exchange index")
		}
		lastQueried = JavaScriptCursor{TS: record.TS, ID: record.ID}
		if isJavaScriptCandidate(record.URL, record.ContentType) {
			candidates = append(candidates, record)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		if ctx.Err() != nil {
			return nil, JavaScriptCursor{}, ctx.Err()
		}
		return nil, JavaScriptCursor{}, errors.New("traffic javascript: read exchange index")
	}
	if err := rows.Close(); err != nil {
		return nil, JavaScriptCursor{}, errors.New("traffic javascript: close exchange index")
	}
	if ascending && lastQueried == (JavaScriptCursor{}) {
		boundary, berr := t.maxScopedExchangeCursor(ctx, hostSuffixes, sinceTS)
		if berr != nil {
			return nil, JavaScriptCursor{}, berr
		}
		lastQueried = boundary
	}

	out := make([]JSRecord, 0, min(limit, len(candidates)))
	var lastDone JavaScriptCursor
	stoppedAtLimit := false
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, JavaScriptCursor{}, err
		}
		// TR-9: skip candidates rejected recently (negative cache TTL).
		if t.jsRejectedRecently(candidate.ID) {
			lastDone = JavaScriptCursor{TS: candidate.TS, ID: candidate.ID}
			continue
		}
		var exported JSRecord
		found := false
		rejected := false
		err := t.ReadEvidence(ctx, []string{candidate.ID}, func(exchange EvidenceExchange) error {
			// RespHash names the recorded WIRE body - for a spilled response that
			// is the compressed blob - while the protected artifact must hold the
			// DECODED source. Hash the wire bytes as the decoder consumes them, so
			// the recorded evidence hash is still verified for encoded bodies
			// instead of being compared against bytes it never described.
			wireDigest := sha256.New()
			wire := io.TeeReader(exchange.Response, wireDigest)
			decoded, closeDecoder, decodeErr := decodeJavaScriptBody(responseContentEncoding(exchange.RespHead), wire)
			if decodeErr != nil {
				// An encoding we cannot undo is reported per file, never silently
				// dropped: the alternative is telling the agent the site has no
				// JavaScript when it was merely compressed.
				log.Printf("[traffic] javascript %s: %v", exchange.URL, decodeErr)
				rejected = true
				return nil
			}
			defer closeDecoder()
			reader := bufio.NewReaderSize(decoded, javascriptSniffBytes)
			prefix, err := reader.Peek(javascriptSniffBytes)
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
				return errors.New("traffic javascript: sniff response body")
			}
			if len(prefix) == 0 || isHTMLJavaScriptError(prefix) || bytes.IndexByte(prefix, 0) >= 0 {
				rejected = true
				return nil
			}
			hash, size, path, err := streamJavaScriptBody(reader, wire, wireDigest, exchange.RespHash, dir, export)
			if err != nil {
				return err
			}
			exported = candidate
			exported.SHA256 = hash
			exported.Bytes = size
			exported.Path = path
			found = true
			return nil
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil, JavaScriptCursor{}, ctx.Err()
			}
			// ReadEvidence already names the exchange; masking the cause behind one
			// generic message is what made a deterministic hash mismatch look like
			// "no JavaScript in traffic" to every caller that hit it.
			return nil, JavaScriptCursor{}, err
		}
		lastDone = JavaScriptCursor{TS: candidate.TS, ID: candidate.ID}
		if rejected {
			t.markJSRejected(candidate.ID)
			continue
		}
		if found {
			out = append(out, exported)
			if len(out) == limit {
				stoppedAtLimit = true
				break
			}
		}
	}
	cursor := lastDone
	if cursor == (JavaScriptCursor{}) {
		// The query matched only SQL-superset rows that Go filtered out; still
		// advance over them so the next page starts after the examined window.
		cursor = lastQueried
	}
	if !stoppedAtLimit && lastQueried != (JavaScriptCursor{}) {
		cursor = lastQueried
	}
	return out, cursor, nil
}

// jsRejectTTL bounds how long a rejected JS candidate stays negative-cached
// (TR-9). Long enough that the 2-minute discovery cycle does not re-stream
// it; short enough that a fixed origin body is picked up again promptly.
const jsRejectTTL = 15 * time.Minute

func (t *Traffic) jsRejectedRecently(id string) bool {
	if t == nil || id == "" {
		return false
	}
	t.jsRejectMu.Lock()
	defer t.jsRejectMu.Unlock()
	exp, ok := t.jsRejected[id]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(t.jsRejected, id)
		return false
	}
	return true
}

func (t *Traffic) markJSRejected(id string) {
	if t == nil || id == "" {
		return
	}
	t.jsRejectMu.Lock()
	defer t.jsRejectMu.Unlock()
	if t.jsRejected == nil {
		t.jsRejected = map[string]time.Time{}
	}
	// Opportunistic prune so a long-lived recorder cannot grow this unbounded.
	if len(t.jsRejected) > 8192 {
		now := time.Now()
		for k, exp := range t.jsRejected {
			if now.After(exp) {
				delete(t.jsRejected, k)
			}
		}
	}
	t.jsRejected[id] = time.Now().Add(jsRejectTTL)
}

func isJavaScriptCandidate(rawURL, contentType string) bool {
	if parsed, err := url.Parse(rawURL); err == nil {
		if _, ok := javascriptExtensions[strings.ToLower(filepath.Ext(parsed.Path))]; ok {
			return true
		}
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0])
	}
	_, ok := javascriptMIMETypes[strings.ToLower(mediaType)]
	return ok
}

// javascriptMaxDecodedBytes bounds a decoded body so a compression bomb cannot
// expand without limit. Real bundles are far smaller.
const javascriptMaxDecodedBytes = 64 << 20

// responseContentEncoding reads Content-Encoding out of a recorded response head
// ("HTTP 200\nKey: Value\n...").
func responseContentEncoding(head string) string {
	lines := strings.Split(head, "\n")
	for _, line := range lines[1:] {
		key, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "Content-Encoding") {
			continue
		}
		return strings.ToLower(strings.TrimSpace(value))
	}
	return ""
}

// decodeJavaScriptBody returns a reader over the DECODED body plus a close
// function. The recorder stores wire bytes, and a real browser fetches JavaScript
// with Accept-Encoding: gzip, br - so without decoding, every captured bundle
// starts with a NUL byte and is dropped as "binary", with no warning at all.
func decodeJavaScriptBody(encoding string, body io.Reader) (io.Reader, func(), error) {
	switch encoding {
	case "", "identity":
		return body, func() {}, nil
	case "gzip", "x-gzip":
		reader, err := gzip.NewReader(body)
		if err != nil {
			return nil, nil, err
		}
		return io.LimitReader(reader, javascriptMaxDecodedBytes), func() { _ = reader.Close() }, nil
	case "deflate":
		reader, err := zlib.NewReader(body)
		if err != nil {
			return nil, nil, err
		}
		return io.LimitReader(reader, javascriptMaxDecodedBytes), func() { _ = reader.Close() }, nil
	case "br":
		return io.LimitReader(brotli.NewReader(body), javascriptMaxDecodedBytes), func() {}, nil
	case "zstd":
		decoder, err := zstd.NewReader(body)
		if err != nil {
			return nil, nil, err
		}
		return io.LimitReader(decoder.IOReadCloser(), javascriptMaxDecodedBytes), func() { decoder.Close() }, nil
	default:
		return nil, nil, fmt.Errorf("unsupported content encoding %q", encoding)
	}
}

func isHTMLJavaScriptError(prefix []byte) bool {
	prefix = bytes.TrimPrefix(prefix, []byte{0xef, 0xbb, 0xbf})
	mediaType, _, err := mime.ParseMediaType(http.DetectContentType(prefix))
	return err == nil && mediaType == "text/html"
}

// streamJavaScriptBody copies the DECODED body into protected storage while
// separately hashing the recorded WIRE bytes through wire/wireDigest. The
// expected hash describes the wire body, so it is verified after the decoder has
// drained - and before the artifact is installed - which keeps corrupt evidence
// from both passing as decoded source and leaving a protected file behind.
func streamJavaScriptBody(reader, wire io.Reader, wireDigest hash.Hash, expectedHash, dir string, export bool) (hash string, size int64, path string, err error) {
	digest := sha256.New()
	var destination io.Writer = digest
	var file *os.File
	var temporary string
	if export {
		file, err = os.CreateTemp(dir, ".javascript-*")
		if err != nil {
			return "", 0, "", errors.New("traffic javascript: create protected temporary file")
		}
		temporary = file.Name()
		defer func() {
			if file != nil {
				_ = file.Close()
			}
			_ = os.Remove(temporary)
		}()
		if err := file.Chmod(0o600); err != nil {
			return "", 0, "", errors.New("traffic javascript: protect temporary file")
		}
		destination = io.MultiWriter(digest, file)
	}
	size, err = io.Copy(destination, reader)
	if err != nil {
		return "", 0, "", errors.New("traffic javascript: stream response body")
	}
	// A decoder may stop before the end of the wire body (limit or stray trailing
	// bytes), so finish hashing whatever it left behind before checking evidence.
	if _, err := io.Copy(io.Discard, wire); err != nil {
		return "", 0, "", errors.New("traffic javascript: stream response body")
	}
	if expectedHash != "" && !strings.EqualFold(expectedHash, hex.EncodeToString(wireDigest.Sum(nil))) {
		return "", 0, "", errors.New("traffic javascript: response body hash mismatch")
	}
	hash = hex.EncodeToString(digest.Sum(nil))
	if !export {
		return hash, size, "", nil
	}
	if err := file.Sync(); err != nil {
		return "", 0, "", errors.New("traffic javascript: sync protected file")
	}
	if err := file.Close(); err != nil {
		return "", 0, "", errors.New("traffic javascript: close protected file")
	}
	file = nil
	path, err = installJavaScriptFile(temporary, dir, hash, size)
	if err != nil {
		return "", 0, "", err
	}
	return hash, size, path, nil
}

func installJavaScriptFile(temporary, dir, hash string, size int64) (string, error) {
	path := filepath.Join(dir, hash+".js")
	if _, err := os.Lstat(path); err == nil {
		if err := verifyJavaScriptFile(path, hash, size); err != nil {
			return "", err
		}
		return path, nil
	} else if !os.IsNotExist(err) {
		return "", errors.New("traffic javascript: inspect protected destination")
	}
	if err := os.Link(temporary, path); err != nil {
		if os.IsExist(err) {
			if err := verifyJavaScriptFile(path, hash, size); err != nil {
				return "", err
			}
			return path, nil
		}
		return "", errors.New("traffic javascript: install protected file")
	}
	return path, nil
}

func verifyJavaScriptFile(path, expectedHash string, expectedSize int64) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("traffic javascript: protected target is not a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		return errors.New("traffic javascript: protected target has unsafe permissions")
	}
	file, err := os.Open(path)
	if err != nil {
		return errors.New("traffic javascript: open protected target")
	}
	digest := sha256.New()
	size, copyErr := io.Copy(digest, file)
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil {
		return errors.New("traffic javascript: verify protected target")
	}
	if size != expectedSize || hex.EncodeToString(digest.Sum(nil)) != expectedHash {
		return errors.New("traffic javascript: protected target hash mismatch")
	}
	return nil
}

func prepareJavaScriptDestination(dir string) error {
	if dir == "" || hasJavaScriptParentComponent(dir) {
		return errors.New("traffic javascript: unsafe protected destination")
	}
	clean := filepath.Clean(dir)
	jsDir := clean
	taskDir := filepath.Dir(jsDir)
	tasksDir := filepath.Dir(taskDir)
	protectedDir := filepath.Dir(tasksDir)
	dataDir := filepath.Dir(protectedDir)
	if filepath.Base(jsDir) != "js" || filepath.Base(taskDir) == "" || filepath.Base(taskDir) == "." ||
		filepath.Base(taskDir) == ".." || filepath.Base(tasksDir) != "tasks" ||
		filepath.Base(protectedDir) != "protected" || filepath.Base(dataDir) != "data" {
		return errors.New("traffic javascript: destination must be data/protected/tasks/<taskID>/js")
	}
	if !filepath.IsAbs(clean) && dataDir != "data" {
		return errors.New("traffic javascript: relative destination must start at data/protected/tasks")
	}
	paths := []string{dataDir, protectedDir, tasksDir, taskDir, jsDir}
	for _, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			break
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("traffic javascript: protected destination contains a non-directory or symlink")
		}
	}
	if err := os.MkdirAll(jsDir, 0o700); err != nil {
		return errors.New("traffic javascript: create protected destination")
	}
	for _, path := range paths[1:] {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("traffic javascript: protected destination contains a non-directory or symlink")
		}
		if err := os.Chmod(path, 0o700); err != nil {
			return errors.New("traffic javascript: protect destination directory")
		}
	}
	return nil
}

func hasJavaScriptParentComponent(path string) bool {
	for _, component := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if component == ".." {
			return true
		}
	}
	return false
}
