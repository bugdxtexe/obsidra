package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"os"
	"regexp"
	"strings"
)

const (
	inlineHTMLMaxReadBytes = 4 << 20
	inlineMinScriptBytes   = 24
	inlineMaxScriptsPerDoc = 20
)

var (
	htmlScriptTagPattern   = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	htmlAttrSrcPattern     = regexp.MustCompile(`(?i)\bsrc\s*=`)
	htmlAttrTypePattern    = regexp.MustCompile(`(?i)\btype\s*=\s*["']?([^"'\s>]+)`)
	htmlAttrIDPattern      = regexp.MustCompile(`(?i)\bid\s*=\s*["']?([^"'\s>]+)`)
	htmlModulePreloadRegex = regexp.MustCompile(`(?is)<link\b[^>]*\brel\s*=\s*["']?modulepreload["']?[^>]*\bhref\s*=\s*["']([^"'\s>]+)["']`)
)

// ExportInlineScriptsScoped extracts inline <script> bodies, SSR state blobs
// (__NEXT_DATA__, __NUXT__, __INITIAL_STATE__), and <link rel="modulepreload">
// references from recorded in-scope HTML responses, writing each unique body
// content-addressed (0600) into the task's protected JS directory. Results are
// ordered newest-first; incremental callers use ExportInlineScriptsScopedPage.
func (t *Traffic) ExportInlineScriptsScoped(ctx context.Context, limit int, dir string, hostSuffixes []string, sinceTS int64) ([]JSRecord, error) {
	records, _, err := t.collectInlineScripts(ctx, limit, dir, hostSuffixes, sinceTS, JavaScriptCursor{}, false)
	return records, err
}

// ExportInlineScriptsScopedPage exports a bounded, oldest-first page of HTML
// documents after the (ts,id) cursor and returns the cursor of the last
// document examined. Inline extraction can yield several scripts per document,
// so a page may exceed limit by at most the remaining scripts of the document
// that crossed the bound; the cursor stays at that whole document so no inline
// fragment is skipped. On error no cursor is returned and callers must keep
// their previous one.
func (t *Traffic) ExportInlineScriptsScopedPage(ctx context.Context, limit int, dir string, hostSuffixes []string, sinceTS int64, after JavaScriptCursor) (JavaScriptPage, error) {
	records, cursor, err := t.collectInlineScripts(ctx, limit, dir, hostSuffixes, sinceTS, after, true)
	if err != nil {
		return JavaScriptPage{}, err
	}
	return JavaScriptPage{Records: records, Cursor: cursor}, nil
}

// inlineHTMLCandidateSQL is a SQL superset of isHTMLContentType plus the
// success-status filter. It keeps inline export from scanning unrelated JSON
// and JS exchanges each cycle; Go still applies isHTMLContentType.
const inlineHTMLCandidateSQL = `((COALESCE(lower(content_type),'') LIKE '%text/html%' OR COALESCE(lower(content_type),'') LIKE '%xhtml%') AND status >= 200 AND status < 400)`

func (t *Traffic) collectInlineScripts(ctx context.Context, limit int, dir string, hostSuffixes []string, sinceTS int64, after JavaScriptCursor, ascending bool) ([]JSRecord, JavaScriptCursor, error) {
	if t == nil || t.db == nil {
		return nil, JavaScriptCursor{}, errors.New("traffic javascript: recording storage is unavailable")
	}
	if limit <= 0 {
		limit = 100
	}
	if err := prepareJavaScriptDestination(dir); err != nil {
		return nil, JavaScriptCursor{}, err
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
	conds = append(conds, inlineHTMLCandidateSQL)
	if ascending && after.isSet() {
		conds = append(conds, `(ts > ? OR (ts = ? AND id > ?))`)
		args = append(args, after.TS, after.TS, after.ID)
	}
	query += ` WHERE ` + strings.Join(conds, ` AND `)
	if ascending {
		sweep := limit * 8
		if sweep < limit {
			sweep = limit
		}
		if sweep > 10000 {
			sweep = 10000
		}
		query += ` ORDER BY ts ASC,id ASC LIMIT ?`
		args = append(args, sweep)
	} else {
		// The legacy wrapper scans newest-first until its script limit is met;
		// keeping it unbounded preserves its contract for manual runs, while
		// the candidate predicate still prevents non-HTML rows from entering
		// the scan.
		query += ` ORDER BY ts DESC,id DESC`
	}
	rows, err := t.db.QueryContext(ctx, query, args...)
	if err != nil {
		if ctx.Err() != nil {
			return nil, JavaScriptCursor{}, ctx.Err()
		}
		return nil, JavaScriptCursor{}, errors.New("traffic javascript: query html exchange index")
	}
	var htmlDocs []JSRecord
	var lastQueried JavaScriptCursor
	for rows.Next() {
		var rec JSRecord
		if err := rows.Scan(&rec.ID, &rec.URL, &rec.ContentType, &rec.Status, &rec.TS); err != nil {
			rows.Close()
			return nil, JavaScriptCursor{}, errors.New("traffic javascript: read html exchange index")
		}
		lastQueried = JavaScriptCursor{TS: rec.TS, ID: rec.ID}
		if rec.Status >= 200 && rec.Status < 400 && isHTMLContentType(rec.ContentType) {
			htmlDocs = append(htmlDocs, rec)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		if ctx.Err() != nil {
			return nil, JavaScriptCursor{}, ctx.Err()
		}
		return nil, JavaScriptCursor{}, errors.New("traffic javascript: read html exchange index")
	}
	_ = rows.Close()
	if ascending && lastQueried == (JavaScriptCursor{}) {
		boundary, berr := t.maxScopedExchangeCursor(ctx, hostSuffixes, sinceTS)
		if berr != nil {
			return nil, JavaScriptCursor{}, berr
		}
		lastQueried = boundary
	}

	var out []JSRecord
	seenSHA := map[string]bool{}
	var lastDone JavaScriptCursor
	stoppedAtLimit := false
	for _, doc := range htmlDocs {
		if ctx.Err() != nil {
			return nil, JavaScriptCursor{}, ctx.Err()
		}
		var extracted []extractedInlineScript
		err := t.ReadEvidence(ctx, []string{doc.ID}, func(exchange EvidenceExchange) error {
			decoded, closeDec, derr := decodeJavaScriptBody(responseContentEncoding(exchange.RespHead), exchange.Response)
			if derr != nil {
				// Keep the document-level cursor advancing for an encoding we
				// cannot decode, but make the skip visible instead of silent.
				log.Printf("[traffic] inline javascript %s: %v", exchange.URL, derr)
				return nil
			}
			defer closeDec()
			raw, rerr := io.ReadAll(io.LimitReader(decoded, inlineHTMLMaxReadBytes))
			if rerr != nil {
				return errors.New("traffic javascript: read inline HTML body")
			}
			if len(raw) == 0 || bytes.IndexByte(raw[:min(len(raw), 1024)], 0) >= 0 {
				return nil
			}
			extracted = extractInlineScriptsFromHTML(raw)
			return nil
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil, JavaScriptCursor{}, ctx.Err()
			}
			return nil, JavaScriptCursor{}, err
		}
		lastDone = JavaScriptCursor{TS: doc.TS, ID: doc.ID}
		for _, item := range extracted {
			if !ascending && len(out) >= limit {
				break
			}
			sum := sha256.Sum256(item.body)
			sha := hex.EncodeToString(sum[:])
			if seenSHA[sha] {
				continue
			}
			seenSHA[sha] = true
			path, werr := writeProtectedJSBytes(dir, sha, item.body)
			if werr != nil {
				return nil, JavaScriptCursor{}, werr
			}
			rec := doc
			rec.URL = doc.URL + "#" + item.fragment
			rec.ContentType = "application/javascript"
			rec.SHA256 = sha
			rec.Path = path
			rec.Bytes = int64(len(item.body))
			out = append(out, rec)
		}
		if len(out) >= limit {
			stoppedAtLimit = true
			break
		}
	}
	cursor := lastDone
	if cursor == (JavaScriptCursor{}) {
		cursor = lastQueried
	}
	if !stoppedAtLimit && lastQueried != (JavaScriptCursor{}) {
		cursor = lastQueried
	}
	return out, cursor, nil
}

type extractedInlineScript struct {
	fragment string
	body     []byte
}

func extractInlineScriptsFromHTML(html []byte) []extractedInlineScript {
	var out []extractedInlineScript
	scriptIdx := 0

	for _, m := range htmlScriptTagPattern.FindAllSubmatch(html, inlineMaxScriptsPerDoc*2) {
		if len(out) >= inlineMaxScriptsPerDoc {
			break
		}
		attrs := string(m[1])
		inner := bytes.TrimSpace(m[2])
		if len(inner) < inlineMinScriptBytes {
			continue
		}
		scriptType := ""
		if tm := htmlAttrTypePattern.FindStringSubmatch(attrs); tm != nil {
			scriptType = strings.ToLower(strings.TrimSpace(tm[1]))
		}
		scriptID := ""
		if im := htmlAttrIDPattern.FindStringSubmatch(attrs); im != nil {
			scriptID = strings.TrimSpace(im[1])
		}

		// Handle SSR JSON state scripts (Next.js __NEXT_DATA__, Nuxt, etc.).
		if scriptType == "application/json" || scriptType == "importmap" {
			if scriptID == "__NEXT_DATA__" || strings.Contains(strings.ToUpper(scriptID), "STATE") || strings.Contains(strings.ToUpper(scriptID), "NUXT") {
				wrapped := append([]byte("/* "+scriptID+" */\nwindow."+scriptID+" = "), inner...)
				wrapped = append(wrapped, ';')
				out = append(out, extractedInlineScript{fragment: scriptID, body: wrapped})
				continue
			}
			if scriptType == "importmap" {
				wrapped := append([]byte("/* importmap */\nconst __importmap = "), inner...)
				wrapped = append(wrapped, ';')
				out = append(out, extractedInlineScript{fragment: "importmap", body: wrapped})
			}
			continue
		}
		// Skip non-JS script types (ld+json, templates, specs) and external <script src=...>.
		if htmlAttrSrcPattern.MatchString(attrs) {
			continue
		}
		if scriptType != "" && scriptType != "module" && !isJSMime(scriptType) {
			continue
		}
		scriptIdx++
		frag := fmt.Sprintf("inline-script-%d", scriptIdx)
		if scriptID != "" && len(scriptID) <= 48 {
			frag = "inline-" + scriptID
		}
		out = append(out, extractedInlineScript{fragment: frag, body: inner})
	}

	// Capture <link rel="modulepreload" href="...js"> as a synthetic module ref list
	// so chunk discovery fetches them automatically.
	var preloads []string
	seenPre := map[string]bool{}
	for _, pm := range htmlModulePreloadRegex.FindAllSubmatch(html, 60) {
		href := strings.TrimSpace(string(pm[1]))
		if href != "" && !seenPre[href] {
			seenPre[href] = true
			preloads = append(preloads, fmt.Sprintf("import(%q);", href))
		}
	}
	if len(preloads) > 0 {
		body := []byte("/* html modulepreload */\n" + strings.Join(preloads, "\n"))
		out = append(out, extractedInlineScript{fragment: "modulepreload", body: body})
	}
	return out
}

func isHTMLContentType(ct string) bool {
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mediaType = strings.TrimSpace(strings.SplitN(ct, ";", 2)[0])
	}
	mediaType = strings.ToLower(mediaType)
	return mediaType == "text/html" || mediaType == "application/xhtml+xml"
}

func isJSMime(mediaType string) bool {
	_, ok := javascriptMIMETypes[strings.ToLower(mediaType)]
	return ok
}

func writeProtectedJSBytes(dir, hash string, body []byte) (string, error) {
	file, err := os.CreateTemp(dir, ".javascript-*")
	if err != nil {
		return "", errors.New("traffic javascript: create protected temporary file")
	}
	tmp := file.Name()
	defer func() {
		if file != nil {
			_ = file.Close()
		}
		_ = os.Remove(tmp)
	}()
	if err := file.Chmod(0o600); err != nil {
		return "", errors.New("traffic javascript: protect temporary file")
	}
	if _, err := file.Write(body); err != nil {
		return "", errors.New("traffic javascript: write inline script body")
	}
	if err := file.Sync(); err != nil {
		return "", errors.New("traffic javascript: sync protected file")
	}
	if err := file.Close(); err != nil {
		return "", errors.New("traffic javascript: close protected file")
	}
	file = nil
	return installJavaScriptFile(tmp, dir, hash, int64(len(body)))
}
