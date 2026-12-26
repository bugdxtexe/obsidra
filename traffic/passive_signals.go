package traffic

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unique"

	acperm "obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
)

const (
	signalDefaultLimit    = 30
	signalMaxLimit        = 100
	signalScanLimit       = 1000
	signalMaxBodyParse    = 128 << 10
	signalMaxCompressedIn = 8 << 20
	signalMaxParamValue   = 256
	signalMinReflectedLen = 6
	signalMaxDetailLen    = 200
	// A script longer than signalMaxBodyParse is also read at its end, where
	// bundlers write the source-map directive. A compressed one has to be decoded
	// up to there: signalJSDecodeMax bounds one script, signalJSDecodeBudget a
	// scan.
	signalJSTailBytes    = 8 << 10
	signalJSDecodeMax    = 8 << 20
	signalJSDecodeBudget = 16 << 20

	// accessGapMaxPerKind bounds the access gaps one scan reports per kind, so a
	// wordlist run answered 403 on every path cannot crowd out the other signals.
	accessGapMaxPerKind = 10
	// accessMaxLoginBody bounds the request bodies read for a login name.
	accessMaxLoginBody = 8 << 10
	// accessMaxIssuedTokens bounds the tokens read from one login answer.
	accessMaxIssuedTokens = 16

	flowLeadMax    = 32  // object flows per scan
	flowMaxIDs     = 256 // object ids kept of what one answer gives
	flowDetailHead = 51  // characters for the field and the route, before the advice
)

// PassiveSignal is one deduplicated, zero-request vulnerability lead extracted
// deterministically from already-recorded HTTP exchanges. Raw secrets, cookies,
// and credentials are never emitted.
type PassiveSignal struct {
	Key      string `json:"key"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"` // high | medium | low | info
	Host     string `json:"host"`
	Method   string `json:"method"`
	Template string `json:"template"`
	Param    string `json:"param,omitempty"`
	Context  string `json:"context,omitempty"`
	Detail   string `json:"detail"`
	Count    int    `json:"count"`
	SampleID string `json:"sample_id"`
}

// SignalReport is the bounded read-only passive analysis summary returned by Signals.
type SignalReport struct {
	Host            string          `json:"host"`
	Scanned         int             `json:"scanned"`
	ScanTruncated   bool            `json:"scan_truncated,omitempty"`
	SignalCount     int             `json:"signal_count"`
	SignalTruncated bool            `json:"signal_truncated,omitempty"`
	Signals         []PassiveSignal `json:"signals"`
}

// SignalOptions configures a passive traffic signal scan.
//
// Host is the primary target (bare host, host:port, or URL). IncludeSubdomains
// widens a bare DNS Host to its subdomains. Hosts is an explicit allowlist of
// declared-scope hosts: exact hostnames, IPs, "*.example.com" wildcards, or
// CIDRs. Every matched exchange must satisfy both Host (when set) and Hosts
// (when set); the host-global exchange store is never scanned beyond them.
type SignalOptions struct {
	Host              string
	Hosts             []string
	IncludeSubdomains bool
	Limit             int
}

type signalAcc struct {
	sig PassiveSignal
}

type psHeader struct {
	Name, Value string
}

// psParseStoredHeaders parses the header lines of a stored request/response
// head, skipping the request/status line. It is deliberately tolerant: a
// malformed line is ignored, not fatal.
func psParseStoredHeaders(head string) []psHeader {
	head = strings.ReplaceAll(head, "\r\n", "\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return nil
	}
	out := make([]psHeader, 0, len(lines)-1)
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		out = append(out, psHeader{Name: name, Value: strings.TrimSpace(value)})
	}
	return out
}

func psHeaderValue(headers []psHeader, name string) string {
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) {
			return h.Value
		}
	}
	return ""
}

func psShortContentType(ct string) string {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	return ct
}

// psNormalizeHost folds the host forms agents commonly pass (URL, host:port,
// brackets, trailing dot, uppercase) into the lower-case hostname stored in
// exchanges.host.
func psNormalizeHost(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			raw = u.Hostname()
		}
	} else if h, _, err := net.SplitHostPort(raw); err == nil {
		raw = h
	}
	raw = strings.Trim(strings.TrimSpace(raw), "[]")
	return strings.TrimSuffix(raw, ".")
}

type psHostRule struct {
	exact  string
	suffix string // wildcard "*.suffix" -> suffix without the leading dot
	ipNet  *net.IPNet
}

func psParseHostRules(entries []string) []psHostRule {
	out := make([]psHostRule, 0, len(entries))
	for _, raw := range entries {
		raw = strings.TrimSpace(strings.ToLower(raw))
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			if _, ipNet, err := net.ParseCIDR(raw); err == nil {
				out = append(out, psHostRule{ipNet: ipNet})
				continue
			}
		}
		raw = strings.TrimPrefix(raw, "http://")
		raw = strings.TrimPrefix(raw, "https://")
		if i := strings.IndexAny(raw, "/?#"); i >= 0 {
			raw = raw[:i]
		}
		if strings.HasPrefix(raw, "*.") {
			suffix := psNormalizeHost(strings.TrimPrefix(raw, "*."))
			if suffix != "" {
				out = append(out, psHostRule{suffix: suffix})
			}
			continue
		}
		if host := psNormalizeHost(raw); host != "" {
			out = append(out, psHostRule{exact: host})
		}
	}
	return out
}

func (r psHostRule) matches(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if r.ipNet != nil {
		ip := net.ParseIP(strings.Trim(host, "[]"))
		return ip != nil && r.ipNet.Contains(ip)
	}
	if r.suffix != "" {
		return host != r.suffix && strings.HasSuffix(host, "."+r.suffix)
	}
	return host == r.exact
}

func psHostsAllow(host string, rules []psHostRule) bool {
	if len(rules) == 0 {
		return true
	}
	for _, r := range rules {
		if r.matches(host) {
			return true
		}
	}
	return false
}

// psHostAllowed is the Go-side re-check of the SQL host filter. Both are applied
// so a query-shape mistake can never widen the declared scope.
func psHostAllowed(rowHost, hostName string, includeSub bool, rules []psHostRule) bool {
	rowHost = strings.ToLower(strings.TrimSpace(rowHost))
	if hostName != "" {
		if includeSub {
			if rowHost != hostName && !strings.HasSuffix(rowHost, "."+hostName) {
				return false
			}
		} else if rowHost != hostName {
			return false
		}
	}
	return psHostsAllow(rowHost, rules)
}

// psAuthorityFilter matches a URL by its authority-anchored host:port, so a URL
// quoted in a query string (an open-redirect or SSRF probe) cannot match, and
// captures that omit a default port still match.
func psAuthorityFilter(col, hostName, port string) (string, []any) {
	authority := net.JoinHostPort(hostName, port)
	var prefixes []string
	for _, scheme := range []string{"http", "https", "ws", "wss"} {
		prefixes = append(prefixes, scheme+"://"+authority)
	}
	bare := strings.TrimSuffix(authority, ":"+port)
	switch port {
	case "80":
		prefixes = append(prefixes, "http://"+bare, "ws://"+bare)
	case "443":
		prefixes = append(prefixes, "https://"+bare, "wss://"+bare)
	}
	var conds []string
	var args []any
	for _, p := range prefixes {
		conds = append(conds, col+` LIKE ? OR `+col+` LIKE ? OR `+col+` = ?`)
		args = append(args, p+"/%", p+"?%", p)
	}
	return `(` + strings.Join(conds, ` OR `) + `)`, args
}

// psHostWhere builds the SQL predicate and Go-side allow predicate for a scan.
// It returns displayHost (host or host:port when Host names one) and port.
func (t *Traffic) psHostWhere(ctx context.Context, host string, hosts []string, includeSub bool) (where string, args []any, rules []psHostRule, displayHost, hostName, port string, err error) {
	host = strings.TrimSpace(host)
	hosts = psCleanHostEntries(hosts)
	if host == "" && len(hosts) == 0 {
		return "", nil, nil, "", "", "", errors.New("host is required: pass a bare host, host:port, or URL")
	}
	var conds []string
	if host != "" {
		hostName, port, err = normalizeSearchHost(host)
		if err != nil {
			return "", nil, nil, "", "", "", err
		}
		if includeSub && net.ParseIP(hostName) == nil && port == "" {
			conds = append(conds, `(lower(e.host) = ? OR lower(e.host) LIKE ?)`)
			args = append(args, hostName, "%."+hostName)
		} else {
			includeSub = false
			conds = append(conds, `lower(e.host) = ?`)
			args = append(args, hostName)
		}
		if port != "" {
			cond, condArgs := psAuthorityFilter("e.url", hostName, port)
			conds = append(conds, cond)
			args = append(args, condArgs...)
			displayHost = net.JoinHostPort(hostName, port)
		} else {
			displayHost = hostName
		}
	}
	rules = psParseHostRules(hosts)
	if len(rules) > 0 {
		var exacts, suffixes []string
		hasCIDR := false
		for _, r := range rules {
			switch {
			case r.exact != "":
				exacts = append(exacts, r.exact)
			case r.suffix != "":
				suffixes = append(suffixes, r.suffix)
			case r.ipNet != nil:
				hasCIDR = true
			}
		}
		if hasCIDR && t != nil && t.db != nil {
			// CIDRs cannot be expressed in SQL over the hostname column. Resolve
			// them against the distinct hosts actually present (bounded by the
			// host count, not the exchange count) and feed the matches back as
			// exact values.
			rows, qerr := t.db.QueryContext(ctx, `SELECT DISTINCT lower(host) FROM exchanges WHERE host IS NOT NULL AND host <> ''`)
			if qerr == nil {
				for rows.Next() {
					var h string
					if rows.Scan(&h) == nil {
						for _, r := range rules {
							if r.ipNet != nil && r.matches(h) {
								exacts = append(exacts, h)
								break
							}
						}
					}
				}
				_ = rows.Close()
			}
		}
		exacts = psUniqueStrings(exacts)
		suffixes = psUniqueStrings(suffixes)
		var hostConds []string
		if len(exacts) > 0 {
			hostConds = append(hostConds, `lower(e.host) IN (?`+strings.Repeat(`,?`, len(exacts)-1)+`)`)
			for _, h := range exacts {
				args = append(args, h)
			}
		}
		for _, s := range suffixes {
			hostConds = append(hostConds, `lower(e.host) LIKE ?`)
			args = append(args, "%."+s)
		}
		if len(hostConds) == 0 {
			hostConds = append(hostConds, `1=0`)
		}
		conds = append(conds, `(`+strings.Join(hostConds, ` OR `)+`)`)
	}
	if displayHost == "" {
		displayHost = strings.Join(hosts, ",")
		if len(displayHost) > 120 {
			displayHost = truncateUTF8([]byte(displayHost), 120)
		}
	}
	if len(conds) == 0 {
		return "", nil, rules, displayHost, hostName, port, errors.New("host is required: pass a bare host, host:port, or URL")
	}
	return `(` + strings.Join(conds, ` AND `) + `)`, args, rules, displayHost, hostName, port, nil
}

func psCleanHostEntries(entries []string) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

func psUniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	sort.Strings(in)
	return slices.Compact(in)
}

func bodyScanArgs(bodyCap int, whereArgs []any, scanLimit int) []any {
	args := make([]any, 0, 2+len(whereArgs)+1)
	args = append(args, bodyCap, bodyCap)
	args = append(args, whereArgs...)
	return append(args, scanLimit)
}

func sliceSignalReport(displayHost string, scanned int, scanTruncated bool, all []PassiveSignal, limit int) SignalReport {
	total := len(all)
	truncated := false
	out := all
	if len(out) > limit {
		out = out[:limit]
		truncated = true
	}
	copied := make([]PassiveSignal, len(out))
	copy(copied, out)
	return SignalReport{
		Host:            displayHost,
		Scanned:         scanned,
		ScanTruncated:   scanTruncated,
		SignalCount:     total,
		SignalTruncated: truncated,
		Signals:         copied,
	}
}

func canonicalMethod(m string) string {
	m = strings.ToUpper(strings.TrimSpace(m))
	if m == "" {
		return "GET"
	}
	return m
}

func templateOrPath(tmpl, rawURL string) string {
	tmpl = strings.TrimSpace(tmpl)
	if tmpl == "" {
		if u, perr := url.Parse(rawURL); perr == nil && u.Path != "" {
			return u.Path
		}
		return "/"
	}
	return tmpl
}

// psDecodeStoredBody returns at most maxBytes of a stored body, decoding a
// single Content-Encoding layer and reading a spilled body from the blob store
// when one is named. blobMissing is true when a blob could not be read and the
// caller fell back to the inline preview (or nothing).
func (t *Traffic) psDecodeStoredBody(head string, body []byte, blob string, maxBytes int) (out []byte, blobMissing bool) {
	if maxBytes <= 0 {
		maxBytes = signalMaxBodyParse
	}
	enc := strings.ToLower(strings.TrimSpace(headerValueFromStoredHead(head, "Content-Encoding")))
	compressed := enc != "" && enc != "identity"
	decode := func(raw []byte) []byte {
		if len(raw) == 0 {
			return nil
		}
		if compressed {
			h := http.Header{}
			h.Set("Content-Encoding", enc)
			if dec, ok := decodeBody(h, raw, maxBytes); ok {
				return dec
			}
			return nil
		}
		if len(raw) > maxBytes {
			raw = raw[:maxBytes]
		}
		return raw
	}
	if blob != "" {
		if t != nil && t.db != nil {
			if f, _, err := t.Blob(blob); err == nil {
				raw, rerr := io.ReadAll(io.LimitReader(f, int64(signalMaxCompressedIn)))
				_ = f.Close()
				if rerr == nil && len(raw) > 0 {
					return decode(raw), false
				}
			}
		}
		blobMissing = true
	}
	return decode(body), blobMissing
}

// signalJSTail returns the last signalJSTailBytes of a script whose start was
// respText, and "" for every other response or when the end cannot be read.
// budget is what the scan may still decode.
func (t *Traffic) signalJSTail(ctx context.Context, x signalExchange, mime, tmpl, respText string, budget *int) string {
	enc := strings.ToLower(strings.TrimSpace(headerValueFromStoredHead(x.respHead, "Content-Encoding")))
	compressed := enc != "" && enc != "identity"
	inlineCut := compressed && x.respBlob == "" && len(x.respBody) == signalMaxBodyParse
	if x.status >= 400 || !isSignalScript(mime, tmpl) || respText == "" || (len(respText) < signalMaxBodyParse && !inlineCut) {
		return ""
	}
	var raw []byte
	if x.respBlob != "" {
		if t == nil || t.db == nil {
			return ""
		}
		f, _, err := t.Blob(x.respBlob)
		if err != nil {
			return ""
		}
		raw, err = io.ReadAll(io.LimitReader(f, int64(signalMaxCompressedIn)))
		_ = f.Close()
		if err != nil || len(raw) == 0 {
			return ""
		}
	} else {
		if len(x.respBody) == signalMaxBodyParse && t != nil && t.db != nil {
			// The scan query cut an inline body at signalMaxBodyParse; read the
			// whole stored inline value (inline bodies are capped at maxInlineBody).
			var full []byte
			if err := t.db.QueryRowContext(ctx, `SELECT resp_body FROM exchange_bodies WHERE id=?`, x.id).Scan(&full); err == nil && len(full) > len(x.respBody) {
				raw = full
			}
		}
		if raw == nil {
			raw = x.respBody
		}
	}
	limit := min(signalJSDecodeMax, *budget)
	if limit <= 0 {
		return ""
	}
	var decoded []byte
	if compressed {
		h := http.Header{}
		h.Set("Content-Encoding", enc)
		dec, ok := decodeBody(h, raw, limit+1)
		if !ok || len(dec) > limit {
			return ""
		}
		decoded = dec
	} else {
		decoded = raw
		if len(decoded) > signalMaxBodyParse && len(decoded) > limit {
			// A body far beyond the budget is not worth the tail read.
			return ""
		}
	}
	*budget -= len(decoded)
	if len(decoded) == 0 {
		return ""
	}
	if len(decoded) > signalJSTailBytes {
		decoded = decoded[len(decoded)-signalJSTailBytes:]
	}
	return string(decoded)
}

// Signals runs deterministic, read-only passive detectors over up to
// signalScanLimit most recent recorded exchanges for an exact host.
func (t *Traffic) Signals(ctx context.Context, host string, limit int) (SignalReport, error) {
	return t.SignalsWithOptions(ctx, SignalOptions{Host: host, Limit: limit})
}

// SignalsForHosts runs the detectors over the explicit declared-scope host
// allowlist (exact hosts, "*.suffix" wildcards, IPs, CIDRs).
func (t *Traffic) SignalsForHosts(ctx context.Context, hosts []string, limit int) (SignalReport, error) {
	return t.SignalsWithOptions(ctx, SignalOptions{Hosts: hosts, Limit: limit})
}

// SignalsWithOptions runs deterministic, read-only passive detectors over up to
// signalScanLimit most recent recorded exchanges matching opts. It sends no
// network requests, never exposes credential/cookie/secret values, and returns
// partial results if ctx expires mid-scan.
func (t *Traffic) SignalsWithOptions(ctx context.Context, opts SignalOptions) (SignalReport, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = signalDefaultLimit
	}
	if limit > signalMaxLimit {
		limit = signalMaxLimit
	}
	if t == nil || t.db == nil {
		return SignalReport{}, errors.New("traffic store is not initialized")
	}
	where, whereArgs, rules, displayHost, hostName, port, err := t.psHostWhere(ctx, opts.Host, opts.Hosts, opts.IncludeSubdomains)
	if err != nil {
		return SignalReport{}, err
	}
	includeSub := opts.IncludeSubdomains && net.ParseIP(hostName) == nil
	q := `SELECT ` + signalRowColumns + `
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE ` + where + ` ORDER BY e.ts DESC, e.rowid DESC LIMIT ?`
	rows, err := t.db.QueryContext(ctx, q, bodyScanArgs(signalMaxBodyParse, whereArgs, signalScanLimit+1)...)
	if err != nil {
		return SignalReport{}, err
	}
	defer rows.Close()

	scanTruncated := false
	timedOut := false
	parsed := make([]*signalRow, 0, 128)
	jsDecodeBudget := signalJSDecodeBudget
	for rows.Next() {
		if ctx.Err() != nil {
			scanTruncated = true
			timedOut = true
			break
		}
		if len(parsed) == signalScanLimit {
			scanTruncated = true
			break
		}
		x, err := scanSignalExchange(rows)
		if err != nil {
			if ctx.Err() != nil {
				scanTruncated = true
				timedOut = true
				break
			}
			return SignalReport{}, err
		}
		if !psHostAllowed(x.host, hostName, includeSub, rules) {
			continue
		}
		row := t.parseSignalRow(ctx, x, signalHostLabel(x.host, displayHost, port), true, &jsDecodeBudget)
		parsed = append(parsed, row)
	}
	if err := rows.Err(); err != nil && !timedOut {
		if ctx.Err() != nil {
			scanTruncated = true
			timedOut = true
		} else {
			return SignalReport{}, err
		}
	}
	scanned := len(parsed)
	fold := foldSignalRows(parsed, displayHost, port, timedOut)
	return sliceSignalReport(displayHost, scanned, scanTruncated, fold.signals, limit), nil
}

var rowSeed = maphash.MakeSeed()

// rowHash stands for a value of the traffic that is only compared. The key is of
// this process, so it does not give away a short secret either.
func rowHash(s string) uint64 { return maphash.String(rowSeed, s) }

func rowHashes(ss []string) []uint64 {
	var out []uint64
	for _, s := range ss {
		out = append(out, rowHash(s))
	}
	return out
}

// signalHostLabel is the host that the signals of a row show: the scanned one when
// the exchange has none, and with its port when one was asked for.
func signalHostLabel(rowHost, displayHost, port string) string {
	if rowHost == "" {
		rowHost = displayHost
	}
	if port != "" && !strings.Contains(rowHost, ":") {
		rowHost = net.JoinHostPort(rowHost, port)
	}
	return rowHost
}

// rowSignal is a signal as a row holds it: redacted, and without the exchange, which
// the row names once.
func rowSignal(sig PassiveSignal) unique.Handle[PassiveSignal] {
	sig.SampleID = ""
	return unique.Make(cleanPassiveSignal(sig))
}

// signalRow is what one recorded exchange contributes. It holds no body and no
// credential. The host is left out of its signals: a report can name it with a port.
type signalRow struct {
	ts, rowID int64
	id        string
	host      string // as recorded, lower case
	port      string // of the URL, the default of its scheme when it names none
	method    string
	tmpl      string
	refusing  bool // answered 401 or 403
	signals   []unique.Handle[PassiveSignal]
	access    accessExchange
	leads     rowLeads
	// The blob of the answer could not be read, so only its preview was.
	blobMissing bool
}

// signalRowColumns are the columns scanSignalExchange reads. Their two
// placeholders bound the bodies.
const signalRowColumns = `e.rowid, COALESCE(e.ts, 0), e.id, lower(e.host), COALESCE(e.method, ''), COALESCE(e.url_template, ''), COALESCE(e.url, ''), COALESCE(e.status, 0), COALESCE(e.content_type, ''),
COALESCE(b.req_head, ''), COALESCE(substr(b.req_body, 1, ?), ''), COALESCE(b.req_blob, ''), COALESCE(b.resp_head, ''), COALESCE(substr(b.resp_body, 1, ?), ''), COALESCE(b.resp_blob, '')`

type signalExchange struct {
	rowID, ts                                                                int64
	id, host, method, tmpl, url, ctype, reqHead, respHead, reqBlob, respBlob string
	status                                                                   int
	reqBody, respBody                                                        []byte
}

func scanSignalExchange(rows *sql.Rows) (x signalExchange, err error) {
	err = rows.Scan(&x.rowID, &x.ts, &x.id, &x.host, &x.method, &x.tmpl, &x.url, &x.status, &x.ctype, &x.reqHead, &x.reqBody, &x.reqBlob, &x.respHead, &x.respBody, &x.respBlob)
	return x, err
}

// parseSignalRow runs the detectors on one exchange. host stands in for the
// authority of an exchange whose URL has none. leads adds what the cross-account
// object-flow lead needs. jsBudget is what may be decoded to reach the end of a
// long script.
func (t *Traffic) parseSignalRow(ctx context.Context, x signalExchange, host string, leads bool, jsBudget *int) *signalRow {
	id, rawURL, status := x.id, x.url, x.status
	method := canonicalMethod(x.method)
	rawTmpl := templateOrPath(x.tmpl, rawURL)
	tmpl := strings.Clone(sanitizeSignalTemplate(rawTmpl))
	row := &signalRow{ts: x.ts, rowID: x.rowID, id: id, host: x.host, port: signalURLPort(rawURL), method: method, tmpl: tmpl, refusing: status == 401 || status == 403}

	reqHeaders := psParseStoredHeaders(x.reqHead)
	respHeaders := psParseStoredHeaders(x.respHead)

	var reqCT, reqOrigin, respCT string
	for _, h := range reqHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "content-type":
			reqCT = strings.ToLower(strings.TrimSpace(h.Value))
		case "origin":
			reqOrigin = strings.TrimSpace(h.Value)
		}
	}
	for _, h := range respHeaders {
		if strings.EqualFold(strings.TrimSpace(h.Name), "content-type") {
			respCT = strings.ToLower(strings.TrimSpace(h.Value))
		}
	}
	if respCT == "" {
		respCT = strings.ToLower(strings.TrimSpace(x.ctype))
	}
	mime := strings.Clone(psShortContentType(respCT))
	isHTTPS := strings.HasPrefix(strings.ToLower(rawURL), "https://")

	emit := func(sig PassiveSignal) { row.signals = append(row.signals, rowSignal(sig)) }

	// Header-level detectors run regardless of response body MIME type.
	detectCORSMisconfig(id, method, tmpl, rawURL, reqOrigin, respHeaders, emit)
	detectWeakJWTs(id, method, tmpl, status, reqHeaders, respHeaders, emit)
	detectCookieFlags(id, method, tmpl, isHTTPS, respHeaders, emit)

	// Inspect the first signalMaxBodyParse bytes of response bodies. A body
	// above maxInlineBody lives in the blob store and resp_body holds only its
	// preview, so the prefix is read from the blob instead.
	var decodedResp []byte
	if !isBinarySignalMIME(mime) {
		decodedResp, row.blobMissing = t.psDecodeStoredBody(x.respHead, x.respBody, x.respBlob, signalMaxBodyParse)
	}
	respText := ""
	if len(decodedResp) > 0 && !looksBinaryBytes(decodedResp) {
		respText = string(decodedResp)
	}
	reqBody, reqBlobMissing := t.psDecodeStoredBody(x.reqHead, x.reqBody, x.reqBlob, signalMaxBodyParse)
	row.access = newAccessExchange(method, tmpl, id, rawURL, status, mime, reqCT, reqHeaders, respHeaders, reqBody, respText)

	jsTail := ""
	if jsBudget != nil {
		jsTail = t.signalJSTail(ctx, x, mime, tmpl, respText, jsBudget)
	}
	detectSourceMaps(id, method, tmpl, rawURL, status, mime, respText, jsTail, emit)
	if respText != "" {
		detectSecretLeaks(id, method, tmpl, respText, emit)
		detectErrorDisclosure(id, method, tmpl, status, respText, emit)
	}
	if !reqBlobMissing && len(reqBody) <= signalMaxBodyParse {
		params := extractReflectableParams(rawURL, reqCT, reqBody)
		if len(params) > 0 {
			detectReflectedParams(id, method, tmpl, mime, params, respHeaders, respText, emit)
		}
	}
	if leads {
		row.leads = newRowLeads(x, method, mime, tmpl, reqHeaders, respHeaders, decodedResp, respText)
	}
	return row
}

// signalFold is what the rows of one scan say together.
type signalFold struct {
	signals []PassiveSignal
	access  *accessObserver
}

// foldSignalRows joins the rows of a scan, given newest first, into deduplicated
// signals. partial is set for a scan that was cut short: it leaves out what is
// read from the absence of an exchange.
func foldSignalRows(rows []*signalRow, displayHost, port string, partial bool) signalFold {
	byKey := make(map[string]*signalAcc)
	record := func(sig PassiveSignal) {
		sig.Key = sig.Kind + "|" + sig.Host + "|" + sig.Method + "|" + sig.Template + "|" + sig.Param + "|" + sig.Context
		if acc := byKey[sig.Key]; acc != nil {
			acc.sig.Count++
			if severityRank(sig.Severity) < severityRank(acc.sig.Severity) {
				acc.sig.Severity = sig.Severity
				acc.sig.Detail = sig.Detail
				acc.sig.SampleID = sig.SampleID
			}
			return
		}
		sig.Count = 1
		byKey[sig.Key] = &signalAcc{sig: sig}
	}
	// Routes seen answering 401/403: the evidence that a route checks credentials.
	refusing := make(map[string]bool)
	fold := signalFold{access: newAccessObserver()}
	for _, row := range rows {
		host := signalHostLabel(row.host, displayHost, port)
		if row.refusing {
			refusing[host+"|"+row.method+"|"+row.tmpl] = true
		}
		for _, h := range row.signals {
			sig := h.Value()
			sig.Host, sig.SampleID = host, row.id
			record(sig)
		}
		access := row.access
		access.host = host
		fold.access.exchanges = append(fold.access.exchanges, access)
	}
	signals := make([]PassiveSignal, 0, len(byKey))
	for _, acc := range byKey {
		// Request-side Authorization JWT signals (reported low by detectWeakJWTs)
		// are real leads only on a route that refuses other requests.
		if s := &acc.sig; s.Kind == "weak_jwt" && s.Param == "Authorization" && s.Severity == "low" && refusing[s.Host+"|"+s.Method+"|"+s.Template] {
			upgradeRefusedRequestJWT(s)
		}
		signals = append(signals, acc.sig)
	}
	if !partial {
		// "Never requested" cannot be read from a scan the deadline cut short.
		fold.access.replay()
		signals = append(signals, fold.access.gaps()...)
		flows := objectFlowLeads(rows, fold.access)
		if len(flows) > flowLeadMax {
			flows = flows[:flowLeadMax]
		}
		signals = append(signals, flows...)
	}
	sort.Slice(signals, func(i, j int) bool {
		ri, rj := severityRank(signals[i].Severity), severityRank(signals[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if signals[i].Count != signals[j].Count {
			return signals[i].Count > signals[j].Count
		}
		if signals[i].Kind != signals[j].Kind {
			return signals[i].Kind < signals[j].Kind
		}
		if signals[i].Host != signals[j].Host {
			return signals[i].Host < signals[j].Host
		}
		if signals[i].Template != signals[j].Template {
			return signals[i].Template < signals[j].Template
		}
		if signals[i].Param != signals[j].Param {
			return signals[i].Param < signals[j].Param
		}
		if signals[i].Context != signals[j].Context {
			return signals[i].Context < signals[j].Context
		}
		return signals[i].Method < signals[j].Method
	})
	fold.signals = signals
	return fold
}

// signalURLPort returns the port of a recorded URL, the default of its scheme when it
// names none. A probe can have a URL that does not parse.
func signalURLPort(rawURL string) string {
	scheme, rest, ok := strings.Cut(rawURL, "://")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	rest = rest[strings.LastIndexByte(rest, '@')+1:] // a password can stand in front of it
	if i := strings.LastIndexByte(rest, ':'); i > strings.LastIndexByte(rest, ']') {
		return strings.Clone(rest[i+1:])
	}
	switch strings.ToLower(scheme) {
	case "http", "ws":
		return "80"
	case "https", "wss":
		return "443"
	}
	return ""
}

// cleanPassiveSignal redacts what a detector took from the traffic.
func cleanPassiveSignal(sig PassiveSignal) PassiveSignal {
	sig.Template = sanitizeSignalTemplate(sig.Template)
	sig.Detail = cleanSignalDetail(redactSignalText(sig.Detail))
	return sig
}
func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "high":
		return 0
	case "medium":
		return 1
	case "low":
		return 2
	default:
		return 3
	}
}

func cleanSignalDetail(s string) string {
	return cleanSignalDetailLimit(s, signalMaxDetailLen)
}

func cleanSignalDetailLimit(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if maxLen > 0 && len(s) > maxLen {
		s = truncateUTF8([]byte(s), maxLen)
	}
	return s
}

var (
	reSigNumeric           = regexp.MustCompile(`^\d+$`)
	reSigUUID              = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reSigHex               = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reSigBase64URL         = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	reSigReadableKebabPart = regexp.MustCompile(`^[a-z]{2,}[0-9]{0,4}$`)
	reSigReadableVersion   = regexp.MustCompile(`^v[0-9]{1,2}$`)
	reSigUpperSnakeWord    = regexp.MustCompile(`^[A-Z]{2,}$`)
	reSigCamelIdentifier   = regexp.MustCompile(`^(?:[a-z]{2,})?(?:[A-Z][a-z]{2,}){2,}$`)
	reSigExtraKeys         = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z_-]{8,}\b`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`),
		regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{12,}\b`),
		regexp.MustCompile(`\bya29\.[A-Za-z0-9._-]{12,}\b`),
		regexp.MustCompile(`\bnpm_[A-Za-z0-9]{16,}\b`),
		regexp.MustCompile(`\bhf_[A-Za-z0-9]{16,}\b`),
		regexp.MustCompile(`(?i)\b(?:bearer|basic)[\s+:_-]+[A-Za-z0-9._~+/=-]{6,}`),
	}
	reSigJWTInline   = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\b`)
	reSigJWTInlineCI = regexp.MustCompile(`(?i)\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	// A URL authority can carry a password: "scheme://user:secret@host". The
	// host:port shape the assignment pass deliberately leaves alone has no '@',
	// so a userinfo password is caught only here.
	// The user name may be empty ("redis://:pw@host"), and both captures stop at
	// '?' and '#' so "https://host?name:pw@example.com" is not read as userinfo.
	// The password capture keeps '@' so a password that contains one is masked
	// through the last '@' of the authority, not just to the first.
	reSigURLUserinfo = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@?#]*):([^/\s?#]+)@`)
	// An assignment whose separator survived URL or HTML encoding is still an
	// assignment to whoever pastes the value into a tool.
	reSigEncodedKey = regexp.MustCompile(`(?i)\b([A-Za-z0-9_.+-]+)(%3d|&#x3d;|&equals;)`)
	// A cookie field carries several pairs, and only the first key is one of the
	// names above, so the whole field value goes. The field starts a line or
	// follows a ';' separator: inside an object literal the rest of the line is
	// other fields, not a cookie value.
	reSigCookieField       = regexp.MustCompile(`(?im)^[ \t]*(cookie|set-cookie)[ \t]*:[ \t]*[^\s][^\r\n]*`)
	reSigCookieInlineStart = regexp.MustCompile(`(?i)[;\s](cookie|set-cookie)[ \t]*:[ \t]*[^\s]`)
	// An Authorization header carries a credential whatever its scheme. The
	// value patterns catch Bearer and Basic; a Digest response and a SigV4
	// signature are neither, and a SigV4 signature is replayable inside its
	// window. The scheme stays: it is what the line is about.
	// The scheme is only a scheme when a space follows it: a bare credential is
	// not one, and reading it as one left all but its first word in the clear.
	reSigAuthStart = regexp.MustCompile(`(?i)(^|[;\s])((?:proxy-)?authorization)[ \t]*:[ \t]*([A-Za-z][A-Za-z0-9-]*[ \t]+)?`)
	// The label is matched loosely and then judged by isSecretLabel, so a
	// compound label (client_secret, private_key, oauth_token) and a label
	// spelled with a space (api key) are the same label as the bare word. The
	// value must carry something other than digits: "token:8080" is a host and
	// port, not an assignment.
	// The key only: the value is scanned separately, so a rejected label never
	// swallows the assignment nested inside its value ("url=token=...").
	reSigKVKey = regexp.MustCompile(`\b([A-Za-z0-9_.+-]+)[ \t]*[:=][ \t]*`)
	// A quoted value may sit on the line below its label. Only a quote can follow,
	// so this cannot swallow the next field. The value is a capture group of its
	// own so that redactQuotedAssignments can tell a value from a quoted fragment.
	reSigQuotedKey = regexp.MustCompile(`\b([A-Za-z0-9_.+-]+)[ \t]*[:=][ \t]*(?:\r?\n[ \t]*)?`)
	// The key is judged by its components, like every other label: a qualifier
	// may come before or after the credential word, but the word itself has to be
	// a whole component, so "bypass" and "compass" are not password labels.
	// The field name only; the value is scanned and the label is judged by the
	// same component rule as every other label.
	reSigJSONKey = regexp.MustCompile(`"([A-Za-z0-9_. -]+)"\s*:\s*`)
)

var sensitiveSegmentKeywords = []string{
	"key", "token", "secret", "pass", "pwd", "auth", "sig", "signature",
	"session", "sess", "sid", "jwt", "cred", "cookie", "bearer", "oauth", "nonce",
}

var sensitiveParentSegments = map[string]bool{
	"token": true, "tokens": true, "secret": true, "secrets": true,
	"apikey": true, "accesskey": true, "jwt": true, "bearer": true,
	"sessionid": true, "accesstoken": true, "refreshtoken": true,
	"reset": true, "resettoken": true, "passwordreset": true, "resetpassword": true,
	"record": true, "records": true, "verify": true, "confirm": true,
	"activate": true, "invite": true, "invites": true, "invitation": true, "invitations": true,
	"unsubscribe": true, "callback": true, "magic": true, "magiclink": true,
	"recovery": true, "recover": true, "password": true,
	"authcode": true, "credential": true, "credentials": true,
}

var benignSubRouteActions = map[string]bool{
	"list": true, "create": true, "new": true, "delete": true, "revoke": true,
	"refresh": true, "verify": true, "validate": true, "status": true,
	"info": true, "rotate": true, "issue": true, "exchange": true,
	"introspect": true, "check": true, "confirm": true, "password": true,
	"request": true, "complete": true, "submit": true, "cancel": true,
	"export": true, "search": true, "upload": true, "download": true,
	"forgot": true, "change": true, "update": true, "account": true,
	"google": true, "github": true, "microsoft": true, "apple": true,
	"okta": true, "oidc": true, "saml": true, "oauth": true,
	"accept": true, "decline": true, "manager": true, "health": true,
	"summary": true, "count": true, "schema": true, "types": true,
	"all": true, "edit": true, "view": true, "settings": true,
	"config": true, "profile": true, "help": true, "login": true,
	"logout": true, "register": true, "signup": true, "start": true,
	"finish": true, "send": true, "resend": true, "email": true,
	"phone": true, "sms": true, "totp": true, "mfa": true,
	"sso": true, "webhook": true, "webhooks": true,
}

func normalizeSegmentLabel(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, "_", "")
	return s
}

func matchesSecretValue(s string) bool {
	if s == "" {
		return false
	}
	for _, pat := range passiveSecretPatterns {
		if hasAnyNeedle(s, pat.needles, false) && pat.re.MatchString(s) {
			return true
		}
	}
	for _, re := range reSigExtraKeys {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func looksLikeJWTSegment(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 || len(parts[0]) < 4 || len(parts[1]) < 4 {
		return false
	}
	if !reSigBase64URL.MatchString(parts[0]) || !reSigBase64URL.MatchString(parts[1]) {
		return false
	}
	if parts[2] != "" && !reSigBase64URL.MatchString(parts[2]) {
		return false
	}
	if strings.HasPrefix(parts[0], "eyJ") {
		return true
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr map[string]any
	return json.Unmarshal(hdrBytes, &hdr) == nil
}

func hasSensitiveKeyName(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	if lk == "" {
		return false
	}
	for _, kw := range sensitiveSegmentKeywords {
		if strings.Contains(lk, kw) {
			return true
		}
	}
	return false
}

func looksLikeSecretKVSegment(s string) bool {
	// Check matrix parameters (e.g. "page;jsessionid=SECRET") as well as direct k=v.
	for _, part := range strings.Split(s, ";") {
		if k, v, ok := strings.Cut(part, "="); ok && strings.TrimSpace(v) != "" && hasSensitiveKeyName(k) {
			return true
		}
		if k, v, ok := strings.Cut(part, ":"); ok && strings.TrimSpace(v) != "" && hasSensitiveKeyName(k) {
			return true
		}
	}
	return false
}

var sensitiveRouteSegmentWords = map[string]bool{
	"secret": true, "secrets": true,
	"token": true, "tokens": true,
	"cookie": true, "cookies": true,
	"passwd": true, "password": true, "passwords": true,
	"credential": true, "credentials": true, "cred": true, "creds": true,
	"apikey": true, "apikeys": true,
	"private": true,
	"bearer":  true,
	"jwt":     true,
	"session": true, "sessions": true,
	"sig": true, "signature": true, "signatures": true,
	"nonce": true, "nonces": true,
	"csrf": true, "xsrf": true,
}

var sensitiveKeyPairWords = map[string]bool{
	"secret": true, "val": true, "value": true,
	"token": true, "priv": true, "private": true,
	"api": true, "access": true, "auth": true, "oauth": true,
}

func splitSegmentWords(s string) []string {
	var words []string
	for _, chunk := range strings.FieldsFunc(s, func(r rune) bool {
		return r == '_' || r == '-'
	}) {
		if chunk == "" {
			continue
		}
		start := 0
		for i := 1; i < len(chunk); i++ {
			prev := chunk[i-1]
			cur := chunk[i]
			prevLowerOrDigit := (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')
			curUpper := cur >= 'A' && cur <= 'Z'
			prevUpper := prev >= 'A' && prev <= 'Z'
			nextLower := i+1 < len(chunk) && chunk[i+1] >= 'a' && chunk[i+1] <= 'z'
			if (prevLowerOrDigit && curUpper) || (prevUpper && curUpper && nextLower) {
				words = append(words, strings.ToLower(chunk[start:i]))
				start = i
			}
		}
		words = append(words, strings.ToLower(chunk[start:]))
	}
	return words
}

func segmentContainsSensitiveWord(s string) bool {
	words := splitSegmentWords(s)
	if len(words) == 0 {
		return false
	}
	hasKey := false
	hasKeyPair := false
	for _, w := range words {
		if sensitiveRouteSegmentWords[w] {
			return true
		}
		if w == "key" || w == "keys" {
			hasKey = true
		}
		if sensitiveKeyPairWords[w] {
			hasKeyPair = true
		}
	}
	return hasKey && hasKeyPair
}

func looksLikeReadableRouteSegment(s string) bool {
	if segmentContainsSensitiveWord(s) {
		return false
	}
	if reSigCamelIdentifier.MatchString(s) {
		return true
	}
	if strings.Contains(s, "_") && !strings.ContainsAny(s, "-.=+~") {
		parts := strings.Split(s, "_")
		if len(parts) >= 2 {
			allUpperWords := true
			for _, p := range parts {
				if !reSigUpperSnakeWord.MatchString(p) {
					allUpperWords = false
					break
				}
			}
			if allUpperWords {
				return true
			}
		}
	}
	if strings.ContainsAny(s, "-_") && !strings.ContainsAny(s, ".=+~") {
		var sep string
		switch {
		case strings.Contains(s, "-") && !strings.Contains(s, "_"):
			sep = "-"
		case strings.Contains(s, "_") && !strings.Contains(s, "-"):
			sep = "_"
		default:
			return false
		}
		parts := strings.Split(s, sep)
		if len(parts) >= 2 {
			hasAlphaWord := false
			for _, p := range parts {
				if !reSigReadableKebabPart.MatchString(p) && !reSigReadableVersion.MatchString(p) {
					return false
				}
				if len(p) >= 4 && !strings.ContainsAny(p, "0123456789") {
					hasAlphaWord = true
				}
			}
			if hasAlphaWord {
				return true
			}
		}
	}
	return false
}

func looksLikeOpaqueTokenSegment(s string) bool {
	if len(s) < 16 || looksLikeReadableRouteSegment(s) {
		return false
	}
	var hasLower, hasUpper, hasDigit, hasBase64Mark bool
	caseSwitches := 0
	prevCase := 0 // 1=lower, 2=upper
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
			if prevCase == 2 {
				caseSwitches++
			}
			prevCase = 1
		case c >= 'A' && c <= 'Z':
			hasUpper = true
			if prevCase == 1 {
				caseSwitches++
			}
			prevCase = 2
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '=' || c == '+':
			hasBase64Mark = true
		case c == '-' || c == '_' || c == '.' || c == '~':
		default:
			return false
		}
	}
	if hasDigit && (hasLower || hasUpper) {
		return true
	}
	if hasBase64Mark {
		return true
	}
	if hasUpper && !hasLower {
		return true
	}
	if hasUpper && hasLower && (len(s) >= 20 || caseSwitches >= 3) {
		return true
	}
	return false
}

func sanitizeSignalPathSegment(rawSeg, decoded, prevLabel string) string {
	if matchesSecretValue(rawSeg) || matchesSecretValue(decoded) {
		return "{secret}"
	}
	if looksLikeJWTSegment(rawSeg) || looksLikeJWTSegment(decoded) {
		return "{token}"
	}
	if looksLikeSecretKVSegment(rawSeg) || looksLikeSecretKVSegment(decoded) {
		return "{secret}"
	}
	if reSigNumeric.MatchString(decoded) {
		return "{id}"
	}
	if reSigUUID.MatchString(decoded) {
		return "{uuid}"
	}
	if reSigHex.MatchString(decoded) {
		return "{hex}"
	}
	if looksLikeOpaqueTokenSegment(rawSeg) || looksLikeOpaqueTokenSegment(decoded) {
		return "{token}"
	}
	if prevLabel != "" && sensitiveParentSegments[prevLabel] && len(decoded) >= 6 && !benignSubRouteActions[strings.ToLower(decoded)] {
		return "{token}"
	}
	return ""
}

func sanitizeSignalPathSegments(path string) string {
	segs := strings.Split(path, "/")
	prevLabel := ""
	for i, seg := range segs {
		if seg == "" || (strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}")) {
			prevLabel = ""
			continue
		}
		decoded := seg
		if u, err := url.PathUnescape(seg); err == nil {
			decoded = u
		}
		if ph := sanitizeSignalPathSegment(seg, decoded, prevLabel); ph != "" {
			segs[i] = ph
			prevLabel = ""
			continue
		}
		prevLabel = normalizeSegmentLabel(decoded)
	}
	return strings.Join(segs, "/")
}

func sanitizeSignalTemplate(tmpl string) string {
	tmpl = strings.TrimSpace(tmpl)
	if idx := strings.IndexAny(tmpl, "?#"); idx >= 0 {
		tmpl = tmpl[:idx]
	}
	if tmpl == "" {
		return "/"
	}
	return sanitizeSignalPathSegments(tmpl)
}

func sanitizeSourceMapTarget(raw string) string {
	target := strings.TrimSpace(raw)
	if target == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(target), "data:") {
		return "data:inline"
	}
	if idx := strings.IndexAny(target, "?#"); idx >= 0 {
		target = target[:idx]
	}
	if u, err := url.Parse(target); err == nil && (u.Scheme != "" || u.Host != "" || u.User != nil) {
		cleanPath := sanitizeSignalPathSegments(u.Path)
		switch {
		case u.Scheme != "" && u.Host != "":
			target = u.Scheme + "://" + u.Host + cleanPath
		case u.Host != "":
			target = "//" + u.Host + cleanPath
		case u.Scheme != "":
			target = u.Scheme + ":" + cleanPath
		default:
			target = cleanPath
		}
	} else {
		target = sanitizeSignalPathSegments(target)
	}
	if len(target) > 120 {
		target = truncateUTF8([]byte(target), 120)
	}
	return target
}

// redactInlineCookieFields redacts a cookie field that starts mid-line. The
// value ends at the line end, at '}', or at a ',' that begins another key, so an
// object literal's later fields survive while a Set-Cookie value keeps its
// "Expires=Wed, 21 Oct ..." date. A field with no value on its own line is left
// alone, so the quoted pass can redact a value on the line below.
func redactInlineCookieFields(s string) string {
	var b strings.Builder
	for {
		loc := reSigCookieInlineStart.FindStringSubmatchIndex(s)
		if loc == nil {
			b.WriteString(s)
			return b.String()
		}
		name := s[loc[2]:loc[3]]
		valueStart := loc[1] - 1
		end := cookieFieldEnd(s, valueStart)
		b.WriteString(s[:loc[0]+1])
		b.WriteString(name)
		b.WriteString("=[REDACTED]")
		s = s[end:]
	}
}

// cookieFieldEnd returns the index just past the cookie value that starts at
// valueStart.
func cookieFieldEnd(s string, valueStart int) int {
	for j := valueStart; j < len(s); j++ {
		switch s[j] {
		case '\r', '\n', '}':
			return j
		case ',':
			k := j + 1
			for k < len(s) && (s[k] == ' ' || s[k] == '\t') {
				k++
			}
			m := k
			for m < len(s) && isCookieKeyByte(s[m]) {
				m++
			}
			for m < len(s) && (s[m] == ' ' || s[m] == '\t') {
				m++
			}
			if m > k && m < len(s) && (s[m] == ':' || s[m] == '=') {
				return j
			}
		}
	}
	return len(s)
}

func isCookieKeyByte(c byte) bool {
	return c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// portThenPath reports whether value is a port with an optional path, the shape
// a URL authority leaves behind ("8080/api"). A secret that merely contains a
// slash, such as "abc/def", is not that shape and is still redacted.
func portThenPath(value string) bool {
	i := 0
	for i < len(value) && value[i] >= '0' && value[i] <= '9' {
		i++
	}
	// A port has at most five digits; a longer run of digits is a secret.
	if i == 0 || i > 5 {
		return false
	}
	if i == len(value) {
		return true
	}
	if value[i] != '/' {
		return false
	}
	// A doubled slash is not an authority path: it is the prefix a Google
	// OAuth refresh token carries ("1//0g...").
	return i+1 >= len(value) || value[i+1] != '/'
}

// signalSecretWords are the label components that name a credential. A label
// is judged by its components, not as one word: client_secret, private_key,
// oauth_token and "api key" all end in one, while keyboard and monkey are not
// split into one. The scanner used to test the whole label against a word list,
// so every compound label a real configuration uses went out in clear.
var signalSecretWords = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "pass": true, "passphrase": true,
	"secret": true, "key": true, "token": true, "credential": true, "creds": true,
	"cookie": true, "jwt": true, "sig": true, "signature": true, "session": true,
	"sessionid": true, "sid": true, "csrf": true, "xsrf": true, "bearer": true,
	"oauth": true, "nonce": true,
	// The joined spellings are one component, not a qualifier plus a word, and
	// they are what a banner or a query string actually prints.
	"apikey": true, "accesskey": true, "authtoken": true, "accesstoken": true,
	"refreshtoken": true, "csrftoken": true, "xsrftoken": true,
	"phpsessid": true, "jsessionid": true, "sessid": true,
}

// signalPublicMetadataLabels are the labels whose value is public recon or
// build metadata even though the label names a credential word: a package
// signature, a public key and the name of an OAuth provider are all printed in
// manifests, SBOMs and discovery documents, and main preserved them. They are
// matched whole, before the component rule runs, so narrowing the compound
// match does not take auth headers, SigV4 or token values with it.
var signalPublicMetadataLabels = map[string]bool{
	"packagesignature": true,
	"publickey":        true,
	"oauthprovider":    true,
}

// isPublicMetadataLabel reports whether a label names public metadata. Case and
// separators are ignored, so package_signature, packageSignature and
// PACKAGE-SIGNATURE are the same label.
func isPublicMetadataLabel(label string) bool {
	var b strings.Builder
	for _, r := range strings.ToLower(label) {
		switch r {
		case '_', '-', '.', ' ':
			continue
		}
		b.WriteRune(r)
	}
	return signalPublicMetadataLabels[b.String()]
}

// isSecretLabel reports whether any component of a label names a credential.
func isSecretLabel(label string) bool {
	// Public metadata that merely names a credential word is not a credential.
	if isPublicMetadataLabel(label) {
		return false
	}
	// A label that is itself a credential word stays one, whatever its casing:
	// splitting "OAuth" would leave "o" and "auth".
	if signalSecretWords[strings.ToLower(strings.TrimSpace(label))] {
		return true
	}
	parts := labelComponents(label)
	for _, part := range parts {
		if signalSecretWords[part] || signalSecretWords[strings.TrimRight(part, "0123456789")] {
			return true
		}
	}
	// A split at a camel hump can cut a credential word in two ("APIkey" gives
	// "ap" + "ikey", "OAuth" gives "o" + "auth"), so adjacent components are
	// tested joined as well.
	for i := 0; i+1 < len(parts); i++ {
		if signalSecretWords[parts[i]+parts[i+1]] {
			return true
		}
	}
	return false
}

// labelComponents splits a label at its separators and at its camelCase humps, so
// "clientSecret", "client_secret" and "CLIENT-SECRET" are the same two components
// and "bypass" is one word rather than "by" + "pass".
func labelComponents(label string) []string {
	var parts []string
	for _, word := range strings.FieldsFunc(label, func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == ' '
	}) {
		start := 0
		for i := 1; i < len(word); i++ {
			if word[i] < 'A' || word[i] > 'Z' {
				continue
			}
			prevUpper := word[i-1] >= 'A' && word[i-1] <= 'Z'
			// A hump starts at a capital that follows a lower-case letter
			// ("clientSecret") or that ends an acronym ("DBPassword").
			nextLower := i+1 < len(word) && word[i+1] >= 'a' && word[i+1] <= 'z'
			if !prevUpper || nextLower {
				parts = append(parts, strings.ToLower(word[start:i]))
				start = i
			}
		}
		parts = append(parts, strings.ToLower(word[start:]))
	}
	return parts
}

// redactInlineUserinfo replaces the password of a URL authority inside a line
// of text, keeping the user name and the host so the line still names what it
// talks about. har.go's redactURLUserinfo does the same for a value that is a
// whole URL and drops the user name with it; a signal detail is prose with a
// URL in it, so the URL cannot be parsed out of the line.
func redactInlineUserinfo(s string) string {
	return reSigURLUserinfo.ReplaceAllString(s, "$1$2:[REDACTED]@")
}

// authFieldEnd returns the index just past an Authorization value that starts at
// valueStart. A quoted value ends at its closing quote, so a sibling field of an
// object literal survives; an unquoted one runs to the end of the line, because a
// Digest or SigV4 value is a comma-separated parameter list of its own and a comma
// inside it does not start another field.
func authFieldEnd(s string, valueStart int) int {
	if valueStart < len(s) && (s[valueStart] == '"' || s[valueStart] == '\'') {
		quote := s[valueStart]
		for j := valueStart + 1; j < len(s); j++ {
			switch s[j] {
			case '\\':
				j++
			case quote:
				return j + 1
			case '\r', '\n':
				return j
			}
		}
		return len(s)
	}
	for j := valueStart; j < len(s); j++ {
		switch s[j] {
		case '"', '\'':
			// A quoted parameter can hold a brace: Authorization: Custom opaque="a}b".
			quote := s[j]
			j++
			for j < len(s) && s[j] != quote {
				if s[j] == '\\' {
					j++
				}
				j++
			}
		case '\r', '\n', '}':
			return j
		}
	}
	return len(s)
}

// redactAuthorizationHeaders replaces the value of an Authorization header with
// a marker and keeps its scheme, which names what the credential is. The scheme
// is only taken when a space follows it: "Authorization: abc123" is a bare
// credential, and reading "abc123" as a scheme left the rest of it readable.
func redactAuthorizationHeaders(s string) string {
	var b strings.Builder
	last := 0
	for last < len(s) {
		loc := reSigAuthStart.FindStringSubmatchIndex(s[last:])
		if loc == nil {
			break
		}
		for i := range loc {
			if loc[i] >= 0 {
				loc[i] += last
			}
		}
		valueStart := loc[1]
		if valueStart >= len(s) || s[valueStart] == '\r' || s[valueStart] == '\n' {
			if loc[6] >= 0 {
				// Nothing followed the word, so the word was the credential and not a
				// scheme: "Authorization: TOPSECRET9 " at the end of the text.
				b.WriteString(s[last:loc[0]])
				b.WriteString(s[loc[2]:loc[3]])
				b.WriteString(s[loc[4]:loc[5]])
				b.WriteString(": [REDACTED]")
				last = valueStart
				continue
			}
			// An empty field: keep it, and keep looking for the next header.
			b.WriteString(s[last:valueStart])
			last = valueStart
			continue
		}
		end := authFieldEnd(s, valueStart)
		b.WriteString(s[last:loc[0]])
		b.WriteString(s[loc[2]:loc[3]]) // the boundary that starts the field
		b.WriteString(s[loc[4]:loc[5]]) // the header name
		b.WriteString(": ")
		if loc[6] >= 0 {
			b.WriteString(s[loc[6]:loc[7]]) // the scheme, when there is one
		}
		b.WriteString("[REDACTED]")
		last = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// redactEncodedAssignments redacts the value of an assignment whose separator
// is written %3D or &#x3D;: one decode away from a plain "password=...".
func redactEncodedAssignments(s string) string {
	var b strings.Builder
	last, off := 0, 0
	for off < len(s) {
		m := reSigEncodedKey.FindStringSubmatchIndex(s[off:])
		if m == nil {
			break
		}
		for i := range m {
			if m[i] >= 0 {
				m[i] += off
			}
		}
		key := s[m[2]:m[3]]
		off = m[1]
		if !isSecretLabel(key) {
			continue
		}
		end := m[1]
		quoted := end < len(s) && (s[end] == '"' || s[end] == '\'')
		if quoted {
			// password%3D"value" keeps its quotes: the separator is the assignment,
			// the quotes are the delimiter.
			quote := s[end]
			end++
			for end < len(s) {
				if s[end] == '\\' && end+1 < len(s) {
					end += 2
					continue
				}
				if s[end] == quote {
					end++
					break
				}
				end++
			}
			if end > len(s) {
				end = len(s)
			}
			b.WriteString(s[last:m[0]])
			b.WriteString(key)
			b.WriteString(s[m[4]:m[5]])
			b.WriteString(string(quote))
			b.WriteString("[REDACTED]")
			if end > m[1]+1 && s[end-1] == quote {
				b.WriteString(string(quote))
			}
			last = end
			off = end
			continue
		}
		for end < len(s) {
			c := s[end]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '&' || c == ';' ||
				c == '|' || c == ',' || c == '"' || c == '\'' {
				break
			}
			end++
		}
		if end == m[1] {
			continue
		}
		b.WriteString(s[last:m[0]])
		b.WriteString(key)
		b.WriteString(s[m[4]:m[5]])
		b.WriteString("[REDACTED]")
		last = end
		off = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// redactKeyValueAssignments redacts "key=value" and "key: value" pairs, and
// leaves alone the shapes where the key is only a word that happens to appear:
// a URL authority ("http://token:8080/api"), a value that carries a path, and a
// diagnostic that quotes a fragment ("unrecognized token: \"'foo"). Those are
// context a reader needs, and none of them is an assignment.
// signalValueEnd returns the index just past an unquoted assignment value that
// starts at start, and whether the redactor should take it: the value must carry
// something other than digits ("token:8080" is a host and port), and a port with
// a path ("token:8080/api") is a URL authority, not a credential.
// signalHostHeaders are the headers whose value is a host, so a bare
// "name:port" inside one is a host and port rather than a credential.
var signalHostHeaders = map[string]bool{
	"host": true, "x-forwarded-host": true, "x-real-host": true, ":authority": true,
}

// isHostContext reports whether the pair at start is written where a host is
// expected: after a scheme's "//", after a userinfo "@", or as the value of a
// header that carries a host.
func isHostContext(s string, start int) bool {
	if start >= 2 && (s[start-2:start] == "//" || s[start-1:start] == "@") {
		return true
	}
	return signalHostHeaderBefore(s, start)
}

// signalHostHeaderBefore reports whether the pair at start is the value of a
// header that carries a host ("Host: token:8080").
func signalHostHeaderBefore(s string, start int) bool {
	i := start
	for i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
		i--
	}
	if i == 0 || s[i-1] != ':' {
		return false
	}
	if i >= 2 && s[i-2] == ':' {
		return signalHostHeaders[":authority"]
	}
	j := i - 1
	for j > 0 && isHeaderNameByte(s[j-1]) {
		j--
	}
	return signalHostHeaders[strings.ToLower(s[j:i-1])]
}

func isHeaderNameByte(c byte) bool {
	return c == '-' || c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func signalValueEnd(s string, keyStart, start int) (end int, ok bool) {
	i := start
	hasNonDigit := false
	for i < len(s) {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '&' || c == ';' ||
			c == '|' || c == ',' || c == '"' || c == '\'' || c == ')' || c == '?' {
			break
		}
		if c < '0' || c > '9' {
			hasNonDigit = true
		}
		i++
	}
	if i == start {
		return start, false
	}
	value := s[start:i]
	// A URL authority is written "host:port/path", so only a ":" pair can be
	// one: a value after "=" is an assignment ("password=8080/api").
	if strings.HasSuffix(strings.TrimRight(s[keyStart:start], " \t"), ":") {
		if strings.Contains(value, "/") && portThenPath(value) {
			return start, false
		}
		// A bare run of digits is a port only where a host is expected: after a
		// scheme's "//", after a userinfo "@", or as the value of a header that
		// carries a host. Anywhere else "token:1234" is a labelled value.
		if !hasNonDigit && isHostContext(s, keyStart) {
			return start, false
		}
	}
	return i, true
}

// redactKeyValueAssignments redacts "key=value" and "key: value" pairs whose key
// names a credential. The scan advances past the key, never past a value, so a
// rejected label cannot hide the assignment nested inside its value
// ("url=token=...") and a chain of rejected keys cannot make the scan quadratic.
func redactKeyValueAssignments(s string) string {
	var b strings.Builder
	last, off := 0, 0
	for off < len(s) {
		m := reSigKVKey.FindStringSubmatchIndex(s[off:])
		if m == nil {
			break
		}
		for i := range m {
			if m[i] >= 0 {
				m[i] += off
			}
		}
		key := s[m[2]:m[3]]
		off = m[1]
		if !isSecretLabel(key) {
			continue
		}
		end, ok := signalValueEnd(s, m[0], m[1])
		if !ok {
			continue
		}
		b.WriteString(s[last:m[0]])
		b.WriteString(key)
		b.WriteString("=[REDACTED]")
		last = end
		off = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// redactQuotedAssignments redacts a quoted value that follows a secret label.
// A quoted span whose own text opens with a quote is a quoted fragment, the
// shape an SQL error leaves behind ("unrecognized token: \"'foo\""), not a
// value: it names the offending token, so it stays readable.
// isAuthorizationField reports whether a field name is an Authorization header.
func isAuthorizationField(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization":
		return true
	}
	return false
}

// redactJSONFields redacts the string value of a JSON field whose name names a
// credential, judged by the same component rule as every other label: clientSecret
// and client_secret are one label, and bypass is not pass.
func redactJSONFields(s string) string {
	var b strings.Builder
	last, off := 0, 0
	for off < len(s) {
		m := reSigJSONKey.FindStringSubmatchIndex(s[off:])
		if m == nil {
			break
		}
		for i := range m {
			if m[i] >= 0 {
				m[i] += off
			}
		}
		key := s[m[2]:m[3]]
		off = m[1]
		// "authorization" is a credential word for a JSON field, but not for the
		// assignment passes: a header line is the header scanner's, and it keeps the
		// scheme that names the credential.
		if (!isSecretLabel(key) && !isAuthorizationField(key)) || m[1] >= len(s) || s[m[1]] != '"' {
			continue
		}
		end := m[1] + 1
		for end < len(s) {
			if s[end] == '\\' {
				end += 2 // an escape takes the next byte with it, when there is one
				continue
			}
			if s[end] == '"' {
				end++
				break
			}
			end++
		}
		if end > len(s) {
			end = len(s) // a value truncated mid-escape ends at the buffer
		}
		b.WriteString(s[last:m[0]])
		b.WriteString(`"` + key + `":"[REDACTED]"`)
		last = end
		off = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func redactQuotedAssignments(s string) string {
	var b strings.Builder
	last, off := 0, 0
	for off < len(s) {
		m := reSigQuotedKey.FindStringSubmatchIndex(s[off:])
		if m == nil {
			break
		}
		for i := range m {
			if m[i] >= 0 {
				m[i] += off
			}
		}
		key := s[m[2]:m[3]]
		off = m[1]
		if m[1] >= len(s) || (s[m[1]] != '"' && s[m[1]] != '\'') {
			continue // no quoted value after this label
		}
		quote := s[m[1]]
		end := m[1] + 1
		for end < len(s) {
			if s[end] == '\\' {
				end += 2 // an escape takes the next byte with it, when there is one
				continue
			}
			if s[end] == quote {
				end++
				break
			}
			end++
		}
		if end > len(s) {
			end = len(s) // a value truncated mid-escape ends at the buffer
		}
		value := s[m[1]:end]
		if len(value) > 2 && (value[1] == '\'' || value[1] == '"') {
			continue // a quoted fragment, not a value
		}
		if !isSecretLabel(key) {
			continue
		}
		b.WriteString(s[last:m[2]])
		b.WriteString(key)
		b.WriteString("=[REDACTED]")
		last = end
		off = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func redactSignalText(s string) string {
	if s == "" {
		return ""
	}
	// The Authorization pass runs first: the vendor-key patterns replace
	// "Bearer <value>" whole, and the header pass would then see no scheme.
	s = redactAuthorizationHeaders(s)
	for _, pat := range passiveSecretPatterns {
		if pat.name == "private_key_pem" {
			continue
		}
		if hasAnyNeedle(s, pat.needles, false) {
			s = pat.re.ReplaceAllString(s, "[REDACTED]")
		}
	}
	for _, re := range reSigExtraKeys {
		s = re.ReplaceAllString(s, "[REDACTED]")
	}
	s = redactInlineUserinfo(s)
	s = redactJSONFields(s)
	s = reSigCookieField.ReplaceAllString(s, "$1=[REDACTED]")
	s = redactInlineCookieFields(s)
	s = redactQuotedAssignments(s)
	if strings.Contains(s, "eyJ") {
		s = reSigJWTInline.ReplaceAllString(s, "[REDACTED]")
	}
	if containsASCIIFold(s, "eyj") {
		s = reSigJWTInlineCI.ReplaceAllString(s, "[REDACTED]")
	}
	if strings.ContainsAny(s, "=:") {
		s = redactKeyValueAssignments(s)
	}
	return redactEncodedAssignments(s)
}

func isBinarySignalMIME(mime string) bool {
	if mime == "" {
		return false
	}
	for _, pfx := range []string{"image/", "video/", "audio/", "font/"} {
		if strings.HasPrefix(mime, pfx) {
			return true
		}
	}
	switch mime {
	case "application/octet-stream", "application/pdf", "application/zip",
		"application/gzip", "application/wasm", "application/protobuf":
		return true
	}
	return false
}

func looksBinaryBytes(b []byte) bool {
	n := min(len(b), 512)
	for i := 0; i < n; i++ {
		if b[i] == 0 {
			return true
		}
	}
	return false
}

// containsASCIIFold reports whether s contains lowercase ASCII needle ignoring
// ASCII case, without allocating.
func containsASCIIFold(s, needle string) bool {
	if len(needle) == 0 || len(s) < len(needle) {
		return false
	}
	first := needle[0]
	limit := len(s) - len(needle)
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != first {
			continue
		}
		match := true
		for j := 1; j < len(needle); j++ {
			cj := s[i+j]
			if cj >= 'A' && cj <= 'Z' {
				cj += 'a' - 'A'
			}
			if cj != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func detectCORSMisconfig(id, method, tmpl, rawURL, reqOrigin string, respHeaders []psHeader, emit func(PassiveSignal)) {
	var acao, acac string
	for _, h := range respHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "access-control-allow-origin":
			acao = strings.TrimSpace(h.Value)
		case "access-control-allow-credentials":
			acac = strings.ToLower(strings.TrimSpace(h.Value))
		}
	}
	if acac != "true" || acao == "" {
		return
	}
	if acao == "*" {
		// Browsers reject ACAO=* with ACAC=true by spec; keep as low signal so it
		// indicates misconfigured CORS middleware without polluting high leads.
		emit(PassiveSignal{
			Kind: "cors_misconfig", Severity: "low", Method: method, Template: tmpl,
			Param: "Access-Control-Allow-Origin", Context: "wildcard_with_credentials",
			Detail: "ACAO=* paired with ACAC=true (blocked by browsers; check if Origin reflection is enabled)", SampleID: id,
		})
		return
	}
	if strings.EqualFold(acao, "null") {
		emit(PassiveSignal{
			Kind: "cors_misconfig", Severity: "high", Method: method, Template: tmpl,
			Param: "Access-Control-Allow-Origin", Context: "null_origin_with_credentials",
			Detail: "ACAO=null paired with ACAC=true", SampleID: id,
		})
		return
	}
	if reqOrigin != "" && strings.EqualFold(acao, reqOrigin) && !sameOriginURL(rawURL, reqOrigin) {
		emit(PassiveSignal{
			Kind: "cors_misconfig", Severity: "high", Method: method, Template: tmpl,
			Param: "Access-Control-Allow-Origin", Context: "reflected_origin_with_credentials",
			Detail: "cross-origin Origin reflected in ACAO with ACAC=true", SampleID: id,
		})
	}
}

func normalizedOriginHostPort(u *url.URL) (scheme, host, port string, ok bool) {
	scheme = strings.ToLower(strings.TrimSpace(u.Scheme))
	host = strings.ToLower(strings.TrimSpace(u.Hostname()))
	if scheme == "" || host == "" {
		return "", "", "", false
	}
	port = u.Port()
	if port == "" {
		switch scheme {
		case "https", "wss":
			port = "443"
		case "http", "ws":
			port = "80"
		}
	}
	return scheme, host, port, true
}

func sameOriginURL(rawURL, origin string) bool {
	u1, err1 := url.Parse(rawURL)
	u2, err2 := url.Parse(origin)
	if err1 != nil || err2 != nil {
		return false
	}
	s1, h1, p1, ok1 := normalizedOriginHostPort(u1)
	s2, h2, p2, ok2 := normalizedOriginHostPort(u2)
	if !ok1 || !ok2 {
		return false
	}
	return s1 == s2 && h1 == h2 && p1 == p2
}

const (
	unverifiedJWTSuffix = "; route never seen answering 401/403, acceptance unverified"
	verifiedJWTSuffix   = " on a route that answers 401/403 to other requests"
)

func upgradeRefusedRequestJWT(s *PassiveSignal) {
	switch s.Context {
	case "alg_none", "header_jku", "header_x5u", "suspicious_kid":
		s.Severity = "high"
	case "missing_exp":
		s.Severity = "medium"
	default:
		return
	}
	s.Detail = strings.Replace(s.Detail, unverifiedJWTSuffix, verifiedJWTSuffix, 1)
}

// inspectJWT reports what is weak about one token. source says where it was
// seen: "Authorization" for a request, anything else for a token of the server.
func inspectJWT(source, param, token, id, method, tmpl string, emit func(PassiveSignal)) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || len(parts[0]) < 4 || len(parts[1]) < 4 {
		return
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return
	}
	var hdr map[string]any
	if json.Unmarshal(hdrBytes, &hdr) != nil {
		return
	}
	alg, _ := hdr["alg"].(string)
	alg = strings.TrimSpace(alg)
	if alg == "" {
		return
	}
	algDisplay := truncateUTF8([]byte(alg), 32)
	isReq := source == "Authorization"
	if strings.EqualFold(alg, "none") {
		sev, detail := "high", source+" JWT issued with alg=none"
		if isReq {
			// A 2xx answer alone does not show the token was checked: a
			// public route answers a forged token the same way. The scan
			// raises this to high when the route also refuses requests.
			sev = "low"
			detail = "Authorization JWT with alg=none answered 2xx" + unverifiedJWTSuffix
		}
		emit(PassiveSignal{
			Kind: "weak_jwt", Severity: sev, Method: method, Template: tmpl,
			Param: param, Context: "alg_none",
			Detail: detail, SampleID: id,
		})
	}
	for _, urlHeader := range []string{"jku", "x5u"} {
		if v, ok := hdr[urlHeader].(string); ok && strings.TrimSpace(v) != "" {
			sev, detail := "high", source+" JWT header contains "+urlHeader+" parameter"
			if isReq {
				sev = "low"
				detail = "Authorization JWT header contains " + urlHeader + " parameter" + unverifiedJWTSuffix
			}
			emit(PassiveSignal{
				Kind: "weak_jwt", Severity: sev, Method: method, Template: tmpl,
				Param: param, Context: "header_" + urlHeader,
				Detail: detail, SampleID: id,
			})
		}
	}
	if kid, ok := hdr["kid"].(string); ok && (strings.Contains(kid, "..") || strings.ContainsAny(kid, `\'`+"\"`$;|")) {
		sev, detail := "high", source+" JWT header kid contains traversal or injection metacharacters"
		if isReq {
			sev = "low"
			detail = "Authorization JWT header kid contains traversal or injection metacharacters" + unverifiedJWTSuffix
		}
		emit(PassiveSignal{
			Kind: "weak_jwt", Severity: sev, Method: method, Template: tmpl,
			Param: param, Context: "suspicious_kid",
			Detail: detail, SampleID: id,
		})
	}
	if isReq {
		payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return
		}
		var claims map[string]any
		if json.Unmarshal(payBytes, &claims) == nil {
			if _, hasExp := claims["exp"]; !hasExp {
				emit(PassiveSignal{
					Kind: "weak_jwt", Severity: "low", Method: method, Template: tmpl,
					Param: param, Context: "missing_exp",
					Detail: "Authorization JWT payload has no exp claim (alg=" + algDisplay + ")" + unverifiedJWTSuffix, SampleID: id,
				})
			}
		}
	}
}

func detectWeakJWTs(id, method, tmpl string, status int, reqHeaders, respHeaders []psHeader, emit func(PassiveSignal)) {
	// Only inspect client-sent Authorization JWTs when the server answered 2xx,
	// so rejected probes (401/403) and redirects to login (302/303/307) do not
	// count as accepted JWTs.
	if status >= 200 && status < 300 {
		for _, h := range reqHeaders {
			if strings.EqualFold(strings.TrimSpace(h.Name), "authorization") {
				val := strings.TrimSpace(h.Value)
				if len(val) > 7 && strings.EqualFold(val[:7], "bearer ") {
					inspectJWT("Authorization", "Authorization", strings.TrimSpace(val[7:]), id, method, tmpl, emit)
				}
			}
		}
	}
	if status > 0 && status < 500 {
		for _, h := range respHeaders {
			if strings.EqualFold(strings.TrimSpace(h.Name), "set-cookie") {
				first, _, _ := strings.Cut(h.Value, ";")
				name, val, ok := strings.Cut(strings.TrimSpace(first), "=")
				if ok && strings.Count(val, ".") == 2 {
					inspectJWT("Set-Cookie", strings.TrimSpace(name), val, id, method, tmpl, emit)
				}
			}
		}
	}
}

func isSessionCookieName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || strings.Contains(n, "csrf") || strings.Contains(n, "xsrf") {
		return false
	}
	for _, sub := range []string{"session", "sess", "sid", "token", "auth", "jwt", "phpsessid", "jsessionid"} {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}

func detectCookieFlags(id, method, tmpl string, isHTTPS bool, respHeaders []psHeader, emit func(PassiveSignal)) {
	for _, h := range respHeaders {
		if !strings.EqualFold(strings.TrimSpace(h.Name), "set-cookie") {
			continue
		}
		parts := strings.Split(h.Value, ";")
		if len(parts) == 0 {
			continue
		}
		name, _, ok := strings.Cut(strings.TrimSpace(parts[0]), "=")
		name = strings.TrimSpace(name)
		if !ok || !isSessionCookieName(name) {
			continue
		}
		var hasHTTPOnly, hasSecure, sameSiteNone bool
		for _, attr := range parts[1:] {
			a := strings.ToLower(strings.TrimSpace(attr))
			switch {
			case a == "httponly":
				hasHTTPOnly = true
			case a == "secure":
				hasSecure = true
			case strings.HasPrefix(a, "samesite="):
				if strings.TrimSpace(strings.TrimPrefix(a, "samesite=")) == "none" {
					sameSiteNone = true
				}
			}
		}
		var missing []string
		if !hasHTTPOnly {
			missing = append(missing, "HttpOnly")
		}
		if isHTTPS && !hasSecure {
			missing = append(missing, "Secure")
		}
		if sameSiteNone && !hasSecure {
			missing = append(missing, "Secure(with SameSite=None)")
		}
		if len(missing) > 0 {
			emit(PassiveSignal{
				Kind: "cookie_flags", Severity: "low", Method: method, Template: tmpl,
				Param: name, Context: "missing_flags",
				Detail: "session-like Set-Cookie missing " + strings.Join(missing, ", "), SampleID: id,
			})
		}
	}
}

var sourceMapDirectiveRe = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s"'<>]+)`)

func isSignalScript(mime, tmpl string) bool {
	return strings.Contains(mime, "javascript") || strings.HasSuffix(strings.ToLower(tmpl), ".js")
}

// detectSourceMaps reads the start of a response and, for a long script, the
// separate jsTail. A browser follows the last directive.
func detectSourceMaps(id, method, tmpl, rawURL string, status int, mime, respText, jsTail string, emit func(PassiveSignal)) {
	if status >= 400 || respText == "" {
		return
	}
	if isSignalScript(mime, tmpl) {
		var m []string
		if all := sourceMapDirectiveRe.FindAllStringSubmatch(jsTail, -1); len(all) > 0 {
			m = all[len(all)-1]
		} else if strings.Contains(respText, "sourceMappingURL=") {
			m = sourceMapDirectiveRe.FindStringSubmatch(respText)
		}
		if len(m) == 2 {
			target := sanitizeSourceMapTarget(m[1])
			// A directive alone is common in modern bundles even when the .map file
			// is 404/unpublished; keep as low and reserve medium for served .map files.
			emit(PassiveSignal{
				Kind: "sourcemap_exposed", Severity: "low", Method: method, Template: tmpl,
				Context: "js_directive", Detail: "sourceMappingURL reference: " + target, SampleID: id,
			})
		}
		return
	}
	if strings.HasSuffix(strings.ToLower(tmpl), ".map") || strings.Contains(strings.ToLower(rawURL), ".js.map") {
		if strings.Contains(respText, `"mappings"`) && strings.Contains(respText, `"sources"`) {
			emit(PassiveSignal{
				Kind: "sourcemap_exposed", Severity: "medium", Method: method, Template: tmpl,
				Context: "map_file", Detail: "JavaScript source map served with sources and mappings", SampleID: id,
			})
		}
	}
}

type secretPattern struct {
	name     string
	severity string
	needles  []string // case-sensitive fast prefilter: at least one must appear before regex runs
	re       *regexp.Regexp
}

var passiveSecretPatterns = []secretPattern{
	{"aws_access_key", "high", []string{"AKIA"}, regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"github_token", "high", []string{"ghp_", "gho_", "ghu_", "ghs_", "github_pat_"}, regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`)},
	{"stripe_live_key", "high", []string{"sk_live_"}, regexp.MustCompile(`\bsk_live_[0-9A-Za-z]{16,}\b`)},
	{"slack_token", "high", []string{"xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"}, regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
	{"google_api_key", "info", []string{"AIza"}, regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{"private_key_pem", "high", []string{"PRIVATE KEY-----"}, regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`)},
}

func hasAnyNeedle(s string, needles []string, fold bool) bool {
	for _, n := range needles {
		if fold {
			if containsASCIIFold(s, n) {
				return true
			}
		} else if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func redactSecretMatch(raw string) string {
	if strings.HasPrefix(raw, "-----BEGIN ") {
		return raw
	}
	if len(raw) <= 10 {
		return "****"
	}
	return raw[:4] + "****" + raw[len(raw)-4:]
}

func detectSecretLeaks(id, method, tmpl, respText string, emit func(PassiveSignal)) {
	for _, pat := range passiveSecretPatterns {
		if !hasAnyNeedle(respText, pat.needles, false) {
			continue
		}
		if m := pat.re.FindString(respText); m != "" {
			emit(PassiveSignal{
				Kind: "secret_leak", Severity: pat.severity, Method: method, Template: tmpl,
				Param: pat.name, Context: "response_body",
				Detail: "response contains " + pat.name + " (" + redactSecretMatch(m) + ")", SampleID: id,
			})
		}
	}
}

type errorPattern struct {
	ctx     string
	name    string
	fold    bool
	needles []string // fast prefilter: at least one must match before regex runs
	re      *regexp.Regexp
}

var passiveErrorPatterns = []errorPattern{
	{"sql_error", "mysql_syntax", true, []string{"sql syntax", "mysql"}, regexp.MustCompile(`(?i)you have an error in your sql syntax|warning:\s*mysqli?_`)},
	{"sql_error", "postgres_error", true, []string{"pg_query(", "syntax error at or near", "unterminated quoted string", "psqlexception"}, regexp.MustCompile(`(?i)pg_query\(\):|ERROR:\s+syntax error at or near|unterminated quoted string at or near|org\.postgresql\.util\.PSQLException`)},
	{"sql_error", "sqlite_error", true, []string{"sqlite", "unrecognized token:", ": syntax error"}, regexp.MustCompile(`(?i)SQLite3::|SQLITE_ERROR:|unrecognized token:|near "[^"]{1,40}": syntax error`)},
	{"sql_error", "mssql_oracle_error", true, []string{"unclosed quotation mark", "ole db provider", "ora-"}, regexp.MustCompile(`(?i)Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server|ORA-\d{5}:`)},
	{"template_error", "template_engine", true, []string{"jinja2.", "templatesyntaxerror:", "twig\\error\\", "freemarker.core.", "velocity.exception."}, regexp.MustCompile(`(?i)jinja2\.exceptions\.|TemplateSyntaxError:|Twig\\Error\\|freemarker\.core\.|org\.apache\.velocity\.exception\.`)},
	{"stack_trace", "python_traceback", false, []string{"Traceback (most recent call last):"}, regexp.MustCompile(`Traceback \(most recent call last\):`)},
	{"stack_trace", "java_exception", false, []string{".java:"}, regexp.MustCompile(`(?m)^\s*at [a-zA-Z0-9_$.]+\([A-Za-z0-9_]+\.java:\d+\)`)},
	{"stack_trace", "php_fatal", true, []string{"on line "}, regexp.MustCompile(`(?i)(?:Fatal error|Parse error|Uncaught [A-Za-z0-9_\\]+):\s+.{1,120}\sin\s+/\S+\s+on line\s+\d+`)},
	{"stack_trace", "go_panic", false, []string{"goroutine "}, regexp.MustCompile(`(?m)^panic: .+\ngoroutine \d+ \[`)},
	{"stack_trace", "node_stack", false, []string{"Error: "}, regexp.MustCompile(`(?m)(?:TypeError|ReferenceError|SyntaxError|Error): .{1,100}\n\s+at .+:\d+:\d+`)},
}

func detectErrorDisclosure(id, method, tmpl string, status int, respText string, emit func(PassiveSignal)) {
	for _, pat := range passiveErrorPatterns {
		if !hasAnyNeedle(respText, pat.needles, pat.fold) {
			continue
		}
		if m := pat.re.FindString(respText); m != "" {
			sev := "medium"
			if pat.ctx == "sql_error" || pat.ctx == "template_error" {
				sev = "high"
			}
			emit(PassiveSignal{
				Kind: "error_disclosure", Severity: sev, Method: method, Template: tmpl,
				Param: pat.name, Context: pat.ctx,
				Detail: fmt.Sprintf("HTTP %d %s (%s)", status, pat.ctx, pat.name), SampleID: id,
			})
		}
	}
}

type paramPair struct {
	name  string
	value string
}

var skipReflectParamNames = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "secret": true, "token": true,
	"access_token": true, "refresh_token": true, "id_token": true, "jwt": true,
	"api_key": true, "apikey": true, "authorization": true, "cookie": true,
	"csrf": true, "csrf_token": true, "xsrf": true, "_csrf": true,
}

var boringReflectValues = map[string]bool{
	"true": true, "false": true, "null": true, "none": true, "undefined": true,
	"application/json": true, "text/html": true, "text/plain": true,
	"utf-8": true, "en-us": true, "localhost": true, "default": true,
	"submit": true, "search": true, "active": true, "pending": true, "enabled": true,
}

func reflectableValue(name, val string) bool {
	ln := strings.ToLower(strings.TrimSpace(name))
	if ln == "" || skipReflectParamNames[ln] || strings.Contains(ln, "pass") || strings.Contains(ln, "secret") || strings.Contains(ln, "token") {
		return false
	}
	v := strings.TrimSpace(val)
	if len(v) < signalMinReflectedLen || len(v) > signalMaxParamValue {
		return false
	}
	if boringReflectValues[strings.ToLower(v)] {
		return false
	}
	allDigit := true
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			allDigit = false
			break
		}
	}
	return !allDigit
}

func extractReflectableParams(rawURL, reqCT string, reqBody []byte) []paramPair {
	var out []paramPair
	seen := map[string]bool{}
	add := func(k, v string) {
		if len(out) >= 16 || !reflectableValue(k, v) {
			return
		}
		key := k + "\x00" + v
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, paramPair{name: k, value: strings.TrimSpace(v)})
	}
	addQueryValues := func(vals url.Values) {
		keys := make([]string, 0, len(vals))
		for k := range vals {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			for _, v := range vals[k] {
				add(k, v)
			}
		}
	}
	if u, err := url.Parse(rawURL); err == nil && u.RawQuery != "" {
		if vals, err := url.ParseQuery(u.RawQuery); err == nil {
			addQueryValues(vals)
		}
	}
	if len(reqBody) > 0 {
		switch {
		case strings.Contains(reqCT, "application/x-www-form-urlencoded"):
			if vals, err := url.ParseQuery(string(reqBody)); err == nil {
				addQueryValues(vals)
			}
		case strings.Contains(reqCT, "json"):
			var obj map[string]any
			if json.Unmarshal(reqBody, &obj) == nil {
				keys := make([]string, 0, len(obj))
				for k := range obj {
					keys = append(keys, k)
				}
				slices.Sort(keys)
				for _, k := range keys {
					if s, ok := obj[k].(string); ok {
						add(k, s)
					}
				}
			}
		}
	}
	return out
}

func classifyBodyReflection(mime, body, val string) (ctx string, unescapedMeta bool) {
	idx := strings.Index(body, val)
	if idx < 0 {
		return "", false
	}
	unescapedMeta = strings.ContainsAny(val, `<>'"`)
	if strings.Contains(mime, "json") {
		return "json_body", unescapedMeta
	}
	if !strings.Contains(mime, "html") && !strings.Contains(mime, "xml") {
		return "", false
	}
	before := strings.ToLower(body[:idx])
	lastScriptOpen := strings.LastIndex(before, "<script")
	lastScriptClose := strings.LastIndex(before, "</script")
	if lastScriptOpen > lastScriptClose {
		return "script_block", unescapedMeta
	}
	lastLT := strings.LastIndexByte(before, '<')
	lastGT := strings.LastIndexByte(before, '>')
	if lastLT > lastGT {
		return "html_attr", unescapedMeta
	}
	return "html_body", unescapedMeta
}

func detectReflectedParams(id, method, tmpl, mime string, params []paramPair, respHeaders []psHeader, respText string, emit func(PassiveSignal)) {
	for _, p := range params {
		for _, h := range respHeaders {
			hn := strings.ToLower(strings.TrimSpace(h.Name))
			if hn == "set-cookie" || hn == "date" || hn == "etag" || hn == "content-length" {
				continue
			}
			if strings.Contains(h.Value, p.value) {
				ctx := "response_header"
				detail := "request param reflected in response header " + h.Name
				if hn == "location" {
					ctx = "redirect_header"
					detail = "request param reflected in Location redirect header"
				}
				emit(PassiveSignal{
					Kind: "reflected_param", Severity: "medium", Method: method, Template: tmpl,
					Param: p.name, Context: ctx, Detail: detail, SampleID: id,
				})
				break
			}
		}
		if respText == "" {
			continue
		}
		if rctx, unescapedMeta := classifyBodyReflection(mime, respText, p.value); rctx != "" {
			sev := "medium"
			if rctx == "json_body" {
				sev = "low"
			}
			detail := "request param reflected verbatim in " + rctx
			if unescapedMeta {
				detail += " (HTML/quote metacharacters unescaped)"
				if rctx != "json_body" {
					sev = "high"
				}
			}
			emit(PassiveSignal{
				Kind: "reflected_param", Severity: sev, Method: method, Template: tmpl,
				Param: p.name, Context: rctx, Detail: detail, SampleID: id,
			})
		}
	}
}

// rowLeads is what one exchange contributes to the cross-account object-flow lead.
type rowLeads struct {
	route unique.Handle[string] // the template as the lead shows it
	given []objectID            // that the answer handed to its sender
	// The answer held more ids than were kept, or was cut: what its sender knows is
	// not known in full.
	incomplete bool
	named      []objectID // that the request asked for
	own        []uint64   // the sender's own id: the subject of a token it sent
	denied     bool       // a 2xx answer that refuses in its text
}

// objectID is a hashed object id. A plain number names an object only together with
// what it counts, so noun is part of it; any other id is unique on its own.
type objectID struct {
	val, noun uint64
	field     unique.Handle[string] // where it stood; "" for a link in a page
}

func newRowLeads(x signalExchange, method, mime, tmpl string, reqHeaders, respHeaders []psHeader, decodedResp []byte, respText string) rowLeads {
	route := leadRoute(tmpl)
	l := rowLeads{route: unique.Make(route)}
	ok := x.status >= 200 && x.status < 300
	rawPath := ""
	if u, err := url.Parse(x.url); err == nil {
		rawPath = u.EscapedPath()
	}
	// The items of a list share their field names. A name is of the target's choosing.
	fields := map[string]unique.Handle[string]{}
	id := func(val, kind, field, noun string) (objectID, bool) {
		if kind == "numeric" && noun == "" {
			return objectID{}, false
		}
		name, known := fields[field]
		if !known {
			name = unique.Make(cleanSignalDetail(redactSignalText(field)))
			fields[field] = name
		}
		o := objectID{val: rowHash(val), field: name}
		if kind == "numeric" {
			o.noun = rowHash(noun)
		}
		return o, true
	}
	asked := map[uint64]bool{}
	if method != http.MethodHead && method != http.MethodOptions {
		pcWalkRequestIDs(x.url, x.reqBody, func(val, kind, location string) {
			asked[rowHash(val)] = true
			noun := pathNounBefore(rawPath, val)
			where := strings.IndexByte(location, ':') + 1
			if location != "path" {
				noun = fieldNoun(location[where:], route)
			}
			if o, fine := id(val, kind, location[:where]+lastName(location[where:]), noun); fine {
				l.named = append(l.named, o)
			}
		})
	}
	if ok {
		seen := map[objectID]bool{}
		give := func(val, kind, field, noun string) {
			// First, because a hostile answer can have a new name for every id.
			if len(l.given) == flowMaxIDs {
				l.incomplete = true
				return
			}
			o, fine := id(val, kind, field, noun)
			if !fine || asked[o.val] || seen[o] {
				return
			}
			seen[o] = true
			l.given = append(l.given, o)
		}
		// Every item of a list counts: an object that the other account was shown too
		// is no lead.
		pcWalkResponseIDs(respHeaders, decodedResp, signalMaxBodyParse, func(val, kind, field string) {
			give(val, kind, givenField(field), fieldNoun(field, route))
		})
		if strings.Contains(mime, "html") {
			walkLinkIDs(respText, func(val, kind, noun string) { give(val, kind, "", noun) })
		}
		l.incomplete = l.incomplete || len(decodedResp) >= signalMaxBodyParse
		l.denied = len(l.named) > 0 && (psAccessDeniedRe.MatchString(respText) || psAccessPasswordInputRe.MatchString(respText))
	}
	for _, h := range reqHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "authorization", "cookie", "x-api-key":
			for _, tok := range strings.FieldsFunc(h.Value, func(r rune) bool { return strings.ContainsRune(" ;=", r) }) {
				if sub := jwtSubject(tok); sub != "" {
					l.own = append(l.own, rowHash(sub))
				}
			}
		}
	}
	return l
}

// routeWordRe matches words with a number, which a route can have as well: login_oauth2,
// sign_sha256, orders_2024.
var routeWordRe = regexp.MustCompile(`_[a-z]*([0-9]{1,3}|(19|20)[0-9]{2})$`)

// leadRoute is a template without the ids that it still has: one that names its kind,
// like ord_81726, is no placeholder there. A lead would show it, and each object would
// be a route of its own.
func leadRoute(tmpl string) string {
	segs := strings.Split(tmpl, "/")
	for i, seg := range segs {
		seg, _ = url.PathUnescape(seg) // empty for a broken escape, which is no id
		if _, _, ok := pcClassifyIDValue(seg, true); ok && !routeWordRe.MatchString(seg) {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

// lastName is the field at the end of a JSON path. The names before it can be data
// of the target: an answer can have its objects under their ids or their owners.
func lastName(path string) string { return path[strings.LastIndexByte(path, '.')+1:] }

// givenField names the field of an answer that gave an id. A name that does not say
// id can be data as well: {"alice": "<uuid>"}.
func givenField(path string) string {
	if name := lastName(path); isIDWord(pcLastWord(name)) {
		return name
	}
	return "id"
}

func isIDWord(word string) bool {
	return word == "id" || word == "ids" || word == "uuid" || word == "guid" || word == "ref"
}

// walkLinkIDs emits the object ids of a page, with the word in front of them: any uuid,
// and what stands in a link as a path segment or a parameter.
func walkLinkIDs(page string, emit func(val, kind, noun string)) {
	word := func(c byte) bool { return psPathWordChar(c) && c != '.' }
	prev := ""
	for i := 0; i < len(page); {
		if !word(page[i]) {
			i++
			continue
		}
		start := i
		for i < len(page) && word(page[i]) {
			i++
		}
		tok := page[start:i]
		if start > 0 && strings.ContainsAny(tok, "0123456789") {
			linked := page[start-1] == '/' || page[start-1] == '='
			if val, kind, ok := pcClassifyIDValue(tok, true); ok && (linked || kind == "uuid") {
				noun := singular(prev)
				if page[start-1] == '=' {
					noun = fieldNoun(prev, "")
				}
				emit(val, kind, noun)
			}
		}
		prev = tok
	}
}

// fieldNoun returns what an id field counts: "order" for order_id, orderId,
// orders.id and, when the field does not say, for a route that ends in /orders.
func fieldNoun(field, tmpl string) string {
	parts := strings.Split(field, ".")
	if field == "header.Location" {
		parts = nil
	}
	for _, name := range slices.Backward(parts) {
		if c := name[:min(1, len(name))]; c >= "0" && c <= "9" {
			continue // the objects stand under their ids
		}
		if w := pcLastWord(name); isIDWord(w) {
			name = strings.TrimRight(name[:len(name)-len(w)], "_-.")
		} else {
			name = strings.TrimSuffix(name, "id")
		}
		switch w := pcLastWord(name); w {
		case "", "data", "item", "items", "result", "results", "list", "rows", "content":
		default:
			return singular(w)
		}
	}
	for _, seg := range slices.Backward(strings.Split(tmpl, "/")) {
		if seg != "" && seg[0] != '{' {
			return singular(seg)
		}
	}
	return ""
}

// pathNounBefore returns the word in front of an id in a path.
func pathNounBefore(path, val string) string {
	segs := strings.Split(path, "/")
	if i := slices.IndexFunc(segs, func(s string) bool { return strings.EqualFold(s, val) }); i > 0 {
		return singular(segs[i-1])
	}
	return ""
}

func singular(word string) string {
	word = strings.ToLower(word)
	if s, ok := strings.CutSuffix(word, "ies"); ok {
		return s + "y"
	}
	return strings.TrimSuffix(word, "s")
}

// objectFlowLeads finds the objects that one account was given and another account
// read: a list of orders, then one of them asked for with other credentials. Who
// sent a request is what the access replay found, so a renewed token or a
// tracking cookie does not make a second account. Nothing here knows who may read an
// object, so what looks shared is left out: an object that its reader or an
// anonymous caller was given too, and a route that answers without credentials.
func objectFlowLeads(rows []*signalRow, access *accessObserver) []PassiveSignal {
	type sender struct{ host, ident string }
	type object struct {
		host      string
		val, noun uint64
	}
	type owner struct {
		ident  string
		shared bool
		first  int    // the oldest answer that gave it
		from   string // the field and the route of that answer
	}
	wanted := map[object]*owner{}
	open := map[string]bool{}
	unsure := map[sender]bool{}
	own := map[sender]map[uint64]bool{}
	route := func(i int) string {
		return access.exchanges[i].host + "|" + rows[i].method + "|" + rows[i].leads.route.Value()
	}
	reads := func(i int) bool {
		x := access.exchanges[i]
		return x.status >= 200 && x.status < 300 && !x.static && !rows[i].leads.denied
	}
	for i, row := range rows {
		who := sender{access.exchanges[i].host, access.idents[i]}
		if reads(i) {
			if who.ident == "anon" {
				open[route(i)] = true
			}
			if isAccount(who.ident) {
				for _, id := range row.leads.named {
					wanted[object{who.host, id.val, id.noun}] = &owner{}
				}
			}
		}
		if row.leads.incomplete || row.blobMissing {
			unsure[who] = true
		}
		for _, sub := range row.leads.own {
			if own[who] == nil {
				own[who] = map[uint64]bool{}
			}
			own[who][sub] = true
		}
	}
	for i, row := range rows { // newest first
		host, ident := access.exchanges[i].host, access.idents[i]
		for _, id := range row.leads.given {
			o := wanted[object{host, id.val, id.noun}]
			if o == nil || ident == "" {
				continue
			}
			o.shared = o.shared || !isAccount(ident) || o.ident != "" && o.ident != ident
			o.ident = ident
			if field := id.field.Value(); field != "" {
				o.first, o.from = i, field+" of "+row.method+" "+row.leads.route.Value()
			}
		}
	}
	byKey := map[string]*PassiveSignal{}
	for i, row := range rows {
		who := sender{access.exchanges[i].host, access.idents[i]}
		if !reads(i) || !isAccount(who.ident) || unsure[who] || open[route(i)] {
			continue
		}
		for _, id := range row.leads.named {
			o := wanted[object{who.host, id.val, id.noun}]
			if o.shared || o.from == "" || o.ident == who.ident || o.first <= i || own[who][id.val] {
				continue
			}
			where, param, _ := strings.Cut(id.field.Value(), ":")
			key := "OBJECT_CROSS_ACCOUNT|" + route(i) + "|" + param + "|" + where
			if lead := byKey[key]; lead != nil {
				lead.Count++
				continue
			}
			from := cleanSignalDetail(redactSignalText(o.from))
			if len(from) > flowDetailHead {
				from = truncateUTF8([]byte(from), flowDetailHead-3) + "..."
			}
			byKey[key] = &PassiveSignal{
				Key: key, Kind: "OBJECT_CROSS_ACCOUNT", Severity: "medium", Host: who.host, Method: row.method, Template: row.leads.route.Value(),
				Param: param, Context: where, Count: 1, SampleID: row.id,
				Detail: from + ": given to one account only, another account got 2xx with it; confirm with diff_identity, traffic_object_flow",
			}
		}
	}
	return sortedLeads(byKey)
}

// isAccount is isAccountIdentity for an exchange that may have no sender on file.
func isAccount(ident string) bool { return ident != "" && isAccountIdentity(ident) }

// sortedLeads puts the leads seen most often first, for the cut per task.
func sortedLeads(byKey map[string]*PassiveSignal) []PassiveSignal {
	out := make([]PassiveSignal, 0, len(byKey))
	for _, sig := range byKey {
		out = append(out, *sig)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}

var (
	// Path words of a login form and of a logout. A redirect to a login form
	// is a refusal.
	accessLoginWords  = []string{"login", "logon", "signin", "sign-in", "sign_in"}
	accessLogoutWords = []string{"logout", "logoff", "signout", "sign-out", "sign_out"}
	// A login answered by a redirect whose query holds one of these was refused.
	accessErrorWords = []string{"error", "fail", "invalid", "incorrect", "denied", "wrong"}
	// Fields of a login request, the name fields in order of preference.
	loginNameFields     = []string{"username", "email", "login", "user", "uname", "user_name", "userid", "account", "identifier", "name"}
	loginPasswordFields = []string{"password", "passwd", "pass", "pwd"}
	plainLoginNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{0,63}$`)
	digestUsernameRe    = regexp.MustCompile(`(?i)(?:^|[,\s])username\*?\s*=\s*(?:"([^"]*)"|([^,\s]+))`)
	digestRealmRe       = regexp.MustCompile(`(?i)(?:^|[,\s])realm\s*=\s*(?:"([^"]*)"|([^,\s]+))`)
)

// An identity names who sent a recorded request without exposing a credential:
//
//   - "anon": no credential.
//   - an account name: the name field of a login the server accepted, for the
//     session and the tokens that login handed out. A name that is not a plain
//     word is "id-" plus a hash.
//   - "id-" plus a hash: a token (an Authorization or X-API-Key header, or a
//     session cookie that is a JWT) that no recorded login explains.
//   - "cookie-" plus a hash: a session cookie that no recorded login explains.
//
// isAccountIdentity reports whether an identity stands for an account. Only
// these found a lead: a session cookie is also set before any login, so one
// that no login explains may be an anonymous visitor.
func isAccountIdentity(ident string) bool {
	return ident != "anon" && !strings.HasPrefix(ident, "cookie-")
}

func signalShortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

func hasAccessWord(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// singleTokenKey keys one credential token. A JWT is keyed by its subject, so
// a renewed token is the same identity; any other token is keyed by value.
func singleTokenKey(v string) string {
	if sub := jwtSubject(v); sub != "" {
		return "jwt:" + sub
	}
	return "raw:" + v
}

func uniqueTokenKeys(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	keys := make([]string, 0, len(raw))
	for _, v := range raw {
		keys = append(keys, singleTokenKey(v))
	}
	sort.Strings(keys)
	return slices.Compact(keys)
}

// extractAuthToken extracts a stable credential key from an Authorization
// header. For HTTP Digest it extracts realm and username so per-request
// nonces, nc, and response hashes do not mint phantom accounts.
func extractAuthToken(val string) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	if idx := strings.IndexAny(val, " \t"); idx > 0 && strings.EqualFold(val[:idx], "digest") {
		rest := val[idx+1:]
		if m := digestUsernameRe.FindStringSubmatch(rest); len(m) == 3 {
			user := m[1]
			if user == "" {
				user = m[2]
			}
			user = strings.TrimSpace(user)
			if user != "" {
				realm := ""
				if rm := digestRealmRe.FindStringSubmatch(rest); len(rm) == 3 {
					realm = rm[1]
					if realm == "" {
						realm = rm[2]
					}
					realm = strings.TrimSpace(realm)
				}
				return "digest:" + realm + ":" + user
			}
		}
		return ""
	}
	if f := strings.Fields(val); len(f) > 0 {
		return f[len(f)-1]
	}
	return ""
}

// jwtSubject returns the subject claim of a JWT, "" for anything else. It is
// read without checking the signature: a forged token is filed under the
// subject it claims.
func jwtSubject(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Sub any `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	switch sub := claims.Sub.(type) {
	case string:
		return strings.TrimSpace(sub)
	case float64:
		return strconv.FormatFloat(sub, 'f', -1, 64)
	}
	return ""
}

// jwtCookies returns the values of the session cookies that are a JWT with a
// subject. Such a cookie is a token, whatever carries it.
func jwtCookies(cookies []string) []string {
	var out []string
	for _, c := range cookies {
		if _, value, _ := strings.Cut(c, "="); jwtSubject(value) != "" {
			out = append(out, value)
		}
	}
	return out
}

// loginName returns the account name a login request sends: the name field
// that travels with a password field in a form or JSON body.
func loginName(reqCT string, body []byte) string {
	var doc any
	switch {
	case strings.Contains(reqCT, "application/x-www-form-urlencoded"):
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			return ""
		}
		form := map[string]any{}
		for _, k := range slices.Sorted(maps.Keys(vals)) {
			field := k
			// user[email] is the field email.
			if i := strings.LastIndex(k, "["); i >= 0 && strings.HasSuffix(k, "]") {
				field = k[i+1 : len(k)-1]
			}
			form[field] = vals[k][0]
		}
		doc = form
	case strings.Contains(reqCT, "json"):
		if json.Unmarshal(body, &doc) != nil {
			return ""
		}
	}
	return loginNameIn(doc, 0)
}

func loginNameIn(v any, depth int) string {
	obj, ok := v.(map[string]any)
	if !ok || depth > 2 {
		return ""
	}
	keys := slices.Sorted(maps.Keys(obj))
	fields := map[string]string{}
	for _, k := range keys {
		if s, ok := obj[k].(string); ok {
			fields[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(s)
		}
	}
	for _, p := range loginPasswordFields {
		if fields[p] == "" {
			continue
		}
		for _, n := range loginNameFields {
			if fields[n] != "" {
				return fields[n]
			}
		}
	}
	for _, k := range keys {
		if name := loginNameIn(obj[k], depth+1); name != "" {
			return name
		}
	}
	return ""
}

// loginLabel turns a login name into an identity. Only a plain name is shown;
// anything else, which may be a payload, is "id-" plus a hash.
func loginLabel(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	switch {
	case name == "":
		return ""
	case plainLoginNameRe.MatchString(name) && isAccountIdentity(name) && !strings.HasPrefix(name, "id-"):
		return name
	}
	return "id-" + signalShortHash("login\n"+name)
}

// issuedTokens returns the strings of a JSON login answer that can be a token:
// long and without a space. One that a later request sends as its credential
// belongs to that login.
func issuedTokens(body string) []string {
	var doc any
	if json.Unmarshal([]byte(body), &doc) != nil {
		return nil
	}
	var out []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		switch t := v.(type) {
		case string:
			if len(out) < accessMaxIssuedTokens && len(t) >= 16 && !strings.ContainsAny(t, " \t\r\n") {
				out = append(out, t)
			}
		case map[string]any:
			if depth < 3 {
				for _, k := range slices.Sorted(maps.Keys(t)) {
					walk(t[k], depth+1)
				}
			}
		}
	}
	walk(doc, 0)
	return out
}

var cookieTimeLayouts = []string{
	time.RFC1123,
	time.RFC1123Z,
	"Mon, 02-Jan-2006 15:04:05 MST",
	"Mon, 02-Jan-2006 15:04:05 -0700",
	time.RFC850,
	time.ANSIC,
	"Mon, 2 Jan 2006 15:04:05 MST",
	"Mon, 2-Jan-2006 15:04:05 MST",
}

func parseCookieTime(v string) (time.Time, bool) {
	if v == "" {
		return time.Time{}, false
	}
	for _, layout := range cookieTimeLayouts {
		if t, err := time.Parse(layout, v); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// isClearedSetCookie reports whether a Set-Cookie header clears/expires the
// cookie via Max-Age<=0 or an expired Expires timestamp.
func isClearedSetCookie(raw string, respDate time.Time) bool {
	_, attrs, hasAttrs := strings.Cut(raw, ";")
	if !hasAttrs {
		return false
	}
	hasMaxAge := false
	maxAgeCleared := false
	var expires time.Time
	hasExpires := false
	for _, part := range strings.Split(attrs, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.Trim(strings.TrimSpace(v), `"`)
		switch k {
		case "max-age":
			if n, err := strconv.Atoi(v); err == nil {
				hasMaxAge = true
				maxAgeCleared = n <= 0
			}
		case "expires":
			if t, ok := parseCookieTime(v); ok {
				expires = t
				hasExpires = true
			}
		}
	}
	if hasMaxAge {
		return maxAgeCleared
	}
	if hasExpires {
		ref := respDate
		if ref.IsZero() {
			ref = time.Now()
		}
		return !expires.After(ref)
	}
	return false
}

func appendSessionCookie(dst []string, pair string) []string {
	name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	if ok && value != "" && isSessionCookieName(name) {
		dst = append(dst, name+"="+value)
	}
	return dst
}

// accessExchange is what the access replay keeps of one scanned exchange. Tokens
// and session cookies are only compared, so it holds their hashes (rowHash).
type accessExchange struct {
	host, method, tmpl, id string
	status                 int
	static                 bool     // the answer is a static asset
	refused                bool     // 401, 403 or a redirect to a login form
	authTokens             []uint64 // keys of Authorization and JWT session cookie tokens
	apiKeyTokens           []uint64 // keys of X-API-Key tokens
	cookies                []uint64 // session cookies sent, as name=value
	unknown                string   // the identity when no login explains these tokens or cookies
	set                    []uint64 // session cookies the answer sets
	expires                bool     // the answer expires a session cookie
	cleared                []uint64 // the expired cookies, as named by the answer or sent
	revoked                []uint64 // keys of the tokens among them
	login                  string   // account a login request names, "" for any other request
	handed                 []uint64 // keys of the tokens the answer to a login request hands out
	away                   bool     // the answer redirects to another page that is not a login form
	loginPath, logout      bool     // the request path is a login form, a logout
}

// accessKey is a token key or a session cookie, on the host that knows it.
type accessKey struct {
	host string
	key  uint64
}

// accessSeen is how one route answered one identity in the scanned window.
type accessSeen struct {
	allowed, refused bool
	sample           string
}

type accessRoute struct {
	host, method, tmpl string
	count              int
	dynamic            bool // at least one 2xx answer was not a static asset
	seen               map[string]accessSeen
}

// accessObserver builds, from the scanned exchanges alone, which identities
// requested each route and how the route answered them.
type accessObserver struct {
	// The scanned exchanges, newest first. Who a session cookie belongs to
	// depends on what came before it, so gaps replays them oldest first.
	exchanges []accessExchange
	// token key -> account named by the login that handed out the token.
	issued map[accessKey]string
	routes map[string]*accessRoute
	// host -> account identities that sent a request.
	accounts map[string]map[string]bool
	// Who each of exchanges was sent by, or whom a login answers. "" for a refused
	// login and a logout.
	idents []string
}

func newAccessObserver() *accessObserver {
	return &accessObserver{issued: map[accessKey]string{}, routes: map[string]*accessRoute{}, accounts: map[string]map[string]bool{}}
}

func newAccessExchange(method, tmpl, id, rawURL string, status int, mime, reqCT string, reqHeaders, respHeaders []psHeader, reqBody []byte, respText string) accessExchange {
	x := accessExchange{method: method, tmpl: tmpl, id: id, status: status}
	var cookies, set, clearedNames, clearedPairs []string
	x.static = isBinarySignalMIME(mime) || mime == "text/css" || strings.Contains(mime, "javascript")
	var authRaw, apiKeyRaw []string
	for _, h := range reqHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "authorization":
			if tok := extractAuthToken(h.Value); tok != "" {
				authRaw = append(authRaw, tok)
			}
		case "x-api-key":
			if f := strings.Fields(h.Value); len(f) > 0 {
				apiKeyRaw = append(apiKeyRaw, f[len(f)-1])
			}
		case "cookie":
			for _, pair := range strings.Split(h.Value, ";") {
				cookies = appendSessionCookie(cookies, pair)
			}
		}
	}
	sort.Strings(cookies)
	authRaw = append(authRaw, jwtCookies(cookies)...)
	authTokens, apiKeyTokens := uniqueTokenKeys(authRaw), uniqueTokenKeys(apiKeyRaw)
	x.authTokens, x.apiKeyTokens, x.cookies = rowHashes(authTokens), rowHashes(apiKeyTokens), rowHashes(cookies)
	switch {
	case len(authTokens) > 0:
		x.unknown = "id-" + signalShortHash(strings.Join(authTokens, "\n"))
	case len(apiKeyTokens) > 0:
		x.unknown = "id-" + signalShortHash(strings.Join(apiKeyTokens, "\n"))
	case len(cookies) > 0:
		x.unknown = "cookie-" + signalShortHash(strings.Join(cookies, "\n"))
	}
	location := ""
	var respDate time.Time
	for _, h := range respHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "date":
			if t, ok := parseCookieTime(strings.TrimSpace(h.Value)); ok {
				respDate = t
			}
		case "location":
			location = strings.TrimSpace(h.Value)
		}
	}
	for _, h := range respHeaders {
		if strings.EqualFold(strings.TrimSpace(h.Name), "set-cookie") {
			pair, _, _ := strings.Cut(h.Value, ";")
			if isClearedSetCookie(h.Value, respDate) {
				name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
				name, value = strings.TrimSpace(name), strings.TrimSpace(value)
				if ok && isSessionCookieName(name) {
					clearedNames = append(clearedNames, name)
					if value != "" {
						clearedPairs = append(clearedPairs, name+"="+value)
					}
				}
				continue
			}
			set = appendSessionCookie(set, pair)
		}
	}
	x.set, x.expires = rowHashes(set), len(clearedNames) > 0
	cleared := clearedPairs
	for _, c := range cookies {
		if name, _, _ := strings.Cut(c, "="); slices.Contains(clearedNames, name) {
			cleared = append(cleared, c)
		}
	}
	x.cleared = rowHashes(cleared)
	for _, token := range jwtCookies(cleared) {
		x.revoked = append(x.revoked, rowHash(singleTokenKey(token)))
	}
	toLogin := false
	if reqURL, err := url.Parse(rawURL); err == nil {
		path := strings.ToLower(reqURL.Path)
		x.loginPath = hasAccessWord(path, accessLoginWords)
		x.logout = hasAccessWord(path, accessLogoutWords)
		if loc, err := reqURL.Parse(location); err == nil && location != "" && status >= 300 && status < 400 {
			target := strings.ToLower(loc.Path)
			toLogin = hasAccessWord(target, accessLoginWords)
			x.away = !toLogin && strings.TrimSuffix(target, "/") != strings.TrimSuffix(path, "/") &&
				!hasAccessWord(strings.ToLower(loc.RawQuery), accessErrorWords)
		}
	}
	x.refused = status == 401 || status == 403 || (toLogin && !x.loginPath)
	if method == "POST" && len(reqBody) > 0 && len(reqBody) <= accessMaxLoginBody {
		x.login = strings.Clone(loginLabel(loginName(reqCT, reqBody)))
	}
	if x.login != "" && (x.away || status >= 200 && status < 300) {
		// A token is only handed out by a login the server accepted. One the
		// request came with is renewed, not handed out.
		for _, token := range append(issuedTokens(respText), jwtCookies(set)...) {
			if k := rowHash(singleTokenKey(token)); !slices.Contains(x.authTokens, k) && !slices.Contains(x.apiKeyTokens, k) {
				x.handed = append(x.handed, k)
			}
		}
	}
	return x
}

// sessionOwner returns who the session cookies of a request belong to. An
// account wins over a session that no login explains.
func sessionOwner(owner map[accessKey]string, x accessExchange) string {
	ident := ""
	for _, c := range x.cookies {
		who, ok := owner[accessKey{x.host, c}]
		if ok && isAccountIdentity(who) {
			return who
		}
		if ok && ident == "" {
			ident = who
		}
	}
	if ident == "" {
		ident = x.unknown
	}
	return ident
}

func (o *accessObserver) resolveTokenIdentity(x accessExchange, revoked map[accessKey]bool) string {
	// Resolve per-user Authorization / JWT cookie tokens independently of any
	// shared app-level X-API-Key header.
	tokens := x.authTokens
	if len(tokens) == 0 {
		tokens = x.apiKeyTokens
	}
	for _, k := range tokens {
		key := accessKey{x.host, k}
		if revoked[key] {
			continue
		}
		if ident := o.issued[key]; ident != "" {
			return ident
		}
	}
	return x.unknown
}

// replay walks the scanned exchanges oldest first, works out who sent each
// request and files how its route answered. It walks them twice, the first
// time only to learn which login handed out each token: a token whose subject
// a later login names then reads as that account from the start.
func (o *accessObserver) replay() {
	// replay is idempotent: foldSignalRows calls it once before both the gap
	// and object-flow passes, and gaps() calls it again for standalone use.
	o.issued = map[accessKey]string{}
	o.routes = map[string]*accessRoute{}
	o.accounts = map[string]map[string]bool{}
	o.idents = make([]string, len(o.exchanges))
	for pass := range 2 {
		owner := map[accessKey]string{} // session cookie -> identity
		revoked := map[accessKey]bool{} // token key -> explicitly expired
		for i := len(o.exchanges) - 1; i >= 0; i-- {
			x := o.exchanges[i]
			ident, byCookie := "anon", false
			switch {
			case len(x.authTokens) > 0 || len(x.apiKeyTokens) > 0:
				ident = o.resolveTokenIdentity(x, revoked)
			case len(x.cookies) > 0:
				ident, byCookie = sessionOwner(owner, x), true
			}
			// A name and a password are a login, unless an account sends them
			// away from a login form: an administrator who creates a user is
			// not logging in.
			login := x.login != "" && (!isAccountIdentity(ident) || x.loginPath)
			if login {
				for _, k := range x.handed {
					delete(revoked, accessKey{x.host, k})
					if pass == 0 {
						// The latest login keeps a token.
						o.issued[accessKey{x.host, k}] = x.login
					}
				}
			}
			// Explicitly expired Set-Cookie headers invalidate obsolete
			// cookie->account associations before applying any newly set cookie.
			for _, c := range x.cleared {
				delete(owner, accessKey{x.host, c})
			}
			for _, k := range x.revoked {
				revoked[accessKey{x.host, k}] = true
			}
			switch {
			case login && x.away:
				// An accepted login: the session it sets, or the one it came
				// with when it sets none, is the account from here on.
				session := x.set
				if len(session) == 0 && !x.expires {
					session = x.cookies
				}
				for _, c := range session {
					owner[accessKey{x.host, c}] = x.login
				}
			case x.logout:
				for _, c := range x.cookies {
					delete(owner, accessKey{x.host, c})
				}
			case byCookie:
				// A session cookie set on the way continues the session.
				for _, c := range x.set {
					owner[accessKey{x.host, c}] = ident
				}
			}
			// The answer to a login or to a logout says nothing about who may
			// reach a route.
			switch {
			case pass == 0:
			case login:
				if x.away || x.status >= 200 && x.status < 300 {
					o.idents[i] = x.login
				}
			case !x.logout:
				o.idents[i] = ident
				o.file(x, ident)
			}
		}
	}
}

func (o *accessObserver) file(x accessExchange, ident string) {
	if isAccountIdentity(ident) {
		if o.accounts[x.host] == nil {
			o.accounts[x.host] = map[string]bool{}
		}
		o.accounts[x.host][ident] = true
	}
	key := x.host + "|" + x.method + "|" + x.tmpl
	r := o.routes[key]
	if r == nil {
		r = &accessRoute{host: x.host, method: x.method, tmpl: x.tmpl, seen: map[string]accessSeen{}}
		o.routes[key] = r
	}
	r.count++
	s := r.seen[ident]
	switch {
	case x.status >= 200 && x.status < 300:
		// The replay runs oldest first: the newest answer is the sample.
		s.allowed, s.sample = true, x.id
		if !x.static {
			r.dynamic = true
		}
	case x.refused:
		if !s.allowed {
			s.sample = x.id
		}
		s.refused = true
	}
	r.seen[ident] = s
}

// gaps returns the routes whose access control the recorded traffic leaves
// untested. They are leads, not verdicts: nothing here shows a route is open.
func (o *accessObserver) gaps() []PassiveSignal {
	o.replay()
	var refusedOnly, single []PassiveSignal
	for _, r := range o.routes {
		var allowed, refused []string
		for ident, s := range r.seen {
			switch {
			case s.allowed:
				allowed = append(allowed, ident)
			case s.refused:
				refused = append(refused, ident)
			}
		}
		sort.Strings(refused)
		sig := PassiveSignal{Kind: "access_gap", Severity: "medium", Host: r.host, Method: r.method, Template: r.tmpl, Count: r.count}
		switch {
		case len(allowed) == 0 && len(refused) > 0:
			// A refusal only rules out the identities that were refused.
			var untried []string
			for ident := range o.accounts[r.host] {
				if _, ok := r.seen[ident]; !ok {
					untried = append(untried, ident)
				}
			}
			if len(untried) == 0 {
				continue
			}
			sort.Strings(untried)
			sig.Context = "refused_only"
			sig.Detail = cleanSignalDetail("refused (401, 403 or a redirect to a login form) to " + listIdentities(refused, 1) +
				"; never requested by " + listIdentities(untried, 3))
			sig.SampleID = r.seen[refused[0]].sample
			refusedOnly = append(refusedOnly, sig)
		case len(allowed) == 1 && isAccountIdentity(allowed[0]) && r.dynamic && isObjectTemplate(r.tmpl) && !otherAccountTried(r, allowed[0]):
			sig.Context = "single_identity"
			sig.Detail = cleanSignalDetail("object route answered 2xx to " + allowed[0] + " only; no other authenticated identity requested it")
			sig.SampleID = r.seen[allowed[0]].sample
			single = append(single, sig)
		}
	}
	out := append(capAccessGaps(refusedOnly), capAccessGaps(single)...)
	for i := range out {
		out[i].Key = out[i].Kind + "|" + out[i].Host + "|" + out[i].Method + "|" + out[i].Template + "||" + out[i].Context
	}
	return out
}

// listIdentities names the first max identities and counts the rest.
func listIdentities(idents []string, max int) string {
	if len(idents) <= max {
		return strings.Join(idents, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(idents[:max], ", "), len(idents)-max)
}

// otherAccountTried reports whether an account other than owner requested the
// route, whatever the answer.
func otherAccountTried(r *accessRoute, owner string) bool {
	for ident := range r.seen {
		if ident != owner && isAccountIdentity(ident) {
			return true
		}
	}
	return false
}

// isObjectTemplate reports whether a URL template addresses one object by an
// identifier (a segment TemplatePath collapsed).
func isObjectTemplate(tmpl string) bool {
	for _, marker := range []string{"{id}", "{uuid}", "{hex}", "{token}"} {
		if strings.Contains(tmpl, marker) {
			return true
		}
	}
	return false
}

func capAccessGaps(gaps []PassiveSignal) []PassiveSignal {
	sort.Slice(gaps, func(i, j int) bool {
		if gaps[i].Count != gaps[j].Count {
			return gaps[i].Count > gaps[j].Count
		}
		if gaps[i].Template != gaps[j].Template {
			return gaps[i].Template < gaps[j].Template
		}
		if gaps[i].Method != gaps[j].Method {
			return gaps[i].Method < gaps[j].Method
		}
		return gaps[i].Host < gaps[j].Host
	})
	if len(gaps) > accessGapMaxPerKind {
		gaps = gaps[:accessGapMaxPerKind]
	}
	return gaps
}

var (
	psAccessDeniedRe        = regexp.MustCompile(`(?i)access (?:is )?denied|forbidden|not authori[sz]ed|unauthori[sz]ed|permission denied|insufficient (?:permission|privilege|scope|right)|not allowed|(?:login|log in|sign in|authentication) (?:is )?required|please (?:log|sign) ?in|must (?:be logged|log|sign) in|not logged in|not authenticated|invalid (?:token|session)|(?:session|token) (?:has )?expired`)
	psAccessPasswordInputRe = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?password`)
)

// psPathWordChar is the byte class of a token in a page link (see walkLinkIDs).
func psPathWordChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
}

// TrafficSignalsTool builds the read-only traffic_signals tool. It is also
// returned by Traffic.PassiveSignalTools() so Traffic.Tools() can append it.
func (t *Traffic) TrafficSignalsTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_signals",
		Description: "Run deterministic, read-only passive vulnerability detectors over already-recorded HTTP traffic for a host (or explicit declared-scope hosts). " +
			"Surfaces deduplicated high-signal leads: reflected parameters and context, SQL/template/stack-trace error disclosures, served JS source maps, " +
			"CORS-with-credentials misconfigurations, accepted/issued weak JWTs, missing session cookie flags, redacted secret leaks, access gaps " +
			"(routes refused to one identity that other recorded identities never requested, object routes answered to a single identity), and cross-account " +
			"object-flow leads. Every lead names a sample exchange ID for direct inspection via traffic_get. Read-only: sends no network requests and never " +
			"exposes cookie, JWT, or secret values. Host is required; when the capture store is host-global, pass scope_hosts (the task's declared-scope hosts, " +
			"including '*.example.com' wildcards or CIDRs) so undeclared hosts are never scanned.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":               map[string]any{"type": "string", "description": "Primary host to analyze (bare host, host:port, or full URL)"},
				"scope_hosts":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Explicit declared-scope host allowlist (exact hostnames, IPs, '*.example.com', CIDRs); matched exchanges must satisfy this allowlist"},
				"include_subdomains": map[string]any{"type": "boolean", "description": "Also match recorded traffic for subdomains of host (default false; bare DNS host without a port only)"},
				"limit":              map[string]any{"type": "integer", "description": "Maximum number of signals to return (default 30, max 100)"},
			},
			"anyOf": []any{map[string]any{"required": []any{"host"}}, map[string]any{"required": []any{"scope_hosts"}}},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
			return acperm.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Host              string   `json:"host"`
				ScopeHosts        []string `json:"scope_hosts"`
				IncludeSubdomains bool     `json:"include_subdomains"`
				Limit             int      `json:"limit"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			rep, err := t.SignalsWithOptions(ctx, SignalOptions{
				Host:              args.Host,
				Hosts:             args.ScopeHosts,
				IncludeSubdomains: args.IncludeSubdomains,
				Limit:             args.Limit,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(rep.Signals) == 0 {
				return actool.Text(fmt.Sprintf("No passive signals detected in recorded traffic for host %s (%d exchange(s) scanned).", rep.Host, rep.Scanned)), nil
			}
			raw, _ := json.Marshal(rep)
			return actool.Text(string(raw)), nil
		},
	})
}
