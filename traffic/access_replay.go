package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/html"

	"obsidra/db"
	"obsidra/netguard"
)

// This file reads and compares the exchanges of the exploratory AuthMatrix and
// deterministic probe tools. The comparison helpers are pure/offline. The
// replay helpers add a bounded, read-only-by-default sender: every request is
// first checked by AccessReplayRefusal / BuildReplayPlan, and Send never
// follows redirects.

const (
	// accessSamePercent is the share of the owner's own values that an answer
	// has to hold to count as the same content.
	accessSamePercent = 80
	// A text is compared on its words that look like data once it has
	// accessMinDataWords of them. Below it, every word has to match.
	accessMinDataWords    = 3
	accessSameWordPercent = 90
	accessMaxFields       = 8

	accessReplayTimeout = 15 * time.Second
)

// AccessHeader is one HTTP header in a recorded exchange, a replay plan or an
// answer. The JSON tags are for the agent tool input schemas.
type AccessHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// AccessAnswer is one response as the matrix and probes compare it.
type AccessAnswer struct {
	Status  int
	Headers []AccessHeader
	Body    []byte // without transfer and content coding
	Whole   bool   // the body was received and decoded completely
}

// NewAccessAnswer decodes the raw body of a response.
func NewAccessAnswer(status int, headers []AccessHeader, body []byte, complete bool) AccessAnswer {
	a := AccessAnswer{Status: status, Headers: headers}
	plain, err := identityResponseBody(bytes.NewReader(accessDechunk(headers, body)), accessHeaderValue(headers, "Content-Encoding"))
	a.Body, a.Whole = plain, complete && err == nil
	return a
}

// accessDechunk removes the chunked framing that a raw recording keeps. A body
// that was stored without it is returned as it is.
func accessDechunk(headers []AccessHeader, body []byte) []byte {
	if !strings.Contains(strings.ToLower(accessHeaderValue(headers, "Transfer-Encoding")), "chunked") {
		return body
	}
	if plain, ok := accessDecodeChunkedPrefix(body, identityBodyLimit+1); ok {
		return plain
	}
	if line, _, ok := bytes.Cut(body, []byte("\n")); ok && len(line) > 0 && len(bytes.Trim(line, "0\r")) == 0 {
		return nil // only the last chunk
	}
	return body
}

// accessDecodeChunkedPrefix decodes a complete chunked body, up to limit bytes.
// ok is false when the framing is incomplete or corrupt, so the caller keeps
// the raw bytes rather than pretending a partial body was complete.
func accessDecodeChunkedPrefix(body []byte, limit int) ([]byte, bool) {
	var out []byte
	rest := body
	for len(rest) > 0 {
		lineEnd := bytes.IndexByte(rest, '\n')
		if lineEnd < 0 {
			return nil, false
		}
		line := bytes.TrimRight(rest[:lineEnd], "\r")
		sizeStr, _, _ := strings.Cut(string(line), ";")
		size, err := strconv.ParseInt(strings.TrimSpace(sizeStr), 16, 64)
		if err != nil || size < 0 {
			return nil, false
		}
		rest = rest[lineEnd+1:]
		if size == 0 {
			return out, true
		}
		if size > int64(len(rest)) || len(out)+int(size) > limit {
			return nil, false
		}
		out = append(out, rest[:size]...)
		rest = rest[size:]
		switch {
		case len(rest) >= 2 && rest[0] == '\r' && rest[1] == '\n':
			rest = rest[2:]
		case len(rest) >= 1 && rest[0] == '\n':
			rest = rest[1:]
		default:
			return nil, false
		}
	}
	return nil, false
}

func accessHeaderValue(headers []AccessHeader, name string) string {
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) {
			return h.Value
		}
	}
	return ""
}

// AccessExchange is one recorded exchange that can be sent again.
type AccessExchange struct {
	ID, Method, URL string
	Headers         []AccessHeader
	Body            []byte
	Answer          AccessAnswer
}

// AccessExchange reads a complete exchange. When taskID > 0 and this traffic
// index carries a task_id column (task-attributed capture), an exchange that
// belongs to another task is refused. Stores without task attribution are
// host-global, so callers must gate the exchange IDs on the task's scope.
func (t *Traffic) AccessExchange(ctx context.Context, taskID int64, id string) (AccessExchange, error) {
	if t == nil || t.db == nil {
		return AccessExchange{}, errors.New("traffic recording storage is unavailable")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return AccessExchange{}, errors.New("exchange id is empty")
	}
	if taskID > 0 {
		ok, err := t.exchangeOwnedByTask(ctx, taskID, id)
		if err != nil {
			return AccessExchange{}, err
		}
		if !ok {
			return AccessExchange{}, errors.New("no captured record with this id for this task")
		}
	}
	var x AccessExchange
	err := t.ReadEvidence(ctx, []string{id}, func(e EvidenceExchange) error {
		x = AccessExchange{ID: id, Method: strings.ToUpper(strings.TrimSpace(e.Method)), URL: e.URL}
		_, _, reqHeaders := identityParseRequestHead(e.ReqHead)
		x.Headers = reqHeaders
		var rerr error
		if x.Body, rerr = io.ReadAll(io.LimitReader(e.Request, identityBodyLimit+1)); rerr != nil {
			return rerr
		}
		if len(x.Body) > identityBodyLimit {
			return errors.New("the recorded request body is too large to send again")
		}
		x.Body = accessDechunk(x.Headers, x.Body)
		raw, rerr := io.ReadAll(io.LimitReader(e.Response, 2*identityBodyLimit))
		if rerr != nil {
			return rerr
		}
		_, headers := identityParseResponseHead(e.RespHead)
		x.Answer = NewAccessAnswer(e.Status, headers, raw, len(raw) < 2*identityBodyLimit)
		return nil
	})
	return x, err
}

// AccessOrigin returns scheme://host:port of a URL, "" when it has none.
func AccessOrigin(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	scheme, port := strings.ToLower(u.Scheme), u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[scheme]
	}
	if port == "" {
		return ""
	}
	return scheme + "://" + strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") + ":" + port
}

// AccessRoute returns the path template of a URL, without a value that may be a
// secret, and whether it names one object.
func AccessRoute(rawURL string) (route string, object bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "/", false
	}
	tmpl := db.TemplatePath(u.EscapedPath())
	return accessCleanText(tmpl, 160), accessIsObjectTemplate(tmpl)
}

func accessIsObjectTemplate(tmpl string) bool {
	for _, marker := range []string{"{id}", "{uuid}", "{hex}", "{token}"} {
		if strings.Contains(tmpl, marker) {
			return true
		}
	}
	return false
}

func accessCleanText(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if maxLen > 0 && len(s) > maxLen {
		s = truncateUTF8([]byte(s), maxLen)
	}
	return s
}

var accessSecretValueRe = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}|(?:eyJ[A-Za-z0-9_-]{8,}\.){2}[A-Za-z0-9_-]+`)

func accessRedactText(s string) string {
	return accessSecretValueRe.ReplaceAllString(s, "[REDACTED]")
}

var (
	accessCredentialHeaderRe = regexp.MustCompile(`(?i)auth|token|session|cookie|key|secret|credential|jwt|csrf|xsrf|signature|user|account|principal|identity|role`)
	accessCredentialParamRe  = regexp.MustCompile(`(?i)token|secret|passw|passphrase|passcode|pwd|csrf|xsrf|jwt|session|credential|signature|api[_-]?key|access[_-]?key|oauth|authoriz|auth(?:$|[^o])|verification[_-]?code|pin[_-]?code|kennwort|senha|contrase|(?:^|[_-])(?:pass|pin|otp|totp)(?:$|[_-])|^(?:sig|sid|key)$`)
	accessPrivateFieldRe     = regexp.MustCompile(`(?i)e-?mail|phone|mobile|address|birth|ssn|iban|passport|salary|balance|card|passw|secret|token|api_?key`)
	accessDeniedRe           = regexp.MustCompile(`(?i)access (?:is )?denied|forbidden|not authori[sz]ed|unauthori[sz]ed|permission denied|insufficient (?:permission|privilege|scope|right)|not allowed|(?:login|log in|sign in|authentication) (?:is )?required|please (?:log|sign) ?in|must (?:be logged|log|sign) in|not logged in|not authenticated|invalid (?:token|session)|(?:session|token) (?:has )?expired`)
	accessPasswordInputRe    = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?password`)
	accessWordRe             = regexp.MustCompile(`[A-Z]?[a-z]+|[A-Z]+`)
	accessActionParamRe      = regexp.MustCompile(`(?i)^(?:_?method|action|act|do|op|operation|cmd|command|task)$`)
	accessPartNameRe         = regexp.MustCompile(`(?i)content-disposition:[^\r\n]*[; ]name="?([^";\r\n]+)`)

	// Headers that belong to one connection, one cache or one target, and those
	// that turn a read into another method.
	accessDropHeaders = accessReplaySet("host", "content-length", "transfer-encoding", "connection", "keep-alive",
		"te", "trailer", "upgrade", "expect", "proxy-connection", "accept-encoding",
		"range", "if-range", "if-match", "if-none-match", "if-modified-since", "if-unmodified-since",
		"x-http-method-override", "x-http-method", "x-method-override",
		"forwarded", "x-forwarded-host", "x-original-url", "x-rewrite-url")
	// Words of a route that changes something even when it answers a GET.
	accessActionWords = accessReplaySet("delete", "remove", "destroy", "reset", "revoke", "disable", "enable", "activate",
		"deactivate", "cancel", "approve", "reject", "transfer", "pay", "purchase", "checkout", "send", "create", "update",
		"unsubscribe", "ban", "unban", "promote", "demote", "purge", "clear", "drop", "execute", "run", "start", "stop",
		"restart", "shutdown", "reboot", "install", "uninstall", "put", "patch", "post")
	// The same as the name of a parameter, where start or send are ordinary filters.
	accessBareActions = accessReplaySet("delete", "remove", "destroy", "drop", "cancel", "revoke", "approve", "reset")
	// Fields whose value says nothing about the object an answer is about.
	accessCommonFields = accessReplaySet("status", "type", "message", "msg", "success", "code", "error", "timestamp",
		"request_id", "requestid", "trace_id", "traceid", "version", "lang", "locale", "currency")

	accessReplayLoginWords  = []string{"login", "logon", "signin", "sign-in", "sign_in"}
	accessReplayLogoutWords = []string{"logout", "logoff", "signout", "sign-out", "sign_out"}
	accessReplayErrorWords  = []string{"error", "fail", "invalid", "incorrect", "denied", "wrong"}
)

func accessReplaySet(words ...string) map[string]bool {
	set := make(map[string]bool, len(words))
	for _, w := range words {
		set[w] = true
	}
	return set
}

func accessHasWord(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// SplitAccessHeaders separates the headers that say who sends a request from
// those any identity can send. Headers a replay never sends are left out. The
// credential names are wide on purpose: a credential left on the anonymous
// request would look like missing access control.
func SplitAccessHeaders(headers []AccessHeader) (credentials, carried []AccessHeader) {
	for _, h := range headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		switch {
		case accessDropHeaders[name] || strings.HasPrefix(name, ":") || strings.TrimSpace(h.Value) == "",
			name == "referer" && strings.Contains(h.Value, "?"): // its query can hold a token
		case name != "user-agent" && !strings.HasPrefix(name, "sec-") && accessCredentialHeaderRe.MatchString(name),
			len(accessJWTs(h.Value)) > 0:
			credentials = append(credentials, h)
		default:
			carried = append(carried, h)
		}
	}
	return credentials, carried
}

func accessJWTs(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(" \t;,=:\"'&", r) }) {
		if accessLooksLikeJWTSegment(f) {
			out = append(out, f)
		}
	}
	return out
}

func accessLooksLikeJWTSegment(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return false
	}
	for _, p := range parts {
		if strings.Trim(p, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != "" {
			return false
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr map[string]any
	if json.Unmarshal(raw, &hdr) != nil {
		return false
	}
	_, ok := hdr["alg"]
	return ok
}

// accessJWTSubject returns the subject claim of a JWT, "" for anything else. It
// is read without checking the signature: a forged token is filed under the
// subject it claims.
func accessJWTSubject(token string) string {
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

func accessCredentialRead(headers []AccessHeader) (values, subjects []string) {
	for _, h := range headers {
		name, parts := strings.ToLower(strings.TrimSpace(h.Name)), []string{h.Value}
		if name == "cookie" {
			parts = strings.Split(h.Value, ";")
		}
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				values = append(values, name+"="+p)
			}
		}
		for _, token := range accessJWTs(h.Value) {
			if sub := accessJWTSubject(token); sub != "" {
				subjects = append(subjects, sub)
			}
		}
	}
	slices.Sort(values)
	return values, subjects
}

// SameAccessAccount reports whether two sets of credentials name one account:
// the same values, or a JWT with the same subject. The order of the headers and
// of the cookies in them means nothing.
func SameAccessAccount(a, b []AccessHeader) bool {
	av, as := accessCredentialRead(a)
	bv, bs := accessCredentialRead(b)
	return slices.Equal(av, bv) || slices.ContainsFunc(as, func(s string) bool { return slices.Contains(bs, s) })
}

// AccessPrincipalLabel labels credentials without exposing them: "auth:" plus
// 12 hex characters of a hash of the JWT subject (when a JWT names one) or of
// the sorted credential values. No credential value can be recovered from it.
func AccessPrincipalLabel(credentials []AccessHeader) string {
	if len(credentials) == 0 {
		return "anon"
	}
	values, subjects := accessCredentialRead(credentials)
	var material string
	if len(subjects) > 0 {
		slices.Sort(subjects)
		material = "sub:" + strings.Join(subjects, "\x00")
	} else {
		material = "val:" + strings.Join(values, "\x00")
	}
	sum := sha256.Sum256([]byte(material))
	return "auth:" + hex.EncodeToString(sum[:6])
}

// AccessReplayRefusal says why a recorded request is not sent again, "" when it
// can be. mutates reports that it may change the target. A request that holds a
// credential outside of its headers would carry the owner to every identity.
func AccessReplayRefusal(x AccessExchange, owner []AccessHeader) (refusal string, mutates bool) {
	u, err := url.Parse(x.URL)
	if err != nil {
		return "invalid_url", false
	}
	if host := accessHeaderValue(x.Headers, "Host"); host != "" && AccessOrigin(u.Scheme+"://"+host) != AccessOrigin(x.URL) {
		return "other_host_header", false
	}
	for _, name := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
		if accessHeaderValue(x.Headers, name) != "" {
			return "method_override", false // another request without this header
		}
	}
	path := strings.ToLower(u.Path)
	if accessHasWord(path, accessReplayLogoutWords) {
		return "logout_route", false
	}
	switch x.Method {
	case "GET", "HEAD", "OPTIONS":
	case "POST", "PUT", "PATCH", "DELETE":
		mutates = true
	default:
		return "unsupported_method", false
	}
	for _, w := range accessWordRe.FindAllString(u.Path, -1) {
		mutates = mutates || accessActionWords[strings.ToLower(w)]
	}
	query := u.Query()
	for name, values := range query {
		if accessHasWord(strings.ToLower(name), accessReplayLogoutWords) {
			return "logout_route", false
		}
		for _, v := range values {
			if accessActionParamRe.MatchString(name) && accessHasWord(strings.ToLower(v), accessReplayLogoutWords) {
				return "logout_route", false
			}
			for _, w := range accessWordRe.FindAllString(v, -1) {
				mutates = mutates || accessActionParamRe.MatchString(name) && accessActionWords[strings.ToLower(w)]
			}
		}
		mutates = mutates || accessBareActions[strings.ToLower(name)]
	}
	if u.User != nil || accessCredentialText(u.RequestURI(), owner) || accessCredentialParams(query) {
		return "credential_in_url", mutates
	}
	if accessCredentialText(string(x.Body), owner) || accessCredentialBody(x.Body, accessHeaderValue(x.Headers, "Content-Type")) {
		return "credential_in_body", mutates
	}
	return "", mutates
}

func accessCredentialParams(values url.Values) bool {
	for name := range values {
		if accessCredentialParamRe.MatchString(name) {
			return true
		}
	}
	return false
}

func accessCredentialBody(body []byte, contentType string) bool {
	if v, ok := identityJSON(body); ok {
		found := false
		walkAccessJSON(v, "", func(key, _ string) { found = found || accessCredentialParamRe.MatchString(key) })
		return found
	}
	if strings.Contains(strings.ToLower(contentType), "form-urlencoded") {
		values, err := url.ParseQuery(string(body))
		return err != nil || accessCredentialParams(values)
	}
	for _, m := range accessPartNameRe.FindAllSubmatch(body, -1) {
		if accessCredentialParamRe.Match(m[1]) {
			return true
		}
	}
	return false
}

// accessCredentialText reports whether a text holds a JWT or one of the owner's
// credential values.
func accessCredentialText(text string, owner []AccessHeader) bool {
	if text == "" {
		return false
	}
	if len(accessJWTs(strings.NewReplacer("/", " ", "?", " ", "{", " ", "}", " ").Replace(text))) > 0 {
		return true
	}
	for _, h := range owner {
		for _, f := range strings.FieldsFunc(h.Value, func(r rune) bool { return strings.ContainsRune(" ;", r) }) {
			if _, v, ok := strings.Cut(f, "="); ok && len(v) >= 12 {
				f = v
			}
			if len(f) >= 12 && (strings.Contains(text, f) || strings.Contains(text, url.QueryEscape(f))) {
				return true
			}
		}
	}
	return false
}

// AccessDelta is how one answer compares with what the owner of a request gets.
type AccessDelta struct {
	Outcome       string // same, accepted, denied or unclear
	Reason        string
	SamePercent   int      // share of the owner's values in the answer, when compared
	PrivateFields bool     // the shared values include a personal or secret field
	ChangedFields []string // JSON paths that differ, never their values
}

// AccessBaselineProblem says why an answer to the owner cannot be compared with
// anything, "" when it can.
func AccessBaselineProblem(a AccessAnswer) string {
	switch {
	case a.Status < 200 || a.Status > 299:
		return "owner_status_" + strconv.Itoa(a.Status)
	case !a.Whole:
		return "owner_body_incomplete"
	case accessPasswordInputRe.Match(a.Body):
		return "owner_got_a_login_page"
	}
	return ""
}

// CompareAccess compares the answer to another identity with the fresh answer to
// the owner. recorded is the older answer to the owner: values that differ
// between the two change by themselves and are ignored.
func CompareAccess(method string, object bool, recorded, owner, got AccessAnswer) AccessDelta {
	if d, done := accessStatusDelta(got); done {
		return d
	}
	if method == http.MethodHead || method == http.MethodOptions {
		return AccessDelta{Outcome: "unclear", Reason: "method_without_content"}
	}
	if !got.Whole {
		return AccessDelta{Outcome: "unclear", Reason: "body_incomplete"}
	}
	d := compareAccessContent(object, recorded.Body, owner.Body, got.Body)
	if d.Outcome != "same" && accessSoftDenial(owner.Body, got.Body) {
		return AccessDelta{Outcome: "denied", Reason: "denial_in_body"}
	}
	return d
}

// CompareMutation reads the answer to a request that may change the target.
// recorded is the answer the owner got when the request to requestURL was
// captured. A form answers with a redirect both when it accepts and when it
// refuses, so only the same target, query included, counts as accepted.
func CompareMutation(requestURL string, recorded, got AccessAnswer) AccessDelta {
	if !got.Whole {
		return AccessDelta{Outcome: "unclear", Reason: "body_incomplete"}
	}
	redirect := func(a AccessAnswer) bool { return a.Status >= 300 && a.Status < 400 }
	if redirect(recorded) && redirect(got) && !accessHasWord(accessLocationPath(got), accessReplayLoginWords) {
		mine, theirs := accessLocation(requestURL, recorded), accessLocation(requestURL, got)
		switch {
		case theirs != nil && mine != nil && theirs.String() == mine.String():
			return AccessDelta{Outcome: "accepted", Reason: "same_redirect_as_owner"}
		case theirs != nil && accessHasWord(strings.ToLower(theirs.RawQuery), accessReplayErrorWords):
			return AccessDelta{Outcome: "denied", Reason: "redirect_with_error"}
		}
		return AccessDelta{Outcome: "unclear", Reason: "other_redirect"} // may be the page of a new object
	}
	if d, done := accessStatusDelta(got); done {
		return d
	}
	if accessSoftDenial(recorded.Body, got.Body) {
		return AccessDelta{Outcome: "denied", Reason: "denial_in_body"}
	}
	return AccessDelta{Outcome: "accepted", Reason: "mutation_accepted"}
}

func accessStatusDelta(a AccessAnswer) (AccessDelta, bool) {
	status := "status_" + strconv.Itoa(a.Status)
	switch {
	case a.Status >= 200 && a.Status < 300:
		return AccessDelta{}, false
	case a.Status >= 300 && a.Status < 400 && a.Status != http.StatusNotModified:
		if accessHasWord(accessLocationPath(a), accessReplayLoginWords) {
			status = "redirect_to_login"
		}
		return AccessDelta{Outcome: "denied", Reason: status}, true
	case a.Status == 401 || a.Status == 403 || a.Status == 404 || a.Status == 407 || a.Status == 410:
		return AccessDelta{Outcome: "denied", Reason: status}, true
	}
	return AccessDelta{Outcome: "unclear", Reason: status}, true
}

// accessLocation returns the resolved target of a redirect, nil without one.
func accessLocation(requestURL string, a AccessAnswer) *url.URL {
	location := accessHeaderValue(a.Headers, "Location")
	base, err := url.Parse(requestURL)
	if err != nil || location == "" {
		return nil
	}
	target, err := base.Parse(location)
	if err != nil {
		return nil
	}
	return target
}

func accessLocationPath(a AccessAnswer) string {
	u, err := url.Parse(accessHeaderValue(a.Headers, "Location"))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Path)
}

func accessSoftDenial(owner, got []byte) bool {
	return accessDeniedRe.Match(got) && !accessDeniedRe.Match(owner) ||
		accessPasswordInputRe.Match(got) && !accessPasswordInputRe.Match(owner)
}

func compareAccessContent(object bool, recorded, owner, got []byte) AccessDelta {
	if len(bytes.TrimSpace(owner)) == 0 {
		return AccessDelta{Outcome: "unclear", Reason: "owner_body_empty"}
	}
	ownerJSON, isJSON := identityJSON(owner)
	if !isJSON {
		return compareAccessText(recorded, owner, got)
	}
	gotJSON, ok := identityJSON(got)
	if !ok {
		return AccessDelta{Outcome: "unclear", Reason: "other_content"}
	}
	fields, _ := identityDiffJSONPaths(ownerJSON, gotJSON)
	for i, f := range fields {
		fields[i] = accessCleanText(accessRedactText(f), 60)
	}
	d := AccessDelta{ChangedFields: fields[:min(len(fields), accessMaxFields)]}
	mine, count := accessValues(ownerJSON)
	if len(mine) == 0 {
		// {"id":7,"name":"Bob"}: too short to tell apart value by value.
		d.Outcome, d.Reason = "unclear", "no_distinctive_value"
		if object && count > 1 && len(fields) == 0 {
			d.Outcome, d.Reason, d.SamePercent = "same", "same_content", 100
		}
		return d
	}
	if old, ok := identityJSON(recorded); ok {
		before, _ := accessValues(old)
		mine = accessStable(mine, before)
	}
	theirs, _ := accessValues(gotJSON)
	var shared int
	for v := range mine {
		if theirs[v] {
			shared++
			key, _, _ := strings.Cut(v, "\x00")
			d.PrivateFields = d.PrivateFields || accessPrivateFieldRe.MatchString(key)
		}
	}
	d.SamePercent = 100 * shared / len(mine)
	switch {
	case d.SamePercent >= accessSamePercent:
		d.Outcome, d.Reason = "same", "same_content"
	case slices.Equal(accessShape(ownerJSON), accessShape(gotJSON)):
		d.Outcome, d.Reason = "unclear", "same_fields_other_values"
	default:
		d.Outcome, d.Reason = "unclear", "other_content"
	}
	return d
}

func compareAccessText(recorded, owner, got []byte) AccessDelta {
	if bytes.Equal(owner, got) {
		return AccessDelta{Outcome: "same", Reason: "same_content", SamePercent: 100}
	}
	if !utf8.Valid(owner) || !utf8.Valid(got) {
		return AccessDelta{Outcome: "unclear", Reason: "other_content"}
	}
	words, data := accessText(owner)
	oldWords, oldData := accessText(recorded)
	words, data = accessStable(words, oldWords), accessStable(data, oldData)
	theirWords, theirData := accessText(got)
	d := AccessDelta{Outcome: "unclear", Reason: "other_content", SamePercent: accessShare(words, theirWords)}
	switch {
	case len(words) == 0:
	case len(data) < accessMinDataWords:
		if d.SamePercent == 100 && len(theirWords) == len(words) {
			d.Outcome, d.Reason = "same", "same_content"
		}
	case d.SamePercent >= accessSameWordPercent && accessShare(data, theirData) >= accessSamePercent:
		d.Outcome, d.Reason = "same", "same_content"
	}
	return d
}

// accessStable drops the values that the older answer did not have. When none is
// left the object changed since then, and the fresh answer counts as it is.
func accessStable(fresh, old map[string]bool) map[string]bool {
	stable := map[string]bool{}
	for v := range fresh {
		if old[v] {
			stable[v] = true
		}
	}
	if len(stable) == 0 {
		return fresh
	}
	return stable
}

func accessShare(mine, theirs map[string]bool) int {
	if len(mine) == 0 {
		return 0
	}
	n := 0
	for v := range mine {
		if theirs[v] {
			n++
		}
	}
	return 100 * n / len(mine)
}

// walkAccessJSON calls visit with the name and the text of every value. An array
// element has the name of its array.
func walkAccessJSON(v any, key string, visit func(key, value string)) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			walkAccessJSON(e, k, visit)
		}
	case []any:
		for _, e := range x {
			walkAccessJSON(e, key, visit)
		}
	case string:
		visit(key, x)
	case json.Number:
		visit(key, x.String())
	default:
		visit(key, "")
	}
}

// accessValues returns the values that can tell one object from another, and how
// many values there are in all.
func accessValues(v any) (distinctive map[string]bool, count int) {
	distinctive = map[string]bool{}
	walkAccessJSON(v, "", func(key, value string) {
		if accessCommonFields[strings.ToLower(key)] {
			return
		}
		count++
		if len(value) >= 4 || len(value) == 3 && strings.Trim(value, "0123456789") == "" {
			distinctive[strings.ToLower(key)+"\x00"+value] = true
		}
	})
	return distinctive, count
}

func accessShape(v any) []string {
	names := map[string]bool{}
	walkAccessJSON(v, "", func(key, _ string) { names[key] = true })
	return slices.Sorted(maps.Keys(names))
}

// accessText returns the visible words of a page or a text, and those that look
// like data: the ones with a digit or an at sign.
func accessText(body []byte) (words, data map[string]bool) {
	words, data = map[string]bool{}, map[string]bool{}
	z, hidden := html.NewTokenizer(bytes.NewReader(body)), false
	for {
		kind := z.Next()
		switch kind {
		case html.ErrorToken:
			return words, data
		case html.StartTagToken, html.EndTagToken:
			name, _ := z.TagName()
			if tag := string(name); tag == "script" || tag == "style" {
				hidden = kind == html.StartTagToken
			}
		case html.TextToken:
			if hidden {
				continue
			}
			for _, w := range strings.Fields(strings.ToLower(string(z.Text()))) {
				words[w] = true
				if len(w) >= 3 && strings.ContainsAny(w, "0123456789@") {
					data[w] = true
				}
			}
		}
	}
}

// ClassifyAccess names one cell of the matrix. anon is the comparison of the
// anonymous answer, nil when d is that one. A class is a lead: nothing here
// knows who should have access.
func ClassifyAccess(d AccessDelta, anon *AccessDelta, object bool) (class string, reasons []string) {
	reasons = []string{d.Reason}
	if d.Outcome == "denied" {
		return "denied", reasons
	}
	if d.Outcome == "unclear" {
		return "inconclusive", reasons
	}
	if object {
		reasons = append(reasons, "object_route")
	}
	if d.PrivateFields {
		reasons = append(reasons, "private_fields")
	}
	switch {
	case d.Outcome == "accepted", anon == nil && d.PrivateFields:
		return "access_gap", reasons
	case anon == nil:
		return "public_identical", reasons
	case anon.Outcome == "same":
		return "public_identical", append(reasons, "anonymous_gets_it_too")
	case anon.Outcome == "denied":
		return "access_gap", append(reasons, "anonymous_is_denied")
	}
	return "inconclusive", append(reasons, "anonymous_answer_unclear")
}

// AccessRedirect returns where an answer redirects to, as a path template that
// holds no query and no value that may be a secret, "" when it does not.
func AccessRedirect(requestURL string, a AccessAnswer) string {
	target := accessLocation(requestURL, a)
	if target == nil {
		return ""
	}
	route, _ := AccessRoute(target.String())
	if AccessOrigin(target.String()) != AccessOrigin(requestURL) {
		return "another origin: " + route
	}
	return route
}

// ---------------------------------------------------------------------------
// Safe replay plans and a bounded sender (GET/HEAD/OPTIONS by default).

// ReplayRefusal reports a replay that was not allowed. Reason is one of the
// fixed refusal words of AccessReplayRefusal or "needs_allow_mutations".
type ReplayRefusal struct {
	Reason   string
	Mutation bool
}

func (e *ReplayRefusal) Error() string { return "replay refused: " + e.Reason }

// ErrReplayBlocked marks a replay target refused by the SSRF/network guard.
var ErrReplayBlocked = errors.New("replay blocked by network policy")

// taskProxyURLSigner is satisfied by task-attributed capture stores (the
// task_auth layer): TaskProxyURL adds signed per-task proxy credentials. It is
// checked by type assertion so replay compiles against older stores too.
type taskProxyURLSigner interface {
	TaskProxyURL(rawURL string, taskID int64, paced bool) string
}

// ReplayPlan is one validated request to send for an identity.
type ReplayPlan struct {
	Method   string
	URL      string
	Headers  []AccessHeader
	Body     []byte
	Mutation bool
}

// ReplayPlanFor merges carried headers and one identity's credentials into a
// replay plan. It performs no safety check: callers use BuildReplayPlan (or
// AccessReplayRefusal) first.
func ReplayPlanFor(x AccessExchange, carried, credentials []AccessHeader) ReplayPlan {
	headers := make([]AccessHeader, 0, len(carried)+len(credentials))
	headers = append(headers, carried...)
	headers = append(headers, credentials...)
	body := make([]byte, len(x.Body))
	copy(body, x.Body)
	return ReplayPlan{Method: x.Method, URL: x.URL, Headers: headers, Body: body}
}

// BuildReplayPlan checks a recorded exchange against the replay safety rules
// and returns the request to send. Without allowMutations only GET, HEAD and
// OPTIONS are permitted; a mutating GET route or a POST/PUT/PATCH/DELETE is
// refused with Reason "needs_allow_mutations". A refusal of any other kind is
// returned as *ReplayRefusal.
func BuildReplayPlan(x AccessExchange, carried, credentials []AccessHeader, allowMutations bool) (ReplayPlan, error) {
	refusal, mutates := AccessReplayRefusal(x, credentials)
	if refusal != "" {
		return ReplayPlan{}, &ReplayRefusal{Reason: refusal, Mutation: mutates}
	}
	if mutates && !allowMutations {
		return ReplayPlan{}, &ReplayRefusal{Reason: "needs_allow_mutations", Mutation: true}
	}
	plan := ReplayPlanFor(x, carried, credentials)
	plan.Mutation = mutates
	return plan, nil
}

// ReplayAnswer is the answer to one replayed request.
type ReplayAnswer struct {
	AccessAnswer
	DurationMS int64
	ExchangeID string
}

// ReplayHTTPClient builds an HTTP client for replayed requests. When the
// recording proxy is running (its CA certificate exists), requests go through
// it so every replay is captured like any other exchange; otherwise the client
// dials directly through netguard's validating dialer. Redirects are never
// followed and no cookie jar is attached: each identity's credentials are the
// ones in its replay plan.
func (t *Traffic) ReplayHTTPClient(timeout time.Duration) (*http.Client, error) {
	return t.ReplayHTTPClientForTask(0, timeout)
}

// ReplayHTTPClientForTask builds a replay client whose requests are attributed
// to taskID. When the capture proxy is used and taskID > 0, the proxy URL
// carries signed per-task credentials (TaskProxyURL), so the recorder stores
// each replay with task_id=taskID and it is valid task-bound evidence. taskID 0
// produces the unattributed client of ReplayHTTPClient.
func (t *Traffic) ReplayHTTPClientForTask(taskID int64, timeout time.Duration) (*http.Client, error) {
	if t == nil {
		return nil, errors.New("traffic store is not initialized")
	}
	if timeout <= 0 {
		timeout = accessReplayTimeout
	}
	if timeout > 60*time.Second {
		timeout = 60 * time.Second
	}
	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   12 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	proxyAddr := t.ProxyAddr()
	caPath := t.CACertPath()
	if t.replayUsesCaptureProxy() {
		if taskID > 0 {
			if signer, ok := any(t).(taskProxyURLSigner); ok {
				proxyAddr = signer.TaskProxyURL(proxyAddr, taskID, false)
			}
		}
		if !strings.Contains(proxyAddr, "://") {
			proxyAddr = "http://" + proxyAddr
		}
		pu, err := url.Parse(proxyAddr)
		if err != nil {
			return nil, errors.New("the recording proxy address cannot be parsed")
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	if tr.Proxy != nil {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if pemBytes, rerr := os.ReadFile(caPath); rerr == nil {
			pool, perr := x509.SystemCertPool()
			if perr != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pemBytes) {
				tlsCfg.RootCAs = pool
			}
		}
		tr.TLSClientConfig = tlsCfg
	}
	if tr.Proxy == nil {
		tr.Proxy = nil
		tr.DialContext = netguard.ValidatingDialContext(&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second})
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// replayUsesCaptureProxy reports whether this traffic store has a real
// recording-proxy address and its CA certificate, so replays should go through
// the proxy and be captured. A placeholder ":0" address or a missing CA means
// the direct validating transport is used and no exchange id can be resolved.
func (t *Traffic) replayUsesCaptureProxy() bool {
	if t == nil {
		return false
	}
	proxyAddr := t.ProxyAddr()
	if proxyAddr == "" {
		return false
	}
	if st, err := os.Stat(t.CACertPath()); err != nil || st.IsDir() {
		return false
	}
	if !strings.Contains(proxyAddr, "://") {
		proxyAddr = "http://" + proxyAddr
	}
	pu, err := url.Parse(proxyAddr)
	if err != nil {
		return false
	}
	return pu.Port() != "" && pu.Port() != "0"
}

// replayWithClient sends one validated plan with client, never following
// redirects, and reads at most maxBody bytes. It is the pure-ish sender core:
// tests drive it with a fake RoundTripper, so no socket is opened.
func replayWithClient(ctx context.Context, client *http.Client, plan ReplayPlan, maxBody int64) (ReplayAnswer, error) {
	if client == nil {
		return ReplayAnswer{}, errors.New("replay client is nil")
	}
	switch plan.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return ReplayAnswer{}, &ReplayRefusal{Reason: "unsupported_method"}
	}
	if err := netguard.Policy(plan.URL); err != nil {
		return ReplayAnswer{}, fmt.Errorf("%w: %v", ErrReplayBlocked, err)
	}
	var bodyReader io.Reader
	if len(plan.Body) > 0 {
		bodyReader = bytes.NewReader(plan.Body)
	}
	req, err := http.NewRequestWithContext(ctx, plan.Method, plan.URL, bodyReader)
	if err != nil {
		return ReplayAnswer{}, errors.New("the replay URL cannot be requested")
	}
	for _, h := range plan.Headers {
		name := strings.TrimSpace(h.Name)
		if name == "" || strings.ContainsAny(name, "\r\n\x00") || strings.ContainsAny(h.Value, "\r\n\x00") {
			return ReplayAnswer{}, errors.New("a replay header cannot be sent")
		}
		switch {
		case strings.EqualFold(name, "Host"):
			req.Host = strings.TrimSpace(h.Value)
		case strings.EqualFold(name, "Content-Length"):
			// computed from the body below
		default:
			req.Header.Add(name, h.Value)
		}
	}
	if len(plan.Body) > 0 || plan.Method == http.MethodPost || plan.Method == http.MethodPut || plan.Method == http.MethodPatch {
		req.ContentLength = int64(len(plan.Body))
	}
	if maxBody <= 0 {
		maxBody = 2 * identityBodyLimit
	}
	c := &http.Client{
		Transport: client.Transport,
		Timeout:   client.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if c.Timeout <= 0 {
		c.Timeout = accessReplayTimeout
	}
	started := time.Now()
	resp, err := c.Do(req)
	duration := time.Since(started).Milliseconds()
	if err != nil {
		if ctx.Err() != nil {
			return ReplayAnswer{}, ctx.Err()
		}
		return ReplayAnswer{}, errors.New("the replay request got no answer")
	}
	defer resp.Body.Close()
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if rerr != nil {
		return ReplayAnswer{}, errors.New("the replay answer could not be read completely")
	}
	whole := true
	if int64(len(raw)) > maxBody {
		raw = raw[:maxBody]
		whole = false
	}
	names := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		names = append(names, k)
	}
	sort.Strings(names)
	headers := make([]AccessHeader, 0, len(names))
	for _, k := range names {
		for _, v := range resp.Header.Values(k) {
			headers = append(headers, AccessHeader{Name: k, Value: v})
		}
	}
	answer := NewAccessAnswer(resp.StatusCode, headers, raw, whole)
	return ReplayAnswer{AccessAnswer: answer, DurationMS: duration}, nil
}

// ReplayWithClient sends one plan with a caller-supplied client (already built
// with ReplayHTTPClient or an equivalent safe transport) and best-effort
// resolves the exchange id the recording proxy assigned to it. It is the
// unattributed (taskID 0) form; use ReplayWithClientForTask for task-bound
// evidence.
func (t *Traffic) ReplayWithClient(ctx context.Context, client *http.Client, plan ReplayPlan) (ReplayAnswer, error) {
	return t.ReplayWithClientForTask(ctx, 0, client, plan)
}

// ReplayWithClientForTask sends one plan with a caller-supplied client and
// resolves the exchange id recorded for taskID (0 = any task). The client must
// have been built for the same task so the proxy attributes the request.
func (t *Traffic) ReplayWithClientForTask(ctx context.Context, taskID int64, client *http.Client, plan ReplayPlan) (ReplayAnswer, error) {
	started := time.Now()
	ans, err := replayWithClient(ctx, client, plan, 2*identityBodyLimit)
	if err != nil {
		return ans, err
	}
	if t.replayUsesCaptureProxy() {
		ans.ExchangeID = t.findReplayExchangeID(ctx, started, plan, taskID)
	}
	return ans, nil
}

// Replay builds a safe client, sends one plan and returns its answer. It never
// follows redirects. ExchangeID is filled when the capture proxy recorded the
// request in time (empty when capture is off or the recorder is backed up).
// The replay is unattributed (task_id 0); task-bound callers use ReplayForTask.
func (t *Traffic) Replay(ctx context.Context, plan ReplayPlan, timeout time.Duration) (ReplayAnswer, error) {
	return t.ReplayForTask(ctx, 0, plan, timeout)
}

// ReplayForTask is Replay with signed per-task proxy credentials, so the
// recorded replay is attributed to taskID and usable as task-bound evidence.
func (t *Traffic) ReplayForTask(ctx context.Context, taskID int64, plan ReplayPlan, timeout time.Duration) (ReplayAnswer, error) {
	client, err := t.ReplayHTTPClientForTask(taskID, timeout)
	if err != nil {
		return ReplayAnswer{}, err
	}
	return t.ReplayWithClientForTask(ctx, taskID, client, plan)
}

// findReplayExchangeID waits briefly for the recorder to persist the replay
// request and returns the first exchange id recorded after started with the
// same method and URL. When taskID > 0 only that task's exchange is returned,
// so a concurrent request from another task cannot be cited as this replay.
func (t *Traffic) findReplayExchangeID(ctx context.Context, started time.Time, plan ReplayPlan, taskID int64) string {
	if t == nil || t.db == nil {
		return ""
	}
	startID := strconv.FormatInt(started.UnixNano(), 10) + "-"
	query := `SELECT id FROM exchanges WHERE id > ? AND method = ? AND url = ?`
	args := []any{startID, plan.Method, plan.URL}
	if taskID > 0 {
		if t.exchangeTaskColumn(ctx) == "" {
			return "" // no task attribution: no task-bound replay can be cited
		}
		query += ` AND task_id = ?`
		args = append(args, taskID)
	}
	query += ` ORDER BY id ASC LIMIT 1`
	deadline := time.Now().Add(750 * time.Millisecond)
	for {
		var id string
		err := t.db.QueryRowContext(ctx, query, args...).Scan(&id)
		if err == nil {
			return id
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return ""
		}
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(10 * time.Millisecond):
		}
	}
}
