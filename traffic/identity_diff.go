package traffic

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	acperm "obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/runctx"
)

// Offline comparison of two recorded exchanges (diff_identity and the blind-diff
// oracles). Nothing in this file sends a request or changes a finding: it reads
// complete captured bodies through ReadEvidence and reports what the captures
// show. Different credentials do not establish different users, resource
// ownership or permissions.

const (
	identityBodyLimit      = 1 << 20
	identityFieldLimit     = 20
	identityMaxDiffDepth   = 6
	identityMaxArraySample = 16
)

// IdentityDiff describes captured evidence, not an authorization verdict. Different
// credentials do not establish different users, resource ownership or permissions.
type IdentityDiff struct {
	BaselineID        string   `json:"baseline_id"`
	ComparisonID      string   `json:"comparison_id"`
	BaselineStatus    int      `json:"baseline_status"`
	ComparisonStatus  int      `json:"comparison_status"`
	RequestMatches    bool     `json:"request_matches"`
	Credentials       string   `json:"credentials"`
	BodyEqual         *bool    `json:"body_equal,omitempty"`
	ChangedJSONFields []string `json:"changed_json_fields,omitempty"`
	FieldsTruncated   bool     `json:"fields_truncated,omitempty"`
	Limitations       []string `json:"limitations,omitempty"`
}

type identityCapture struct {
	method, url string
	headers     []string
	request     []byte
	reqOver     bool
	credentials []string
	body        []byte
	status      int
	limitations []string
}

// DiffIdentity compares two stored exchanges without making network requests or
// changing findings. ReadEvidence supplies complete inline, spilled or legacy
// bodies under the recorder's deletion lock; body reads and output are bounded.
// It is the task-agnostic read; the diff_identity tool uses
// DiffIdentityForTask so a task context can only compare its own exchanges.
func (t *Traffic) DiffIdentity(ctx context.Context, baselineID, comparisonID string) (IdentityDiff, error) {
	return t.diffIdentity(ctx, baselineID, comparisonID)
}

// DiffIdentityForTask is DiffIdentity with task-bound exchange ownership: when
// taskID > 0 both exchanges must be attributed to that task (task_id=taskID).
// taskID 0 keeps the host-global offline read used by tests and imports.
func (t *Traffic) DiffIdentityForTask(ctx context.Context, taskID int64, baselineID, comparisonID string) (IdentityDiff, error) {
	baselineID, comparisonID = strings.TrimSpace(baselineID), strings.TrimSpace(comparisonID)
	if taskID > 0 {
		if err := t.identityCheckIDsForTask(ctx, taskID, []string{baselineID, comparisonID}); err != nil {
			return IdentityDiff{}, err
		}
	}
	return t.diffIdentity(ctx, baselineID, comparisonID)
}

// identityCheckIDsForTask refuses empty, duplicate or foreign exchange ids when
// a task context is present. A nil/older store without task attribution fails
// closed through ExchangeExistsForTask.
func (t *Traffic) identityCheckIDsForTask(ctx context.Context, taskID int64, ids []string) error {
	if taskID <= 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			return errors.New("an exchange id is empty")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		ok, err := t.exchangeOwnedByTask(ctx, taskID, id)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("exchange %s is not a complete exchange of this task", id)
		}
	}
	return nil
}

// exchangeTaskOwnership is satisfied by task-attributed capture stores (the
// task_auth layer). It is checked by type assertion so the offline comparators
// still compile against a store without task attribution; in that case
// exchangeOwnedByTask falls back to reading the task_id column and fails closed.
type exchangeTaskOwnership interface {
	ExchangeExistsForTask(ctx context.Context, taskID int64, id string) (bool, error)
}

// exchangeTaskColumn reports the task-attribution column of the exchanges
// table, "" when the index predates task attribution.
func (t *Traffic) exchangeTaskColumn(ctx context.Context) string {
	if t == nil || t.db == nil {
		return ""
	}
	rows, err := t.db.QueryContext(ctx, `PRAGMA table_info(exchanges)`)
	if err != nil {
		return ""
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid       int
			name, typ string
			notnull   int
			dflt      any
			pk        int
		)
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return ""
		}
		switch strings.ToLower(name) {
		case "task_id":
			return "task_id"
		case "task":
			return "task"
		}
	}
	return ""
}

// exchangeOwnedByTask reports whether id is attributed to taskID. A store with
// task attribution uses its own ExchangeExistsForTask; an older store without
// it fails closed for task-bound reads rather than treating foreign traffic as
// this task's evidence.
func (t *Traffic) exchangeOwnedByTask(ctx context.Context, taskID int64, id string) (bool, error) {
	if t == nil || t.db == nil {
		return false, errors.New("traffic recording storage is unavailable")
	}
	if taskID <= 0 {
		return true, nil
	}
	if checker, ok := any(t).(exchangeTaskOwnership); ok {
		return checker.ExchangeExistsForTask(ctx, taskID, id)
	}
	col := t.exchangeTaskColumn(ctx)
	if col == "" {
		return false, nil
	}
	var owner int64
	err := t.db.QueryRowContext(ctx, `SELECT COALESCE(`+col+`,0) FROM exchanges WHERE id=?`, id).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return owner == taskID, nil
}

func (t *Traffic) diffIdentity(ctx context.Context, baselineID, comparisonID string) (IdentityDiff, error) {
	if t == nil || t.db == nil {
		return IdentityDiff{}, errors.New("traffic recording storage is unavailable")
	}
	baselineID, comparisonID = strings.TrimSpace(baselineID), strings.TrimSpace(comparisonID)
	if baselineID == "" || comparisonID == "" || baselineID == comparisonID {
		return IdentityDiff{}, errors.New("baseline_id and comparison_id must name two different exchanges")
	}
	var captures []identityCapture
	err := t.ReadEvidence(ctx, []string{baselineID, comparisonID}, func(e EvidenceExchange) error {
		c := identityCapture{method: strings.ToUpper(strings.TrimSpace(e.Method)), url: e.URL, status: e.Status}
		_, _, reqHeaders := identityParseRequestHead(e.ReqHead)
		for _, header := range reqHeaders {
			lower := strings.ToLower(strings.TrimSpace(header.Name))
			if lower == "" || header.Value == "" {
				continue
			}
			switch lower {
			case "authorization", "cookie", "x-api-key":
				c.credentials = append(c.credentials, lower+":"+header.Value)
			default:
				c.headers = append(c.headers, lower+":"+header.Value)
			}
		}
		slices.Sort(c.credentials)
		slices.Sort(c.headers)
		var rerr error
		c.request, rerr = io.ReadAll(io.LimitReader(e.Request, identityBodyLimit+1))
		if rerr != nil {
			return rerr
		}
		if len(c.request) > identityBodyLimit {
			c.reqOver = true
			c.request = nil
			c.limitations = append(c.limitations, "request body exceeds the 1 MiB comparison limit")
		}
		_, respHeaders := identityParseResponseHead(e.RespHead)
		body, berr := identityResponseBody(e.Response, identityHeaderValue(respHeaders, "Content-Encoding"))
		if berr != nil {
			c.limitations = append(c.limitations, berr.Error())
		} else {
			c.body = body
		}
		if e.Status == 101 || strings.Contains(strings.ToLower(e.ContentType), "text/event-stream") {
			c.limitations = append(c.limitations, "stream handshakes do not represent the full response")
		}
		captures = append(captures, c)
		return nil
	})
	if err != nil {
		return IdentityDiff{}, err
	}
	if len(captures) != 2 {
		return IdentityDiff{}, errors.New("both exchanges are required for comparison")
	}
	a, b := captures[0], captures[1]
	result := IdentityDiff{
		BaselineID: baselineID, ComparisonID: comparisonID,
		BaselineStatus: a.status, ComparisonStatus: b.status,
		RequestMatches: a.method == b.method && a.url == b.url && slices.Equal(a.headers, b.headers) &&
			!a.reqOver && !b.reqOver && bytes.Equal(a.request, b.request),
		Credentials: "different",
	}
	if slices.Equal(a.credentials, b.credentials) {
		result.Credentials = "same"
		if len(a.credentials) == 0 {
			result.Credentials = "not_observed"
		}
	}
	for i, capture := range captures {
		for _, limitation := range capture.limitations {
			result.Limitations = append(result.Limitations, fmt.Sprintf("%s: %s", []string{baselineID, comparisonID}[i], limitation))
		}
	}
	if !result.RequestMatches {
		result.Limitations = append(result.Limitations, "method, URL, non-credential headers or request body differs or is incomplete; these may be different operations or resources")
	}
	if a.status == 401 || b.status == 401 {
		result.Limitations = append(result.Limitations, "a 401 response may indicate an expired or missing session")
	}
	if len(a.limitations) > 0 || len(b.limitations) > 0 {
		return result, nil
	}

	left, leftOK := identityJSON(a.body)
	right, rightOK := identityJSON(b.body)
	equal := bytes.Equal(a.body, b.body)
	if leftOK && rightOK {
		equal = reflect.DeepEqual(left, right)
		if !equal {
			paths, truncated := identityDiffJSONPaths(left, right)
			result.ChangedJSONFields = paths
			result.FieldsTruncated = truncated
		}
	}
	result.BodyEqual = &equal
	return result, nil
}

// identityParseRequestHead reads the request line and header lines of a stored
// request head. The recorder writes "METHOD target proto\nName: value\n...".
func identityParseRequestHead(head string) (method, target string, headers []AccessHeader) {
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return "", "", nil
	}
	fields := strings.Fields(lines[0])
	if len(fields) >= 2 {
		method, target = fields[0], fields[1]
	}
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		headers = append(headers, AccessHeader{Name: name, Value: strings.TrimSpace(value)})
	}
	return method, target, headers
}

// identityParseResponseHead reads the status and header lines of a stored
// response head. The recorder writes "HTTP 200\nName: value\n...".
func identityParseResponseHead(head string) (status int, headers []AccessHeader) {
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return 0, nil
	}
	for _, field := range strings.Fields(lines[0]) {
		if n, err := strconv.Atoi(field); err == nil && n >= 100 && n <= 599 {
			status = n
			break
		}
	}
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		headers = append(headers, AccessHeader{Name: name, Value: strings.TrimSpace(value)})
	}
	return status, headers
}

func identityHeaderValue(headers []AccessHeader, name string) string {
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) {
			return h.Value
		}
	}
	return ""
}

// identityDiffJSONPaths collects sorted, bounded dotted JSON paths whose values
// differ between left and right (including nested object keys and array
// length/element changes). Only structural paths are emitted; no body values are
// returned.
func identityDiffJSONPaths(left, right any) ([]string, bool) {
	var paths []string
	truncated := false
	var walk func(prefix string, l, r any, depth int)
	walk = func(prefix string, l, r any, depth int) {
		if reflect.DeepEqual(l, r) {
			return
		}
		if depth >= identityMaxDiffDepth {
			if prefix != "" {
				paths = append(paths, prefix)
			}
			truncated = true
			return
		}
		lm, lok := l.(map[string]any)
		rm, rok := r.(map[string]any)
		if lok && rok {
			keys := make([]string, 0, len(lm)+len(rm))
			seen := make(map[string]bool, len(lm)+len(rm))
			for k := range lm {
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
			}
			for k := range rm {
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
			}
			slices.Sort(keys)
			for _, k := range keys {
				lv, lp := lm[k]
				rv, rp := rm[k]
				next := k
				if prefix != "" {
					next = prefix + "." + k
				}
				if lp != rp {
					paths = append(paths, next)
					continue
				}
				if !reflect.DeepEqual(lv, rv) {
					walk(next, lv, rv, depth+1)
				}
			}
			return
		}
		la, laok := l.([]any)
		ra, raok := r.([]any)
		if laok && raok {
			if len(la) != len(ra) {
				if prefix != "" {
					paths = append(paths, prefix+".length")
				} else {
					paths = append(paths, "length")
				}
			}
			common := min(len(la), len(ra))
			limit := common
			if limit > identityMaxArraySample {
				limit = identityMaxArraySample
				truncated = true
			}
			for i := range limit {
				if !reflect.DeepEqual(la[i], ra[i]) {
					next := fmt.Sprintf("[%d]", i)
					if prefix != "" {
						next = fmt.Sprintf("%s[%d]", prefix, i)
					}
					walk(next, la[i], ra[i], depth+1)
				}
			}
			return
		}
		if prefix != "" {
			paths = append(paths, prefix)
		}
	}
	walk("", left, right, 0)
	slices.Sort(paths)
	if len(paths) > identityFieldLimit {
		paths = paths[:identityFieldLimit]
		truncated = true
	}
	for i, field := range paths {
		if len(field) > 128 {
			paths[i] = truncateUTF8([]byte(field), 128)
			truncated = true
		}
	}
	return paths, truncated
}

// Unlike the recorder's preview decoder, comparison requires a complete stream:
// corrupt, unsupported or oversized bodies must never be reported as equal.
func identityResponseBody(r io.Reader, encoding string) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, identityBodyLimit+1))
	if err != nil {
		return nil, err
	}
	if len(body) > identityBodyLimit {
		return nil, errors.New("response body exceeds the 1 MiB comparison limit")
	}
	var decoded io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		return body, nil
	case "gzip", "x-gzip":
		gz, gerr := gzip.NewReader(bytes.NewReader(body))
		if gerr != nil {
			return nil, errors.New("response Content-Encoding could not be decoded completely")
		}
		defer gz.Close()
		decoded = gz
	case "deflate":
		zr, derr := identityDeflateReader(body)
		if derr != nil {
			return nil, errors.New("response Content-Encoding could not be decoded completely")
		}
		defer zr.Close()
		decoded = zr
	case "br":
		decoded = brotli.NewReader(bytes.NewReader(body))
	case "zstd":
		zr, zerr := zstd.NewReader(bytes.NewReader(body))
		if zerr != nil {
			return nil, errors.New("response Content-Encoding could not be decoded completely")
		}
		defer zr.Close()
		decoded = zr
	default:
		return nil, errors.New("unsupported or stacked response Content-Encoding")
	}
	body, err = io.ReadAll(io.LimitReader(decoded, identityBodyLimit+1))
	if err != nil {
		return nil, errors.New("response Content-Encoding could not be decoded completely")
	}
	if len(body) > identityBodyLimit {
		return nil, errors.New("decoded response exceeds the 1 MiB comparison limit")
	}
	return body, nil
}

// identityDeflateReader accepts both the zlib-wrapped and the raw deflate form
// that servers send as Content-Encoding: deflate.
func identityDeflateReader(body []byte) (io.ReadCloser, error) {
	if len(body) == 0 {
		return nil, errors.New("empty deflate body")
	}
	if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
		return zr, nil
	}
	return flate.NewReader(bytes.NewReader(body)), nil
}

func identityJSON(body []byte) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber() // Preserve large object IDs instead of rounding to float64.
	var value any
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, false
	}
	return value, true
}

// DiffTools returns the offline comparison tools (diff_identity and
// traffic_blind_diff). They send no requests. The server appends these to
// Traffic.Tools() so they are seeded and bound like the other traffic host tools.
func (t *Traffic) DiffTools() []actool.CoreTool {
	return []actool.CoreTool{t.identityDiffTool(), t.blindDiffTool()}
}

func (t *Traffic) identityDiffTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "diff_identity",
		Description: "Compare two already-recorded HTTP exchanges from authorization tests using different sessions. " +
			"Returns status codes, whether method/URL/non-credential headers/request body match, observed credential differences (Authorization, Cookie, X-API-Key), " +
			"response equality and changed JSON field paths (including nested objects and array lengths). JSON key order and whitespace are ignored. " +
			"Read-only: sends no requests, returns no credential or body values, and never verifies a finding. " +
			"Different credentials do not prove different users. Establish resource ownership and expected permissions, then inspect and bind the traffic IDs as evidence; " +
			"matching 200 responses alone do not prove BOLA/IDOR. Body comparison is omitted when evidence is incomplete or rewritten.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"baseline_id":   map[string]any{"type": "string", "description": "traffic ID captured with the baseline session"},
				"comparison_id": map[string]any{"type": "string", "description": "traffic ID captured with the comparison session"},
			},
			"required": []any{"baseline_id", "comparison_id"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
			return acperm.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				BaselineID   string `json:"baseline_id"`
				ComparisonID string `json:"comparison_id"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("diff_identity: invalid input: " + err.Error()), nil
			}
			args.BaselineID = strings.TrimSpace(args.BaselineID)
			args.ComparisonID = strings.TrimSpace(args.ComparisonID)
			result, err := t.DiffIdentityForTask(ctx, runctx.From(ctx).TaskID, args.BaselineID, args.ComparisonID)
			if err != nil {
				return actool.Errorf("diff_identity: " + err.Error()), nil
			}
			raw, _ := json.Marshal(result)
			return actool.Text(string(raw)), nil
		},
	})
}
