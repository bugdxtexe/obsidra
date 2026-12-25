package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Working controls are evidence-gated, cross-run target recipes (e.g.
// "POST /api/partner/v1/export with action=mark_review + payout returns a
// receipt; a control without a valid payout returns 422 invalid_choice").
// They are captured from a recorded working row and a distinct recorded
// control row, carry a machine-checkable contradiction trigger, and die on a
// last-confirmed TTL or when later traffic contradicts them.
//
// No raw secrets/flags or free-form opinions live here: the line stays
// single-line atomic prose, the recipe stores only field names/actions/
// markers, and evidence pointers must resolve to recorded rows.
const (
	DefaultWorkingControlTTL = 24 * time.Hour
	MaxWorkingControlTTL     = 72 * time.Hour
)

// WorkingControlRecipe is the deterministic, secret-free shape of the
// control. ExpectedStatus/ResponseMarker state what success looks like;
// ContradictStatusCodes/ContradictMarker are the death triggers evaluated
// against later observed responses.
type WorkingControlRecipe struct {
	Action                string   `json:"action,omitempty"`
	Method                string   `json:"method,omitempty"`
	PathPrefix            string   `json:"path_prefix,omitempty"`
	RequiredFields        []string `json:"required_fields,omitempty"`
	ExpectedStatus        int      `json:"expected_status,omitempty"`
	ResponseMarker        string   `json:"response_marker,omitempty"`
	ContradictStatusCodes []int    `json:"contradict_status_codes,omitempty"`
	ContradictMarker      string   `json:"contradict_marker,omitempty"`
}

// WorkingControl is one active or expired control-memory row.
type WorkingControl struct {
	ID              int64                `json:"id"`
	Host            string               `json:"host"`
	Name            string               `json:"name"`
	Line            string               `json:"line"`
	Recipe          WorkingControlRecipe `json:"recipe"`
	RunTaskID       int64                `json:"run_task_id"`
	FindingID       int64                `json:"finding_id,omitempty"`
	EvidenceRef     string               `json:"evidence_ref"`
	ControlRef      string               `json:"control_ref"`
	Confirmations   int                  `json:"confirmations"`
	LastConfirmedAt time.Time            `json:"last_confirmed_at"`
	ExpiresAt       time.Time            `json:"expires_at"`
	Status          string               `json:"status"`
	ExpiredReason   string               `json:"expired_reason,omitempty"`
	ExpiredByRef    string               `json:"expired_by_ref,omitempty"`
	CreatedBy       string               `json:"created_by,omitempty"`
	CreatedAt       time.Time            `json:"created_at"`
	ExpiredAt       *time.Time           `json:"expired_at,omitempty"`
}

var (
	workingControlNameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,79}$`)
	workingControlFieldRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\[\]-]{0,60}$`)
	workingControlSecretRE = regexp.MustCompile(`(?i)(\b[A-Za-z][A-Za-z0-9_]{1,15}\{[^}\s]{8,}\}|\b[0-9a-f]{32,}\b|(?:password|passwd|secret|api[_-]?key)\s*[:=]\s*\S|bearer\s+[a-z0-9._-]{8,})`)
)

// NormalizeWorkingControlHost validates and canonicalizes a working-control host
// (or the root-domain hint used for recall). Only DNS hostnames and IP literals
// are accepted: query parameters that reach host-keyed lookups must not be able
// to smuggle LIKE wildcards (%, _) or path/URL fragments into the memory query.
func NormalizeWorkingControlHost(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if h == "" || len(h) > 253 {
		return "", errors.New("working_control: valid host is required")
	}
	if ip := net.ParseIP(h); ip != nil {
		return h, nil
	}
	if strings.ContainsAny(h, " \t\r\n/\\:@?#%*[]") {
		return "", fmt.Errorf("working_control: host %q is not a hostname", raw)
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("working_control: host %q has an invalid label", raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("working_control: host %q has a hyphen at a label edge", raw)
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if !(ch >= 'a' && ch <= 'z') && !(ch >= '0' && ch <= '9') && ch != '-' {
				return "", fmt.Errorf("working_control: host %q contains an invalid hostname character", raw)
			}
		}
	}
	return h, nil
}

// escapeWorkingControlLike escapes LIKE metacharacters for literal suffix
// matching with ESCAPE '\'. Inputs are validated by NormalizeWorkingControlHost
// first; this is the belt-and-braces layer for legacy rows and future callers.
func escapeWorkingControlLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// ParseWorkingControlRef splits a recorded-row pointer ("activity:772062",
// "finding:270", "node:24000", "receipt:7", "exchange:1700-0001"). Numeric
// table refs must be positive integers; traffic exchange IDs are opaque
// strings (e.g. "1797289029284757501-12") and allow [A-Za-z0-9._-].
func ParseWorkingControlRef(ref string) (kind string, id int64, ok bool) {
	ref = strings.TrimSpace(ref)
	i := strings.IndexByte(ref, ':')
	if i <= 0 {
		return "", 0, false
	}
	kind = strings.ToLower(ref[:i])
	switch kind {
	case "activity", "finding", "node", "receipt", "exchange":
	default:
		return "", 0, false
	}
	if kind == "exchange" {
		tail := strings.TrimSpace(ref[i+1:])
		if tail == "" || len(tail) > 160 || strings.ContainsAny(tail, " \t\r\n") {
			return "", 0, false
		}
		for _, r := range tail {
			if !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && r != '.' && r != '_' && r != '-' {
				return "", 0, false
			}
		}
		return kind, 0, true
	}
	id, err := strconv.ParseInt(ref[i+1:], 10, 64)
	if err != nil || id <= 0 {
		return "", 0, false
	}
	return kind, id, true
}

// ValidateWorkingControl enforces the code-owned admission contract. It is
// intentionally free of opinion: no evidence/control pointers, no
// single-line atomic statement, no expected outcome, or no machine-checkable
// contradiction trigger fails closed.
func ValidateWorkingControl(c WorkingControl) error {
	host, err := NormalizeWorkingControlHost(c.Host)
	if err != nil {
		return err
	}
	c.Host = host
	if !workingControlNameRE.MatchString(strings.TrimSpace(c.Name)) {
		return errors.New("working_control: name must match [a-z0-9][a-z0-9_.-]{0,79}")
	}
	line := strings.TrimSpace(c.Line)
	if line == "" {
		return errors.New("working_control: line is required")
	}
	if strings.ContainsAny(line, "\r\n") || len([]rune(line)) > 320 {
		return errors.New("working_control: line must be one atomic line <=320 characters")
	}
	if workingControlSecretRE.MatchString(line) {
		return errors.New("working_control: line must not contain flag/secret values; reference evidence pointers instead")
	}
	if c.RunTaskID <= 0 {
		return errors.New("working_control: run_task_id (run pointer) must be positive")
	}
	ek, _, ok := ParseWorkingControlRef(c.EvidenceRef)
	if !ok || ek == "" {
		return errors.New("working_control: evidence_ref must be activity:/finding:/node:/receipt:/exchange:<positive id>")
	}
	ck, _, ok := ParseWorkingControlRef(c.ControlRef)
	if !ok || ck == "" {
		return errors.New("working_control: control_ref must be activity:/finding:/node:/receipt:/exchange:<positive id>")
	}
	if strings.EqualFold(strings.TrimSpace(c.EvidenceRef), strings.TrimSpace(c.ControlRef)) {
		return errors.New("working_control: control_ref must be distinct from evidence_ref")
	}
	r := c.Recipe
	r.Action = strings.TrimSpace(r.Action)
	r.Method = strings.ToUpper(strings.TrimSpace(r.Method))
	r.PathPrefix = strings.TrimSpace(r.PathPrefix)
	r.ResponseMarker = strings.TrimSpace(r.ResponseMarker)
	r.ContradictMarker = strings.TrimSpace(r.ContradictMarker)
	if r.Action == "" && r.PathPrefix == "" && len(r.RequiredFields) == 0 {
		return errors.New("working_control: recipe needs action, path_prefix or required_fields")
	}
	if r.Method != "" && (len(r.Method) > 10 || strings.ContainsAny(r.Method, " \t\r\n")) {
		return errors.New("working_control: invalid method")
	}
	if r.PathPrefix != "" && (!strings.HasPrefix(r.PathPrefix, "/") || len(r.PathPrefix) > 240) {
		return errors.New("working_control: path_prefix must start with / and be <=240 bytes")
	}
	if len(r.RequiredFields) > 12 {
		return errors.New("working_control: at most 12 required_fields")
	}
	for _, f := range r.RequiredFields {
		if !workingControlFieldRE.MatchString(f) {
			return fmt.Errorf("working_control: invalid required field name %q", f)
		}
	}
	if (r.ExpectedStatus != 0 && (r.ExpectedStatus < 100 || r.ExpectedStatus > 599)) ||
		(r.ExpectedStatus == 0 && r.ResponseMarker == "") {
		return errors.New("working_control: expected outcome requires expected_status (100-599) or response_marker")
	}
	if r.ExpectedStatus != 0 && (r.ExpectedStatus < 200 || r.ExpectedStatus > 399) {
		return errors.New("working_control: expected_status must be a success/redirect status (200-399)")
	}
	if r.ExpectedStatus == 0 && r.ResponseMarker == "" {
		return errors.New("working_control: expected_status or response_marker is required")
	}
	if len(r.ContradictStatusCodes) == 0 && r.ContradictMarker == "" {
		return errors.New("working_control: contradiction trigger requires contradict_status_codes or contradict_marker")
	}
	if len(r.ContradictStatusCodes) > 12 {
		return errors.New("working_control: at most 12 contradict_status_codes")
	}
	for _, code := range r.ContradictStatusCodes {
		if code < 100 || code > 599 {
			return fmt.Errorf("working_control: invalid contradict status %d", code)
		}
	}
	for _, marker := range []string{r.ResponseMarker, r.ContradictMarker} {
		if len([]rune(marker)) > 120 || strings.ContainsAny(marker, "\r\n") || workingControlSecretRE.MatchString(marker) {
			return errors.New("working_control: markers must be short single-line text without flag/secret values")
		}
	}
	return nil
}

// EvaluateWorkingControlContradiction reports whether a newly observed HTTP
// exchange triggers a control's death condition. It only fires on explicit
// contradict_status_codes or contradict_marker; time-based death is the
// last-confirmed TTL enforced by ExpireStaleWorkingControls and list queries.
func EvaluateWorkingControlContradiction(c WorkingControl, obs ObservedExchangeSignal) (bool, string) {
	if c.Status == "expired" || obs.ExchangeID == "" {
		return false, ""
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.EvidenceRef)), "exchange:") {
		evRef := strings.TrimSpace(c.EvidenceRef[len("exchange:"):])
		if obs.ExchangeID == evRef {
			return false, ""
		}
	}
	host := strings.ToLower(strings.TrimSpace(c.Host))
	oh := strings.ToLower(strings.TrimSpace(obs.Host))
	if host != "" && oh != host && !strings.HasSuffix(oh, "."+host) {
		return false, ""
	}
	r := c.Recipe
	if r.Method != "" && !strings.EqualFold(r.Method, obs.Method) {
		return false, ""
	}
	if r.PathPrefix != "" && !strings.HasPrefix(obs.Path, r.PathPrefix) {
		return false, ""
	}
	for _, code := range r.ContradictStatusCodes {
		if code > 0 && obs.StatusCode == code {
			return true, fmt.Sprintf("contradicting HTTP %d on %s %s in exchange %s", obs.StatusCode, obs.Method, obs.Path, obs.ExchangeID)
		}
	}
	if r.ContradictMarker != "" && obs.BodySnippet != "" && strings.Contains(obs.BodySnippet, r.ContradictMarker) {
		return true, fmt.Sprintf("contradicting marker %q on %s %s in exchange %s", r.ContradictMarker, obs.Method, obs.Path, obs.ExchangeID)
	}
	return false, ""
}

// WorkingControlVerifyScope is the task/host/recipe context carried in the
// context passed to VerifyWorkingControlRef. Verification fails closed when no
// scope is attached: an unscoped existence check let an agent cite any row in
// any task as "evidence" for a working control.
type WorkingControlVerifyScope struct {
	TaskID int64
	Host   string
	Recipe WorkingControlRecipe
}

type workingControlVerifyScopeKey struct{}

// WithWorkingControlVerifyScope attaches the current task/host/recipe to ctx
// for VerifyWorkingControlRef.
func WithWorkingControlVerifyScope(ctx context.Context, scope WorkingControlVerifyScope) context.Context {
	return context.WithValue(ctx, workingControlVerifyScopeKey{}, scope)
}

// WorkingControlVerifyScopeFromContext returns the scope attached by
// WithWorkingControlVerifyScope.
func WorkingControlVerifyScopeFromContext(ctx context.Context) (WorkingControlVerifyScope, bool) {
	scope, ok := ctx.Value(workingControlVerifyScopeKey{}).(WorkingControlVerifyScope)
	return scope, ok
}

// VerifyWorkingControlRef confirms that a non-exchange evidence pointer names
// a recorded row belonging to the current task whose content matches the
// control's host/method/path recipe. exchange pointers are verified against
// the traffic store by the caller (the DB package does not own the traffic
// SQLite handle). Callers MUST pass a context from
// WithWorkingControlVerifyScope; without a task id the check fails closed.
func (d *DB) VerifyWorkingControlRef(ctx context.Context, ref string) (bool, error) {
	scope, ok := WorkingControlVerifyScopeFromContext(ctx)
	if !ok || scope.TaskID <= 0 {
		return false, nil
	}
	return d.verifyWorkingControlRefScoped(ctx, scope, ref)
}

func (d *DB) verifyWorkingControlRefScoped(ctx context.Context, scope WorkingControlVerifyScope, ref string) (bool, error) {
	kind, id, ok := ParseWorkingControlRef(ref)
	if !ok {
		return false, nil
	}
	if kind == "exchange" {
		return false, nil // traffic store verifier + URL scope owns this scheme
	}
	text, found, err := d.workingControlRefText(ctx, scope.TaskID, kind, id)
	if err != nil || !found {
		return false, err
	}
	host, err := NormalizeWorkingControlHost(scope.Host)
	if err != nil {
		return false, nil
	}
	return WorkingControlEvidenceMatches(host, scope.Recipe, text), nil
}

// workingControlRefText loads the searchable content of one evidence row, but
// only when the row belongs to taskID. Activities are limited to observation
// rows (tool_use/tool_result/text/result): usage/thinking/generating/round
// bookkeeping can never be control evidence.
func (d *DB) workingControlRefText(ctx context.Context, taskID int64, kind string, id int64) (string, bool, error) {
	var (
		text string
		err  error
	)
	switch kind {
	case "activity":
		err = d.QueryRowContext(ctx, `
SELECT COALESCE(a.tool,'') || E'\n' || COALESCE(a.summary,'') || E'\n' || COALESCE(a.detail,'')
FROM activity a
JOIN tasks t ON t.exploration_id = a.exploration_id
WHERE a.id=$1 AND t.id=$2 AND t.deleted_at IS NULL
  AND COALESCE(a.kind,'') IN ('tool_use','tool_result','text','result')`, id, taskID).Scan(&text)
	case "finding":
		err = d.QueryRowContext(ctx, `
SELECT COALESCE(vulnclass,'') || E'\n' || COALESCE(name,'') || E'\n' || COALESCE(summary,'') || E'\n' ||
       COALESCE(evidence,'') || E'\n' || COALESCE(description,'') || E'\n' || COALESCE(report,'')
FROM findings WHERE id=$1 AND task_id=$2`, id, taskID).Scan(&text)
	case "node":
		err = d.QueryRowContext(ctx, `
SELECT COALESCE(en.payload::text,'')
FROM exploration_nodes en
JOIN tasks t ON t.exploration_id = en.exploration_id
WHERE en.id=$1 AND t.id=$2 AND t.deleted_at IS NULL
  AND COALESCE(en.kind,'') IN ('fact','finding')`, id, taskID).Scan(&text)
	case "receipt":
		err = d.QueryRowContext(ctx, `
SELECT COALESCE(r.artifact_url,'') || E'\n' || COALESCE(r.command,'') || E'\n' ||
       COALESCE(r.expected,'') || E'\n' || COALESCE(r.output_excerpt,'')
FROM finding_receipts r
JOIN findings f ON f.id = r.finding_id
WHERE r.id=$1 AND f.task_id=$2`, id, taskID).Scan(&text)
	default:
		return "", false, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return text, true, nil
}

// WorkingControlEvidenceMatches checks the evidence content against the
// control's declared host/method/path recipe (each only when present). The host
// is matched as a DNS token so "example.com" cannot match inside
// "notexample.com" or "example.com.evil"; a subdomain prefix is allowed because
// controls stored for a root domain also apply to its subtree.
func WorkingControlEvidenceMatches(host string, r WorkingControlRecipe, text string) bool {
	host, err := NormalizeWorkingControlHost(host)
	if err != nil || text == "" {
		return false
	}
	low := strings.ToLower(text)
	if !workingControlHostTokenPresent(low, host) {
		return false
	}
	if method := strings.ToUpper(strings.TrimSpace(r.Method)); method != "" {
		if !strings.Contains(strings.ToUpper(text), method) {
			return false
		}
	}
	if path := strings.TrimSpace(r.PathPrefix); path != "" && !strings.Contains(text, path) {
		return false
	}
	return true
}

func workingControlHostTokenPresent(lowText, host string) bool {
	isHostChar := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-'
	}
	start := 0
	for {
		i := strings.Index(lowText[start:], host)
		if i < 0 {
			return false
		}
		i += start
		beforeOK := i == 0 || !isHostChar(lowText[i-1])
		after := i + len(host)
		afterOK := after >= len(lowText) || !isHostChar(lowText[after])
		// Reject a hostname suffix ("example.com.evil") while allowing a
		// subdomain prefix ("api.example.com").
		if afterOK && after < len(lowText) && lowText[after] == '.' {
			afterOK = false
		}
		if beforeOK && afterOK {
			return true
		}
		start = i + 1
	}
}

// UpsertWorkingControl records (or re-confirms) a working control. A repeat
// capture of the same (host, name) refreshes last_confirmed_at/expires_at and
// increments confirmations; an expired control is reactivated by fresh
// evidence. Timestamps and TTL are code-owned.
func (d *DB) UpsertWorkingControl(ctx context.Context, c WorkingControl) (WorkingControl, error) {
	if err := ValidateWorkingControl(c); err != nil {
		return WorkingControl{}, err
	}
	c.Host, _ = NormalizeWorkingControlHost(c.Host)
	c.Name = strings.ToLower(strings.TrimSpace(c.Name))
	c.Line = strings.TrimSpace(c.Line)
	c.Recipe.Action = strings.TrimSpace(c.Recipe.Action)
	c.Recipe.Method = strings.ToUpper(strings.TrimSpace(c.Recipe.Method))
	c.Recipe.PathPrefix = strings.TrimSpace(c.Recipe.PathPrefix)
	c.CreatedBy = strings.TrimSpace(c.CreatedBy)
	if c.CreatedBy == "" {
		c.CreatedBy = "agent"
	}
	raw, err := json.Marshal(c.Recipe)
	if err != nil {
		return WorkingControl{}, err
	}
	err = d.QueryRowContext(ctx, `
INSERT INTO working_controls
  (host, name, line, recipe, run_task_id, finding_id, evidence_ref, control_ref, confirmations,
   last_confirmed_at, expires_at, status, created_by)
VALUES ($1,$2,$3,$4::jsonb,$5,NULLIF($6,0),$7,$8,1,now(),
        now()+($9::bigint * interval '1 second'),'active',$10)
ON CONFLICT (host, name) DO UPDATE SET
  line = EXCLUDED.line,
  recipe = EXCLUDED.recipe,
  run_task_id = EXCLUDED.run_task_id,
  finding_id = COALESCE(EXCLUDED.finding_id, working_controls.finding_id),
  evidence_ref = EXCLUDED.evidence_ref,
  control_ref = EXCLUDED.control_ref,
  confirmations = working_controls.confirmations + 1,
  last_confirmed_at = now(),
  expires_at = now()+($9::bigint * interval '1 second'),
  status = 'active',
  expired_reason = '',
  expired_by_ref = '',
  expired_at = NULL
RETURNING id, confirmations, last_confirmed_at, expires_at, created_at, status`,
		c.Host, c.Name, c.Line, string(raw), c.RunTaskID, c.FindingID, c.EvidenceRef, c.ControlRef,
		int64(DefaultWorkingControlTTL/time.Second), c.CreatedBy,
	).Scan(&c.ID, &c.Confirmations, &c.LastConfirmedAt, &c.ExpiresAt, &c.CreatedAt, &c.Status)
	return c, err
}

// ConfirmWorkingControl refreshes an active control after a successful replay
// or validation. It never creates a row and never resurrects an expired row
// (fresh evidence must go through UpsertWorkingControl).
func (d *DB) ConfirmWorkingControl(ctx context.Context, id int64, evidenceRef, controlRef string) (bool, error) {
	if id <= 0 {
		return false, nil
	}
	res, err := d.ExecContext(ctx, `
UPDATE working_controls SET
  confirmations = confirmations + 1,
  last_confirmed_at = now(),
  expires_at = now()+($2::bigint * interval '1 second'),
  evidence_ref = CASE WHEN $3<>'' THEN $3 ELSE evidence_ref END,
  control_ref = CASE WHEN $4<>'' THEN $4 ELSE control_ref END
WHERE id=$1 AND status='active'`, id, int64(DefaultWorkingControlTTL/time.Second), evidenceRef, controlRef)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

const workingControlCols = `id, host, name, line, recipe, run_task_id, COALESCE(finding_id,0),
evidence_ref, control_ref, confirmations, last_confirmed_at, expires_at, status,
expired_reason, expired_by_ref, created_by, created_at, expired_at`

func scanWorkingControl(scanner interface{ Scan(...any) error }) (WorkingControl, error) {
	var c WorkingControl
	var raw []byte
	if err := scanner.Scan(&c.ID, &c.Host, &c.Name, &c.Line, &raw, &c.RunTaskID, &c.FindingID,
		&c.EvidenceRef, &c.ControlRef, &c.Confirmations, &c.LastConfirmedAt, &c.ExpiresAt,
		&c.Status, &c.ExpiredReason, &c.ExpiredByRef, &c.CreatedBy, &c.CreatedAt, &c.ExpiredAt); err != nil {
		return c, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &c.Recipe); err != nil {
			return c, fmt.Errorf("working_control %d recipe: %w", c.ID, err)
		}
	}
	return c, nil
}

// ListActiveWorkingControls returns non-expired active controls for a host
// across runs. Rows are ordered same-host first, then most recently confirmed.
// host may match rows stored for that exact host or subdomains of it; root
// additionally matches sibling hosts under the same root domain.
func (d *DB) ListActiveWorkingControls(ctx context.Context, host, root string, limit int) ([]WorkingControl, error) {
	if host != "" {
		h, err := NormalizeWorkingControlHost(host)
		if err != nil {
			return nil, fmt.Errorf("working_controls: host: %w", err)
		}
		host = h
	}
	if root != "" {
		r, err := NormalizeWorkingControlHost(root)
		if err != nil {
			return nil, fmt.Errorf("working_controls: root domain: %w", err)
		}
		root = r
	}
	if host == "" && root == "" {
		return nil, errors.New("working_controls: host or root domain is required")
	}
	if limit <= 0 || limit > 20 {
		limit = 5
	}
	rows, err := d.QueryContext(ctx, `
SELECT `+workingControlCols+` FROM working_controls
WHERE status='active' AND expires_at > now()
  AND (($1<>'' AND (host=$1 OR host LIKE '%.'||$3 ESCAPE '\'))
    OR ($2<>'' AND (host=$2 OR host LIKE '%.'||$4 ESCAPE '\')))
ORDER BY CASE WHEN host=$1 THEN 0 ELSE 1 END, last_confirmed_at DESC, id DESC
LIMIT $5`, host, root, escapeWorkingControlLike(host), escapeWorkingControlLike(root), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WorkingControl{}
	for rows.Next() {
		c, serr := scanWorkingControl(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ExpireStaleWorkingControls sweeps controls whose last-confirmed TTL elapsed.
// List queries already exclude them; this records the death for diagnostics.
func (d *DB) ExpireStaleWorkingControls(ctx context.Context) (int64, error) {
	res, err := d.ExecContext(ctx, `
UPDATE working_controls SET status='expired', expired_reason='ttl_expired', expired_by_ref='ttl',
       expired_at=now()
WHERE status='active' AND expires_at <= now()`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ExpireWorkingControlsAgainst evaluates newly captured HTTP exchange signals
// against active working controls and records deaths caused by contradiction
// triggers. Returns the number of controls newly expired.
func (d *DB) ExpireWorkingControlsAgainst(ctx context.Context, observations []ObservedExchangeSignal) (int, error) {
	if len(observations) == 0 {
		return 0, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT `+workingControlCols+` FROM working_controls
WHERE status='active' AND expires_at > now() ORDER BY id`)
	if err != nil {
		return 0, err
	}
	var active []WorkingControl
	for rows.Next() {
		c, serr := scanWorkingControl(rows)
		if serr != nil {
			rows.Close()
			return 0, serr
		}
		active = append(active, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	expired := 0
	for _, c := range active {
		for _, obs := range observations {
			dead, reason := EvaluateWorkingControlContradiction(c, obs)
			if !dead {
				continue
			}
			byRef := obs.ExchangeID
			res, uerr := d.ExecContext(ctx, `
UPDATE working_controls SET status='expired', expired_reason=$1, expired_by_ref=$2, expired_at=now()
WHERE id=$3 AND status='active'`, reason, byRef, c.ID)
			if uerr == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					expired++
				}
			}
			break
		}
	}
	return expired, nil
}
