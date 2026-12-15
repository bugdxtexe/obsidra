package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	workingControlSecretRE = regexp.MustCompile(`(?i)(bbctf\{|flag\{|ctf\{|\b[0-9a-f]{32,}\b|(?:password|passwd|secret|api[_-]?key)\s*[:=]\s*\S|bearer\s+[a-z0-9._-]{8,})`)
)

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
	c.Host = strings.ToLower(strings.TrimSpace(c.Host))
	if c.Host == "" || len(c.Host) > 253 || strings.ContainsAny(c.Host, " \t\r\n/") {
		return errors.New("working_control: valid host is required")
	}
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

// VerifyWorkingControlRef confirms that a non-exchange evidence pointer names
// a recorded row. exchange pointers are verified against the traffic store by
// the caller (the DB package does not own the traffic SQLite handle).
func (d *DB) VerifyWorkingControlRef(ctx context.Context, ref string) (bool, error) {
	kind, id, ok := ParseWorkingControlRef(ref)
	if !ok {
		return false, nil
	}
	var query string
	switch kind {
	case "activity":
		query = `SELECT EXISTS(SELECT 1 FROM activity WHERE id=$1)`
	case "finding":
		query = `SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1)`
	case "node":
		query = `SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1)`
	case "receipt":
		query = `SELECT EXISTS(SELECT 1 FROM finding_receipts WHERE id=$1)`
	case "exchange":
		return false, nil // traffic store verifier owns this scheme
	default:
		return false, nil
	}
	var exists bool
	if err := d.QueryRowContext(ctx, query, id).Scan(&exists); err != nil {
		return false, err
	}
	return exists, nil
}

// UpsertWorkingControl records (or re-confirms) a working control. A repeat
// capture of the same (host, name) refreshes last_confirmed_at/expires_at and
// increments confirmations; an expired control is reactivated by fresh
// evidence. Timestamps and TTL are code-owned.
func (d *DB) UpsertWorkingControl(ctx context.Context, c WorkingControl) (WorkingControl, error) {
	if err := ValidateWorkingControl(c); err != nil {
		return WorkingControl{}, err
	}
	c.Host = strings.ToLower(strings.TrimSpace(c.Host))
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
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	root = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(root), "."))
	if host == "" && root == "" {
		return nil, errors.New("working_controls: host or root domain is required")
	}
	if limit <= 0 || limit > 20 {
		limit = 5
	}
	rows, err := d.QueryContext(ctx, `
SELECT `+workingControlCols+` FROM working_controls
WHERE status='active' AND expires_at > now()
  AND (($1<>'' AND (host=$1 OR host LIKE '%.'||$1))
    OR ($2<>'' AND (host=$2 OR host LIKE '%.'||$2)))
ORDER BY CASE WHEN host=$1 THEN 0 ELSE 1 END, last_confirmed_at DESC, id DESC
LIMIT $3`, host, root, limit)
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
