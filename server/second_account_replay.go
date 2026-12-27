package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	actool "obsidra-sdk/tool"

	"obsidra/db"
	"obsidra/jsanalysis"
	"obsidra/netguard"
	"obsidra/traffic"
)

// Second-account replay: the host re-sends the recorded proof request with a
// different account's session header and records the outcome as a host
// receipt + clean_replay cold-review row. The auth value is used only for the
// outbound request; it is never stored, logged, or written into the receipt.
// A pass requires the expected status AND an explicit expected marker in the
// replayed response; a status-only match is never enough.
type SecondAccountReplayRequest struct {
	FindingID         int64  `json:"finding_id"`
	ProofTrafficID    string `json:"proof_traffic_id,omitempty"`
	AuthHeader        string `json:"auth_header,omitempty"`
	AuthValue         string `json:"auth_value"`
	SecondPrincipalID int64  `json:"second_principal_id"`
	SecondAccount     string `json:"second_account"`
	ExpectedStatus    int    `json:"expected_status"`
	ExpectedMarker    string `json:"expected_marker"`
	TimeoutSeconds    int    `json:"timeout_seconds,omitempty"`
}

type SecondAccountReplayResult struct {
	FindingID         int64  `json:"finding_id"`
	Pass              bool   `json:"pass"`
	ProofTrafficID    string `json:"proof_traffic_id"`
	SecondPrincipalID int64  `json:"second_principal_id,omitempty"`
	SecondAccount     string `json:"second_account"`
	AuthHeader        string `json:"auth_header"`
	ExpectedStatus    int    `json:"expected_status"`
	ObservedStatus    int    `json:"observed_status"`
	MarkerFound       bool   `json:"marker_found"`
	ReceiptID         int64  `json:"receipt_id,omitempty"`
	ColdReviewID      int64  `json:"cold_review_id,omitempty"`
	Verification      string `json:"verification,omitempty"`
	Reason            string `json:"reason,omitempty"`
}

var replayAuthHeaders = map[string]bool{
	"authorization":   true,
	"cookie":          true,
	"x-api-key":       true,
	"x-auth-token":    true,
	"x-session-token": true,
}

// replayMinMarkerRunes raises the evidence floor from three runes ("abc",
// "200", "ok") to a value that can plausibly be a victim-specific field. The
// differential check against the bound baseline is the real proof; this only
// removes the trivial-marker shortcut.
const replayMinMarkerRunes = 8

func validateSecondAccountReplayInput(req SecondAccountReplayRequest) error {
	if req.FindingID <= 0 {
		return fmt.Errorf("finding_id is required")
	}
	h := strings.TrimSpace(req.AuthHeader)
	if h == "" {
		h = "Authorization"
	}
	if !replayAuthHeaders[strings.ToLower(h)] {
		return fmt.Errorf("auth_header %q is not an allowed replay header", h)
	}
	v := strings.TrimSpace(req.AuthValue)
	if v == "" || len(v) > 16<<10 || strings.ContainsAny(v, "\r\n\x00") {
		return fmt.Errorf("auth_value must be a non-empty single-line value <=16KiB")
	}
	label := strings.TrimSpace(req.SecondAccount)
	if label == "" || len(label) > 120 || strings.ContainsAny(label, "\r\n\x00") {
		return fmt.Errorf("second_account label is required")
	}
	if req.SecondPrincipalID <= 0 {
		return fmt.Errorf("second_principal_id is required: bind the replay to a host-observed task principal (test_principals); a caller-supplied label alone is not an identity")
	}
	marker := strings.TrimSpace(req.ExpectedMarker)
	if len([]rune(marker)) < replayMinMarkerRunes || len([]rune(marker)) > 512 || strings.ContainsAny(marker, "\r\n\x00") {
		return fmt.Errorf("expected_marker is required (>=%d chars, single line): a short, trivial or status-only replay is not evidence", replayMinMarkerRunes)
	}
	if req.ExpectedStatus < 100 || req.ExpectedStatus > 599 {
		return fmt.Errorf("expected_status is required (100..599): replay must commit to an explicit expected status")
	}
	if req.TimeoutSeconds < 0 || req.TimeoutSeconds > 180 {
		return fmt.Errorf("timeout_seconds must be 0..180")
	}
	return nil
}

// replayAuthFingerprint derives the same sha256[:12] credential fingerprint
// that passive traffic capture writes to test_principals.vault_account_id. It
// feeds a synthetic request through the shared traffic extractor so the replay
// path and the capture path cannot drift on header/scheme handling.
func replayAuthFingerprint(authHeader, authValue string) string {
	h := strings.TrimSpace(authHeader)
	if h == "" {
		h = "Authorization"
	}
	raw := fmt.Sprintf("GET / HTTP/1.1\nHost: replay.invalid\n%s: %s\n\n", h, authValue)
	art := traffic.ExtractAuthArtifactFromExchange("replay.invalid", "", "GET", "/", http.StatusOK, raw, nil)
	if art == nil {
		return ""
	}
	return art.AuthFingerprint
}

// recordedRequestAuthFingerprint fingerprints the credential already present
// in the recorded proof request so an own-credential replay under a different
// label is refused.
func recordedRequestAuthFingerprint(rawReq string) string {
	art := traffic.ExtractAuthArtifactFromExchange("recorded.invalid", "", "", "", http.StatusOK, rawReq, nil)
	if art == nil {
		return ""
	}
	return art.AuthFingerprint
}

// replayBoundPrincipal is the host-observed identity a second-account replay
// is bound to: a test_principals row in the same task whose recorded credential
// fingerprint equals the caller-supplied auth_value's fingerprint.
type replayBoundPrincipal struct {
	ID             int64
	TaskID         int64
	VaultAccountID string
	RoleLabel      string
	TenantLabel    string
	SessionStatus  string
}

func (s *Server) loadReplayBoundPrincipal(ctx context.Context, taskID, principalID int64) (*replayBoundPrincipal, error) {
	p := &replayBoundPrincipal{}
	err := s.m.pg.QueryRowContext(ctx, `
SELECT id, task_id, COALESCE(vault_account_id,''), COALESCE(role_label,''), COALESCE(tenant_label,''), COALESCE(session_status,'')
FROM test_principals WHERE id=$1`, principalID).Scan(&p.ID, &p.TaskID, &p.VaultAccountID, &p.RoleLabel, &p.TenantLabel, &p.SessionStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("second_principal_id %d was not found; the host must observe the second account's credential in task traffic before it can bind the replay to a principal", principalID)
	}
	if err != nil {
		return nil, fmt.Errorf("second principal %d could not be loaded: %w", principalID, err)
	}
	if p.TaskID != taskID {
		return nil, fmt.Errorf("second_principal_id %d belongs to another task", principalID)
	}
	if p.SessionStatus != "active" {
		return nil, fmt.Errorf("second_principal_id %d is not an active host-observed principal (session_status=%q)", principalID, p.SessionStatus)
	}
	return p, nil
}

// replayMarkerInBaseline reports whether the expected marker is already
// present in any bound baseline response (i.e. it is not a differential).
func (s *Server) replayMarkerInBaseline(marker string, bindings []db.FindingTrafficBinding) (bool, error) {
	nm := normalizeEvidenceText(marker)
	store := s.evidenceStore()
	for _, b := range bindings {
		if b.Role != "baseline" {
			continue
		}
		bb, err := readBoundResponse(store, b.Snapshot)
		if err != nil {
			return false, fmt.Errorf("bound baseline response %s is unreadable; cannot prove the marker is absent from the own-account baseline: %w", b.Snapshot.SourceTrafficID, err)
		}
		if bb.nonText || bb.truncated {
			return false, fmt.Errorf("bound baseline response %s is binary or exceeds the read cap; cannot prove the marker is absent from the own-account baseline", b.Snapshot.SourceTrafficID)
		}
		if strings.Contains(bb.text, nm) || strings.Contains(bb.head, nm) {
			return true, nil
		}
	}
	return false, nil
}

// rewriteRecordedRequest parses one captured raw HTTP request, reads its body,
// replaces (or adds) one auth header, and returns the rebuilt request while
// preserving method, target URL, other headers and body. It never follows a
// redirect and never persists the auth value.
func rewriteRecordedRequest(rawReq, authHeader, authValue string) (method, target string, out *http.Request, err error) {
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(rawReq)))
	if err != nil {
		return "", "", nil, fmt.Errorf("recorded request is not parseable: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, 8<<20))
	if err != nil {
		return "", "", nil, fmt.Errorf("recorded request body unreadable: %w", err)
	}
	_ = req.Body.Close()
	u := req.URL
	if !u.IsAbs() {
		u = &url.URL{Scheme: "https", Host: req.Host, Path: req.URL.Path, RawQuery: req.URL.RawQuery}
	}
	out, err = http.NewRequest(req.Method, u.String(), bytes.NewReader(body))
	if err != nil {
		return "", "", nil, err
	}
	out.Header = req.Header.Clone()
	// Remove any pre-existing variant of the target header before setting it.
	for k := range out.Header {
		if strings.EqualFold(k, authHeader) {
			delete(out.Header, k)
		}
	}
	out.Header.Set(authHeader, authValue)
	out.Host = req.Host
	if req.ContentLength >= 0 {
		out.ContentLength = int64(len(body))
	}
	return req.Method, u.String(), out, nil
}

func replayHTTPClient(proxyAddr string, timeout time.Duration) *http.Client {
	// proxyAddr is intentionally ignored (kept for caller compatibility): a
	// proxied dial reaches the proxy, so target host validation cannot see the
	// address actually connected to. Replay dials the target directly through
	// netguard so the resolved IP is checked again at dial time.
	_ = proxyAddr
	transport := &http.Transport{
		Proxy:           nil,
		DialContext:     netguard.ValidatingDialContext(nil),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // target is an authorized lab/program asset
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// secondAccountReplayHTTPClient is the client factory RunSecondAccountReplay
// uses. It is a package variable so tests can inject a transport that reaches
// a local fixture without weakening the production validating/direct dialer.
var secondAccountReplayHTTPClient = replayHTTPClient

func replaySecondAccountRequest(ctx context.Context, client *http.Client, rawReq, authHeader, authValue string) (status int, body []byte, err error) {
	_, _, out, err := rewriteRecordedRequest(rawReq, authHeader, authValue)
	if err != nil {
		return 0, nil, err
	}
	out = out.WithContext(ctx)
	resp, err := client.Do(out)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

// replayEvidenceExcerpt redacts both the second-account auth value and any
// pattern jsanalysis redacts; the receipt stores only this bounded excerpt.
func replayEvidenceExcerpt(body []byte, authValue string) string {
	s := string(body)
	if v := strings.TrimSpace(authValue); v != "" {
		s = strings.ReplaceAll(s, v, "[redacted-auth]")
	}
	if r, _ := jsanalysis.RedactText(s); r != "" {
		s = r
	}
	if len([]rune(s)) > 1000 {
		s = string([]rune(s)[:1000]) + "\n[truncated]"
	}
	return s
}

// safeReplayURL keeps scheme/host/path for receipts and drops userinfo, query
// and fragment, so query-carried tokens never enter receipt rows.
func safeReplayURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "[invalid-url]"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.Scheme + "://" + u.Host + u.Path
}

// RunSecondAccountReplay host-executes a bound proof request with a second
// account and records the clean_replay cold review + (only on pass) a
// finding_receipts row. Both tables were empty before this path.
func (s *Server) RunSecondAccountReplay(ctx context.Context, req SecondAccountReplayRequest) (SecondAccountReplayResult, error) {
	if err := validateSecondAccountReplayInput(req); err != nil {
		return SecondAccountReplayResult{}, err
	}
	res := SecondAccountReplayResult{FindingID: req.FindingID, SecondPrincipalID: req.SecondPrincipalID,
		SecondAccount: strings.TrimSpace(req.SecondAccount), AuthHeader: strings.TrimSpace(req.AuthHeader)}
	if res.AuthHeader == "" {
		res.AuthHeader = "Authorization"
	}
	f, err := s.m.pg.GetFinding(req.FindingID)
	if err != nil || f == nil {
		return res, fmt.Errorf("finding %d not found", req.FindingID)
	}
	taskID := int64(0)
	if f.TaskID != nil {
		taskID = *f.TaskID
	}
	if taskID <= 0 {
		return res, fmt.Errorf("finding has no task; replay scope cannot be checked")
	}
	writer := strings.TrimSpace(f.Worker)
	if writer == "" {
		writer = "writer:unattributed"
	}
	if strings.EqualFold(writer, res.SecondAccount) || res.SecondAccount == "cold_validator" || res.SecondAccount == "cold_component_owner" {
		return res, fmt.Errorf("second_account must differ from the finding writer and cold roles")
	}
	tr, err := s.m.pg.GetFindingTraffic(ctx, req.FindingID)
	if err != nil || tr == nil || len(tr.Bindings) == 0 {
		return res, fmt.Errorf("finding has no bound traffic proof to replay")
	}
	var proof *db.FindingTrafficBinding
	for i := range tr.Bindings {
		b := &tr.Bindings[i]
		if b.Role != "proof" && b.Role != "verification" {
			continue
		}
		if req.ProofTrafficID != "" && b.Snapshot.SourceTrafficID != req.ProofTrafficID {
			continue
		}
		proof = b
		break
	}
	if proof == nil {
		return res, fmt.Errorf("no matching proof/verification traffic binding")
	}
	trafficID := strings.TrimSpace(proof.Snapshot.SourceTrafficID)
	if trafficID == "" {
		return res, fmt.Errorf("proof binding has no source traffic id; cannot replay")
	}
	res.ProofTrafficID = trafficID
	if s.m.traffic == nil {
		return res, fmt.Errorf("traffic store unavailable")
	}
	rawReq, _, err := s.m.traffic.Get(trafficID)
	if err != nil || strings.TrimSpace(rawReq) == "" {
		return res, fmt.Errorf("recorded proof exchange %s is not available to replay", trafficID)
	}
	// EV-09: bind the supplied credential to a host-observed principal. The
	// label alone is caller text; the test_principals row and its captured
	// credential fingerprint are host evidence that the second identity exists.
	secondFP := replayAuthFingerprint(res.AuthHeader, strings.TrimSpace(req.AuthValue))
	if secondFP == "" {
		return res, fmt.Errorf("auth_header %q/auth_value cannot be fingerprinted as a traffic-observed credential; only Authorization, Cookie, X-API-Key, X-Auth-Token or X-Session-Token credentials can be bound to a host principal", res.AuthHeader)
	}
	principal, err := s.loadReplayBoundPrincipal(ctx, taskID, req.SecondPrincipalID)
	if err != nil {
		return res, err
	}
	if strings.TrimSpace(principal.VaultAccountID) == "" || principal.VaultAccountID != secondFP {
		return res, fmt.Errorf("auth_value does not match the host-observed credential fingerprint of second principal %d (role=%q tenant=%q); bind a credential recorded in task traffic", principal.ID, principal.RoleLabel, principal.TenantLabel)
	}
	if recordedFP := recordedRequestAuthFingerprint(rawReq); recordedFP != "" && recordedFP == secondFP {
		return res, fmt.Errorf("second-account credential is the same as the recorded proof request's credential; a label change alone is not a distinct principal")
	}
	res.SecondPrincipalID = principal.ID
	marker := strings.TrimSpace(req.ExpectedMarker)
	// EV-09: second-account replay is a differential against a bound baseline
	// negative control, and the expected marker must not already be present in
	// that own-account baseline.
	if !hasDistinctBaselineControl(tr.Bindings) {
		return res, fmt.Errorf("second-account replay requires a bound baseline negative control whose response differs from the proof binding; proof-only replay is not a distinct-account differential")
	}
	inBaseline, berr := s.replayMarkerInBaseline(marker, tr.Bindings)
	if berr != nil {
		return res, berr
	}
	if inBaseline {
		return res, fmt.Errorf("expected_marker is already present in the bound baseline/own-account response; a marker that is not a differential cannot prove second-account access")
	}
	method, target, _, err := rewriteRecordedRequest(rawReq, res.AuthHeader, strings.TrimSpace(req.AuthValue))
	if err != nil {
		return res, err
	}
	parsed, perr := url.Parse(target)
	if perr != nil || parsed.Hostname() == "" {
		return res, fmt.Errorf("recorded proof URL is not absolute")
	}
	if err := netguard.CheckURL(target); err != nil {
		return res, fmt.Errorf("replay target refused: %w", err)
	}
	allowed, serr := s.m.pg.Assets().TaskAllowsHostAuthorized(taskID, parsed.Hostname())
	if serr != nil || !allowed {
		return res, fmt.Errorf("replay target host is outside the finding's task scope")
	}
	expectedStatus := req.ExpectedStatus
	res.ExpectedStatus = expectedStatus
	res.MarkerFound = false
	timeout := 45 * time.Second
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds) * time.Second
	}
	client := secondAccountReplayHTTPClient(s.m.ProxyAddr(), timeout)
	status, body, rerr := replaySecondAccountRequest(ctx, client, rawReq, res.AuthHeader, strings.TrimSpace(req.AuthValue))
	if rerr != nil {
		return res, fmt.Errorf("second-account replay failed: %w", rerr)
	}
	res.ObservedStatus = status
	res.MarkerFound = strings.Contains(normalizeEvidenceText(string(body)), normalizeEvidenceText(marker))
	res.Pass = status == expectedStatus && res.MarkerFound
	outDigest := sha256.Sum256(body)
	digest := hex.EncodeToString(outDigest[:])
	excerpt := replayEvidenceExcerpt(body, strings.TrimSpace(req.AuthValue))
	reviewer := "second_account_replay:" + res.SecondAccount
	details := map[string]any{
		"role_label":                   "second_account_replay",
		"replay_kind":                  "second_account",
		"writer":                       writer,
		"reviewer":                     reviewer,
		"proof_traffic_id":             trafficID,
		"auth_header":                  res.AuthHeader, // header name only; value never stored
		"second_account":               res.SecondAccount,
		"second_principal_id":          principal.ID,
		"second_principal_role":        principal.RoleLabel,
		"second_principal_tenant":      principal.TenantLabel,
		"credential_fingerprint_bound": true,
		"baseline_control":             true,
		"expected_status":              expectedStatus,
		"observed_status":              status,
		"marker_found":                 res.MarkerFound,
		"output_digest":                digest,
		"writer_transcript":            false,
		"tools":                        0,
	}
	verdict := "replay_failed"
	summary := fmt.Sprintf("second-account replay with %s (principal #%d %s/%s): status %d (expected %d), marker found=%v", res.SecondAccount, principal.ID, principal.TenantLabel, principal.RoleLabel, status, expectedStatus, res.MarkerFound)
	if res.Pass {
		verdict = "replay_ok"
		summary = fmt.Sprintf("second-account replay with %s (principal #%d %s/%s) passed: status %d and expected marker reproduced; marker absent from bound baseline", res.SecondAccount, principal.ID, principal.TenantLabel, principal.RoleLabel, status)
		artifactSHA := strings.TrimSpace(proof.Snapshot.RespHash)
		if artifactSHA == "" {
			artifactSHA = coldSHA256Hex(proof.Snapshot.URL + "|" + proof.Snapshot.Method)
		}
		safeURL := safeReplayURL(proof.Snapshot.URL)
		receiptID, rerr := s.m.pg.CreateFindingReceipt(ctx, db.FindingReceipt{
			FindingID:      req.FindingID,
			ArtifactURL:    safeURL,
			ArtifactSHA256: artifactSHA,
			Command:        fmt.Sprintf("second-account replay: %s %s (%s replaced; principal=%d %s/%s)", method, safeURL, res.AuthHeader, principal.ID, principal.TenantLabel, principal.RoleLabel),
			Expected:       marker,
			OutputDigest:   digest,
			OutputExcerpt:  excerpt,
			ControlOK:      true,
			CreatedBy:      "second_account_replay:" + res.SecondAccount,
		})
		if rerr != nil {
			return res, fmt.Errorf("replay passed but receipt could not be stored: %w", rerr)
		}
		res.ReceiptID = receiptID
		details["receipt_id"] = receiptID
		// Host-verified, like an artifact receipt: never let the agent declare it.
		var poe int
		_ = s.m.pg.QueryRowContext(ctx, `SELECT COALESCE(poe_level,0) FROM findings WHERE id=$1`, req.FindingID).Scan(&poe)
		if poe < 3 {
			poe = 3
		}
		if err := s.m.pg.SetFindingVerification(req.FindingID, db.VerificationVerified, poe,
			fmt.Sprintf("second-account replay receipt #%d with %s: status %d + expected marker reproduced", receiptID, res.SecondAccount, status)); err != nil {
			return res, fmt.Errorf("receipt stored but verification could not be updated: %w", err)
		}
		res.Verification = db.VerificationVerified
		_ = s.m.pg.AppendFindingEvent(db.FindingEvent{
			FindingID: req.FindingID, Kind: "verification", Actor: "second_account_replay",
			Note: fmt.Sprintf("second-account replay receipt #%d verified: %s", receiptID, safeURL),
		})
		s.rearmFindingTriageAfterEvidence(ctx, req.FindingID, fmt.Sprintf("second-account-replay#%d", receiptID))
	} else {
		details["reason"] = summary
	}
	coldRec, cerr := s.m.pg.RecordFindingColdReview(ctx, db.FindingColdReview{
		FindingID:  req.FindingID,
		Role:       db.ColdRoleSecondAccountReplay,
		Verdict:    verdict,
		Confidence: "high",
		Summary:    summary,
		Details:    details,
		Model:      "host-replay:" + res.SecondAccount,
	})
	if cerr == nil {
		res.ColdReviewID = coldRec.ID
	}
	if !res.Pass {
		res.Reason = summary
	}
	return res, nil
}

func (s *Server) toolRecordSecondAccountReplay() actool.CoreTool {
	return wrTool("record_second_account_replay",
		"Host-executed second-account replay for a finding with bound proof traffic: the host re-sends the recorded proof request with a DIFFERENT host-observed principal's session header and records a finding_receipts row + clean_replay cold review only when the replayed response has the explicitly expected status AND the expected victim-specific marker. Requirements: second_principal_id must name an active test_principals row in this task whose captured credential fingerprint matches auth_value (the credential must be recorded in task traffic); its credential must differ from the recorded proof request's credential; the finding must have a bound baseline negative-control binding and the marker must be absent from that baseline response; expected_status must be supplied explicitly; expected_marker must be >=8 chars. The auth value is never stored. second_account is a display label and must differ from the finding writer.",
		objSchema(map[string]any{
			"finding_id":          map[string]any{"type": "integer", "description": "standalone finding id"},
			"proof_traffic_id":    strParam("optional: bound proof traffic id; defaults to the first proof/verification binding"),
			"auth_header":         strParam("auth header name to replace: Authorization (default), Cookie, X-API-Key, X-Auth-Token, X-Session-Token"),
			"auth_value":          strParam("second-account session value; used only for the outbound replay, never stored or logged"),
			"second_principal_id": map[string]any{"type": "integer", "description": "required: active test_principals row id in this task whose captured credential fingerprint matches auth_value"},
			"second_account":      strParam("display label of the second account (must differ from the finding writer); identity comes from second_principal_id + auth_value fingerprint"),
			"expected_status":     map[string]any{"type": "integer", "description": "required explicit expected replay status 100..599 (no default from the proof snapshot)"},
			"expected_marker":     strParam("exact victim-specific response text that proves the effect reproduced (>=8 chars); must be absent from the bound baseline response"),
			"timeout_seconds":     map[string]any{"type": "integer", "description": "replay timeout 1..180s; default 45"},
		}, "finding_id", "auth_value", "second_principal_id", "second_account", "expected_status", "expected_marker"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req SecondAccountReplayRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if req.AuthHeader == "" {
				req.AuthHeader = "Authorization"
			}
			res, err := s.RunSecondAccountReplay(ctx, req)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, _ := json.Marshal(res)
			return actool.Text(string(raw)), nil
		})
}

// POST /api/exploration/findings/{id}/second-account-replay
func (s *Server) runSecondAccountReplayHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	var req SecondAccountReplayRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	req.FindingID = id
	res, err := s.RunSecondAccountReplay(r.Context(), req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}
