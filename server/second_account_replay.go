package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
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
)

// Second-account replay: the host re-sends the recorded proof request with a
// different account's session header and records the outcome as a host
// receipt + clean_replay cold-review row. The auth value is used only for the
// outbound request; it is never stored, logged, or written into the receipt.
// A pass requires the expected status AND an explicit expected marker in the
// replayed response; a status-only match is never enough.
type SecondAccountReplayRequest struct {
	FindingID      int64  `json:"finding_id"`
	ProofTrafficID string `json:"proof_traffic_id,omitempty"`
	AuthHeader     string `json:"auth_header,omitempty"`
	AuthValue      string `json:"auth_value"`
	SecondAccount  string `json:"second_account"`
	ExpectedStatus int    `json:"expected_status,omitempty"`
	ExpectedMarker string `json:"expected_marker"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

type SecondAccountReplayResult struct {
	FindingID      int64  `json:"finding_id"`
	Pass           bool   `json:"pass"`
	ProofTrafficID string `json:"proof_traffic_id"`
	SecondAccount  string `json:"second_account"`
	AuthHeader     string `json:"auth_header"`
	ExpectedStatus int    `json:"expected_status"`
	ObservedStatus int    `json:"observed_status"`
	MarkerFound    bool   `json:"marker_found"`
	ReceiptID      int64  `json:"receipt_id,omitempty"`
	ColdReviewID   int64  `json:"cold_review_id,omitempty"`
	Verification   string `json:"verification,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

var replayAuthHeaders = map[string]bool{
	"authorization":       true,
	"cookie":              true,
	"x-api-key":           true,
	"x-auth-token":        true,
	"x-session-token":     true,
	"proxy-authorization": true,
}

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
	marker := strings.TrimSpace(req.ExpectedMarker)
	if len([]rune(marker)) < 3 || strings.ContainsAny(marker, "\r\n\x00") {
		return fmt.Errorf("expected_marker is required (>=3 chars, single line): a status-only replay is not evidence")
	}
	if req.ExpectedStatus != 0 && (req.ExpectedStatus < 100 || req.ExpectedStatus > 599) {
		return fmt.Errorf("invalid expected_status %d", req.ExpectedStatus)
	}
	if req.TimeoutSeconds < 0 || req.TimeoutSeconds > 180 {
		return fmt.Errorf("timeout_seconds must be 0..180")
	}
	return nil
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
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // target is an authorized lab/program asset
	if proxyAddr != "" {
		if u, err := url.Parse(proxyAddr); err == nil {
			transport.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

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
// and fragment, so query-carried tokens or flag refs never enter receipt rows.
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
	res := SecondAccountReplayResult{FindingID: req.FindingID, SecondAccount: strings.TrimSpace(req.SecondAccount), AuthHeader: strings.TrimSpace(req.AuthHeader)}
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
	expectedStatus := proof.Snapshot.Status
	if req.ExpectedStatus > 0 {
		expectedStatus = req.ExpectedStatus
	}
	res.ExpectedStatus = expectedStatus
	res.MarkerFound = false
	timeout := 45 * time.Second
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds) * time.Second
	}
	client := replayHTTPClient(s.m.ProxyAddr(), timeout)
	status, body, rerr := replaySecondAccountRequest(ctx, client, rawReq, res.AuthHeader, strings.TrimSpace(req.AuthValue))
	if rerr != nil {
		return res, fmt.Errorf("second-account replay failed: %w", rerr)
	}
	res.ObservedStatus = status
	marker := strings.TrimSpace(req.ExpectedMarker)
	res.MarkerFound = strings.Contains(string(body), marker)
	res.Pass = status == expectedStatus && res.MarkerFound
	outDigest := sha256.Sum256(body)
	digest := hex.EncodeToString(outDigest[:])
	excerpt := replayEvidenceExcerpt(body, strings.TrimSpace(req.AuthValue))
	reviewer := "second_account_replay:" + res.SecondAccount
	details := map[string]any{
		"role_label":        "second_account_replay",
		"replay_kind":       "second_account",
		"writer":            writer,
		"reviewer":          reviewer,
		"proof_traffic_id":  trafficID,
		"auth_header":       res.AuthHeader, // header name only; value never stored
		"second_account":    res.SecondAccount,
		"expected_status":   expectedStatus,
		"observed_status":   status,
		"marker_found":      res.MarkerFound,
		"output_digest":     digest,
		"writer_transcript": false,
		"tools":             0,
	}
	verdict := "replay_failed"
	summary := fmt.Sprintf("second-account replay with %s: status %d (expected %d), marker found=%v", res.SecondAccount, status, expectedStatus, res.MarkerFound)
	if res.Pass {
		verdict = "replay_ok"
		summary = fmt.Sprintf("second-account replay with %s passed: status %d and expected marker reproduced", res.SecondAccount, status)
		artifactSHA := strings.TrimSpace(proof.Snapshot.RespHash)
		if artifactSHA == "" {
			artifactSHA = coldSHA256Hex(proof.Snapshot.URL + "|" + proof.Snapshot.Method)
		}
		safeURL := safeReplayURL(proof.Snapshot.URL)
		receiptID, rerr := s.m.pg.CreateFindingReceipt(ctx, db.FindingReceipt{
			FindingID:      req.FindingID,
			ArtifactURL:    safeURL,
			ArtifactSHA256: artifactSHA,
			Command:        fmt.Sprintf("second-account replay: %s %s (%s replaced; account=%s)", method, safeURL, res.AuthHeader, res.SecondAccount),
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
		"Host-executed second-account replay for a finding with bound proof traffic: the host re-sends the recorded proof request with a DIFFERENT account's session header and records a finding_receipts row + clean_replay cold review only when the expected status AND an explicit expected_marker appear in the replayed response. The auth value is never stored. Requires separate actor: second_account must differ from the finding writer.",
		objSchema(map[string]any{
			"finding_id":       strParam("standalone finding id"),
			"proof_traffic_id": strParam("optional: bound proof traffic id; defaults to the first proof/verification binding"),
			"auth_header":      strParam("auth header name to replace: Authorization (default), Cookie, X-API-Key, X-Auth-Token, X-Session-Token"),
			"auth_value":       strParam("second-account session value; used only for the outbound replay, never stored or logged"),
			"second_account":   strParam("label of the second account (must differ from the finding writer)"),
			"expected_status":  map[string]any{"type": "integer", "description": "expected replay status; defaults to the recorded proof status"},
			"expected_marker":  strParam("exact response text that proves the effect reproduced (>=3 chars)"),
			"timeout_seconds":  map[string]any{"type": "integer", "description": "replay timeout 1..180s; default 45"},
		}, "finding_id", "auth_value", "second_account", "expected_marker"),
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
