package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"obsidra-sdk/llm"

	"obsidra/db"
	"obsidra/jsanalysis"
)

// Cold-reader prompts. Each role is a dedicated read-only prompt with zero
// shared history, zero writer transcript, and zero tools. The writer is the
// finding's worker; neither cold role is that worker, and the component owner
// never receives the validator's verdict or sibling-duplicate reasoning.
const coldValidatorSystemPrompt = `You are an independent validator reading a bug-bounty finding COLD.
You have ZERO shared context with the researcher who wrote it and CANNOT edit the report.

Evaluate ONLY the supplied report and its bound raw evidence:
1. Reproducibility: does the bound evidence demonstrate the claimed behavior, not speculation/version/client-only assumption?
2. Impact & Severity: does the claimed severity match real security impact?
3. Scope & Validity: real vulnerability (not a decoy, soft-404, missing negative control, self-only, or non-security bug)?
4. Self-duplicate check: compare with existing findings on the same task; same root cause on the same surface -> verdict "duplicate" + duplicate_of.

Return ONLY valid JSON:
{"verdict":"accept|reject|needs_evidence|duplicate","confidence":"high|medium|low","duplicate_of":null,"severity_ok":true,"summary":"1-2 sentences from the raw evidence","issues":["specific missing proof or overclaim"]}`

const coldComponentOwnerSystemPrompt = `You are the Principal Engineer who OWNS the affected component, reading the finding COLD.
You have ZERO shared context with the researcher or the validator and CANNOT edit the report.

Adversarial engineering scrutiny only:
1. Could the observed response be intended behavior, a public non-sensitive resource, a decoy/honeypot, or self-only impact?
2. Is a negative-control baseline missing so an unauthorized principal never actually gained access or effect?
3. Does the bound evidence actually break a server-side security boundary?

Be fair: if the raw evidence genuinely breaks a boundary with a clear control comparison, return verdict="accept".
Return ONLY valid JSON:
{"verdict":"accept|reject|intended_behavior|needs_evidence","confidence":"high|medium|low","summary":"1-2 sentences from the owner's perspective","objections":["technical defense or missing control"]}`

// ColdReviewVerdict is the parsed JSON output from either cold role.
type ColdReviewVerdict struct {
	Verdict     string   `json:"verdict"`
	Confidence  string   `json:"confidence"`
	DuplicateOf *int64   `json:"duplicate_of,omitempty"`
	SeverityOK  *bool    `json:"severity_ok,omitempty"`
	Summary     string   `json:"summary"`
	Issues      []string `json:"issues,omitempty"`
	Objections  []string `json:"objections,omitempty"`
}

// ColdReviewOutcome aggregates the isolated passes and their role separation.
type ColdReviewOutcome struct {
	FindingID    int64                 `json:"finding_id"`
	Writer       string                `json:"writer"`
	ColdVerified bool                  `json:"cold_verified"`
	Validator    *db.FindingColdReview `json:"validator,omitempty"`
	Owner        *db.FindingColdReview `json:"component_owner,omitempty"`
	CleanReplay  *db.FindingColdReview `json:"second_account_replay,omitempty"`
}

// coldReviewRunHook lets tests substitute the model-backed cold review while
// exercising the triage acceptance gate. Nil in production (RunColdReview).
var coldReviewRunHook func(ctx context.Context, s *Server, findingID int64) (ColdReviewOutcome, error)

func coldSHA256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func coldRoleActors(writer, model string) (validator, owner, replay string) {
	return "cold_validator:" + model, "cold_component_owner:" + model, "second_account_replay:host"
}

func validateColdSeparation(writer, validator, owner string, validatorPrompt, ownerPrompt string) error {
	if err := db.ValidateColdRoleActors(writer, validator, owner, "second_account_replay:host"); err != nil {
		return err
	}
	if coldSHA256Hex(validatorPrompt) == coldSHA256Hex(ownerPrompt) {
		return fmt.Errorf("cold_review: validator and component-owner prompts must differ")
	}
	return nil
}

// RunColdReview runs the validator, component owner and deterministic clean
// replay. Writer is the finding worker; cold roles are separate actors/calls.
func (s *Server) RunColdReview(ctx context.Context, findingID int64) (ColdReviewOutcome, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return ColdReviewOutcome{}, fmt.Errorf("cold review storage unavailable")
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		if err == nil {
			err = fmt.Errorf("finding %d not found", findingID)
		}
		return ColdReviewOutcome{}, err
	}
	taskID := int64(0)
	if f.TaskID != nil {
		taskID = *f.TaskID
	}
	prov, model, ok := s.providerForTaskBackground(taskID)
	if !ok || prov == nil {
		return ColdReviewOutcome{}, fmt.Errorf("no LLM profile available for cold review")
	}
	return s.runColdReviewWithProvider(ctx, findingID, prov, model)
}

func (s *Server) runColdReviewWithProvider(ctx context.Context, findingID int64, prov llm.Provider, model string) (ColdReviewOutcome, error) {
	if prov == nil {
		return ColdReviewOutcome{}, fmt.Errorf("cold review provider unavailable")
	}
	if strings.TrimSpace(model) == "" {
		model = "default"
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		if err == nil {
			err = fmt.Errorf("finding %d not found", findingID)
		}
		return ColdReviewOutcome{}, err
	}
	writer := strings.TrimSpace(f.Worker)
	if writer == "" {
		writer = "writer:unattributed"
	}
	var taskID int64
	if f.TaskID != nil {
		taskID = *f.TaskID
	}
	// Cold-reader calls are real spend outside the agent loop: tag them with
	// the finding's task and their own worker lanes so the cost ledger can
	// attribute them (previously they would land in the unattributed bucket).
	validatorCtx := analysisLLMContext(ctx, taskID, "cold_validator")
	ownerCtx := analysisLLMContext(ctx, taskID, "cold_owner")
	validatorActor, ownerActor, replayActor := coldRoleActors(writer, model)
	if err := validateColdSeparation(writer, validatorActor, ownerActor, coldValidatorSystemPrompt, coldComponentOwnerSystemPrompt); err != nil {
		return ColdReviewOutcome{}, err
	}
	basePacket := s.buildColdReviewPacket(ctx, f)
	siblings := s.buildSameTaskSiblingPacket(ctx, f)
	validatorPacket := basePacket
	if strings.TrimSpace(siblings) == "" {
		siblings = "(none)"
	}
	validatorPacket += "\n\nExisting findings on this same task (for self-duplicate check only):\n" + siblings
	// The owner gets a freshly built packet without the validator's output or
	// the sibling/duplicate framing.
	ownerPacket := s.buildColdReviewPacket(ctx, f)

	out := ColdReviewOutcome{FindingID: findingID, Writer: writer}

	if tv, terr := callColdReader(validatorCtx, prov, coldValidatorSystemPrompt, validatorPacket); terr == nil {
		rec, rerr := s.m.pg.RecordFindingColdReview(ctx, db.FindingColdReview{
			FindingID:   findingID,
			Role:        db.ColdRoleValidator,
			Verdict:     normalizeColdVerdict(tv.Verdict, "needs_evidence"),
			Confidence:  normalizeConfidence(tv.Confidence),
			DuplicateOf: tv.DuplicateOf,
			Summary:     tv.Summary,
			Details: map[string]any{
				"role_label":        "cold_validator",
				"writer":            writer,
				"reviewer":          validatorActor,
				"prompt_sha256":     coldSHA256Hex(coldValidatorSystemPrompt),
				"context_sha256":    coldSHA256Hex(validatorPacket),
				"evidence_version":  f.EvidenceVersion,
				"issues":            tv.Issues,
				"severity_ok":       tv.SeverityOK,
				"writer_transcript": false,
				"tools":             0,
			},
			Model: model,
		})
		if rerr == nil {
			out.Validator = &rec
		}
	} else {
		log.Printf("[cold-review] finding %d cold_validator failed: %v", findingID, terr)
	}

	// Pass 2: component owner is independent of the validator verdict/result.
	if ov, oerr := callColdReader(ownerCtx, prov, coldComponentOwnerSystemPrompt, ownerPacket); oerr == nil {
		rec, rerr := s.m.pg.RecordFindingColdReview(ctx, db.FindingColdReview{
			FindingID:  findingID,
			Role:       db.ColdRoleComponentOwner,
			Verdict:    normalizeColdVerdict(ov.Verdict, "needs_evidence"),
			Confidence: normalizeConfidence(ov.Confidence),
			Summary:    ov.Summary,
			Details: map[string]any{
				"role_label":        "cold_component_owner",
				"writer":            writer,
				"reviewer":          ownerActor,
				"prompt_sha256":     coldSHA256Hex(coldComponentOwnerSystemPrompt),
				"context_sha256":    coldSHA256Hex(ownerPacket),
				"evidence_version":  f.EvidenceVersion,
				"objections":        ov.Objections,
				"validator_verdict": "",
				"writer_transcript": false,
				"tools":             0,
			},
			Model: model,
		})
		if rerr == nil {
			out.Owner = &rec
		}
	} else {
		log.Printf("[cold-review] finding %d cold_component_owner failed: %v", findingID, oerr)
	}

	// Pass 3: deterministic evidence-control + second-account replay check.
	verdict, summary, details, actor := s.evaluateFindingEvidenceControl(ctx, f, writer)
	if details == nil {
		details = map[string]any{}
	}
	details["role_label"] = "second_account_replay"
	details["writer"] = writer
	details["reviewer"] = actor
	details["tools"] = 0
	details["evidence_version"] = f.EvidenceVersion
	if rec, rerr := s.m.pg.RecordFindingColdReview(ctx, db.FindingColdReview{
		FindingID:  findingID,
		Role:       db.ColdRoleSecondAccountReplay,
		Verdict:    verdict,
		Confidence: "high",
		Summary:    summary,
		Details:    details,
		Model:      "deterministic:" + replayActor,
	}); rerr == nil {
		out.CleanReplay = &rec
	}

	out.ColdVerified = out.Validator != nil && out.Validator.Verdict == "accept" &&
		out.Owner != nil && out.Owner.Verdict == "accept" &&
		(out.CleanReplay == nil || out.CleanReplay.Verdict != "not_reproduced")
	return out, nil
}

// coldReviewForVersion returns the cached cold-review rows recorded for the
// finding's current evidence_version, if all three roles exist. A later
// evidence version invalidates the cache so acceptance is judged on the new
// proof packet.
func (s *Server) coldReviewForVersion(ctx context.Context, f *db.DBFinding) (ColdReviewOutcome, bool, error) {
	if s == nil || s.m == nil || s.m.pg == nil || f == nil {
		return ColdReviewOutcome{}, false, fmt.Errorf("cold review storage unavailable")
	}
	items, err := s.m.pg.ListFindingColdReviews(ctx, f.ID)
	if err != nil {
		return ColdReviewOutcome{}, false, err
	}
	out := ColdReviewOutcome{FindingID: f.ID, Writer: strings.TrimSpace(f.Worker)}
	if out.Writer == "" {
		out.Writer = "writer:unattributed"
	}
	for i := range items {
		it := items[i]
		ev, ok := it.Details["evidence_version"]
		if !ok || evidenceVersionOf(ev) != f.EvidenceVersion {
			continue
		}
		switch it.Role {
		case db.ColdRoleValidator:
			cp := it
			out.Validator = &cp
		case db.ColdRoleComponentOwner:
			cp := it
			out.Owner = &cp
		case db.ColdRoleSecondAccountReplay:
			cp := it
			out.CleanReplay = &cp
		}
	}
	if out.Validator == nil || out.Owner == nil || out.CleanReplay == nil {
		return out, false, nil
	}
	out.ColdVerified = out.Validator.Verdict == "accept" && out.Owner.Verdict == "accept" &&
		out.CleanReplay.Verdict != "not_reproduced"
	return out, true, nil
}

func evidenceVersionOf(raw any) int64 {
	switch v := raw.(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	case json.Number:
		n, _ := v.Int64()
		return n
	default:
		return 0
	}
}

// coldReviewAcceptVeto is the read-only cold-reader gate before an accepted
// triage verdict. It reuses the cached verdict for the current evidence
// version, otherwise runs the isolated validator + component-owner + clean
// replay. Fail-open only when the model lane is unavailable or transiently
// errors (the deterministic evidence gates still apply); a completed review
// with any non-accept verdict is a hard veto.
func (s *Server) coldReviewAcceptVeto(ctx context.Context, f *db.DBFinding) string {
	if s == nil || s.m == nil || s.m.pg == nil || f == nil {
		return ""
	}
	out, cached, err := s.coldReviewForVersion(ctx, f)
	if err != nil {
		log.Printf("[cold-review] finding %d cache lookup failed (fail-open): %v", f.ID, err)
		return ""
	}
	if !cached {
		if coldReviewRunHook != nil {
			out, err = coldReviewRunHook(ctx, s, f.ID)
		} else {
			out, err = s.RunColdReview(ctx, f.ID)
		}
		if err != nil {
			log.Printf("[cold-review] finding %d review unavailable before accept (fail-open): %v", f.ID, err)
			return ""
		}
	}
	return coldReviewVetoMessage(out, f)
}

// coldReviewVetoMessage turns a completed cold outcome into a triager-facing
// veto, or "" when validator + owner accept and clean replay is not
// not_reproduced. Partial outcomes (one role's call failed) fail open so a
// transient provider error cannot block every acceptance.
func coldReviewVetoMessage(out ColdReviewOutcome, f *db.DBFinding) string {
	if out.Validator == nil || out.Owner == nil {
		return ""
	}
	var reasons []string
	if out.Validator.Verdict != "accept" {
		msg := fmt.Sprintf("independent validator verdict=%q confidence=%q: %s", out.Validator.Verdict, out.Validator.Confidence, out.Validator.Summary)
		if out.Validator.DuplicateOf != nil && *out.Validator.DuplicateOf > 0 {
			msg += fmt.Sprintf(" (duplicate_of=%d)", *out.Validator.DuplicateOf)
		}
		if issues, ok := out.Validator.Details["issues"].([]any); ok && len(issues) > 0 {
			msg += fmt.Sprintf(" issues=%v", issues)
		}
		reasons = append(reasons, msg)
	}
	if out.Owner.Verdict != "accept" {
		msg := fmt.Sprintf("component owner verdict=%q confidence=%q: %s", out.Owner.Verdict, out.Owner.Confidence, out.Owner.Summary)
		if objections, ok := out.Owner.Details["objections"].([]any); ok && len(objections) > 0 {
			msg += fmt.Sprintf(" objections=%v", objections)
		}
		reasons = append(reasons, msg)
	}
	if out.CleanReplay != nil && out.CleanReplay.Verdict == "not_reproduced" {
		reasons = append(reasons, fmt.Sprintf("clean replay verdict=%q: %s", out.CleanReplay.Verdict, out.CleanReplay.Summary))
	}
	if len(reasons) == 0 {
		return ""
	}
	return "cold review veto: acceptance refused; " + strings.Join(reasons, "; ") +
		". Do not mark accepted: fix the evidence/classification and call set_finding_triage again (needs_evidence or duplicate with duplicate_of are the valid outcomes)."
}

func callColdReader(ctx context.Context, prov llm.Provider, systemPrompt, userPrompt string) (*ColdReviewVerdict, error) {
	// Live A/B found the first 900-token cap truncating the JSON reply (output
	// tokens exactly 900, parse failure "unexpected end of JSON input"), which
	// made every cold review fail open. Give the first call room for reasoning
	// plus JSON, then retry once with a compact-JSON suffix if the reply still
	// does not parse. Provider/transport errors are returned immediately.
	type attempt struct {
		maxTokens int
		suffix    string
	}
	attempts := []attempt{
		{maxTokens: 1800},
		{maxTokens: 1600, suffix: "\n\nYour previous reply was not valid JSON. Return ONLY one compact, complete JSON object on a single line: no markdown fences, no prose, no reasoning outside the JSON."},
	}
	var lastErr error
	for _, a := range attempts {
		callCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		// Zero Tools: cold readers structurally cannot mutate reports or state.
		msg, _, _, err := prov.Complete(callCtx, llm.CompletionRequest{
			System:    []string{systemPrompt + a.suffix},
			Messages:  []llm.Message{llm.UserText(userPrompt)},
			MaxTokens: a.maxTokens,
		})
		cancel()
		if err != nil {
			return nil, err
		}
		v, perr := parseColdReviewJSON(extractLLMMessageText(msg))
		if perr == nil {
			return v, nil
		}
		lastErr = perr
	}
	return nil, lastErr
}

func parseColdReviewJSON(raw string) (*ColdReviewVerdict, error) {
	text := strings.TrimSpace(raw)
	if idx := strings.IndexByte(text, '{'); idx >= 0 {
		text = text[idx:]
	}
	if idx := strings.LastIndexByte(text, '}'); idx >= 0 {
		text = text[:idx+1]
	}
	var v ColdReviewVerdict
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func normalizeColdVerdict(v, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "accept", "reject", "needs_evidence", "duplicate", "intended_behavior",
		"poc_verified", "replay_stable", "replay_ok", "replay_failed", "not_reproduced", "inconclusive":
		return strings.ToLower(strings.TrimSpace(v))
	default:
		return fallback
	}
}

func normalizeConfidence(c string) string {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(c))
	default:
		return "medium"
	}
}

// buildColdReviewPacket is the exact cold input: report text plus bound raw
// traffic evidence, with no worker transcript, no tool output and no sibling
// verdicts. Secrets are redacted before entering the packet.
func (s *Server) buildColdReviewPacket(ctx context.Context, f *db.DBFinding) string {
	var b strings.Builder
	title := f.Name
	if title == "" {
		title = f.VulnClass
	}
	fmt.Fprintf(&b, "Finding #%d\nWriter worker: %s\nTitle: %s\nClass: %s\nSeverity: %s\nStatus: %s\n",
		f.ID, strings.TrimSpace(f.Worker), title, f.VulnClass, f.Severity, f.Status)
	redact := func(s string) string {
		r, _ := jsanalysis.RedactText(s)
		return r
	}
	if f.Summary != "" {
		fmt.Fprintf(&b, "\nSummary:\n%s\n", clipColdText(redact(f.Summary), 1500))
	}
	if f.Impact != "" {
		fmt.Fprintf(&b, "\nImpact:\n%s\n", clipColdText(redact(f.Impact), 1000))
	}
	if f.Description != "" {
		fmt.Fprintf(&b, "\nDescription:\n%s\n", clipColdText(redact(f.Description), 2000))
	}
	body := f.Report
	if body == "" {
		body = f.Evidence
	}
	if body != "" {
		fmt.Fprintf(&b, "\nReport / PoC Evidence:\n%s\n", clipColdText(redact(body), 5000))
	}

	tr, err := s.m.pg.GetFindingTraffic(ctx, f.ID)
	if err != nil || tr == nil || len(tr.Bindings) == 0 {
		b.WriteString("\nBound Traffic Evidence: NONE (no recorded HTTP exchanges bound to this finding)\n")
		return b.String()
	}
	b.WriteString("\nBound Traffic Evidence:\n")
	store := s.evidenceStore()
	for i, bind := range tr.Bindings {
		if i >= 8 {
			b.WriteString("- ...[more bindings omitted]\n")
			break
		}
		snap := bind.Snapshot
		fmt.Fprintf(&b, "- [%s] exchange=%s method=%s url=%s status=%d snapshot=%s\n",
			bind.Role, snap.SourceTrafficID, snap.Method, clipColdText(redact(snap.URL), 240), snap.Status, snap.ID)
		if snap.ReqHead != "" {
			fmt.Fprintf(&b, "  request_head: %s\n", clipColdText(redact(snap.ReqHead), 500))
		}
		if bb, berr := readBoundResponse(store, snap); berr == nil {
			if bb.text != "" {
				fmt.Fprintf(&b, "  response_excerpt: %s\n", clipColdText(redact(bb.text), 1200))
			} else if bb.head != "" {
				fmt.Fprintf(&b, "  response_head: %s\n", clipColdText(redact(bb.head), 500))
			}
		} else if snap.RespHead != "" {
			fmt.Fprintf(&b, "  response_head: %s\n", clipColdText(redact(snap.RespHead), 500))
		}
	}
	return b.String()
}

func clipColdText(s string, max int) string {
	if len([]rune(s)) <= max {
		return s
	}
	return string([]rune(s)[:max]) + "…[truncated]"
}

func (s *Server) buildSameTaskSiblingPacket(ctx context.Context, f *db.DBFinding) string {
	if f.TaskID == nil || *f.TaskID <= 0 {
		return ""
	}
	rows, err := s.m.pg.QueryContext(ctx, `
SELECT id, severity, COALESCE(NULLIF(name,''), vuln_class) FROM findings
WHERE task_id = $1 AND id <> $2 AND COALESCE(status,'pending') <> 'false_positive'
ORDER BY id ASC LIMIT 30`, *f.TaskID, f.ID)
	if err != nil {
		return ""
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var id int64
		var sev, name string
		if rows.Scan(&id, &sev, &name) == nil {
			lines = append(lines, fmt.Sprintf("- #%d [%s] %s", id, sev, name))
		}
	}
	return strings.Join(lines, "\n")
}

// evaluateFindingEvidenceControl deterministically checks whether the finding
// has a passing second-account replay receipt, an artifact receipt, or a bound
// proof + distinct baseline control. It never calls an LLM.
func (s *Server) evaluateFindingEvidenceControl(ctx context.Context, f *db.DBFinding, writer string) (verdict, summary string, details map[string]any, actor string) {
	details = map[string]any{"writer": writer}
	actor = "second_account_replay:host"
	receipts, rerr := s.m.pg.FindingReceipts(ctx, f.ID)
	if rerr == nil {
		for _, r := range receipts {
			if !r.ControlOK {
				continue
			}
			if strings.HasPrefix(r.CreatedBy, "second_account_replay") {
				actor = "second_account_replay:" + strings.TrimPrefix(r.CreatedBy, "second_account_replay")
				details["second_account_replay"] = true
				details["receipt_id"] = r.ID
				details["artifact_url"] = r.ArtifactURL
				details["output_digest"] = r.OutputDigest
				return "replay_stable", fmt.Sprintf("second-account replay receipt #%d passed the host replay control", r.ID), details, actor
			}
		}
	}
	var proofCount, baselineCount int
	var proofIDs, baselineIDs []string
	allBindings := 0
	tr, terr := s.m.pg.GetFindingTraffic(ctx, f.ID)
	if terr == nil && tr != nil {
		allBindings = len(tr.Bindings)
		for _, b := range tr.Bindings {
			tid := strings.TrimSpace(b.Snapshot.SourceTrafficID)
			if tid == "" {
				tid = b.Snapshot.ID
			}
			switch b.Role {
			case "proof", "verification":
				proofCount++
				proofIDs = append(proofIDs, tid)
			case "baseline":
				baselineCount++
				baselineIDs = append(baselineIDs, tid)
			}
		}
	}
	details["bindings"] = allBindings
	details["proof_bindings"] = proofCount
	details["baseline_bindings"] = baselineCount
	details["proof_ids"] = proofIDs
	details["baseline_ids"] = baselineIDs
	if rerr == nil {
		for _, r := range receipts {
			if r.ControlOK {
				details["artifact_receipt_id"] = r.ID
				return "replay_stable", fmt.Sprintf("host-executed artifact receipt #%d passed", r.ID), details, actor
			}
		}
	}
	// A passing second-account receipt for this finding is the strongest
	// replay signal; otherwise a proof + distinct baseline control is stable.
	if tr != nil && hasDistinctBaselineControl(tr.Bindings) && proofCount > 0 {
		return "replay_stable", fmt.Sprintf("%d proof binding(s) paired with a distinct baseline control; no second-account replay yet", proofCount), details, actor
	}
	if proofCount > 0 {
		return "inconclusive", fmt.Sprintf("%d proof binding(s), but no distinct baseline control and no second-account replay receipt", proofCount), details, actor
	}
	return "not_reproduced", "no bound proof traffic, artifact receipt, or second-account replay receipt", details, actor
}

// POST /api/exploration/findings/{id}/cold-review
func (s *Server) runFindingColdReviewHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	outcome, err := s.RunColdReview(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, outcome)
}

// GET /api/exploration/findings/{id}/cold-reviews
func (s *Server) listFindingColdReviewsHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	items, err := s.m.pg.ListFindingColdReviews(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"finding_id": id, "reviews": items})
}
