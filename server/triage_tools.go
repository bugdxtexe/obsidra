package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/db"
)

// Candidate findings from other tasks are for duplicate comparison only; their
// evidence can carry captured secrets that must not be echoed into this task's
// context (workers grep their task directory, so spill files would otherwise
// leak them). Redact the generic secret shapes at source - bearer tokens,
// key=value credentials, and proof-token-shaped strings (word{32 hex}).
var (
	proofTokenRe  = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9_]{1,15})\{[0-9a-fA-F]{32}\}`)
	bearerTokenRe = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}`)
	secretKVRe    = regexp.MustCompile(`(?i)\b((?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*)["']?[^\s"',}]{6,}`)
)

const (
	findingReadinessEventKind  = "triage_inputs"
	findingReadinessEventField = "submission_readiness_inputs"
)

// findingReadinessInputs is the triage-time input set that
// EvaluateSubmissionReadiness consumes beyond the finding's class/severity/report.
// It is persisted as an append-only finding event so check_submission_readiness
// and the readiness HTTP endpoint evaluate the same inputs the triager used.
type findingReadinessInputs struct {
	BusinessIntent string                  `json:"business_intent,omitempty"`
	Prerequisites  []PrerequisiteLedgerRow `json:"prerequisites,omitempty"`
	PureDoS        bool                    `json:"pure_dos,omitempty"`
	SelfOnlyState  bool                    `json:"self_only_state,omitempty"`
	SessionSwap    bool                    `json:"session_swap,omitempty"`
}

type findingReadinessOverrides struct {
	BusinessIntent *string
	Prerequisites  *[]PrerequisiteLedgerRow
	PureDoS        *bool
	SelfOnlyState  *bool
	SessionSwap    *bool
}

func (s *Server) persistFindingReadinessInputs(findingID int64, in findingReadinessInputs) error {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return fmt.Errorf("finding readiness storage unavailable")
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return s.m.pg.AppendFindingEvent(db.FindingEvent{
		FindingID: findingID,
		Kind:      findingReadinessEventKind,
		Actor:     "triager",
		Field:     findingReadinessEventField,
		NewValue:  string(raw),
		Note:      "submission readiness inputs recorded with triage verdict",
	})
}

func (s *Server) loadFindingReadinessInputs(findingID int64) findingReadinessInputs {
	var out findingReadinessInputs
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return out
	}
	var raw string
	if err := s.m.pg.QueryRow(`SELECT COALESCE(new_value,'') FROM findings_events
		WHERE finding_id=$1 AND kind=$2 AND field=$3 ORDER BY id DESC LIMIT 1`,
		findingID, findingReadinessEventKind, findingReadinessEventField).Scan(&raw); err != nil {
		return out
	}
	if json.Unmarshal([]byte(raw), &out) != nil {
		return findingReadinessInputs{}
	}
	return out
}

// scrubCandidateSecrets redacts secret-shaped values from candidate text.
func scrubCandidateSecrets(s string) string {
	s = proofTokenRe.ReplaceAllString(s, "${1}{[redacted]}")
	s = bearerTokenRe.ReplaceAllString(s, "Bearer [redacted]")
	s = secretKVRe.ReplaceAllString(s, "${1}[redacted]")
	return s
}

// toolFindFindingCandidates exposes the global candidate set to the triager.
// It is read-only and intentionally returns same-vulnclass findings only; the
// triager compares endpoint and root cause itself and may never merge across
// endpoints.
func (s *Server) toolFindFindingCandidates() actool.CoreTool {
	return roTool("find_finding_candidates",
		"List global findings of the same vulnclass as this finding, newest first. Use it to compare endpoint and root cause; same endpoint + same root cause may be a duplicate even when the two reports were classified differently; different endpoint with no shared root-cause mechanism is never a duplicate.",
		objSchema(map[string]any{
			"finding_id": map[string]any{"type": "integer", "description": "standalone finding record id returned by report_finding"},
			"limit":      map[string]any{"type": "integer", "description": "max candidates, default 50"},
		}, "finding_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID int64 `json:"finding_id"`
				Limit     int   `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			if a.FindingID <= 0 {
				return actool.Errorf("finding_id is required"), nil
			}
			f, err := s.m.pg.GetFinding(a.FindingID)
			if err != nil || f == nil {
				return actool.Errorf("finding not found"), nil
			}
			candidates, err := s.m.pg.FindFindingCandidates(f.VulnClass, f.ID, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(candidates))
			for _, c := range candidates {
				evidence := c.Evidence
				if len(evidence) > 4000 {
					evidence = evidence[:4000] + "\n[truncated]"
				}
				out = append(out, map[string]any{
					"finding_id": c.ID, "node_id": c.NodeID, "task_id": c.TaskID,
					"vulnclass": c.VulnClass, "severity": c.Severity, "status": c.Status,
					"name": scrubCandidateSecrets(c.Name), "summary": scrubCandidateSecrets(c.Summary), "evidence": scrubCandidateSecrets(evidence),
					"asset_ids": c.AssetIDs,
				})
			}
			return jsonResult(out)
		})
}

// toolSetFindingTriage is the triager's only write decision. The host validates
// legal status transitions and the accepted-with-report invariant; it does not
// apply any keyword classifier.
func (s *Server) toolSetFindingTriage() actool.CoreTool {
	return wrTool("set_finding_triage",
		"Set the triager verdict for a finding. accepted requires a non-empty detailed report (write it with update_finding_report first); duplicate requires duplicate_of (same vulnclass always allowed; different vulnclass needs a shared asset/endpoint or >=2 overlapping root-cause mechanism tokens); never merge unrelated findings.",
		objSchema(map[string]any{
			"finding_id":            map[string]any{"type": "integer", "description": "standalone finding record id"},
			"status":                map[string]any{"type": "string", "enum": []string{"accepted", "primitive", "quarantined", "needs_evidence", "needs_review", "duplicate"}, "description": "primitive = proven effect kept alive as a chain input, not yet reportable; it is excluded from deliverables and queued as an escalation candidate"},
			"reason":                strParam("why this verdict"),
			"missing_evidence":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "concrete missing proof items for needs_evidence (also routes CANDIDATE prerequisite-first hunts)"},
			"duplicate_of":          map[string]any{"type": "integer", "description": "canonical finding id for duplicate"},
			"material_contribution": map[string]any{"type": "string", "enum": []string{"none", "strengthens_canonical", "distinct_security_boundary"}, "description": "duplicate only: whether this report adds unique proven severity/delivery/scope facts that strengthen the canonical finding"},
			"unique_material_facts": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "required when material_contribution=strengthens_canonical: exact proven improvements to fold into the canonical report"},
			"prerequisite_ledger":   map[string]any{"type": "array", "description": "optional attacker prerequisite reachability ledger (status: reachable|not_reachable|blocked); any not_reachable/blocked row blocks accepted", "items": map[string]any{"type": "object"}},
			"business_intent":       map[string]any{"type": "string", "enum": []string{"security_bug", "intended_but_overexposed", "intended_behavior", "unclear"}, "description": "optional business-intent verdict after checking docs/UI; intended_behavior or unclear blocks accepted"},
			"pure_dos":              map[string]any{"type": "boolean", "description": "set true when highest proven impact is only availability/lockout/flooding (blocks accepted under pure DoS submission floor)"},
			"self_only_state":       map[string]any{"type": "boolean", "description": "set true when impact only modifies attacker's own state with no proven downstream trust consumer (blocks accepted)"},
			"session_swap":          map[string]any{"type": "boolean", "description": "set true for login CSRF / attacker-account session swap without proven High+ victim impact"},
			"escalation_hypothesis": strParam("accepted only: one concrete higher-impact chain hypothesis for the planner; required for critical findings to be escalation candidates"),
			"risk_tier":             map[string]any{"type": "string", "enum": []string{"R0", "R1", "R2", "R3", "R4"}, "description": "optional advisory R0-R4 risk-tier classification applied with this verdict (audited; never changes scope/egress gates)"},
			"suggested_next_test":   strParam("needs_evidence/quarantined: one concrete bounded next test the planner can dispatch — which surface/parameter to test and what observation would prove or disprove it"),
			"cvss_vector":           strParam("accepted only: CVSS v3.1 base vector, e.g. AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
			"cvss_score":            map[string]any{"type": "number", "description": "accepted only: CVSS v3.1 base score 0.0-10.0"},
			"cvss_band":             map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low"}, "description": "accepted only: qualitative band for cvss_score (9.0-10 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low)"},
			"cvss_reasoning":        strParam("accepted only: why these CVSS metrics, and the delta vs the severity the reporter claimed"),
		}, "finding_id", "status", "reason"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID            int64                   `json:"finding_id"`
				Status               string                  `json:"status"`
				Reason               string                  `json:"reason"`
				MissingEvidence      []string                `json:"missing_evidence"`
				DuplicateOf          int64                   `json:"duplicate_of"`
				MaterialContribution string                  `json:"material_contribution"`
				UniqueMaterialFacts  []string                `json:"unique_material_facts"`
				PrerequisiteLedger   []PrerequisiteLedgerRow `json:"prerequisite_ledger"`
				BusinessIntent       string                  `json:"business_intent"`
				PureDoS              bool                    `json:"pure_dos"`
				SelfOnlyState        bool                    `json:"self_only_state"`
				SessionSwap          bool                    `json:"session_swap"`
				EscalationHypothesis string                  `json:"escalation_hypothesis"`
				RiskTier             string                  `json:"risk_tier"`
				SuggestedNextTest    string                  `json:"suggested_next_test"`
				CVSSVector           string                  `json:"cvss_vector"`
				CVSSScore            *float64                `json:"cvss_score"`
				CVSSBand             string                  `json:"cvss_band"`
				CVSSReasoning        string                  `json:"cvss_reasoning"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			f, err := s.m.pg.GetFinding(a.FindingID)
			if err != nil || f == nil {
				return actool.Errorf("finding not found"), nil
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				return actool.Errorf("reason is required"), nil
			}
			riskTier := strings.ToUpper(strings.TrimSpace(a.RiskTier))
			if riskTier != "" && !db.ValidRiskTier(riskTier) {
				return actool.Errorf("risk_tier must be R0, R1, R2, R3 or R4"), nil
			}
			// Structured CVSS v3.1 output: accepted requires it; any other verdict
			// may carry it too, but when provided all four fields must be present and
			// consistent (band derived from score, vector shaped like CVSS v3.1).
			cvssBand := strings.ToLower(strings.TrimSpace(a.CVSSBand))
			cvssVector := strings.TrimSpace(a.CVSSVector)
			cvssReasoning := strings.TrimSpace(a.CVSSReasoning)
			cvssProvided := cvssVector != "" || a.CVSSScore != nil || cvssBand != "" || cvssReasoning != ""
			if a.Status == "accepted" && !cvssProvided {
				return actool.Errorf("accepted requires structured CVSS v3.1: pass cvss_vector, cvss_score, cvss_band and cvss_reasoning"), nil
			}
			if cvssProvided {
				if cvssVector == "" || a.CVSSScore == nil || cvssBand == "" || cvssReasoning == "" {
					return actool.Errorf("structured CVSS requires all of cvss_vector, cvss_score, cvss_band and cvss_reasoning"), nil
				}
				if !db.ValidCVSSBand(cvssBand) {
					return actool.Errorf("cvss_band must be critical, high, medium or low"), nil
				}
				if *a.CVSSScore < 0 || *a.CVSSScore > 10 {
					return actool.Errorf("cvss_score must be between 0.0 and 10.0"), nil
				}
				if want := db.CVSSBandForScore(*a.CVSSScore); want != "" && want != cvssBand {
					return actool.Errorf(fmt.Sprintf("cvss_band %q does not match cvss_score %.1f (expected %q)", cvssBand, *a.CVSSScore, want)), nil
				}
				if !strings.Contains(cvssVector, "AV:") {
					return actool.Errorf("cvss_vector must be a CVSS v3.1 base vector (e.g. AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N)"), nil
				}
			}
			var status string
			var readinessWarnings []string
			var coldExpectedVersion int64
			var coldExpectedHash string
			switch a.Status {
			case "accepted":
				if err := validateAcceptPreconditions(a.PrerequisiteLedger, a.BusinessIntent); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if strings.TrimSpace(f.Report) == "" {
					return actool.Errorf("accepted requires a non-empty report; call update_finding_report first"), nil
				}
				readiness := EvaluateSubmissionReadiness(SubmissionReadinessInput{
					VulnClass:               f.VulnClass,
					Severity:                f.Severity,
					Report:                  f.Report,
					BusinessIntent:          a.BusinessIntent,
					Prerequisites:           a.PrerequisiteLedger,
					PureDoS:                 a.PureDoS,
					SessionSwap:             a.SessionSwap,
					SelfOnlyState:           a.SelfOnlyState,
					HasEscalationHypothesis: strings.TrimSpace(a.EscalationHypothesis) != "",
					MinSeverity:             s.submissionFloorMinSeverity(),
				})
				if readiness.Verdict == ReadinessNo || readiness.Verdict == ReadinessCannotDecideSafely {
					return actool.Errorf(fmt.Sprintf("accepted refused by submission readiness gate (%s / %s): %s",
						readiness.Verdict, readiness.FloorReason, strings.Join(readiness.Blockers, "; "))), nil
				}
				readinessWarnings = readiness.Warnings
				vs, poe, note, err := s.m.pg.FindingVerification(f.ID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if vs != db.VerificationVerified {
					return actool.Errorf(fmt.Sprintf("accepted requires verified evidence (POE L3+ and verbatim proof quotes, or a passing host-executed artifact receipt); current verification=%q poe=%d note=%s. For a finding whose proof is a file, not HTTP traffic (APK/IPA/binary/offline crypto), call record_artifact_receipt(artifact_url inside scope, command reading $ARTIFACT_FILE, expected output) and accept once it verifies.", vs, poe, note)), nil
				}
				// Isolated cold readers: writer != independent validator !=
				// component owner. Acceptance requires a completed review with
				// all roles accepting; any non-accept verdict vetoes, and
				// provider unavailability / transient call failures fail closed
				// (acceptance is refused, not waved through). Cached per
				// evidence_version.
				if veto := s.coldReviewAcceptVeto(ctx, f); veto != "" {
					return actool.Errorf(veto), nil
				}
				// Re-read the current packet and re-check the cold cache after
				// the slow COLD calls. If evidence/report changed meanwhile,
				// this review no longer covers it: refuse and let the caller
				// retry against the new packet. The DB transition below repeats
				// this check under a row lock and writes the binding atomically.
				cur, gerr := s.m.pg.GetFinding(f.ID)
				if gerr != nil || cur == nil {
					return actool.Errorf(fmt.Sprintf("cold review state could not be re-read before acceptance: %v", gerr)), nil
				}
				freshOut, cached, rerr := s.coldReviewForVersion(ctx, cur)
				if rerr != nil {
					return actool.Errorf(fmt.Sprintf("cold review state could not be re-read before acceptance: %v", rerr)), nil
				}
				if !cached {
					return actool.Errorf("cold review veto: evidence/report changed during cold review; acceptance must be retried against the current packet"), nil
				}
				if veto := coldReviewVetoMessage(freshOut, cur); veto != "" {
					return actool.Errorf(veto), nil
				}
				hash, version, herr := s.m.pg.ColdAcceptancePacketHash(ctx, cur.ID)
				if herr != nil || hash == "" {
					return actool.Errorf(fmt.Sprintf("cold acceptance packet hash unavailable: %v", herr)), nil
				}
				coldExpectedVersion, coldExpectedHash = version, hash
				status = db.FindingConfirmed
			case "quarantined":
				status = db.FindingQuarantined
			case "primitive":
				status = db.FindingPrimitive
			case "needs_evidence":
				status = db.FindingNeedsEvidence
				// The checklist is stored in its own column (missing_evidence) instead of
				// being glued onto the reason prose: the UI and the API then read data, not
				// a string format, and the verdict rationale stays a rationale.
			case "needs_review":
				status = db.FindingNeedsReview
			case "duplicate":
				if err := validateDuplicateConvergence(a.MaterialContribution, a.UniqueMaterialFacts); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if a.DuplicateOf <= 0 || a.DuplicateOf == f.ID {
					return actool.Errorf("duplicate requires duplicate_of (canonical finding id)"), nil
				}
				canonical, err := s.m.pg.GetFinding(a.DuplicateOf)
				if err != nil || canonical == nil {
					return actool.Errorf("canonical finding not found"), nil
				}
				if err := validateDuplicateRelationship(f, canonical); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				status = db.FindingDuplicate
				reason += fmt.Sprintf("\n\nDuplicate of finding %d.", a.DuplicateOf)
				if strings.EqualFold(strings.TrimSpace(a.MaterialContribution), "strengthens_canonical") {
					var facts []string
					for _, mf := range a.UniqueMaterialFacts {
						if trimmed := strings.TrimSpace(mf); trimmed != "" {
							facts = append(facts, trimmed)
						}
					}
					reason += " Material contribution (STRENGTHENS_CANONICAL): " + strings.Join(facts, "; ")
					if existing, gerr := s.m.pg.GetFindingEscalation(canonical.ID); gerr == nil && (existing == nil || existing.Status != db.EscalationEscalated) {
						err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
							FindingID:    canonical.ID,
							Status:       db.EscalationCandidateStatus,
							Hypothesis:   fmt.Sprintf("Fold unique material facts from duplicate finding #%d into canonical report: %s", f.ID, strings.Join(facts, "; ")),
							FromSeverity: canonical.Severity,
							Model:        "triager",
							Result:       "canonical upgrade queued from duplicate convergence",
						})
						if err != nil && !errors.Is(err, db.ErrEscalationTransitionRefused) {
							log.Printf("[triage] canonical finding %d: queue duplicate convergence escalation: %v", canonical.ID, err)
						}
					}
				}
			default:
				return actool.Errorf("unknown status: " + a.Status), nil
			}
			// EVAL-09: the optional advisory risk-tier classification (T098) shares
			// the triage verdict transaction, so a tier write/audit failure rolls
			// back the verdict instead of reporting "triage saved" without the
			// requested tier. Advisory-only: it never affects scope/egress gates.
			var triageErr error
			if a.Status == "accepted" {
				if riskTier != "" {
					_, triageErr = s.m.pg.SetFindingTriageWithEvidenceForColdAcceptanceAndRiskTier(ctx, f.ID, status, reason, a.MissingEvidence,
						"triager", a.DuplicateOf, coldExpectedVersion, coldExpectedHash, "finding accepted with cold review", riskTier)
				} else {
					_, triageErr = s.m.pg.SetFindingTriageWithEvidenceForColdAcceptance(ctx, f.ID, status, reason, a.MissingEvidence,
						"triager", a.DuplicateOf, coldExpectedVersion, coldExpectedHash, "finding accepted with cold review")
				}
			} else {
				if riskTier != "" {
					_, triageErr = s.m.pg.SetFindingTriageWithEvidenceAndRiskTier(ctx, f.ID, status, reason, a.MissingEvidence,
						"triager", a.DuplicateOf, riskTier)
				} else {
					_, triageErr = s.m.pg.SetFindingTriageWithEvidence(f.ID, status, reason, a.MissingEvidence, "triager", a.DuplicateOf)
				}
			}
			if triageErr != nil {
				return actool.Errorf(triageErr.Error()), nil
			}
			if err := s.persistFindingReadinessInputs(f.ID, findingReadinessInputs{
				BusinessIntent: a.BusinessIntent,
				Prerequisites:  a.PrerequisiteLedger,
				PureDoS:        a.PureDoS,
				SelfOnlyState:  a.SelfOnlyState,
				SessionSwap:    a.SessionSwap,
			}); err != nil {
				return actool.Errorf("triage saved, but submission readiness inputs were not recorded: " + err.Error()), nil
			}
			if cvssProvided {
				reported := strings.ToLower(strings.TrimSpace(f.Severity))
				if err := s.m.pg.UpsertFindingCVSS(&db.FindingCVSS{
					FindingID: f.ID, Vector: cvssVector, Score: *a.CVSSScore, Band: cvssBand,
					Reasoning: cvssReasoning, ReportedSeverity: reported,
					Delta: db.CVSSSeverityDelta(reported, cvssBand), Actor: "triager",
				}); err != nil {
					return actool.Errorf("triage saved, but the structured CVSS record was not stored: " + err.Error()), nil
				}
			}
			if a.Status == "needs_evidence" {
				s.notifyTaskNeedsEvidence(ctx, f, reason, a.MissingEvidence, a.SuggestedNextTest)
			}
			if a.Status == "quarantined" {
				s.notifyTaskQuarantined(ctx, f, reason, a.MissingEvidence, a.SuggestedNextTest)
			}
			if a.Status == "primitive" {
				hypothesis := strings.TrimSpace(a.EscalationHypothesis)
				if hypothesis == "" {
					hypothesis = "Escalate this proven primitive into a higher-impact chain (cross-tenant data, privilege, entitlement, financial or ATO)."
				}
				if existing, gerr := s.m.pg.GetFindingEscalation(f.ID); gerr == nil && (existing == nil || existing.Status == db.EscalationNotEscalatable) {
					err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
						FindingID: f.ID, Status: db.EscalationCandidateStatus, Hypothesis: hypothesis,
						FromSeverity: f.Severity, Model: "triager", Result: "proven primitive kept alive for depth/escalation",
					})
					if err != nil && !errors.Is(err, db.ErrEscalationTransitionRefused) {
						log.Printf("[triage] finding %d: queue primitive escalation: %v", f.ID, err)
					}
				}
				s.notifyTaskPrimitive(ctx, f, reason, a.MissingEvidence, a.SuggestedNextTest)
			}
			if a.Status == "accepted" {
				s.notifyTaskFindingAccepted(ctx, f, a.EscalationHypothesis)
			}
			escalation := ""
			if a.Status == "accepted" {
				// AG-1 follow-up: filing-time capability auto-record is
				// fail-closed while pending; re-drive it now that triage
				// made the finding deliverable. Best-effort.
				if ri := agent.RunInfoFrom(ctx); ri.ExplorationID > 0 && ri.TaskID > 0 && f.NodeID != nil && *f.NodeID > 0 {
					detail := f.Description
					if detail == "" {
						detail = f.Evidence
					}
					// P0.4: only findings with attached proof refs may auto-mint
					// verified capabilities; prose keywords alone mint nothing.
					proofRefs, _ := s.m.pg.FindingProofRefs(ctx, f.ID)
					agent.AutoRecordCapabilitiesForFinding(s.m.pg.Exploration(ri.ExplorationID), ri.TaskID, *f.NodeID, f.Summary, detail, f.VulnClass, proofRefs)
				}
				hypothesis := strings.TrimSpace(a.EscalationHypothesis)
				severity := strings.ToLower(strings.TrimSpace(f.Severity))
				candidate := severity == "low" || severity == "medium" || severity == "high"
				if severity == "critical" {
					candidate = hypothesis != ""
				}
				if candidate {
					if hypothesis == "" {
						hypothesis = "Find a higher-impact chain from this accepted finding."
					}
					existing, gerr := s.m.pg.GetFindingEscalation(f.ID)
					if gerr != nil {
						return actool.Errorf("triage saved, but escalation lookup failed: " + gerr.Error()), nil
					}
					if existing == nil || existing.Status != db.EscalationEscalated {
						if err := s.m.pg.UpsertFindingEscalation(&db.FindingEscalation{
							FindingID: f.ID, Status: db.EscalationCandidateStatus,
							Hypothesis: hypothesis, FromSeverity: f.Severity,
							Model: "triager", Result: "queued by triage",
						}); err != nil {
							if !errors.Is(err, db.ErrEscalationTransitionRefused) {
								return actool.Errorf("triage saved, but escalation candidate not queued: " + err.Error()), nil
							}
						} else {
							escalation = "; escalation=candidate"
						}
					}
				}
			}
			warnSuffix := ""
			if len(readinessWarnings) > 0 {
				warnSuffix = " | readiness warnings: " + strings.Join(readinessWarnings, "; ")
			}
			cvssSuffix := ""
			if cvssProvided {
				cvssSuffix = fmt.Sprintf(" | cvss %s %.1f (reported %s, %s)", cvssBand, *a.CVSSScore, strings.ToLower(strings.TrimSpace(f.Severity)), db.CVSSSeverityDelta(f.Severity, cvssBand))
			}
			return actool.Text(fmt.Sprintf("finding %d triage=%s (db status %s%s)%s%s", f.ID, a.Status, status, escalation, warnSuffix, cvssSuffix)), nil
		})
}

// evaluateFindingReadinessByID loads a persisted finding from PostgreSQL and
// runs the deterministic submission-readiness gate against its live state.
func (s *Server) evaluateFindingReadinessByID(findingID int64) (SubmissionReadinessResult, error) {
	return s.evaluateFindingReadinessByIDWithInputs(findingID, nil)
}

func (s *Server) evaluateFindingReadinessByIDWithInputs(findingID int64, override *findingReadinessOverrides) (SubmissionReadinessResult, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return SubmissionReadinessResult{}, fmt.Errorf("database unavailable")
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		return SubmissionReadinessResult{}, fmt.Errorf("finding #%d not found", findingID)
	}
	hasEsc := false
	if esc, err := s.m.pg.GetFindingEscalation(f.ID); err == nil && esc != nil &&
		(esc.Status == db.EscalationCandidateStatus || esc.Status == db.EscalationRunning) {
		hasEsc = true
	}
	inputs := s.loadFindingReadinessInputs(f.ID)
	if override != nil {
		if override.BusinessIntent != nil {
			inputs.BusinessIntent = *override.BusinessIntent
		}
		if override.Prerequisites != nil {
			inputs.Prerequisites = *override.Prerequisites
		}
		if override.PureDoS != nil {
			inputs.PureDoS = *override.PureDoS
		}
		if override.SelfOnlyState != nil {
			inputs.SelfOnlyState = *override.SelfOnlyState
		}
		if override.SessionSwap != nil {
			inputs.SessionSwap = *override.SessionSwap
		}
	}
	res := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass:               f.VulnClass,
		Severity:                f.Severity,
		Report:                  f.Report,
		BusinessIntent:          inputs.BusinessIntent,
		Prerequisites:           inputs.Prerequisites,
		PureDoS:                 inputs.PureDoS,
		SelfOnlyState:           inputs.SelfOnlyState,
		SessionSwap:             inputs.SessionSwap,
		HasEscalationHypothesis: hasEsc,
		MinSeverity:             s.submissionFloorMinSeverity(),
	})
	vs, poe, _, verr := s.m.pg.FindingVerification(f.ID)
	if verr == nil && vs != db.VerificationVerified {
		if res.Verdict == ReadinessYes {
			res.Verdict = ReadinessNotYet
		}
		res.Blockers = append(res.Blockers, fmt.Sprintf("finding verification_status=%q (poe=%d); POE L3+ verified proof required before submission", vs, poe))
	}
	return res, nil
}

// toolCheckSubmissionReadiness exposes the deterministic should-i-submit audit
// directly to the triager as a read-only pre-submit check.
func (s *Server) toolCheckSubmissionReadiness() actool.CoreTool {
	return roTool("check_submission_readiness",
		"Run deterministic pre-submit readiness and researcher-floor checks (YES | NO | NOT_YET | CANNOT_DECIDE_SAFELY) on a finding before accepting or submitting: pure DoS, SSRF High/Critical floor, rate-limit hardening miss, severity floor (configured via settings.submission_floor_min_severity, default medium; access-control classes IDOR/BOLA/BFLA/authz sit one step below it), UUID Owned-test-account trap warning, verification status, and 1,500-word report cap.",
		objSchema(map[string]any{
			"finding_id":          map[string]any{"type": "integer", "description": "standalone finding record id"},
			"business_intent":     map[string]any{"type": "string", "enum": []string{"security_bug", "intended_but_overexposed", "intended_behavior", "unclear"}, "description": "optional override: business-intent verdict to evaluate"},
			"prerequisite_ledger": map[string]any{"type": "array", "description": "optional override: attacker prerequisite reachability ledger (status: reachable|not_reachable|blocked)", "items": map[string]any{"type": "object"}},
			"pure_dos":            map[string]any{"type": "boolean", "description": "optional override: set true when highest proven impact is only availability/lockout/flooding"},
			"self_only_state":     map[string]any{"type": "boolean", "description": "optional override: set true when impact only modifies attacker's own state with no downstream trust consumer"},
			"session_swap":        map[string]any{"type": "boolean", "description": "optional override: set true for login CSRF / attacker-account session swap without proven High+ victim impact"},
		}, "finding_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID          int64                    `json:"finding_id"`
				BusinessIntent     *string                  `json:"business_intent"`
				PrerequisiteLedger *[]PrerequisiteLedgerRow `json:"prerequisite_ledger"`
				PureDoS            *bool                    `json:"pure_dos"`
				SelfOnlyState      *bool                    `json:"self_only_state"`
				SessionSwap        *bool                    `json:"session_swap"`
			}
			if err := json.Unmarshal(in, &a); err != nil || a.FindingID <= 0 {
				return actool.Errorf("finding_id is required"), nil
			}
			var override *findingReadinessOverrides
			if a.BusinessIntent != nil || a.PrerequisiteLedger != nil || a.PureDoS != nil || a.SelfOnlyState != nil || a.SessionSwap != nil {
				override = &findingReadinessOverrides{
					BusinessIntent: a.BusinessIntent,
					Prerequisites:  a.PrerequisiteLedger,
					PureDoS:        a.PureDoS,
					SelfOnlyState:  a.SelfOnlyState,
					SessionSwap:    a.SessionSwap,
				}
			}
			res, err := s.evaluateFindingReadinessByIDWithInputs(a.FindingID, override)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		})
}

// findingReadiness serves GET /api/findings/{id}/readiness so operators and the
// UI can inspect the deterministic pre-submit verdict before submitting to H1/Bugcrowd.
func (s *Server) findingReadiness(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	res, err := s.evaluateFindingReadinessByID(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// buildNeedsEvidenceHint renders the needs_evidence handoff. Kept as a wrapper
// around buildTriageFeedbackHint for callers that have no suggested next test.
func buildNeedsEvidenceHint(f *db.DBFinding, reason string, missing []string) string {
	return buildTriageFeedbackHint(f, db.FindingNeedsEvidence, reason, missing, "")
}

// clipTriageFeedbackText clips s to max runes with an ellipsis.
func clipTriageFeedbackText(s string, max int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= max {
		return string(r)
	}
	return strings.TrimSpace(string(r[:max])) + "..."
}

// buildTriageFeedbackHint renders the planner/worker handoff for a triage
// verdict that did not accept the finding. needs_evidence carries the exact
// proof items the triager asked for and the bounded next test it suggests;
// quarantined states the claim is closed and only a materially new mechanism /
// evidence source (the suggested test when given) justifies another dispatch.
func buildTriageFeedbackHint(f *db.DBFinding, verdict, reason string, missing []string, suggestedNextTest string) string {
	title := strings.TrimSpace(f.Name)
	if title == "" {
		title = strings.TrimSpace(f.VulnClass)
	}
	var b strings.Builder
	if verdict == db.FindingQuarantined {
		fmt.Fprintf(&b, "Triager quarantined finding #%d [%s] (%s): the claim is closed as not reportable.", f.ID, f.VulnClass, title)
	} else if verdict == db.FindingPrimitive {
		fmt.Fprintf(&b, "Triager kept finding #%d [%s] (%s) as a proven primitive: not yet reportable, but alive as a chain input.", f.ID, f.VulnClass, title)
	} else {
		fmt.Fprintf(&b, "Triager marked finding #%d [%s] (%s) as needs_evidence.", f.ID, f.VulnClass, title)
	}
	if len(missing) > 0 {
		b.WriteString(" Missing proof required to confirm: ")
		for i, item := range missing {
			if i >= 4 {
				break
			}
			if i > 0 {
				b.WriteString(" | ")
			}
			fmt.Fprintf(&b, "(%d) %s", i+1, strings.TrimSpace(item))
		}
		b.WriteString(".")
	} else if r := strings.TrimSpace(reason); r != "" {
		fmt.Fprintf(&b, " Reason: %s.", clipTriageFeedbackText(r, 300))
	}
	if s := strings.TrimSpace(suggestedNextTest); s != "" {
		fmt.Fprintf(&b, " Suggested next test: %s.", clipTriageFeedbackText(s, 300))
	}
	if verdict == db.FindingQuarantined {
		if strings.TrimSpace(suggestedNextTest) != "" {
			b.WriteString(" Do not re-dispatch the same claim as-is; only a bounded intent on the suggested next test (a materially new mechanism or evidence source) is worth another worker.")
		} else {
			b.WriteString(" Do not re-dispatch the same claim unless a materially new mechanism or evidence source appears.")
		}
	} else if verdict == db.FindingPrimitive {
		fmt.Fprintf(&b, " Keep this primitive alive: inventory what it yields (VALUE/ACCESS/FOOTHOLD) and the consumer that reads or trusts it, then dispatch a chain_lead escalation/continuation intent with escalation_finding_id=%d (or a materially new chain hypothesis) to bind higher impact; do not discard it because it is self-only or low today.", f.ID)
	} else {
		fmt.Fprintf(&b, " Dispatch a focused CANDIDATE prerequisite-first worker (tier=\"candidate_prereq\") to resolve this exact prerequisite/control first before any report polishing, bind it with bind_finding_traffic(finding_id=%d), or record a clean disproof listing every source checked.", f.ID)
	}
	out := b.String()
	if len(out) > 1400 {
		out = out[:1400] + "..."
	}
	return out
}

// buildFindingAcceptedHint renders the triager -> planner handoff for an accepted
// finding (status confirmed). It names the standalone finding and its exploration
// node, because the planner's prove_goal takes the finding NODE id as evidence_id.
func buildFindingAcceptedHint(f *db.DBFinding, hypothesis string) string {
	title := strings.TrimSpace(f.Name)
	if title == "" {
		title = strings.TrimSpace(f.VulnClass)
	}
	nodeID := int64(0)
	if f.NodeID != nil {
		nodeID = *f.NodeID
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Triager accepted finding #%d [%s] (%s) as confirmed (severity %s); it is deliverable evidence.", f.ID, f.VulnClass, title, f.Severity)
	if nodeID > 0 {
		fmt.Fprintf(&b, " If this finding satisfies an open goal's stated success criteria, call prove_goal(goal_id=<goal>, evidence_id=%d, reason=<why it proves the goal>). An open-ended hunt goal is not proven by one finding: close it only with exhausted=true after all open/running intents have drained and in-scope coverage is complete.", nodeID)
	} else {
		b.WriteString(" If this finding satisfies an open goal's stated success criteria, prove that goal; one finding does not prove an open-ended hunt goal.")
	}
	if h := strings.TrimSpace(hypothesis); h != "" {
		if len(h) > 240 {
			h = h[:240] + "..."
		}
		fmt.Fprintf(&b, " Escalation hypothesis for a possible next chain (optional, not needed for prove_goal): %s", h)
	}
	return b.String()
}

// notifyTaskFindingAccepted closes the triager -> planner feedback loop on the
// accept side: when the triager accepts a finding, emit one deduplicated hint into
// the owning task's exploration graph and wake its planner. Without this the
// planner was only woken on needs_evidence and could sit idle while a finding was
// already deliverable as prove_goal evidence.
func (s *Server) notifyTaskFindingAccepted(ctx context.Context, f *db.DBFinding, hypothesis string) {
	if s == nil || s.m == nil || s.m.pg == nil || f == nil || f.TaskID == nil || *f.TaskID <= 0 {
		return
	}
	// T082: acceptance is an improved outcome for lessons injected on this task.
	if f.TaskID != nil && *f.TaskID > 0 {
		ref := f.ID
		_, _ = s.m.pg.RecordTaskFindingLessonOutcome(ctx, *f.TaskID, f.ID, db.LessonOutcomeImproved, "finding_accepted", &ref, false, "triager")
	}
	// The accepted-triage path writes the cold-acceptance binding atomically
	// with the status transition (SetFindingTriageWithEvidenceForColdAcceptance).
	// Binding here as a best-effort afterthought could stamp a stale packet and
	// is deliberately not done.
	taskID := *f.TaskID
	var expID int64
	if err := s.m.pg.QueryRowContext(ctx, `SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil || expID <= 0 {
		// Still wake the planner even if the hint cannot be stored: status is
		// already confirmed in the database.
		if t, ok := s.m.Task(fmt.Sprintf("%d", taskID)); ok && t != nil {
			t.Notify()
		}
		return
	}
	dedup := fmt.Sprintf("triage_accepted|f%d|ev%d", f.ID, f.EvidenceVersion)
	var existing int
	if err := s.m.pg.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' AND payload->>'dedup_key'=$2`, expID, dedup).Scan(&existing); err != nil {
		log.Printf("[triage] exploration %d: accepted hint dedup check (%s): %v", expID, dedup, err)
	}
	if existing > 0 {
		return
	}
	nodeID := int64(0)
	if f.NodeID != nil {
		nodeID = *f.NodeID
	}
	text := buildFindingAcceptedHint(f, hypothesis)
	_, _ = s.m.pg.Exploration(expID).AddNode(db.KindHint, map[string]any{
		"text":                  text,
		"dedup_key":             dedup,
		"finding_id":            f.ID,
		"finding_node_id":       nodeID,
		"evidence_version":      f.EvidenceVersion,
		"triage_status":         "accepted",
		"severity":              f.Severity,
		"escalation_hypothesis": strings.TrimSpace(hypothesis),
	}, 0, "active", "triager", nil)
	if t, ok := s.m.Task(fmt.Sprintf("%d", taskID)); ok && t != nil {
		t.Notify()
	}
}

// rearmFindingTriageAfterEvidence puts a finding that was waiting for proof back
// in triage once new evidence is attached: the guarded status transition lives in
// db.ReopenFindingForEvidence (only needs_evidence/needs_review become pending), so
// duplicate binds or binds on pending/confirmed findings never loop. The triager
// run is enqueued through the same trigger queue the report_finding trigger uses.
// source identifies what was attached ("bind", "receipt"); together with the
// finding's evidence_version it forms the re-arm dedup key recorded as a graph
// hint, so repeated fires for the same evidence state are suppressed.
func (s *Server) rearmFindingTriageAfterEvidence(ctx context.Context, findingID int64, source string) bool {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return false
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		log.Printf("[triage] finding %d: load for triage re-arm: %v", findingID, err)
		return false
	}
	// Fast path: only a finding waiting for proof can be re-armed. The guarded
	// transition in ReopenFindingForEvidence repeats this check under the row lock.
	if f.Status != db.FindingNeedsEvidence && f.Status != db.FindingNeedsReview && f.Status != db.FindingPrimitive {
		return false
	}
	nodeID := int64(0)
	if f.NodeID != nil {
		nodeID = *f.NodeID
	}
	taskID := int64(0)
	if f.TaskID != nil {
		taskID = *f.TaskID
	}
	dedup := fmt.Sprintf("triage_rearm|f%d|ev%d|%s", f.ID, f.EvidenceVersion, source)
	var expID int64
	if taskID > 0 {
		_ = s.m.pg.QueryRowContext(ctx, `SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1`, taskID).Scan(&expID)
	}
	if expID > 0 {
		var existing int
		if err := s.m.pg.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' AND payload->>'dedup_key'=$2`, expID, dedup).Scan(&existing); err == nil && existing > 0 {
			return false
		}
	}
	from, reopened, err := s.m.pg.ReopenFindingForEvidence(ctx, findingID)
	if err != nil {
		log.Printf("[triage] finding %d: reopen after new evidence: %v", findingID, err)
		return false
	}
	if !reopened {
		return false
	}
	var taskDesc, taskGoal string
	if taskID > 0 {
		if err := s.m.pg.QueryRowContext(ctx, `SELECT COALESCE(description,''), COALESCE(goal,'') FROM tasks WHERE id=$1`, taskID).Scan(&taskDesc, &taskGoal); err != nil {
			log.Printf("[triage] finding %d: task %d context for re-arm: %v", findingID, taskID, err)
		}
	}
	msg := fmt.Sprintf("[Evidence re-arm: new evidence was just attached to finding #%d after triage marked it %s, so it is back in triage. Re-read its bound evidence and record the verdict now.]\n\n"+
		"finding_id=%d finding_node_id=%d task_id=%d evidence_version=%d\n\n%s", f.ID, from, f.ID, nodeID, taskID, f.EvidenceVersion, triagerToolCallMessage)
	title := fmt.Sprintf("triage re-arm · finding#%d ev%d", f.ID, f.EvidenceVersion)
	if taskID > 0 {
		title = fmt.Sprintf("triage re-arm · task#%d ev%d", taskID, f.EvidenceVersion)
	}
	enqueued := s.StartTriggeredRun("triager", title, msg, taskID, true, taskDesc, taskGoal)
	if !enqueued {
		log.Printf("[triage] finding %d reset to pending for triage re-arm, but the triager run was not enqueued (chat agent unavailable or trigger queue full)", findingID)
		return false
	}
	if expID > 0 {
		_, _ = s.m.pg.Exploration(expID).AddNode(db.KindHint, map[string]any{
			"text":             fmt.Sprintf("New evidence (evidence_version=%d, source=%s) was attached to finding #%d; triage was re-armed.", f.EvidenceVersion, source, f.ID),
			"dedup_key":        dedup,
			"finding_id":       f.ID,
			"finding_node_id":  nodeID,
			"evidence_version": f.EvidenceVersion,
			"rearm_source":     source,
		}, 0, "active", "system", nil)
	}
	return true
}

// notifyTaskNeedsEvidence closes the triager -> planner feedback loop: when
// triager marks a finding needs_evidence, emit one deduplicated structured hint
// into the owning task's exploration graph and wake its planner.
func (s *Server) notifyTaskNeedsEvidence(ctx context.Context, f *db.DBFinding, reason string, missing []string, suggestedNextTest string) {
	s.notifyTaskTriageFeedback(ctx, f, db.FindingNeedsEvidence, reason, missing, suggestedNextTest)
}

// notifyTaskQuarantined closes the same loop for a rejected finding: the planner
// gets the structured reason and the triager's suggested next test (if any) so a
// quarantined claim is closed rather than silently forgotten.
func (s *Server) notifyTaskQuarantined(ctx context.Context, f *db.DBFinding, reason string, missing []string, suggestedNextTest string) {
	s.notifyTaskTriageFeedback(ctx, f, db.FindingQuarantined, reason, missing, suggestedNextTest)
}

// notifyTaskPrimitive keeps a proven but not-yet-reportable effect alive as a
// chain input instead of letting the report gate close the exploration thread.
func (s *Server) notifyTaskPrimitive(ctx context.Context, f *db.DBFinding, reason string, missing []string, suggestedNextTest string) {
	s.notifyTaskTriageFeedback(ctx, f, db.FindingPrimitive, reason, missing, suggestedNextTest)
}

// triageFeedbackGeneration returns the finding's latest triage transition id.
// Status changes do not bump evidence_version, so without this generation a
// needs_evidence -> primitive -> needs_evidence round-trip would collide with
// the first hint's dedup key and reuse its already-acted disposition.
func triageFeedbackGeneration(pg *db.DB, findingID int64) int64 {
	var generation int64
	if pg == nil || findingID <= 0 {
		return 0
	}
	if err := pg.QueryRow(`SELECT COALESCE(MAX(id),0) FROM findings_events WHERE finding_id=$1 AND kind='triage'`, findingID).Scan(&generation); err != nil {
		log.Printf("[triage] finding %d: triage generation lookup: %v", findingID, err)
		return 0
	}
	return generation
}

func triageFeedbackDedupKeyWithGeneration(findingID, evidenceVersion int64, verdict string, generation int64) string {
	verdict = strings.ToLower(strings.TrimSpace(verdict))
	prefix := "triage_needs_evidence"
	switch verdict {
	case db.FindingQuarantined:
		prefix = "triage_quarantined"
	case db.FindingPrimitive:
		prefix = "triage_primitive"
	}
	return fmt.Sprintf("%s|f%d|ev%d|verdict=%s|g%d", prefix, findingID, evidenceVersion, verdict, generation)
}

func triageFeedbackDedupKey(pg *db.DB, findingID, evidenceVersion int64, verdict string) string {
	return triageFeedbackDedupKeyWithGeneration(findingID, evidenceVersion, verdict, triageFeedbackGeneration(pg, findingID))
}

// notifyTaskTriageFeedback writes the deduplicated triage-feedback hint into the
// owning task's graph (kind=hint, payload triage_feedback=true, verdict,
// missing_evidence, suggested_next_test, reason) and wakes the planner.
// graph_overview surfaces the active entries as the structured triage_feedback
// block, filtered by the finding's live status.
func (s *Server) notifyTaskTriageFeedback(ctx context.Context, f *db.DBFinding, verdict, reason string, missing []string, suggestedNextTest string) {
	if s == nil || s.m == nil || s.m.pg == nil || f == nil || f.TaskID == nil || *f.TaskID <= 0 {
		return
	}
	taskID := *f.TaskID
	var expID int64
	if err := s.m.pg.QueryRowContext(ctx, `SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil || expID <= 0 {
		return
	}
	generation := triageFeedbackGeneration(s.m.pg, f.ID)
	dedup := triageFeedbackDedupKeyWithGeneration(f.ID, f.EvidenceVersion, verdict, generation)
	var existing int
	// XC-12: a failed dedup scan reads as "not existing" and can duplicate
	// the hint — log with exploration + dedup key.
	if err := s.m.pg.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' AND payload->>'dedup_key'=$2`, expID, dedup).Scan(&existing); err != nil {
		log.Printf("[triage] exploration %d: hint dedup check (%s): %v", expID, dedup, err)
	}
	if existing > 0 {
		return
	}
	text := buildTriageFeedbackHint(f, verdict, reason, missing, suggestedNextTest)
	payload := map[string]any{
		"text":                text,
		"dedup_key":           dedup,
		"finding_id":          f.ID,
		"evidence_version":    f.EvidenceVersion,
		"triage_generation":   generation,
		"missing_evidence":    missing,
		"triage_feedback":     true,
		"verdict":             verdict,
		"suggested_next_test": strings.TrimSpace(suggestedNextTest),
		"reason":              clipTriageFeedbackText(reason, 400),
	}
	_, _ = s.m.pg.Exploration(expID).AddNode(db.KindHint, payload, 0, "active", "triager", nil)
	if t, ok := s.m.Task(fmt.Sprintf("%d", taskID)); ok && t != nil {
		t.Notify()
	}
}
