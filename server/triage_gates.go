package server

import (
	"fmt"
	"regexp"
	"strings"

	"obsidra/db"
)

var (
	uuidPatternRe           = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	rateLimitOutcomeProofRe = regexp.MustCompile(`(?i)\b(voucher|coupon|gift.?card|promo.?code|redeemable|valid code|account compromised|account takeover|otp guessed|code guessed|valid credential|bypassed 2fa|bypassed mfa|hijacked)\b`)
	findingEndpointPathRe   = regexp.MustCompile(`(?i)(?:https?://[^\s"'<>]+|/(?:api|v[0-9]+|auth|oauth2?|admin|partner|graphql|trade|account|export|webhook)[A-Za-z0-9_./{}:-]*|[a-z0-9_-]+\.(?:com|net|org|io|test|example)(?:/[A-Za-z0-9_./{}:-]*)?)`)
	findingSignatureTokenRe = regexp.MustCompile(`[a-z][a-z0-9_-]{2,}`)
)

// findingRootCauseSignature extracts deterministic root-cause signals used to
// decide whether two differently-classed findings describe the same bug:
// affected endpoint/host paths, asset overlap, and overlapping mechanism
// tokens from title/summary/evidence (e.g. jwt + hs256 + pem).
var findingSignatureStopwords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "from": true, "that": true,
	"this": true, "into": true, "over": true, "under": true, "allows": true, "using": true,
	"via": true, "http": true, "https": true, "api": true, "v1": true, "v2": true,
	"target": true, "finding": true, "evidence": true, "report": true, "request": true,
	"response": true, "endpoint": true, "route": true, "server": true, "client": true,
	"account": true, "user": true, "users": true, "host": true, "path": true,
	"observed": true, "confirmed": true, "possible": true, "all": true, "not": true,
}

func findingSignatureText(f *db.DBFinding) string {
	if f == nil {
		return ""
	}
	return strings.Join([]string{f.VulnClass, f.Name, f.Summary, f.Evidence, f.Description}, " ")
}

func findingEndpointSignals(f *db.DBFinding) map[string]bool {
	out := map[string]bool{}
	if f == nil {
		return out
	}
	text := findingSignatureText(f)
	for _, m := range findingEndpointPathRe.FindAllString(text, -1) {
		m = strings.ToLower(strings.TrimRight(strings.TrimSpace(m), ".,;:)]}"))
		if i := strings.Index(m, "://"); i >= 0 {
			hostPath := m[i+3:]
			if j := strings.IndexByte(hostPath, '/'); j >= 0 {
				m = strings.TrimRight(hostPath[j:], "/")
			} else {
				m = hostPath
			}
		} else {
			m = strings.TrimRight(m, "/")
		}
		if len(m) >= 4 {
			out[m] = true
		}
	}
	return out
}

func findingMechanismTokens(f *db.DBFinding) map[string]bool {
	out := map[string]bool{}
	if f == nil {
		return out
	}
	text := strings.ToLower(findingSignatureText(f))
	for _, tok := range findingSignatureTokenRe.FindAllString(text, -1) {
		tok = strings.Trim(tok, "_-")
		if len(tok) < 3 || findingSignatureStopwords[tok] {
			continue
		}
		out[tok] = true
	}
	return out
}

// validateDuplicateRelationship replaces the old hard same-vulnclass gate.
// Same-class duplicates always pass (the triager still supplies duplicate_of);
// a differently-classed duplicate passes only when deterministic root-cause
// overlap is proven: a shared affected asset, a shared endpoint/host path, or
// >=2 overlapping mechanism tokens. Unrelated cross-class findings are refused
// with a specific reason.
func validateDuplicateRelationship(dup, canonical *db.DBFinding) error {
	if dup == nil || canonical == nil {
		return fmt.Errorf("canonical finding not found")
	}
	if dup.ID == canonical.ID {
		return fmt.Errorf("duplicate_of must not be the finding itself")
	}
	if strings.EqualFold(strings.TrimSpace(dup.VulnClass), strings.TrimSpace(canonical.VulnClass)) {
		return nil
	}
	sharedAssets := 0
	for _, a := range dup.AssetIDs {
		for _, b := range canonical.AssetIDs {
			if a > 0 && a == b {
				sharedAssets++
			}
		}
	}
	sharedEndpoints := 0
	epsA, epsB := findingEndpointSignals(dup), findingEndpointSignals(canonical)
	for p := range epsA {
		if epsB[p] {
			sharedEndpoints++
		}
	}
	// Generic tokens like "token" alone are not enough to merge different bug
	// classes; retain distinctive mechanism nouns and require at least two
	// shared signals, or one strong shared endpoint/asset.
	genericMech := map[string]bool{
		"token": true, "tokens": true, "key": true, "keys": true, "data": true,
		"access": true, "bypass": true, "attack": true, "attacker": true,
		"bug": true, "class": true, "security": true, "vulnerability": true,
		"read": true, "write": true, "export": true, "partner": true, "partners": true,
		"legacy": true, "public": true, "private": true, "default": true, "value": true,
	}
	sharedMech := 0
	toksA, toksB := findingMechanismTokens(dup), findingMechanismTokens(canonical)
	for tok := range toksA {
		if toksB[tok] && !genericMech[tok] {
			sharedMech++
		}
	}
	if sharedAssets > 0 || sharedEndpoints > 0 || sharedMech >= 2 {
		return nil
	}
	return fmt.Errorf("refusing duplicate across different vulnclasses (%q vs %q): no shared asset, shared endpoint, or >=2 overlapping root-cause mechanism tokens; report it separately or fix the class if it is the same root cause",
		dup.VulnClass, canonical.VulnClass)
}

func isPureDoSClass(vc string) bool {
	switch strings.ToLower(strings.TrimSpace(vc)) {
	case "denial-of-service", "dos", "account-lockout-dos", "resource-exhaustion", "resource-exhaustion-dos":
		return true
	}
	return false
}

// PrerequisiteLedgerRow records one attacker prerequisite required to reproduce a
// finding end-to-end (victim identifier, token, role, state, or interaction).
// Owning test accounts A & B proves the authorization mechanic, never attacker
// acquisition of victim B's opaque identifiers.
type PrerequisiteLedgerRow struct {
	Prerequisite    string `json:"prerequisite"`
	AcquisitionStep string `json:"acquisition_step,omitempty"`
	Status          string `json:"status"` // reachable | not_reachable | blocked
}

func validateAcceptPreconditions(ledger []PrerequisiteLedgerRow, businessIntent string) error {
	for i, row := range ledger {
		st := strings.ToLower(strings.TrimSpace(row.Status))
		switch st {
		case "reachable":
			continue
		case "not_reachable":
			return fmt.Errorf("cannot accept finding: prerequisite #%d (%s) is not_reachable from a real attacker starting state; route to needs_evidence (CANDIDATE prerequisite-first hunt) if acquisition paths remain untested, or quarantined if already exhausted", i+1, strings.TrimSpace(row.Prerequisite))
		case "blocked":
			return fmt.Errorf("cannot accept finding: prerequisite #%d (%s) is blocked; record the exact blocker and route to needs_evidence or needs_review instead of accepted", i+1, strings.TrimSpace(row.Prerequisite))
		default:
			return fmt.Errorf("invalid prerequisite_ledger[%d].status %q (must be reachable, not_reachable, or blocked)", i, row.Status)
		}
	}

	bi := strings.ToLower(strings.TrimSpace(businessIntent))
	switch bi {
	case "", "security_bug", "intended_but_overexposed":
		return nil
	case "intended_behavior":
		return fmt.Errorf("cannot accept finding: business_intent is intended_behavior; quarantine as intended product behavior instead of accepted")
	case "unclear":
		return fmt.Errorf("cannot accept finding: business_intent is unclear; research official product docs/UI or route to needs_evidence naming the exact intent question")
	default:
		return fmt.Errorf("invalid business_intent %q (must be security_bug, intended_but_overexposed, intended_behavior, or unclear)", businessIntent)
	}
}

func validateDuplicateConvergence(contribution string, uniqueFacts []string) error {
	c := strings.ToLower(strings.TrimSpace(contribution))
	switch c {
	case "", "none":
		return nil
	case "distinct_security_boundary":
		return fmt.Errorf("refusing duplicate: material_contribution=distinct_security_boundary indicates a separate root cause or trust boundary that must remain its own finding")
	case "strengthens_canonical":
		nonEmpty := 0
		for _, f := range uniqueFacts {
			if strings.TrimSpace(f) != "" {
				nonEmpty++
			}
		}
		if nonEmpty == 0 {
			return fmt.Errorf("material_contribution=strengthens_canonical requires at least one concrete entry in unique_material_facts")
		}
		return nil
	default:
		return fmt.Errorf("invalid material_contribution %q (must be none, strengthens_canonical, or distinct_security_boundary)", contribution)
	}
}

// SubmissionReadinessVerdict mirrors the four-state pre-submit gate
// (YES | NO | NOT_YET | CANNOT_DECIDE_SAFELY).
type SubmissionReadiness string

const (
	ReadinessYes                SubmissionReadiness = "YES"
	ReadinessNo                 SubmissionReadiness = "NO"
	ReadinessNotYet             SubmissionReadiness = "NOT_YET"
	ReadinessCannotDecideSafely SubmissionReadiness = "CANNOT_DECIDE_SAFELY"
)

const MaxTriagerReportWords = 1500

type SubmissionReadinessInput struct {
	VulnClass               string                  `json:"vuln_class"`
	Severity                string                  `json:"severity"`
	Report                  string                  `json:"report"`
	BusinessIntent          string                  `json:"business_intent,omitempty"`
	Prerequisites           []PrerequisiteLedgerRow `json:"prerequisites,omitempty"`
	PureDoS                 bool                    `json:"pure_dos,omitempty"`
	SessionSwap             bool                    `json:"session_swap,omitempty"`
	SelfOnlyState           bool                    `json:"self_only_state,omitempty"`
	HasEscalationHypothesis bool                    `json:"has_escalation_hypothesis,omitempty"`
	// MinSeverity is the configured submission floor (settings
	// submission_floor_min_severity: medium | low | info). Empty means the
	// default Medium. Access-control classes sit one step below it (see
	// effectiveSubmissionFloor).
	MinSeverity string `json:"min_severity,omitempty"`
}

// settingSubmissionFloor is the operator-configurable minimum honest severity
// accepted without an escalation hypothesis. Default "medium"; "low" and "info"
// lower the floor for the whole task.
const settingSubmissionFloor = "submission_floor_min_severity"

// normalizeSubmissionFloor canonicalises the configured floor. Empty is the
// default medium; unknown values are rejected so a typo cannot silently lower
// or raise the floor.
func normalizeSubmissionFloor(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "medium":
		return "medium", true
	case "low":
		return "low", true
	case "info", "informational":
		return "info", true
	}
	return "", false
}

// severityRank orders honest severity levels; unknown/empty returns -1 so an
// unrecognised severity keeps the historical behaviour (not floor-blocked here).
func submissionSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "info", "informational":
		return 0
	case "low":
		return 1
	case "medium", "moderate":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	}
	return -1
}

// isAccessControlVulnClass reports whether a vulnerability class belongs to the
// access-control family: IDOR/BOLA, BFLA, authz/auth-bypass, tenant isolation,
// privilege escalation. These are the classes whose proven cross-tenant read or
// state change must be recorded even at honest Low severity instead of being
// quarantined as "below floor".
func isAccessControlVulnClass(vc string) bool {
	switch strings.ToLower(strings.TrimSpace(vc)) {
	case "idor", "bola", "bfla", "auth-bypass", "authz", "authorization",
		"broken-access-control", "access-control", "tenant-isolation",
		"privilege-escalation", "auth":
		return true
	}
	return false
}

// effectiveSubmissionFloor returns the minimum honest severity accepted for a
// finding of class vc, given the configured global floor. Access-control
// classes sit one step lower: medium -> low, low -> info.
func effectiveSubmissionFloor(configured, vc string) string {
	floor, ok := normalizeSubmissionFloor(configured)
	if !ok {
		floor = "medium"
	}
	if !isAccessControlVulnClass(vc) {
		return floor
	}
	switch floor {
	case "medium":
		return "low"
	case "low":
		return "info"
	}
	return floor
}

// submissionFloorMinSeverity reads the configured submission floor from
// settings, defaulting to medium when unset, unreadable or invalid.
func (s *Server) submissionFloorMinSeverity() string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "medium"
	}
	v, ok, err := s.m.pg.GetSetting(settingSubmissionFloor)
	if err != nil || !ok {
		return "medium"
	}
	if f, ok := normalizeSubmissionFloor(v); ok {
		return f
	}
	return "medium"
}

type SubmissionReadinessResult struct {
	Verdict     SubmissionReadiness `json:"verdict"`
	FloorReason string              `json:"floor_reason,omitempty"`
	WordCount   int                 `json:"word_count"`
	Blockers    []string            `json:"blockers,omitempty"`
	Warnings    []string            `json:"warnings,omitempty"`
}

// EvaluateSubmissionReadiness runs deterministic researcher submission-floor and
// quality checks on a report before submission without altering honest technical
// severity.
func EvaluateSubmissionReadiness(in SubmissionReadinessInput) SubmissionReadinessResult {
	res := SubmissionReadinessResult{
		Verdict:   ReadinessYes,
		WordCount: len(strings.Fields(in.Report)),
	}
	sev := strings.ToLower(strings.TrimSpace(in.Severity))
	rawVC := strings.ToLower(strings.TrimSpace(in.VulnClass))
	vc := db.NormalizeIntentClass(rawVC)
	if vc == "" {
		vc = rawVC
	}

	if in.PureDoS || isPureDoSClass(rawVC) || isPureDoSClass(vc) {
		res.Verdict = ReadinessNo
		res.FloorReason = "pure_dos_rejected"
		res.Blockers = append(res.Blockers, "pure denial-of-service/lockout/flooding without independent non-DoS impact is rejected by researcher submission policy")
		return res
	}
	if in.SelfOnlyState {
		res.Verdict = ReadinessNo
		res.FloorReason = "self_only_state_no_downstream_consumer"
		res.Blockers = append(res.Blockers, "self-only state modification without a proven downstream trust consumer is below submission floor")
		return res
	}
	if in.SessionSwap && sev != "high" && sev != "critical" {
		res.Verdict = ReadinessNo
		res.FloorReason = "session_swap_below_researcher_floor"
		res.Blockers = append(res.Blockers, "login CSRF / attacker-account session swap is not ATO and requires a proven Medium+ post-swap victim consequence")
		return res
	}
	if strings.ToLower(strings.TrimSpace(in.BusinessIntent)) == "intended_behavior" {
		res.Verdict = ReadinessNo
		res.FloorReason = "intended_behavior"
		res.Blockers = append(res.Blockers, "behavior matches documented public/intended product functionality")
		return res
	}
	for _, row := range in.Prerequisites {
		st := strings.ToLower(strings.TrimSpace(row.Status))
		if st == "not_reachable" {
			res.Verdict = ReadinessNo
			res.FloorReason = "prerequisite_not_reachable"
			res.Blockers = append(res.Blockers, fmt.Sprintf("attacker prerequisite %q is not reachable from attacker starting state", row.Prerequisite))
			return res
		}
		if st == "blocked" {
			res.Verdict = ReadinessCannotDecideSafely
			res.FloorReason = "prerequisite_blocked"
			res.Blockers = append(res.Blockers, fmt.Sprintf("prerequisite %q is blocked by safety, scope, or external validation constraint", row.Prerequisite))
			return res
		}
	}
	// Submission floor: default Medium, configurable via
	// settings.submission_floor_min_severity. Access-control classes (IDOR/BOLA,
	// BFLA, authz/auth-bypass, tenant isolation) sit one step below the
	// configured floor, so a proven cross-tenant read or state change at honest
	// Low severity is recorded instead of quarantined as "below floor".
	if floor := effectiveSubmissionFloor(in.MinSeverity, vc); submissionSeverityRank(sev) >= 0 && submissionSeverityRank(sev) < submissionSeverityRank(floor) {
		floorLabel := strings.ToUpper(floor[:1]) + floor[1:]
		if in.HasEscalationHypothesis {
			res.Verdict = ReadinessNotYet
			res.FloorReason = "below_medium_pending_escalation"
			if floor != "medium" {
				res.FloorReason = "below_configured_floor_pending_escalation"
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("severity %q is below the %s submission floor; queued for escalation chaining before external submission", sev, floorLabel))
		} else {
			res.Verdict = ReadinessNo
			res.FloorReason = "below_medium_submission_floor"
			if floor != "medium" {
				res.FloorReason = "below_configured_submission_floor"
			}
			res.Blockers = append(res.Blockers, fmt.Sprintf("final honest severity %q is below the %s submission floor", sev, floorLabel))
			return res
		}
	}
	if vc == "ssrf" && sev != "high" && sev != "critical" {
		if in.HasEscalationHypothesis {
			res.Verdict = ReadinessNotYet
			res.FloorReason = "ssrf_pending_escalation"
			res.Warnings = append(res.Warnings, fmt.Sprintf("SSRF severity %q is below High/Critical submission floor; escalate internal/IMDS/file impact before submitting", sev))
		} else {
			res.Verdict = ReadinessNo
			res.FloorReason = "ssrf_below_researcher_floor"
			res.Blockers = append(res.Blockers, fmt.Sprintf("SSRF final technical severity %q is below the High/Critical researcher SSRF submission floor", sev))
			return res
		}
	}

	if res.WordCount == 0 {
		res.Verdict = ReadinessNotYet
		res.Blockers = append(res.Blockers, "report body is empty")
		return res
	}
	if strings.ToLower(strings.TrimSpace(in.BusinessIntent)) == "unclear" {
		res.Verdict = ReadinessNotYet
		res.Blockers = append(res.Blockers, "business intent is unclear; check official product documentation and public UI first")
		return res
	}
	if (rawVC == "insufficient-anti-automation" || vc == "insufficient-anti-automation") && !rateLimitOutcomeProofRe.MatchString(in.Report) {
		res.Verdict = ReadinessNotYet
		res.FloorReason = "rate_limit_hardening_miss"
		res.Blockers = append(res.Blockers, "rate-limit / anti-automation gap without demonstrated compromise or low-entropy redeemable value extraction is a hardening miss")
	}
	if (vc == "idor" || vc == "auth-bypass") && len(in.Prerequisites) == 0 && uuidPatternRe.MatchString(in.Report) {
		res.Warnings = append(res.Warnings, "Owned-test-account trap check: report references a UUID; confirm attacker-reachable UUID acquisition in prerequisite_ledger rather than copying from Account B")
	}
	if res.WordCount > MaxTriagerReportWords {
		if res.Verdict == ReadinessYes {
			res.Verdict = ReadinessNotYet
		}
		res.Warnings = append(res.Warnings, fmt.Sprintf("report is %d words (hard max %d; target 500-1000 words — compress lab metadata out of Summary/Impact)", res.WordCount, MaxTriagerReportWords))
	}
	return res
}
