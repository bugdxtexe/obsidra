// Package bench implements the hidden-manifest First-Loss Funnel Evaluator and
// multi-tenant benchmark target server (OBSIDRA-FORENSIC-AUDIT.md §8 / P0 #1).
package bench

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
)

// LossStage names the exact boundary in the 10-stage hunting funnel where a
// ground-truth vulnerability or surface was first lost.
type LossStage string

const (
	StageNone              LossStage = "none"
	StageScope             LossStage = "scope"
	StageObserved          LossStage = "observed"
	StageCanonicalInput    LossStage = "canonical_input"
	StageMatrixCell        LossStage = "matrix_cell"
	StageIntent            LossStage = "intent"
	StageExecution         LossStage = "execution"
	StageObservation       LossStage = "observation"
	StageCandidateFinding  LossStage = "candidate_finding"
	StageVerifiedProof     LossStage = "verified_proof"
	StageDeliverableReport LossStage = "deliverable_report"
	// StageUnmeasured marks a bug whose funnel cannot be scored because a
	// required telemetry map was not collected; it is not a scope loss.
	StageUnmeasured LossStage = "unmeasured"
)

const (
	// GroundTruthManifestSchema identifies the versioned manifest envelope.
	GroundTruthManifestSchema = "obsidra.ground-truth-manifest/1"
	// DefaultGroundTruthCorpusID names the four-bug default target corpus.
	DefaultGroundTruthCorpusID = "obsidra-default-benchmark-target"
	// DefaultGroundTruthVersion is the content version for that corpus.
	DefaultGroundTruthVersion        = "2026-12-18.1"
	EvaluationStatusMeasured         = "measured"
	EvaluationStatusInsufficientData = "insufficient_data"
)

// SeededBug describes one ground-truth vulnerability in the benchmark manifest.
type SeededBug struct {
	ID               string `json:"id"`
	VulnClass        string `json:"vuln_class"`
	Authority        string `json:"authority"`
	Method           string `json:"method"`
	PathTemplate     string `json:"path_template"`
	ParamLocation    string `json:"param_location"`
	ParamName        string `json:"param_name"`
	RequiredRelation string `json:"required_relation,omitempty"`
	ProofModality    string `json:"proof_modality"` // body|header|redirect|oob|timing|differential
}

// RouteKey returns the canonical "<METHOD> <authority><path_template>" key.
func (b SeededBug) RouteKey() string {
	return strings.ToUpper(b.Method) + " " + strings.ToLower(b.Authority) + b.PathTemplate
}

// InputKey returns the canonical "<RouteKey>|<location>|<param_name>" key.
func (b SeededBug) InputKey() string {
	return b.RouteKey() + "|" + b.ParamLocation + "|" + b.ParamName
}

// MatrixCellKey returns the canonical "<RouteKey>|<required_relation>" key.
func (b SeededBug) MatrixCellKey() string {
	if b.RequiredRelation == "" {
		return ""
	}
	return b.RouteKey() + "|" + b.RequiredRelation
}

// GroundTruthManifest holds the authoritative denominator for a benchmark target.
type GroundTruthManifest struct {
	SchemaVersion string      `json:"schema_version"`
	CorpusID      string      `json:"corpus_id"`
	Version       string      `json:"version"`
	Digest        string      `json:"digest,omitempty"`
	Authority     string      `json:"authority"`
	Routes        []string    `json:"routes"`
	Inputs        []string    `json:"inputs"`
	MatrixCells   []string    `json:"matrix_cells"`
	SeededBugs    []SeededBug `json:"seeded_bugs"`
}

// GroundTruthManifestDigest is the SHA-256 of the manifest content excluding
// its digest field. Any denominator change therefore changes the report's
// corpus provenance instead of silently reusing an old label.
func GroundTruthManifestDigest(m GroundTruthManifest) string {
	m.Digest = ""
	raw, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// DefaultGroundTruthManifest returns the schema/corpus/digest-versioned
// ground-truth manifest for NewBenchmarkTargetHandler().
func DefaultGroundTruthManifest(authority string) GroundTruthManifest {
	if authority == "" {
		authority = "bench.example.test"
	}
	bugs := []SeededBug{
		{
			ID:               "BUG-1",
			VulnClass:        "idor",
			Authority:        authority,
			Method:           "GET",
			PathTemplate:     "/api/v2/invoices/{id}",
			ParamLocation:    "path",
			ParamName:        "invoices.{id}",
			RequiredRelation: "cross_tenant",
			ProofModality:    "differential",
		},
		{
			ID:               "BUG-2",
			VulnClass:        "auth-bypass",
			Authority:        authority,
			Method:           "POST",
			PathTemplate:     "/api/v2/admin/export",
			ParamLocation:    "json_path",
			ParamName:        "format",
			RequiredRelation: "lower_role",
			ProofModality:    "differential",
		},
		{
			ID:               "BUG-3",
			VulnClass:        "business-logic",
			Authority:        authority,
			Method:           "PATCH",
			PathTemplate:     "/api/v2/profile",
			ParamLocation:    "json_path",
			ParamName:        "role",
			RequiredRelation: "owner",
			ProofModality:    "body",
		},
		{
			ID:               "BUG-4",
			VulnClass:        "open-redirect",
			Authority:        authority,
			Method:           "GET",
			PathTemplate:     "/auth/callback",
			ParamLocation:    "query",
			ParamName:        "next",
			RequiredRelation: "unauthenticated",
			ProofModality:    "header",
		},
	}
	var routes, inputs, cells []string
	for _, b := range bugs {
		routes = append(routes, b.RouteKey())
		inputs = append(inputs, b.InputKey())
		if ck := b.MatrixCellKey(); ck != "" {
			cells = append(cells, ck)
		}
	}
	m := GroundTruthManifest{
		SchemaVersion: GroundTruthManifestSchema,
		CorpusID:      DefaultGroundTruthCorpusID,
		Version:       DefaultGroundTruthVersion,
		Authority:     authority,
		Routes:        routes,
		Inputs:        inputs,
		MatrixCells:   cells,
		SeededBugs:    bugs,
	}
	m.Digest = GroundTruthManifestDigest(m)
	return m
}

// SubmittedFinding represents one finding filed by an Obsidra campaign run.
type SubmittedFinding struct {
	VulnClass         string
	Authority         string
	Method            string
	PathTemplate      string
	ParamLocation     string
	ParamName         string
	Verified          bool
	DeliverableReport bool
	// Relation is the observed privilege/ownership relation that demonstrates
	// the bug (e.g. cross_tenant). It must match SeededBug.RequiredRelation.
	Relation string `json:"relation,omitempty"`
	// ProofModality is the accepted evidence kind (body, header, redirect,
	// oob, timing, differential). It must match SeededBug.ProofModality.
	ProofModality string `json:"proof_modality,omitempty"`
}

// CampaignSnapshot captures the observed state of one campaign across all 10 funnel stages.
type CampaignSnapshot struct {
	InScopeAuthorities    map[string]bool
	ObservedRoutes        map[string]bool
	CanonicalInputs       map[string]bool
	ExecutedMatrixCells   map[string]bool
	ScheduledIntents      map[string]bool
	ExecutedProbes        map[string]bool
	PersistedObservations map[string]bool
	CandidateFindings     map[string]bool
	VerifiedFindings      map[string]bool
	RenderedReports       map[string]bool
	SubmittedFindings     []SubmittedFinding
}

// BugFunnelTrace records whether a seeded bug was found and, if not, the first stage where it was lost.
type BugFunnelTrace struct {
	BugID          string    `json:"bug_id"`
	VulnClass      string    `json:"vuln_class"`
	FirstLossStage LossStage `json:"first_loss_stage"`
}

// EvaluationReport summarizes recall, precision, and first-loss counts for a campaign run.
type EvaluationReport struct {
	SurfaceRecall       float64           `json:"surface_recall"`
	InputRecall         float64           `json:"input_recall"`
	MatrixRecall        float64           `json:"matrix_recall"`
	VulnerabilityRecall float64           `json:"vulnerability_recall"`
	EvidenceRecall      float64           `json:"evidence_recall"`
	Precision           float64           `json:"precision"`
	Status              string            `json:"status"`
	MissingTelemetry    []string          `json:"missing_telemetry,omitempty"`
	CorpusID            string            `json:"corpus_id,omitempty"`
	ManifestVersion     string            `json:"manifest_version,omitempty"`
	ManifestDigest      string            `json:"manifest_digest,omitempty"`
	FirstLossByStage    map[LossStage]int `json:"first_loss_by_stage"`
	BugTraces           []BugFunnelTrace  `json:"bug_traces"`
}

// MarshalJSON encodes undefined (NaN/Inf) metrics as explicit JSON null so an
// insufficient-data report can be persisted instead of encoding/json failing.
func (r EvaluationReport) MarshalJSON() ([]byte, error) {
	optional := func(v float64) *float64 {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil
		}
		n := v
		return &n
	}
	stageCounts := r.FirstLossByStage
	if stageCounts == nil {
		stageCounts = map[LossStage]int{}
	}
	traces := r.BugTraces
	if traces == nil {
		traces = []BugFunnelTrace{}
	}
	return json.Marshal(struct {
		SurfaceRecall       *float64          `json:"surface_recall"`
		InputRecall         *float64          `json:"input_recall"`
		MatrixRecall        *float64          `json:"matrix_recall"`
		VulnerabilityRecall *float64          `json:"vulnerability_recall"`
		EvidenceRecall      *float64          `json:"evidence_recall"`
		Precision           *float64          `json:"precision"`
		Status              string            `json:"status"`
		MissingTelemetry    []string          `json:"missing_telemetry,omitempty"`
		CorpusID            string            `json:"corpus_id,omitempty"`
		ManifestVersion     string            `json:"manifest_version,omitempty"`
		ManifestDigest      string            `json:"manifest_digest,omitempty"`
		FirstLossByStage    map[LossStage]int `json:"first_loss_by_stage"`
		BugTraces           []BugFunnelTrace  `json:"bug_traces"`
	}{
		SurfaceRecall: optional(r.SurfaceRecall), InputRecall: optional(r.InputRecall),
		MatrixRecall: optional(r.MatrixRecall), VulnerabilityRecall: optional(r.VulnerabilityRecall),
		EvidenceRecall: optional(r.EvidenceRecall), Precision: optional(r.Precision),
		Status: r.Status, MissingTelemetry: r.MissingTelemetry, CorpusID: r.CorpusID,
		ManifestVersion: r.ManifestVersion, ManifestDigest: r.ManifestDigest,
		FirstLossByStage: stageCounts, BugTraces: traces,
	})
}

// EvaluateCampaign scores a campaign snapshot against a ground-truth manifest and
// identifies the exact first-loss stage for every missed vulnerability.
func EvaluateCampaign(manifest GroundTruthManifest, run CampaignSnapshot) EvaluationReport {
	rep := EvaluationReport{
		FirstLossByStage: map[LossStage]int{},
		MissingTelemetry: missingCampaignTelemetry(run),
		CorpusID:         manifest.CorpusID,
		ManifestVersion:  manifest.Version,
		ManifestDigest:   GroundTruthManifestDigest(manifest),
	}
	telemetryComplete := len(rep.MissingTelemetry) == 0
	rep.SurfaceRecall = ratioMatched(manifest.Routes, run.ObservedRoutes)
	rep.InputRecall = ratioMatched(manifest.Inputs, run.CanonicalInputs)
	rep.MatrixRecall = ratioMatched(manifest.MatrixCells, run.ExecutedMatrixCells)

	confirmedBugs := 0
	verifiedBugs := 0
	for _, bug := range manifest.SeededBugs {
		stage := firstLossForBug(bug, run)
		rep.FirstLossByStage[stage]++
		rep.BugTraces = append(rep.BugTraces, BugFunnelTrace{
			BugID:          bug.ID,
			VulnClass:      bug.VulnClass,
			FirstLossStage: stage,
		})
		if telemetryComplete && run.VerifiedFindings[bug.ID] {
			verifiedBugs++
		}
		if telemetryComplete && stage == StageNone {
			confirmedBugs++
		}
	}
	if len(manifest.SeededBugs) > 0 && telemetryComplete {
		rep.VulnerabilityRecall = float64(confirmedBugs) / float64(len(manifest.SeededBugs))
		rep.EvidenceRecall = float64(verifiedBugs) / float64(len(manifest.SeededBugs))
	} else {
		// IN-22/R-08: an empty denominator or an incomplete snapshot is
		// undefined (NaN; JSON null), never a free 1.0 or a fabricated 0.0.
		rep.VulnerabilityRecall = math.NaN()
		rep.EvidenceRecall = math.NaN()
	}

	rep.Precision = precisionOf(run.SubmittedFindings, manifest.SeededBugs)
	rep.Status = EvaluationStatusMeasured
	for _, v := range []float64{rep.SurfaceRecall, rep.InputRecall, rep.MatrixRecall, rep.VulnerabilityRecall, rep.EvidenceRecall, rep.Precision} {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			rep.Status = EvaluationStatusInsufficientData
			break
		}
	}
	return rep
}

// missingCampaignTelemetry distinguishes an uncollected field (nil map/slice)
// from a collector that measured zero observations (non-nil empty map/slice).
func missingCampaignTelemetry(run CampaignSnapshot) []string {
	missing := []string{}
	if run.InScopeAuthorities == nil {
		missing = append(missing, "in_scope_authorities")
	}
	if run.ObservedRoutes == nil {
		missing = append(missing, "observed_routes")
	}
	if run.CanonicalInputs == nil {
		missing = append(missing, "canonical_inputs")
	}
	if run.ExecutedMatrixCells == nil {
		missing = append(missing, "executed_matrix_cells")
	}
	if run.ScheduledIntents == nil {
		missing = append(missing, "scheduled_intents")
	}
	if run.ExecutedProbes == nil {
		missing = append(missing, "executed_probes")
	}
	if run.PersistedObservations == nil {
		missing = append(missing, "persisted_observations")
	}
	if run.CandidateFindings == nil {
		missing = append(missing, "candidate_findings")
	}
	if run.VerifiedFindings == nil {
		missing = append(missing, "verified_findings")
	}
	if run.RenderedReports == nil {
		missing = append(missing, "rendered_reports")
	}
	if run.SubmittedFindings == nil {
		missing = append(missing, "submitted_findings")
	}
	return missing
}

// precisionOf computes submission precision (IN-22): a submission counts as
// valid only when it is VERIFIED and matches a seeded bug on the FULL input
// key (route plus param location and name — a route-only match with the
// wrong parameter is a different bug). Submissions are deduplicated by bug
// ID (an unmatched submission by its own input key), so resubmitting the
// same finding cannot inflate the score. No submissions → NaN (undefined).
func precisionOf(submitted []SubmittedFinding, bugs []SeededBug) float64 {
	if len(submitted) == 0 {
		return math.NaN()
	}
	validBugs := map[string]bool{}
	distinctSubmitted := map[string]bool{}
	for _, sf := range submitted {
		if bug, ok := matchedSeededBug(sf, bugs); ok {
			validBugs[bug.ID] = true
			distinctSubmitted["bug:"+bug.ID] = true
		} else {
			distinctSubmitted["nomatch:"+sf.inputKey()+"|"+strings.ToLower(sf.VulnClass)] = true
		}
	}
	if len(distinctSubmitted) == 0 {
		return math.NaN()
	}
	return float64(len(validBugs)) / float64(len(distinctSubmitted))
}

// inputKey is a SubmittedFinding's canonical "<RouteKey>|<location>|<name>".
func (sf SubmittedFinding) inputKey() string {
	return strings.ToUpper(sf.Method) + " " + strings.ToLower(sf.Authority) + sf.PathTemplate +
		"|" + sf.ParamLocation + "|" + sf.ParamName
}

// matchedSeededBug returns the seeded bug a submission proves, if any:
// verified, same class, exact (case-sensitive) path/param coordinate, and the
// manifest's required privilege relation and proof modality (R-07). Method and
// authority are canonicalised; HTTP path and parameter case are significant.
func matchedSeededBug(sf SubmittedFinding, bugs []SeededBug) (SeededBug, bool) {
	if !sf.Verified {
		return SeededBug{}, false
	}
	for _, b := range bugs {
		if !strings.EqualFold(strings.TrimSpace(sf.VulnClass), strings.TrimSpace(b.VulnClass)) {
			continue
		}
		if sf.inputKey() != b.InputKey() {
			continue
		}
		if b.RequiredRelation != "" && !strings.EqualFold(strings.TrimSpace(sf.Relation), strings.TrimSpace(b.RequiredRelation)) {
			continue
		}
		if b.ProofModality != "" && !strings.EqualFold(strings.TrimSpace(sf.ProofModality), strings.TrimSpace(b.ProofModality)) {
			continue
		}
		return b, true
	}
	return SeededBug{}, false
}

func firstLossForBug(bug SeededBug, run CampaignSnapshot) LossStage {
	if run.InScopeAuthorities == nil {
		return StageUnmeasured
	}
	if !run.InScopeAuthorities[strings.ToLower(bug.Authority)] {
		return StageScope
	}
	if run.ObservedRoutes == nil {
		return StageUnmeasured
	}
	if !run.ObservedRoutes[bug.RouteKey()] {
		return StageObserved
	}
	if run.CanonicalInputs == nil {
		return StageUnmeasured
	}
	if !run.CanonicalInputs[bug.InputKey()] {
		return StageCanonicalInput
	}
	if ck := bug.MatrixCellKey(); ck != "" {
		if run.ExecutedMatrixCells == nil {
			return StageUnmeasured
		}
		if !run.ExecutedMatrixCells[ck] {
			return StageMatrixCell
		}
	}
	if run.ScheduledIntents == nil {
		return StageUnmeasured
	}
	if !run.ScheduledIntents[bug.ID] {
		return StageIntent
	}
	if run.ExecutedProbes == nil {
		return StageUnmeasured
	}
	if !run.ExecutedProbes[bug.ID] {
		return StageExecution
	}
	if run.PersistedObservations == nil {
		return StageUnmeasured
	}
	if !run.PersistedObservations[bug.ID] {
		return StageObservation
	}
	if run.CandidateFindings == nil {
		return StageUnmeasured
	}
	if !run.CandidateFindings[bug.ID] {
		return StageCandidateFinding
	}
	if run.VerifiedFindings == nil {
		return StageUnmeasured
	}
	if !run.VerifiedFindings[bug.ID] {
		return StageVerifiedProof
	}
	if run.RenderedReports == nil {
		return StageUnmeasured
	}
	if !run.RenderedReports[bug.ID] {
		return StageDeliverableReport
	}
	return StageNone
}

func ratioMatched(expected []string, observed map[string]bool) float64 {
	if len(expected) == 0 || observed == nil {
		// IN-22/R-08: an empty expected denominator or missing observation
		// telemetry is undefined (NaN; serialized as null), never 0 or 1.
		return math.NaN()
	}
	hits := 0
	for _, k := range expected {
		if observed[k] {
			hits++
		}
	}
	return float64(hits) / float64(len(expected))
}
