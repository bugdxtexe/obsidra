// Package bench implements the hidden-manifest First-Loss Funnel Evaluator and
// multi-tenant benchmark target server (OBSIDRA-FORENSIC-AUDIT.md §8 / P0 #1).
package bench

import (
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
	Authority   string      `json:"authority"`
	Routes      []string    `json:"routes"`
	Inputs      []string    `json:"inputs"`
	MatrixCells []string    `json:"matrix_cells"`
	SeededBugs  []SeededBug `json:"seeded_bugs"`
}

// DefaultGroundTruthManifest returns the versioned ground-truth manifest for
// NewBenchmarkTargetHandler().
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
	return GroundTruthManifest{
		Authority:   authority,
		Routes:      routes,
		Inputs:      inputs,
		MatrixCells: cells,
		SeededBugs:  bugs,
	}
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
	FirstLossByStage    map[LossStage]int `json:"first_loss_by_stage"`
	BugTraces           []BugFunnelTrace  `json:"bug_traces"`
}

// EvaluateCampaign scores a campaign snapshot against a ground-truth manifest and
// identifies the exact first-loss stage for every missed vulnerability.
func EvaluateCampaign(manifest GroundTruthManifest, run CampaignSnapshot) EvaluationReport {
	rep := EvaluationReport{
		FirstLossByStage: map[LossStage]int{},
	}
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
		if run.VerifiedFindings[bug.ID] {
			verifiedBugs++
		}
		if stage == StageNone {
			confirmedBugs++
		}
	}
	if len(manifest.SeededBugs) > 0 {
		rep.VulnerabilityRecall = float64(confirmedBugs) / float64(len(manifest.SeededBugs))
		rep.EvidenceRecall = float64(verifiedBugs) / float64(len(manifest.SeededBugs))
	} else {
		// IN-22: an empty denominator is undefined (NaN), never a free 1.0 and
		// never a misleading 0.0 "scored nothing" — there was nothing to score.
		rep.VulnerabilityRecall = math.NaN()
		rep.EvidenceRecall = math.NaN()
	}

	rep.Precision = precisionOf(run.SubmittedFindings, manifest.SeededBugs)
	return rep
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
// verified, same class, and the full input key equal (IN-22).
func matchedSeededBug(sf SubmittedFinding, bugs []SeededBug) (SeededBug, bool) {
	if !sf.Verified {
		return SeededBug{}, false
	}
	for _, b := range bugs {
		if !strings.EqualFold(sf.VulnClass, b.VulnClass) {
			continue
		}
		if !strings.EqualFold(sf.inputKey(), b.InputKey()) {
			// EqualFold on the whole key also folds location/name case; the
			// route part is already canonicalised by inputKey()/RouteKey().
			continue
		}
		return b, true
	}
	return SeededBug{}, false
}

func firstLossForBug(bug SeededBug, run CampaignSnapshot) LossStage {
	if !run.InScopeAuthorities[strings.ToLower(bug.Authority)] {
		return StageScope
	}
	if !run.ObservedRoutes[bug.RouteKey()] {
		return StageObserved
	}
	if !run.CanonicalInputs[bug.InputKey()] {
		return StageCanonicalInput
	}
	if ck := bug.MatrixCellKey(); ck != "" && !run.ExecutedMatrixCells[ck] {
		return StageMatrixCell
	}
	if !run.ScheduledIntents[bug.ID] {
		return StageIntent
	}
	if !run.ExecutedProbes[bug.ID] {
		return StageExecution
	}
	if !run.PersistedObservations[bug.ID] {
		return StageObservation
	}
	if !run.CandidateFindings[bug.ID] {
		return StageCandidateFinding
	}
	if !run.VerifiedFindings[bug.ID] {
		return StageVerifiedProof
	}
	if !run.RenderedReports[bug.ID] {
		return StageDeliverableReport
	}
	return StageNone
}

func ratioMatched(expected []string, observed map[string]bool) float64 {
	if len(expected) == 0 {
		// IN-22: nothing expected → recall is undefined, not 1.0. (Note: NaN
		// makes encoding/json refuse to marshal the report; bench reports are
		// consumed in-process/by %v formatting, and an undefined score must
		// never masquerade as a perfect one.)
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
