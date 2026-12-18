package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidra/bench"
	"obsidra/db"
	"obsidra/report"
)

// cleanupCampaignAudit removes the task and exploration an audit campaign run
// creates. The scratch PostgreSQL database is disposable, but the tests share
// it with the rest of the package suite, so leave no benchmark rows behind.
func cleanupCampaignAudit(t *testing.T, pg *db.DB, runID string) {
	t.Helper()
	t.Cleanup(func() {
		ctx := context.Background()
		rows, err := pg.QueryContext(ctx, `
SELECT id, exploration_id FROM tasks WHERE name=$1`, "benchmark-campaign:"+runID)
		if err != nil {
			t.Logf("cleanup campaign %s: list tasks: %v", runID, err)
			return
		}
		type taskRef struct{ id, expID int64 }
		var tasks []taskRef
		for rows.Next() {
			var r taskRef
			if err := rows.Scan(&r.id, &r.expID); err == nil {
				tasks = append(tasks, r)
			}
		}
		rows.Close()
		for _, task := range tasks {
			var snapshots []string
			srows, qerr := pg.QueryContext(ctx, `
SELECT DISTINCT b.snapshot_id
FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id
WHERE f.task_id=$1`, task.id)
			if qerr == nil {
				for srows.Next() {
					var id string
					if srows.Scan(&id) == nil {
						snapshots = append(snapshots, id)
					}
				}
				srows.Close()
			}
			if _, err := pg.ExecContext(ctx, `DELETE FROM findings WHERE task_id=$1`, task.id); err != nil {
				t.Logf("cleanup campaign %s: delete findings: %v", runID, err)
			}
			if _, err := pg.ExecContext(ctx, `DELETE FROM tasks WHERE id=$1`, task.id); err != nil {
				t.Logf("cleanup campaign %s: delete task: %v", runID, err)
			}
			if _, err := pg.ExecContext(ctx, `DELETE FROM explorations WHERE id=$1`, task.expID); err != nil {
				t.Logf("cleanup campaign %s: delete exploration: %v", runID, err)
			}
			if len(snapshots) > 0 {
				_, _ = pg.ExecContext(ctx, `
DELETE FROM traffic_evidence_snapshots s
WHERE s.id = ANY($1)
  AND NOT EXISTS (SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`, snapshots)
			}
		}
	})
}

func campaignMetricValue(t *testing.T, name string, v *float64, want float64) {
	t.Helper()
	if v == nil {
		t.Fatalf("%s = nil (%s status), want %.6f", name, "insufficient_data", want)
	}
	if *v != want {
		t.Fatalf("%s = %.6f, want %.6f", name, *v, want)
	}
}

func campaignTraceStages(t *testing.T, rep bench.EvaluationReport) map[string]bench.LossStage {
	t.Helper()
	out := map[string]bench.LossStage{}
	for _, tr := range rep.BugTraces {
		out[tr.BugID] = tr.FirstLossStage
	}
	return out
}

// R-01: one deterministic local campaign must produce real Obsidra records for
// every funnel stage, call EvaluateCampaign, and persist a JSON report. The
// snapshot must be derived from the database, not hand-built from the manifest.
func TestLocalBenchmarkCampaignMeasuresAndPersistsBenchmarkCorpus(t *testing.T) {
	pg := rsiTestOpenDB(t)
	runID := fmt.Sprintf("audit-campaign-%d", time.Now().UnixNano())
	cleanupCampaignAudit(t, pg, runID)
	dir := t.TempDir()
	artifactPath := filepath.Join(dir, "campaign-report.json")
	ctx := context.Background()

	res, err := RunLocalBenchmarkCampaign(ctx, pg, LocalBenchmarkCampaignOptions{
		RunID: runID, ArtifactPath: artifactPath, DataDir: dir,
	})
	if err != nil {
		t.Fatalf("RunLocalBenchmarkCampaign: %v", err)
	}
	if res == nil {
		t.Fatal("RunLocalBenchmarkCampaign returned nil result")
	}
	if res.Schema != BenchmarkCampaignArtifactSchema || res.Runner != LocalBenchmarkCampaignRunner {
		t.Fatalf("artifact identity = %q/%q, want %q/%q", res.Schema, res.Runner,
			BenchmarkCampaignArtifactSchema, LocalBenchmarkCampaignRunner)
	}
	if res.TaskID <= 0 || res.ExplorationID <= 0 {
		t.Fatalf("task=%d exploration=%d, want positive recorded ids", res.TaskID, res.ExplorationID)
	}
	manifest := bench.DefaultGroundTruthManifest("bench.example.test")
	if res.Corpus.ManifestSHA256 == "" || res.Corpus.GroundTruthBugs != 4 || len(res.Corpus.BugIDs) != 4 {
		t.Fatalf("corpus = %+v, want 4 disclosed-bug entries and a manifest digest", res.Corpus)
	}
	campaignMetricValue(t, "surface_recall", res.Metrics.SurfaceRecall, 1)
	campaignMetricValue(t, "input_recall", res.Metrics.InputRecall, 1)
	campaignMetricValue(t, "matrix_recall", res.Metrics.MatrixRecall, 1)
	campaignMetricValue(t, "vulnerability_recall", res.Metrics.VulnerabilityRecall, 1)
	campaignMetricValue(t, "evidence_recall", res.Metrics.EvidenceRecall, 1)
	campaignMetricValue(t, "precision", res.Metrics.Precision, 1)
	if res.Metrics.Status != "measured" {
		t.Fatalf("metrics status = %q, want measured", res.Metrics.Status)
	}
	if res.Requests == 0 || res.WallMS <= 0 {
		t.Fatalf("requests=%d wall_ms=%d, want real work and measured latency", res.Requests, res.WallMS)
	}
	if res.LLMCalls != 0 || res.CostUSD != nil {
		t.Fatalf("llm_calls=%d cost_usd=%v: deterministic local campaign must not claim an LLM or cost", res.LLMCalls, res.CostUSD)
	}

	for _, bug := range manifest.SeededBugs {
		for name, values := range map[string]map[string]bool{
			"observed_routes":       res.Snapshot.ObservedRoutes,
			"canonical_inputs":      res.Snapshot.CanonicalInputs,
			"executed_matrix_cells": res.Snapshot.ExecutedMatrixCells,
		} {
			key := map[string]string{
				"observed_routes":       bug.RouteKey(),
				"canonical_inputs":      bug.InputKey(),
				"executed_matrix_cells": bug.MatrixCellKey(),
			}[name]
			if !values[key] {
				t.Fatalf("%s missing %q for %s", name, key, bug.ID)
			}
		}
		for name, values := range map[string]map[string]bool{
			"scheduled_intents":      res.Snapshot.ScheduledIntents,
			"executed_probes":        res.Snapshot.ExecutedProbes,
			"persisted_observations": res.Snapshot.PersistedObservations,
			"candidate_findings":     res.Snapshot.CandidateFindings,
			"verified_findings":      res.Snapshot.VerifiedFindings,
			"rendered_reports":       res.Snapshot.RenderedReports,
		} {
			if !values[bug.ID] {
				t.Fatalf("%s missing %s", name, bug.ID)
			}
		}
	}
	if len(res.Snapshot.SubmittedFindings) != 4 {
		t.Fatalf("submitted findings = %d, want 4", len(res.Snapshot.SubmittedFindings))
	}
	for _, sf := range res.Snapshot.SubmittedFindings {
		if !sf.Verified || !sf.DeliverableReport {
			t.Fatalf("submitted finding not verified/delivered: %+v", sf)
		}
	}
	stages := campaignTraceStages(t, res.Evaluation)
	if len(stages) != 4 || res.Evaluation.FirstLossByStage[bench.StageNone] != 4 {
		t.Fatalf("bug traces=%v first_loss=%v, want all four bugs at stage none", stages, res.Evaluation.FirstLossByStage)
	}

	if got := report.Gate(res.RenderedReportMarkdown); !got.OK() {
		t.Fatalf("rendered report fails the deliverable gate: %v", got.Errors)
	}
	if strings.Contains(res.RenderedReportMarkdown, "Bearer token") {
		t.Fatal("rendered report leaked a benchmark bearer token")
	}
	if strings.Contains(res.RenderedReportMarkdown, "Authorization: Bearer") {
		t.Fatal("rendered report did not redact the Authorization header")
	}

	rows, err := pg.QueryContext(ctx, `
SELECT id, node_id, vulnclass, status, verification_status, poe_level, COALESCE(report,'')
FROM findings WHERE task_id=$1 ORDER BY id`, res.TaskID)
	if err != nil {
		t.Fatalf("read campaign findings: %v", err)
	}
	defer rows.Close()
	findingCount := 0
	for rows.Next() {
		findingCount++
		var id, nodeID int64
		var class, status, verification, body string
		var poe int
		if err := rows.Scan(&id, &nodeID, &class, &status, &verification, &poe, &body); err != nil {
			t.Fatalf("scan campaign finding: %v", err)
		}
		if status != db.FindingConfirmed || verification != db.VerificationVerified || poe < 3 || body == "" {
			t.Fatalf("finding %d (%s): status=%q verification=%q poe=%d report_len=%d", id, class, status, verification, poe, len(body))
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if findingCount != 4 {
		t.Fatalf("persisted findings = %d, want 4", findingCount)
	}
	var proofBindings, baselineBindings, observationCount, executedCells int
	if err := pg.QueryRowContext(ctx, `
SELECT count(*) FILTER (WHERE b.role='proof'), count(*) FILTER (WHERE b.role='baseline')
FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id WHERE f.task_id=$1`, res.TaskID).
		Scan(&proofBindings, &baselineBindings); err != nil {
		t.Fatalf("count evidence bindings: %v", err)
	}
	if proofBindings != 4 || baselineBindings != 4 {
		t.Fatalf("bound proof/baseline = %d/%d, want 4/4", proofBindings, baselineBindings)
	}
	if err := pg.QueryRowContext(ctx, `SELECT count(*) FROM observations WHERE task_id=$1`, res.TaskID).Scan(&observationCount); err != nil {
		t.Fatalf("count observations: %v", err)
	}
	if observationCount != res.Requests || observationCount == 0 {
		t.Fatalf("observations=%d requests=%d, want one persisted observation per executed probe", observationCount, res.Requests)
	}
	if err := pg.QueryRowContext(ctx, `SELECT count(*) FROM auth_matrix_cells WHERE task_id=$1 AND verdict <> 'untested'`, res.TaskID).Scan(&executedCells); err != nil {
		t.Fatalf("count executed matrix cells: %v", err)
	}
	if executedCells != 4 {
		t.Fatalf("executed matrix cells = %d, want 4", executedCells)
	}

	raw, err := os.ReadFile(artifactPath)
	if err != nil {
		t.Fatalf("read campaign artifact: %v", err)
	}
	var disk LocalBenchmarkCampaignResult
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatalf("campaign artifact is not valid JSON: %v", err)
	}
	if disk.Schema != BenchmarkCampaignArtifactSchema || disk.TaskID != res.TaskID || disk.RunID != runID {
		t.Fatalf("artifact header = %q task=%d run=%q", disk.Schema, disk.TaskID, disk.RunID)
	}
	campaignMetricValue(t, "artifact vulnerability_recall", disk.Metrics.VulnerabilityRecall, 1)
	campaignMetricValue(t, "artifact precision", disk.Metrics.Precision, 1)
	if len(disk.BugTraces) != 4 || disk.FirstLossByStage[string(bench.StageNone)] != 4 {
		t.Fatalf("artifact bug traces/first loss = %+v / %v", disk.BugTraces, disk.FirstLossByStage)
	}
	if !strings.Contains(disk.RenderedReportMarkdown, "## Findings") {
		t.Fatal("artifact did not persist the rendered deliverable report")
	}
	if strings.Contains(string(raw), "Bearer token") {
		t.Fatal("campaign artifact leaked a benchmark bearer token")
	}
}

// The snapshot must follow what is currently recorded in PostgreSQL. Withdrawing
// one proof and clearing one report must move exactly those bugs to the right
// first-loss stages; no snapshot map may be synthesized from the manifest.
func TestCampaignSnapshotBridgeReflectsRecordedVerificationAndReportState(t *testing.T) {
	pg := rsiTestOpenDB(t)
	runID := fmt.Sprintf("audit-campaign-state-%d", time.Now().UnixNano())
	cleanupCampaignAudit(t, pg, runID)
	dir := t.TempDir()
	ctx := context.Background()

	res, err := RunLocalBenchmarkCampaign(ctx, pg, LocalBenchmarkCampaignOptions{
		RunID: runID, ArtifactPath: filepath.Join(dir, "campaign-report.json"), DataDir: dir,
	})
	if err != nil {
		t.Fatalf("RunLocalBenchmarkCampaign: %v", err)
	}
	var businessID, businessNode, redirectID int64
	if err := pg.QueryRowContext(ctx, `SELECT id, node_id FROM findings WHERE task_id=$1 AND vulnclass='business-logic'`, res.TaskID).
		Scan(&businessID, &businessNode); err != nil {
		t.Fatalf("find business-logic finding: %v", err)
	}
	if err := pg.QueryRowContext(ctx, `SELECT id FROM findings WHERE task_id=$1 AND vulnclass='open-redirect'`, res.TaskID).
		Scan(&redirectID); err != nil {
		t.Fatalf("find open-redirect finding: %v", err)
	}
	if n, err := pg.SetFindingReportVersionByNodeID(ctx, businessNode, "", nil); err != nil || n != 1 {
		t.Fatalf("clear business-logic report: n=%d err=%v", n, err)
	}
	if err := pg.SetFindingVerification(redirectID, db.VerificationUnverified, 0, "audit test withdrew the proof assessment"); err != nil {
		t.Fatalf("downgrade open-redirect verification: %v", err)
	}

	manifest := bench.DefaultGroundTruthManifest("bench.example.test")
	snapshot, err := CollectBenchmarkCampaignSnapshot(ctx, pg, res.TaskID, manifest, res.RenderedReportMarkdown)
	if err != nil {
		t.Fatalf("CollectBenchmarkCampaignSnapshot: %v", err)
	}
	after := bench.EvaluateCampaign(manifest, snapshot)
	got := campaignTraceStages(t, after)
	want := map[string]bench.LossStage{
		"BUG-1": bench.StageNone,
		"BUG-2": bench.StageNone,
		"BUG-3": bench.StageDeliverableReport,
		"BUG-4": bench.StageVerifiedProof,
	}
	for id, stage := range want {
		if got[id] != stage {
			t.Fatalf("%s first-loss = %q, want %q (all traces %v)", id, got[id], stage, got)
		}
	}
	if snapshot.VerifiedFindings["BUG-4"] || !snapshot.CandidateFindings["BUG-4"] {
		t.Fatalf("BUG-4 candidate/verified = %v/%v, want true/false after verification withdrawal",
			snapshot.CandidateFindings["BUG-4"], snapshot.VerifiedFindings["BUG-4"])
	}
	if snapshot.RenderedReports["BUG-3"] || !snapshot.VerifiedFindings["BUG-3"] {
		t.Fatalf("BUG-3 verified/rendered = %v/%v, want true/false after report cleared",
			snapshot.VerifiedFindings["BUG-3"], snapshot.RenderedReports["BUG-3"])
	}
	if !snapshot.CandidateFindings["BUG-3"] || !snapshot.RenderedReports["BUG-4"] {
		t.Fatalf("unrelated evidence collapsed: candidate BUG-3=%v rendered BUG-4=%v",
			snapshot.CandidateFindings["BUG-3"], snapshot.RenderedReports["BUG-4"])
	}
	found := false
	for _, sf := range snapshot.SubmittedFindings {
		if sf.VulnClass == "open-redirect" {
			found = true
			if sf.Verified || !sf.DeliverableReport {
				t.Fatalf("open-redirect submission flags changed unexpectedly: %+v", sf)
			}
		}
	}
	if !found {
		t.Fatal("withdrawn open-redirect submission vanished from the snapshot")
	}
}
