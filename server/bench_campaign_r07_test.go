package server

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// R-07: the deterministic campaign's submitted findings expose the recorded
// privilege relation and proof modality, and precision remains measured, not
// silently lost because the stronger schema fields are absent.
func TestCampaignSubmittedFindingsCarryObservedRelationAndProofModality(t *testing.T) {
	pg := rsiTestOpenDB(t)
	runID := fmt.Sprintf("audit-r07-campaign-%d", time.Now().UnixNano())
	cleanupCampaignAudit(t, pg, runID)
	dir := t.TempDir()
	res, err := RunLocalBenchmarkCampaign(context.Background(), pg, LocalBenchmarkCampaignOptions{
		RunID: runID, ArtifactPath: filepath.Join(dir, "campaign.json"), DataDir: dir,
	})
	if err != nil {
		t.Fatalf("RunLocalBenchmarkCampaign: %v", err)
	}
	want := map[string]struct{ relation, modality string }{
		"idor":           {"cross_tenant", "differential"},
		"auth-bypass":    {"lower_role", "differential"},
		"business-logic": {"owner", "body"},
		"open-redirect":  {"unauthenticated", "header"},
	}
	if len(res.Snapshot.SubmittedFindings) != len(want) {
		t.Fatalf("submitted findings = %d, want %d", len(res.Snapshot.SubmittedFindings), len(want))
	}
	for _, sf := range res.Snapshot.SubmittedFindings {
		w, ok := want[sf.VulnClass]
		if !ok {
			t.Fatalf("unexpected submitted class %q", sf.VulnClass)
		}
		if sf.Relation != w.relation || sf.ProofModality != w.modality {
			t.Fatalf("R-07 %s submission relation=%q modality=%q, want %q/%q", sf.VulnClass, sf.Relation, sf.ProofModality, w.relation, w.modality)
		}
	}
	if res.Metrics.Precision == nil || *res.Metrics.Precision != 1 {
		t.Fatalf("R-07 campaign precision = %v, want 1", res.Metrics.Precision)
	}
}
