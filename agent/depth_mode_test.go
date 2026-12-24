package agent

import (
	"strings"
	"testing"

	"obsidra/db"
)

func TestDepthIntentTierDefaults(t *testing.T) {
	cases := []struct {
		name string
		in   intentItem
		want IntentTier
	}{
		{"escalation", intentItem{EscalationFindingID: 7, Summary: "escalate the IDOR"}, TierChainLead},
		{"continuation", intentItem{ContinuationCheckpointID: 9, Summary: "resume hop 2"}, TierChainLead},
		{"followup", intentItem{FollowUpFindingID: 11, Summary: "follow the triager next test"}, TierChainLead},
		{"exploit kind", intentItem{Kind: "exploit", Summary: "chain the primitive"}, TierChainLead},
		{"standard promoted on depth", intentItem{Kind: "exploit", Tier: "standard", Summary: "chain"}, TierChainLead},
		{"scout promoted on depth", intentItem{EscalationFindingID: 3, Tier: "scout", Summary: "escalate"}, TierChainLead},
		{"alt vendor preserved", intentItem{EscalationFindingID: 3, Tier: "alt_vendor", Summary: "second opinion"}, TierAltVendor},
		{"candidate prereq preserved", intentItem{FollowUpFindingID: 4, Tier: "candidate_prereq", Summary: "prereq"}, TierCandidatePrereq},
		{"plain recon remains inferred", intentItem{Kind: "recon", Tier: "scout", Summary: "profile host"}, TierScout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			it := tc.in
			applyDepthIntentTier(&it)
			if got := NormalizeIntentTier(it.Tier); got != tc.want {
				t.Fatalf("tier = %q, want %q", it.Tier, tc.want)
			}
		})
	}
}

func TestDepthModeGuidanceAndDetection(t *testing.T) {
	if depthModeActive(nil) || depthModeActive(map[string]any{"depth_mode": map[string]any{"active": false}}) {
		t.Fatal("depth mode must be inactive without a confirmed finding")
	}
	if !depthModeActive(map[string]any{"depth_mode": map[string]any{"active": true}}) {
		t.Fatal("depth mode must be active when overview reports active")
	}
	for _, want := range []string{"chain_lead", "60–90", "record_chain_checkpoint", "Low/self-only", "up to 3"} {
		if !strings.Contains(depthModeGuidance, want) {
			t.Errorf("depthModeGuidance missing %q", want)
		}
	}
	for _, want := range []string{"record_chain_checkpoint", "60–90", "written conclusion"} {
		if !strings.Contains(tierGuidanceBlock(TierChainLead), want) {
			t.Errorf("chain_lead guidance missing %q", want)
		}
	}
}

func TestGraphOverviewDepthModeActivatesOnConfirmedFinding(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	if dm, _ := ts.graphOverviewData()["depth_mode"].(map[string]any); dm == nil || dm["active"] != false {
		t.Fatalf("fresh task depth_mode = %v, want active=false", dm)
	}
	nodeID, err := ts.ts.AddNode(db.KindFinding, map[string]any{"vulnclass": "idor", "severity": "high", "summary": "Cross-tenant read"}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(taskID, nodeID, "idor", "Cross-tenant read", "high", "summary", "evidence", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET status='confirmed', verification_status='verified' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	dm, _ := ts.graphOverviewData()["depth_mode"].(map[string]any)
	if dm == nil || dm["active"] != true || dm["required_tier"] != "chain_lead" || dm["max_escalation_attempts"] != 3 {
		t.Fatalf("confirmed finding depth_mode = %v", dm)
	}
}
