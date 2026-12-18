package agent

import (
	"context"
	"strings"
	"testing"

	"obsidra/db"
)

// Fingerprint dedup must consult the findings table's triage status. The
// exploration-node payload does not carry status, so using only payload status
// let a false-positive/quarantined/needs-evidence finding suppress a fresh
// re-filing of the same bug.
func TestAuditDismissedFindingDoesNotBlockFingerprint(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ctx := context.Background()
	task, err := d.CreateTask("audit dismissed dedup", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	exp := d.Exploration(task.ExplorationID)
	ts := NewToolSet(exp, "work#7")
	ts.taskID = task.ID
	stored, err := exp.RecordFinding(ctx, db.RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "idor", Name: "IDOR on invoice",
		Severity: "high", Summary: "GET https://audit-dedup-20261218.example.test/api/invoices/77 returns another tenant's invoice",
		Evidence: "bound proof", Worker: "work#7",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(stored.FindingID, db.FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	row, err := d.GetFinding(stored.FindingID)
	if err != nil || row == nil {
		t.Fatalf("load finding: %+v %v", row, err)
	}
	cand := db.RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "idor", Name: "IDOR re-filed after false positive",
		Severity: "high", Summary: "GET https://audit-dedup-20261218.example.test/api/invoices/88 returns another tenant's invoice",
		Evidence: "new proof", Worker: "work#7",
	}
	match, dup := ts.fingerprintDuplicateWithRefs(cand, nil)
	t.Logf("DB status=%q fingerprint duplicate=%v match=%+v", row.Status, dup, match)
	if dup {
		t.Fatalf("stored false_positive finding still blocks re-filing (dedup match=%+v)", match)
	}
}

// A resolvable proof-role traffic URL is an authoritative endpoint source
// even when the prose contains no URL or bare path. The proof-ref override
// must run before the prose decomposition rejects the input.
func TestAuditProofRefSuppliesMissingProseEndpoint(t *testing.T) {
	resolver := func(id string) (string, bool) {
		if id == "tx-proof" {
			return "https://app.example.test/api/invoices/77?expand=1", true
		}
		return "", false
	}
	in := db.RecordFindingInput{
		VulnClass: "idor", Name: "IDOR on invoice", Summary: "The bound proof response returned another tenant's invoice.",
		Evidence: "HTTP 200 with victim account fields in the body only", AssetIDs: []int64{42},
	}
	refs := []db.TrafficRef{{TrafficID: "tx-proof", Role: "proof"}}
	comp, ok := fingerprintComponentsWithRefs(in, refs, resolver)
	t.Logf("fingerprintComponentsWithRefs ok=%v comp=%+v", ok, comp)
	if !ok || !strings.Contains(comp.endpoint, "/api/invoices/{id}") || !strings.Contains(comp.endpoint, "params:expand") {
		t.Fatalf("proof-role URL did not supply endpoint: ok=%v endpoint=%q", ok, comp.endpoint)
	}
}
