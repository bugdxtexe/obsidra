package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

type capturingFindingRecorder struct{ in db.RecordFindingInput }

func (c *capturingFindingRecorder) Record(_ context.Context, in db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
	c.in = in
	return &db.RecordedFinding{FindingID: 7, NodeID: 42, Traffic: &db.FindingTraffic{FindingID: 7}}, nil
}

// Capture-off HTTP findings must be downgraded to needs_evidence instead of
// filing as confirmed on unverifiable evidence (AG-15). A nil capture
// resolver keeps the legacy permissive behavior for back-compat.
func TestReportFindingCaptureOffDowngradesHTTP(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("capture downgrade", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	call := func(captureFn func() bool, class string) (db.RecordFindingInput, string) {
		t.Helper()
		ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
		ts.taskID = task.ID
		rec := &capturingFindingRecorder{}
		ts.SetFindingRecorder(rec)
		if captureFn != nil {
			ts.SetCaptureEnabled(captureFn)
		}
		body := `{"vulnclass":"` + class + `","severity":"high","summary":"reflected xss","evidence":"curl output","conditions":"fixture state","controls":"fixture baseline","observed":"reflected payload","inference":"client-side execution","unknowns":"browser execution not tested"}`
		res, err := ts.addFinding().Call(context.Background(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return rec.in, res.Flatten()
	}

	if in, _ := call(nil, "xss"); in.Status != "" {
		t.Fatalf("nil capture resolver must keep legacy status, got %q", in.Status)
	}
	if in, out := call(func() bool { return false }, "xss"); in.Status != db.FindingNeedsEvidence || !strings.Contains(out, "needs_evidence") {
		t.Fatalf("capture-off HTTP finding must downgrade to needs_evidence, status=%q out=%s", in.Status, out)
	}
	if in, _ := call(func() bool { return false }, "tcp"); in.Status != "" {
		t.Fatalf("capture-off non-HTTP finding must not downgrade, got %q", in.Status)
	}
	if in, _ := call(func() bool { return true }, "xss"); in.Status != "" {
		t.Fatalf("capture-on HTTP finding must not downgrade, got %q", in.Status)
	}
}
