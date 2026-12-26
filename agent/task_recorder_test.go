package agent

import (
	"context"
	"testing"

	"obsidra/db"
)

type taskAwareFindingRecorder struct {
	attributed bool
	legacy     int
	strict     int
}

func (f *taskAwareFindingRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	f.legacy++
	return &db.RecordedFinding{FindingID: 1}, nil
}

func (f *taskAwareFindingRecorder) RecordForTask(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	f.strict++
	return &db.RecordedFinding{FindingID: 2}, nil
}

func (f *taskAwareFindingRecorder) RefsAttributedToTask(context.Context, int64, []db.TrafficRef) (bool, error) {
	return f.attributed, nil
}

func TestRecordFindingUsesStrictPathOnlyForAttributedTaskEvidence(t *testing.T) {
	f := &taskAwareFindingRecorder{attributed: true}
	ts := &ToolSet{taskID: 7, findingRecorder: f}
	if _, err := ts.recordFinding(context.Background(), db.RecordFindingInput{TaskID: 7}, []db.TrafficRef{{TrafficID: "owned"}}); err != nil {
		t.Fatal(err)
	}
	if f.strict != 1 || f.legacy != 0 {
		t.Fatalf("attributed evidence: strict=%d legacy=%d, want strict=1 legacy=0", f.strict, f.legacy)
	}
	f.attributed = false
	if _, err := ts.recordFinding(context.Background(), db.RecordFindingInput{TaskID: 7}, []db.TrafficRef{{TrafficID: "legacy-unowned"}}); err != nil {
		t.Fatal(err)
	}
	if f.strict != 1 || f.legacy != 1 {
		t.Fatalf("unowned legacy evidence: strict=%d legacy=%d, want strict=1 legacy=1", f.strict, f.legacy)
	}
}
