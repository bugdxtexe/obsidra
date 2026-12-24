package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"obsidra/db"
	"obsidra/evidence"
)

type failingFindingRecorder struct{}

func (failingFindingRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, errors.New("fixture persistence failed")
}

func TestReportFindingOptionalTrafficWithoutCapture(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("TCP evidence", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	for _, refs := range []string{"", `,"traffic_refs":[]`, `,"traffic_refs":null`} {
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"TCP","severity":"low","summary":"verified TCP fixture","evidence":"command output proves the finding","conditions":"fixture service state","controls":"fixture baseline","observed":"command output proves the effect","inference":"fixture TCP weakness","unknowns":"other ports untested"`+refs+`}`), nil)
		if err != nil || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
			t.Fatalf("optional traffic rejected: %v %s", err, res.Flatten())
		}
		var out db.RecordedFinding
		if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out); err != nil {
			t.Fatal(err)
		}
		f, err := d.GetFinding(out.FindingID)
		if err != nil || f == nil || len(out.Traffic.Bindings) != 0 || f.Evidence != "command output proves the finding" {
			t.Fatalf("lost non-HTTP evidence: %+v %v", f, err)
		}
	}
	if notices != 3 {
		t.Fatalf("successful reports notified %d times", notices)
	}
}

func TestReportFindingAtomicContract(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("report contract", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	call := func(body string) string {
		t.Helper()
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	ts.SetFindingRecorder(failingFindingRecorder{})
	if got := call(`{"vulnclass":"TEST","summary":"fail","severity":"low","conditions":"c","controls":"b","observed":"o","inference":"i","unknowns":"u","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "persistence failed") {
		t.Fatal(got)
	}
	if notices != 0 || ts.writes.Findings != 0 {
		t.Fatal("notified before commit")
	}
	ts.SetFindingRecorder(nil)
	got := call(`{"vulnclass":"TEST","summary":"legacy report","severity":"low","conditions":"c","controls":"b","observed":"o","inference":"i","unknowns":"u"}`)
	lines := strings.SplitN(got, "\n", 2)
	if len(lines) != 2 {
		t.Fatal(got)
	}
	var out db.RecordedFinding
	if err = json.Unmarshal([]byte(lines[1]), &out); err != nil {
		t.Fatal(err)
	}
	if lines[0] != fmt.Sprintf("finding recorded: %d", out.NodeID) || out.FindingID <= 0 || notices != 1 {
		t.Fatal(got)
	}
	f, err := d.GetFinding(out.FindingID)
	if err != nil || f == nil || f.NodeID == nil || *f.NodeID != out.NodeID {
		t.Fatalf("wrong finding/node mapping: %+v %v", f, err)
	}
	if got = call(`{"vulnclass":"TEST","summary":"no storage","severity":"low","conditions":"c","controls":"b","observed":"o","inference":"i","unknowns":"u","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "not recorded") {
		t.Fatal(got)
	}
	if notices != 1 {
		t.Fatal("failed tool triggered reporter")
	}
}

// With automatic traffic binding off, report_finding must still validate and
// persist the cited hint node id so read-only reconciliation can restore the
// hint's structured traffic_refs later; the referenced traffic itself stays
// unbound. This exercises the real report_finding path (not a direct
// RecordFinding call).
func TestReportFindingPersistsEvidenceHintWhenBindingOff(t *testing.T) {
	old := CurrentFindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return false })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(old) })
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("hint provenance off", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	hintPayload := map[string]any{
		"text":         "handoff hint",
		"traffic_refs": []db.TrafficRef{{TrafficID: "exchange-1", Role: "proof", Note: "verified proof"}},
	}
	hintID, err := ts.ts.AddNode(db.KindHint, hintPayload, 0, "active", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"vulnclass":"IDOR","severity":"high","summary":"hint provenance off","evidence":"command output proves the finding","conditions":"fixture accounts","controls":"fixture baseline","observed":"command output","inference":"cross-account effect","unknowns":"other objects untested","evidence_hint_id":%d,"traffic_refs":[{"traffic_id":"exchange-1","role":"proof"}]}`, hintID)
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
	if err != nil || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
		t.Fatalf("report_finding with evidence_hint_id failed: %v %s", err, res.Flatten())
	}
	var out db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out); err != nil {
		t.Fatal(err)
	}
	if out.FindingID <= 0 || notices != 1 {
		t.Fatalf("finding not recorded/notified: %+v notices=%d", out, notices)
	}
	var stored int64
	if err := d.QueryRow(`SELECT COALESCE(evidence_hint_node_id,0) FROM findings WHERE id=$1`, out.FindingID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != hintID {
		t.Fatalf("evidence_hint_node_id = %d, want persisted hint %d", stored, hintID)
	}
	var bindings int
	if err := d.QueryRow(`SELECT count(*) FROM finding_traffic_bindings WHERE finding_id=$1`, out.FindingID).Scan(&bindings); err != nil {
		t.Fatal(err)
	}
	if bindings != 0 || len(out.Traffic.Bindings) != 0 {
		t.Fatalf("binding-off report bound traffic: db=%d out=%+v", bindings, out.Traffic.Bindings)
	}
	// Hint ownership is still enforced while binding is off: a hint from
	// another exploration cannot be persisted as provenance.
	otherExp, err := d.CreateExploration("other-exploration", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, otherExp) }()
	foreign, err := d.Exploration(otherExp).AddNode(db.KindHint, map[string]any{"text": "foreign"}, 0, "active", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	bad := fmt.Sprintf(`{"vulnclass":"IDOR","severity":"low","summary":"foreign hint","evidence":"x","conditions":"c","controls":"b","observed":"o","inference":"i","unknowns":"u","evidence_hint_id":%d}`, foreign)
	badRes, err := ts.addFinding().Call(t.Context(), json.RawMessage(bad), nil)
	// addFinding turns validation errors into an actool.Errorf result.
	if (err == nil || err.Error() == "") && !strings.Contains(badRes.Flatten(), "not a hint node") {
		t.Fatalf("foreign evidence_hint_id was not rejected: err=%v res=%s", err, badRes.Flatten())
	}
}
