package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	actool "obsidra-sdk/tool"
	"obsidra/runctx"
)

func TestFindingSubmissionToolGateAndStatus(t *testing.T) {
	f := newAPIFixture(t)
	task, err := f.pg.CreateTask("test https://app.example.test for idor", "find vulnerabilities", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteTask(task.ID) })
	f1, err := f.pg.AddFinding(task.ID, 0, "idor", "Read another tenant's order", "high", "GET /api/orders/123 returns another tenant's order", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := f.pg.AddFinding(task.ID, 0, "IDOR", "Modify another tenant's order", "high", "PATCH /api/orders/456 lets an attacker change status", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: task.ID})

	call := func(raw string) (string, bool) {
		t.Helper()
		res, err := s.toolRecordFindingSubmission().Call(ctx, json.RawMessage(raw), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	if out, isErr := call(`{"finding_id":` + strconv.FormatInt(f1, 10) + `,"status":"submitted","external_id":"H1-100"}`); isErr {
		t.Fatalf("first submission must succeed: %s", out)
	}
	out, isErr := call(`{"finding_id":` + strconv.FormatInt(f2, 10) + `,"status":"submitted","external_id":"H1-101"}`)
	if !isErr || !strings.Contains(out, "root-cause gate") {
		t.Fatalf("second finding in the same root-cause cluster must be gated, got isErr=%v out=%s", isErr, out)
	}
	if out, isErr := call(`{"finding_id":` + strconv.FormatInt(f2, 10) + `,"status":"submitted","external_id":"H1-101","allow_duplicate_root_cause":true}`); isErr {
		t.Fatalf("explicit override must allow submission: %s", out)
	}
	if out, isErr := call(`{"finding_id":` + strconv.FormatInt(f1, 10) + `,"status":"accepted","external_id":"H1-100"}`); isErr {
		t.Fatalf("accepted transition must succeed: %s", out)
	}
	if out, isErr := call(`{"finding_id":` + strconv.FormatInt(f1, 10) + `,"status":"paid","external_id":"H1-100","payout":"USD 250"}`); isErr {
		t.Fatalf("paid transition must succeed: %s", out)
	}

	res, err := s.toolFindingSubmissionStatus().Call(ctx, json.RawMessage(`{"finding_id":`+strconv.FormatInt(f1, 10)+`}`), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), "USD 250") || !strings.Contains(res.Flatten(), "H1-100") {
		t.Fatalf("submission status missing latest lifecycle: %s", res.Flatten())
	}
	res, err = s.toolRootCauseClusters().Call(ctx, json.RawMessage(`{}`), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), "clusters") || !strings.Contains(res.Flatten(), strconv.FormatInt(f1, 10)) {
		t.Fatalf("root cause cluster tool output unexpected: %s", res.Flatten())
	}
}

func TestFindingSubmissionToolsRejectForeignTaskID(t *testing.T) {
	f := newAPIFixture(t)
	taskA, err := f.pg.CreateTask("task A", "goal A", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteTask(taskA.ID) })
	taskB, err := f.pg.CreateTask("task B", "goal B", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteTask(taskB.ID) })
	if _, err := f.pg.AddFinding(taskB.ID, 0, "idor", "Task B order read", "high", "GET /api/orders/1", "evidence", "worker", nil); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: taskA.ID})
	res, err := s.toolFindingSubmissionStatus().Call(ctx, json.RawMessage(`{"task_id":`+strconv.FormatInt(taskB.ID, 10)+`}`), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("finding_submission_status leaked foreign task B data: %s", res.Flatten())
	}
	res, err = s.toolRootCauseClusters().Call(ctx, json.RawMessage(`{"task_id":`+strconv.FormatInt(taskB.ID, 10)+`}`), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("root_cause_clusters leaked foreign task B data: %s", res.Flatten())
	}
	globalFinding, err := f.pg.AddFinding(0, 0, "idor", "Global order read", "high", "GET /api/global", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM findings WHERE id=$1`, globalFinding) })
	res, err = s.toolFindingSubmissionStatus().Call(ctx, json.RawMessage(`{"finding_id":`+strconv.FormatInt(globalFinding, 10)+`}`), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("finding_submission_status leaked unattached global finding: %s", res.Flatten())
	}
}

func TestFindingSubmissionRootCauseGateUsesLatestStatus(t *testing.T) {
	f := newAPIFixture(t)
	task, err := f.pg.CreateTask("test https://app.example.test for idor", "find vulnerabilities", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteTask(task.ID) })
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: task.ID})
	call := func(findingID int64, status, externalID string) (string, bool) {
		t.Helper()
		raw := map[string]any{"finding_id": findingID, "status": status}
		if externalID != "" {
			raw["external_id"] = externalID
		}
		b, _ := json.Marshal(raw)
		res, err := s.toolRecordFindingSubmission().Call(ctx, b, &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	addPair := func(id, class string) (int64, int64) {
		t.Helper()
		f1, err := f.pg.AddFinding(task.ID, 0, class, "Read another tenant's order "+id, "high", "GET /api/orders/"+id, "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		f2, err := f.pg.AddFinding(task.ID, 0, class, "Modify another tenant's order "+id, "high", "PATCH /api/orders/"+id, "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return f1, f2
	}

	// Withdrawn frees the cluster for a sibling.
	f1, f2 := addPair("101", "idor")
	if out, isErr := call(f1, "submitted", "H1-100"); isErr {
		t.Fatalf("submit f1: %s", out)
	}
	if out, isErr := call(f1, "withdrawn", ""); isErr {
		t.Fatalf("withdraw f1: %s", out)
	}
	if out, isErr := call(f2, "submitted", "H1-101"); isErr {
		t.Fatalf("sibling must be allowed after latest status withdrawn: %s", out)
	}

	// Rejected also frees the cluster.
	f3, f4 := addPair("201", "ssrf")
	if out, isErr := call(f3, "submitted", "H1-200"); isErr {
		t.Fatalf("submit f3: %s", out)
	}
	if out, isErr := call(f3, "rejected", "H1-200"); isErr {
		t.Fatalf("reject f3: %s", out)
	}
	if out, isErr := call(f4, "submitted", "H1-201"); isErr {
		t.Fatalf("sibling must be allowed after latest status rejected: %s", out)
	}

	// Resetting to ready after a real submission must be refused.
	f5, _ := addPair("301", "xss")
	if out, isErr := call(f5, "submitted", "H1-300"); isErr {
		t.Fatalf("submit f5: %s", out)
	}
	if out, isErr := call(f5, "ready", ""); !isErr || !strings.Contains(out, "cannot return to ready") {
		t.Fatalf("ready reset after submission must be refused, got isErr=%v out=%s", isErr, out)
	}
}
