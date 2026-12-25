package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestAppMemoryCaptureAndKeyStability(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ident := appFamilyIdentity(ts)
	if ident.AppKey == "" || ident.ProgramIdentity == "" || ident.AppFingerprint == "" {
		t.Fatalf("app family identity = %+v", ident)
	}
	// Generic normalization: dates/run ids/content hashes do not change the family key.
	a := appKeyFor("task:"+normalizeAppLabel("Console App 20261224-abcdef1234 r6"), normalizeAppLabel("Console App"))
	b := appKeyFor("task:"+normalizeAppLabel("Console App 20261225-fedcba9876 r7"), normalizeAppLabel("Console App"))
	if a != b {
		t.Fatalf("app key not stable across run/date tokens: %s vs %s", a, b)
	}
	res, err := ts.appMemory().Call(context.Background(), json.RawMessage(`{"action":"capture","notes":["saw order route"],"known_routes":["GET api.test /orders/{id}"]}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("app_memory capture: %v %s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"saved":true`) {
		t.Fatalf("capture did not report save: %s", res.Flatten())
	}
	st, err := d.GetAppResearchState(context.Background(), ident.AppKey)
	if err != nil || st == nil {
		t.Fatalf("stored state: %+v err=%v", st, err)
	}
	if st.LastTaskID != taskID || len(st.KnownRoutes) != 1 || st.KnownRoutes[0] != "GET api.test /orders/{id}" || len(st.Notes) != 1 {
		t.Fatalf("captured state = %+v", st)
	}
	get, err := ts.appMemory().Call(context.Background(), json.RawMessage(`{"action":"get"}`), nil)
	if err != nil || get.IsError || !strings.Contains(get.Flatten(), "saw order route") {
		t.Fatalf("app_memory get: %v %s", err, get.Flatten())
	}
	block := ts.graphOverviewData()["app_research_state"].(map[string]any)
	if block["app_key"] != ident.AppKey || block["state_found"] != true {
		t.Fatalf("graph_overview app_research_state = %+v", block)
	}
}

func TestCaptureAppResearchStateForTaskAutomaticSnapshot(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ident := appFamilyIdentity(ts)
	if ident.AppKey == "" {
		t.Fatal("fixture app key missing")
	}
	if err := CaptureAppResearchStateForTask(context.Background(), d, taskID); err != nil {
		t.Fatal(err)
	}
	st, err := d.GetAppResearchState(context.Background(), ident.AppKey)
	if err != nil || st == nil {
		t.Fatalf("automatic snapshot not persisted: %+v err=%v", st, err)
	}
	if st.LastTaskID != taskID || st.ProgramIdentity != ident.ProgramIdentity || st.AppFingerprint != ident.AppFingerprint {
		t.Fatalf("automatic snapshot identity = %+v", st)
	}
}
