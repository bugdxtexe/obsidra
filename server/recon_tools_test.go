package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/recon"
)

type reconToolFixture struct {
	server *Server
	taskID int64
}

func newReconToolFixture(t *testing.T) reconToolFixture {
	t.Helper()
	manager, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("open isolated recon tool manager (%v) — skipping", err)
	}
	server := &Server{m: manager}
	task, err := manager.CreateTask("recon host tool test", "synchronous public run metadata", nil, 0, 0)
	if err != nil {
		manager.Close()
		t.Fatalf("create recon host tool task: %v", err)
	}
	taskID := mustTaskID(t, task.ID)
	oldResolve := agent.CurrentToolResolve()
	wireTools(manager.PG(), nil)
	server.seedReconTools()
	t.Cleanup(func() {
		agent.SetToolResolve(oldResolve)
		_ = manager.PG().DeleteTask(taskID)
		_, _ = manager.PG().Exec(`DELETE FROM tools WHERE key='recon_run'`)
		_ = manager.Close()
	})
	return reconToolFixture{server: server, taskID: taskID}
}

func coreToolNamed(tools []actool.CoreTool, name string) actool.CoreTool {
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	return nil
}

func TestReconRunToolVisibleAndBoundToWorker(t *testing.T) {
	fixture := newReconToolFixture(t)
	row, err := fixture.server.m.PG().GetTool("recon_run")
	if err != nil || row == nil {
		t.Fatalf("recon_run was not seeded into the discoverable catalog: row=%+v err=%v", row, err)
	}
	if !row.System || !row.Enabled || row.Deferred || !reflect.DeepEqual(row.Agents, []string{"worker"}) {
		t.Fatalf("recon_run default catalog binding = %+v", row)
	}
	tools, deferred := fixture.server.hostTools()
	if coreToolNamed(tools, "recon_run") == nil {
		t.Fatal("recon_run is absent from the production host-tool path")
	}
	if agents, ok := deferred["recon_run"]; ok {
		t.Fatalf("recon_run must not be deferred: %v", agents)
	}
	if got := coreToolNamed(agent.ToolResolve(t.Context(), "worker", tools), "recon_run"); got == nil {
		t.Fatal("default recon_run did not resolve for worker")
	}
	for _, agentKey := range []string{"mainagent", "planner", "auto", "pentest"} {
		if got := coreToolNamed(agent.ToolResolve(t.Context(), agentKey, tools), "recon_run"); got != nil {
			t.Errorf("recon_run leaked to %s", agentKey)
		}
	}
	updatedAgents, _ := json.Marshal([]string{"worker"})
	if err := fixture.server.m.PG().UpdateTool(row.Key, row.Description, row.Schema, updatedAgents, true); err != nil {
		t.Fatalf("enable recon_run through the production tool update: %v", err)
	}
	tools, deferred = fixture.server.hostTools()
	if agents, ok := deferred["recon_run"]; ok {
		t.Fatalf("enabled recon_run must not be deferred: %v", agents)
	}
	if got := coreToolNamed(agent.ToolResolve(t.Context(), "worker", tools), "recon_run"); got == nil {
		t.Fatal("enabled recon_run did not resolve through production ToolResolve")
	}
	if got := coreToolNamed(agent.ToolResolve(t.Context(), "planner", tools), "recon_run"); got != nil {
		t.Fatal("enabled recon_run leaked to unbound planner")
	}
}

func TestReconRunToolSynchronousPublicMetadataWithoutPromotion(t *testing.T) {
	fixture := newReconToolFixture(t)
	row, err := fixture.server.m.PG().GetTool("recon_run")
	if err != nil || row == nil {
		t.Fatalf("recon_run seed: %+v, %v", row, err)
	}
	agents, _ := json.Marshal([]string{"worker"})
	if err := fixture.server.m.PG().UpdateTool(row.Key, row.Description, row.Schema, agents, true); err != nil {
		t.Fatal(err)
	}
	var calls int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if got := r.URL.Query().Get("page"); got != "" {
			http.Error(w, "unexpected extra page", http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = io.WriteString(w, "{\"urlkey\":\"test,example)/tool.js\",\"timestamp\":\"20261119010102\",\"url\":\"/tool.js\",\"mime\":\"application/javascript\",\"mime-detected\":\"application/javascript\",\"status\":\"200\",\"digest\":\"TOOL-DIGEST\",\"length\":\"42\",\"offset\":\"10\",\"filename\":\"tool.warc.gz\",\"raw_body\":\"frontier-raw-secret\"}\n")
	}))
	defer upstream.Close()
	configured := fixture.server.reconTools(recon.Options{Client: upstream.Client(), CommonCrawlBaseURL: upstream.URL})
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: fixture.taskID})
	tool := coreToolNamed(agent.ToolResolve(ctx, "worker", configured), "recon_run")
	if tool == nil {
		t.Fatal("configured recon_run did not resolve through production ToolResolve")
	}
	result, err := tool.Call(ctx, json.RawMessage(`{"source":"commoncrawl","target":"https://EXAMPLE.test/root/","page_size":10}`), nil)
	if err != nil || result.IsError {
		t.Fatalf("synchronous recon_run failed: result=%q err=%v", result.Flatten(), err)
	}
	text := result.Flatten()
	if strings.Contains(text, "frontier-raw-secret") || strings.Contains(text, "raw_body") || strings.Contains(text, "TOOL-DIGEST") {
		t.Fatalf("recon_run output exposed raw source evidence instead of run metadata: %s", text)
	}
	var public map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &public); err != nil {
		t.Fatalf("recon_run output is not public JSON metadata: %v: %s", err, text)
	}
	allowed := map[string]bool{
		"id": true, "task_id": true, "source": true, "target": true, "status": true,
		"last_error": true, "cursor": true, "counts": true, "started_at": true,
		"finished_at": true, "created_at": true, "updated_at": true,
	}
	for key := range public {
		if !allowed[key] {
			t.Errorf("unexpected public recon_run field %q in %s", key, text)
		}
	}
	for _, key := range []string{"id", "task_id", "source", "target", "status", "cursor", "counts", "started_at", "finished_at"} {
		if _, ok := public[key]; !ok {
			t.Errorf("persisted run metadata omitted %q: %s", key, text)
		}
	}
	var run db.ReconRun
	if err := json.Unmarshal([]byte(text), &run); err != nil {
		t.Fatal(err)
	}
	if run.ID == 0 || run.TaskID == nil || *run.TaskID != fixture.taskID || run.Source != "commoncrawl" || run.Target != "example.test" || run.Status != "done" || run.FinishedAt == nil {
		t.Fatalf("returned run metadata does not match the synchronous run: %+v", run)
	}
	if calls != 1 {
		t.Fatalf("synchronous source made %d requests, want 1", calls)
	}
	persisted, err := fixture.server.m.PG().Recon().Current(&fixture.taskID, "commoncrawl", "example.test")
	if err != nil || persisted == nil || persisted.ID != run.ID || persisted.Status != "done" {
		t.Fatalf("returned run was not already persisted when tool returned: %+v, %v", persisted, err)
	}
	observations, err := fixture.server.m.PG().Recon().ListObservations(&fixture.taskID, "endpoint")
	if err != nil || len(observations) != 1 {
		t.Fatalf("source observations = %+v, %v", observations, err)
	}
	if observations[0].Canonical != "https://example.test/tool.js" || observations[0].Method != "" || observations[0].PromotedAssetID != nil {
		t.Fatalf("unvalidated source candidate changed promotion state: %+v", observations[0])
	}
	assets, err := fixture.server.m.Assets().CountByTask(fixture.taskID, "")
	if err != nil {
		t.Fatal(err)
	}
	if assets != 0 {
		t.Fatalf("recon_run promoted %d unvalidated assets", assets)
	}
}

func TestReconRunToolConfigurationFailuresReturnSafeToolErrors(t *testing.T) {
	fixture := newReconToolFixture(t)
	row, err := fixture.server.m.PG().GetTool("recon_run")
	if err != nil || row == nil {
		t.Fatal(err)
	}
	agents, _ := json.Marshal([]string{"worker"})
	if err := fixture.server.m.PG().UpdateTool(row.Key, row.Description, row.Schema, agents, true); err != nil {
		t.Fatal(err)
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: fixture.taskID})
	configured := fixture.server.reconTools(recon.Options{WaybackBaseURL: "://frontier-tool-secret"})
	tool := coreToolNamed(agent.ToolResolve(ctx, "worker", configured), "recon_run")
	result, err := tool.Call(ctx, json.RawMessage(`{"source":"wayback","target":"example.test"}`), nil)
	if err != nil || !result.IsError {
		t.Fatalf("configuration failure result = %q, %v", result.Flatten(), err)
	}
	if strings.Contains(result.Flatten(), "frontier-tool-secret") {
		t.Fatalf("configuration error echoed secret: %s", result.Flatten())
	}
	current, err := fixture.server.m.PG().Recon().Current(&fixture.taskID, "wayback", "example.test")
	if err != nil || current != nil {
		t.Fatalf("tool configuration failure persisted a run: %+v, %v", current, err)
	}
}
