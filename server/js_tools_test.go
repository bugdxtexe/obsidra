package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	neturl "net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	pgdb "obsidra/db"
	"obsidra/jsanalysis"
	"obsidra/traffic"
)

// The integration contract under test (Phase 2 Task 6): the built-in
// js_pipeline host tool owns one synchronous export -> analyze -> persist ->
// promote run for the current RunInfo task, selects inputs only from recorded
// traffic or the current task's own JavaScript manifest, keeps raw bodies and
// secret values out of every public result, and stays idempotent across
// repeated runs, archive restore, and hostile source pointers.

const jsPipelineSecretCanary = "AIza" + "aB1_aB1_aB1_aB1_aB1_aB1_aB1_aB1_" + "xyz"

type jsPipelineFixture struct {
	server   *Server
	manager  *Manager
	taskID   int64
	expID    int64
	intentID int64
	baseHost string
}

func newJSPipelineFixture(t *testing.T, withTraffic bool) *jsPipelineFixture {
	t.Helper()
	if _, _, err := pgdb.DSN(); err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	manager, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("open isolated js pipeline manager: %v", err)
	}
	if withTraffic {
		tr, trafficErr := traffic.Open(filepath.Join(manager.dir, "traffic"), ":0")
		if trafficErr != nil {
			_ = manager.Close()
			t.Fatalf("open traffic recording store: %v", trafficErr)
		}
		manager.traffic = tr
	}
	task, err := manager.CreateTask("js pipeline host tool test", "synchronous JavaScript analysis pipeline", nil, 0, 0)
	if err != nil {
		_ = manager.Close()
		t.Fatalf("create js pipeline task: %v", err)
	}
	taskID := mustTaskID(t, task.ID)
	intentID, err := manager.PG().Exploration(task.ExpID).AddIntent(map[string]any{"summary": "js pipeline owner intent"}, 5, nil, "planner")
	if err != nil {
		_ = manager.Close()
		t.Fatalf("create js pipeline owner intent: %v", err)
	}
	// TR-5 fix: JS export fails closed without scope rows. Seed a root_domain
	// scope row so the fixture's unscoped-export assumptions hold explicitly.
	baseHost := fmt.Sprintf("jspipe-%d.example", time.Now().UnixNano())
	if _, err := manager.PG().Exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain',$2,'manual')`, taskID, baseHost); err != nil {
		_ = manager.Close()
		t.Fatalf("seed js pipeline task scope: %v", err)
	}
	server := &Server{m: manager}
	oldResolve := agent.CurrentToolResolve()
	wireTools(manager.PG(), nil)
	server.seedJSTools()
	t.Cleanup(func() {
		agent.SetToolResolve(oldResolve)
		_, _ = manager.PG().Exec(`DELETE FROM tools WHERE key=$1`, jsPipelineToolName)
		_ = manager.PG().DeleteTask(taskID)
		_ = manager.Close()
	})
	return &jsPipelineFixture{
		server:   server,
		manager:  manager,
		taskID:   taskID,
		expID:    task.ExpID,
		intentID: intentID,
		baseHost: baseHost,
	}
}

func (f *jsPipelineFixture) taskContext() context.Context {
	return agent.WithRunInfo(context.Background(), agent.RunInfo{
		TaskID: f.taskID, ExplorationID: f.expID, IntentID: f.intentID,
	})
}

func (f *jsPipelineFixture) staticURL() string {
	return "https://static." + f.baseHost + "/assets/app.js"
}

func (f *jsPipelineFixture) apiURL(path string) string {
	return "https://api." + f.baseHost + path
}

func (f *jsPipelineFixture) protectedJSDir() string {
	return filepath.Join(f.manager.dir, "data", "protected", "tasks", fmt.Sprintf("%d", f.taskID), "js")
}

func enableJSPipelineForWorker(t *testing.T, server *Server) {
	t.Helper()
	row, err := server.m.PG().GetTool(jsPipelineToolName)
	if err != nil || row == nil {
		t.Fatalf("js_pipeline was not seeded into the discoverable catalog: row=%+v err=%v", row, err)
	}
	agents, _ := json.Marshal([]string{"worker"})
	if err := server.m.PG().UpdateTool(row.Key, row.Description, row.Schema, agents, true); err != nil {
		t.Fatalf("enable js_pipeline through the production tool update: %v", err)
	}
}

func jsPipelineToolFor(t *testing.T, server *Server, ctx context.Context) actool.CoreTool {
	t.Helper()
	tool := coreToolNamed(agent.ToolResolve(ctx, "worker", server.jsTools()), jsPipelineToolName)
	if tool == nil {
		t.Fatal("js_pipeline did not resolve through production ToolResolve")
	}
	return tool
}

// seedPipelineJSExchange records one JavaScript response in the traffic store
// without any network: the exchange index row plus its inline body row.
func seedPipelineJSExchange(t *testing.T, m *Manager, id, rawURL string, body []byte, ts int64) {
	t.Helper()
	parsed, err := neturl.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
	VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id, ts, parsed.Hostname(), "GET", parsed.Path, rawURL, 200, "application/javascript", 0, len(body), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		id, "GET "+parsed.Path+" HTTP/1.1", []byte{}, "HTTP/1.1 200 OK", body); err != nil {
		t.Fatal(err)
	}
}

// jsPipelineSeedTS returns an exchange timestamp the js_pipeline export accepts:
// b6c8714 floored traffic export at the task's CreatedAt (anti-replay: a restart
// must not re-import a previous task's poisoned responses on the same hostname),
// so the fixtures must seed exchanges after task creation, not at ts=1.
func jsPipelineSeedTS(t *testing.T, f *jsPipelineFixture) int64 {
	t.Helper()
	tsk, ok := f.manager.Task(fmt.Sprint(f.taskID))
	if !ok || tsk == nil {
		t.Fatal("js fixture task missing")
	}
	return tsk.CreatedAt + 10
}

func jsContentSHA(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func assertEnglishWarnings(t *testing.T, warnings []string) {
	t.Helper()
	for _, warning := range warnings {
		if strings.TrimSpace(warning) == "" {
			t.Fatalf("an empty warning was returned: %+q", warnings)
		}
		if warning[0] < 'A' || warning[0] > 'Z' {
			t.Fatalf("warning does not start an English sentence: %q", warning)
		}
		if !strings.HasSuffix(warning, ".") {
			t.Fatalf("warning is not a complete English sentence: %q", warning)
		}
	}
}

// jsPipelineResultJSON mirrors the tool's public contract from the caller's
// side, independently of the implementation's own types.
type jsPipelineUnpromotedJSON struct {
	Kind   string `json:"kind"`
	Index  int    `json:"index"`
	ID     int64  `json:"id,omitempty"`
	URL    string `json:"url,omitempty"`
	Method string `json:"method,omitempty"`
	Reason string `json:"reason"`
	Detail string `json:"detail"`
}

type jsPipelineFileJSON struct {
	ID            int64                      `json:"id"`
	URL           string                     `json:"url"`
	SHA256        string                     `json:"sha256"`
	Bytes         int64                      `json:"bytes"`
	Status        int                        `json:"status"`
	RecordID      int64                      `json:"record_id"`
	RecordStatus  string                     `json:"record_status"`
	TopHypotheses []map[string]any           `json:"top_hypotheses,omitempty"`
	Counts        map[string]int             `json:"counts"`
	Promoted      []int64                    `json:"promoted"`
	Unpromoted    []jsPipelineUnpromotedJSON `json:"unpromoted"`
	Warnings      []string                   `json:"warnings"`
}

type jsPipelineResultJSON struct {
	TaskID   int64                `json:"task_id"`
	Source   string               `json:"source"`
	Exported int                  `json:"exported"`
	Selected int                  `json:"selected"`
	Analyzed int                  `json:"analyzed"`
	Failed   int                  `json:"failed"`
	Files    []jsPipelineFileJSON `json:"files"`
	Totals   map[string]int       `json:"totals"`
	Warnings []string             `json:"warnings"`
}

func callJSPipeline(t *testing.T, tool actool.CoreTool, ctx context.Context, input string) (jsPipelineResultJSON, string) {
	t.Helper()
	result, err := tool.Call(ctx, json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("js_pipeline call failed: %v", err)
	}
	if result.IsError {
		t.Fatalf("js_pipeline returned an error result: %s", result.Flatten())
	}
	text := result.Flatten()
	var public jsPipelineResultJSON
	if err := json.Unmarshal([]byte(text), &public); err != nil {
		t.Fatalf("js_pipeline output is not public JSON metadata: %v: %s", err, text)
	}
	allowed := map[string]bool{
		"task_id": true, "source": true, "exported": true, "selected": true,
		"analyzed": true, "failed": true, "files": true, "totals": true, "warnings": true,
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &keys); err != nil {
		t.Fatal(err)
	}
	for key := range keys {
		if !allowed[key] {
			t.Errorf("unexpected public js_pipeline field %q in %s", key, text)
		}
	}
	assertEnglishWarnings(t, public.Warnings)
	return public, text
}

func (f *jsPipelineFixture) jsFileRows(t *testing.T) []pgdb.JSFile {
	t.Helper()
	files, err := f.manager.PG().JavaScript().Files(&f.taskID)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func (f *jsPipelineFixture) countRows(t *testing.T, query string, args ...any) int {
	t.Helper()
	var count int
	if err := f.manager.PG().QueryRow(query, args...).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestIntegrationJSPipelineEndToEnd(t *testing.T) {
	fixture := newJSPipelineFixture(t, true)
	enableJSPipelineForWorker(t, fixture.server)
	ctx := fixture.taskContext()

	// Hermetic source fixture: one captured JavaScript bundle holding a proven
	// POST endpoint, an unproven hosted route, a relative route, one secret and
	// one sink. Nothing here touches the network.
	body := fmt.Sprintf(`const config = {
  mapsApiKey: %q,
};
const routes = [
  %q,
  "/api/legacy-status",
];
api.post(%q, {data: {role: "admin", verbose: "true"}});
element.innerHTML = config.routes;
`, jsPipelineSecretCanary, fixture.apiURL("/v1/health"), fixture.apiURL("/v1/tickets"))
	fileURL := fixture.staticURL()
	seedPipelineJSExchange(t, fixture.manager, "jspipe-e2e-1", fileURL, []byte(body), jsPipelineSeedTS(t, fixture))
	tool := jsPipelineToolFor(t, fixture.server, ctx)

	// --- Run 1: export -> analyze -> persist -> promote.
	first, firstText := callJSPipeline(t, tool, ctx, `{"source":"traffic"}`)
	if first.Source != "traffic" || first.Exported != 1 || first.Analyzed != 1 || first.Failed != 0 {
		t.Fatalf("first run summary = %+v", first)
	}
	if first.TaskID != fixture.taskID {
		t.Fatalf("run was not attributed to the current task: %+v", first)
	}
	if len(first.Files) != 1 {
		t.Fatalf("first run files = %+v", first.Files)
	}
	file := first.Files[0]
	if file.URL != fileURL || file.SHA256 != jsContentSHA(body) || file.Bytes != int64(len(body)) || file.Status != 200 {
		t.Fatalf("file pointer metadata = %+v", file)
	}
	if file.RecordID == 0 || file.RecordStatus != "analyzed" {
		t.Fatalf("record pointer = %+v", file)
	}
	wantCounts := map[string]int{"candidates": 3, "chunks": 0, "secrets": 1, "privileged_secrets": 0, "sinks": 1, "http_calls": 3, "endpoint_params": 1, "hidden_params": 2, "hypotheses": 1}
	if !reflect.DeepEqual(file.Counts, wantCounts) {
		t.Fatalf("candidate counts = %+v, want %+v", file.Counts, wantCounts)
	}
	if len(file.TopHypotheses) != 1 || file.TopHypotheses[0]["class"] != "BOPLA" || file.TopHypotheses[0]["param"] != "role" {
		t.Fatalf("top contract hypotheses = %+v", file.TopHypotheses)
	}
	if controls, ok := file.TopHypotheses[0]["needed_controls"].([]any); !ok || len(controls) == 0 {
		t.Fatalf("contract hypothesis missing required controls: %+v", file.TopHypotheses[0])
	}
	if len(file.Promoted) != 1 || file.Promoted[0] == 0 {
		t.Fatalf("promoted asset pointers = %+v", file.Promoted)
	}
	assetID := file.Promoted[0]
	if len(file.Unpromoted) != 2 {
		t.Fatalf("unpromoted entries = %+v", file.Unpromoted)
	}
	for _, entry := range file.Unpromoted {
		if entry.Reason != "unproven_method" || entry.Method != "" {
			t.Fatalf("unproven route was not typed honestly: %+v", entry)
		}
	}
	if !reflect.DeepEqual(first.Totals, map[string]int{
		"candidates": 3, "chunks": 0, "secrets": 1, "privileged_secrets": 0, "sinks": 1, "promoted": 1, "unpromoted": 2, "files": 1,
		"http_calls": 3, "endpoint_params": 1, "hidden_params": 2, "hypotheses": 1,
	}) {
		t.Fatalf("totals = %+v", first.Totals)
	}

	// No raw body or secret value ever reaches the public result.
	if strings.Contains(firstText, jsPipelineSecretCanary) {
		t.Fatalf("js_pipeline exposed the secret value: %s", firstText)
	}
	for _, canary := range []string{"mapsApiKey", "innerHTML = config"} {
		if strings.Contains(firstText, canary) {
			t.Fatalf("js_pipeline exposed raw JavaScript body content %q", canary)
		}
	}

	// The persisted file and versioned record carry the same public-safe shape.
	files := fixture.jsFileRows(t)
	if len(files) != 1 || files[0].ID != file.ID || files[0].TaskID == nil || *files[0].TaskID != fixture.taskID {
		t.Fatalf("persisted js_files rows = %+v", files)
	}
	if files[0].Path == "" || !strings.HasPrefix(files[0].Path, fixture.protectedJSDir()) {
		t.Fatalf("persisted protected pointer = %q, want inside %q", files[0].Path, fixture.protectedJSDir())
	}
	records, err := fixture.manager.PG().JavaScript().Records(file.ID)
	if err != nil || len(records) != 1 {
		t.Fatalf("persisted records = %+v err=%v", records, err)
	}
	record := records[0]
	if record.Analyzer != jsanalysis.AnalyzerName || record.Version != jsanalysis.DefaultAnalyzerVersion ||
		record.Status != pgdb.JSStatusAnalyzed || record.ID != file.RecordID {
		t.Fatalf("versioned record = %+v", record)
	}
	if len(record.SecretFindings) != 1 || record.SecretFindings[0]["kind"] != "google_api_key" {
		t.Fatalf("secret findings = %+v", record.SecretFindings)
	}
	recordJSON, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(recordJSON), jsPipelineSecretCanary) {
		t.Fatalf("persisted record exposed the secret value: %s", recordJSON)
	}

	// Only the proven endpoint became an asset, with its literal parameters.
	assets, err := fixture.manager.Assets().GetByIDs([]int64{assetID})
	if err != nil || len(assets) != 1 {
		t.Fatalf("promoted asset lookup: %+v err=%v", assets, err)
	}
	if assets[0].Type != "endpoint" || assets[0].URL != fixture.apiURL("/v1/tickets") ||
		assets[0].Method != "POST" || len(assets[0].Params) != 2 || assets[0].Params[0]["name"] != "role" {
		t.Fatalf("promoted asset = %+v", assets[0])
	}

	// Every hosted route stayed an observation; only the proven one is linked.
	observations, err := fixture.manager.PG().Recon().ListObservations(&fixture.taskID, "")
	if err != nil || len(observations) != 3 {
		t.Fatalf("task observations = %+v err=%v", observations, err)
	}
	byCanonical := map[string]pgdb.Observation{}
	for _, obs := range observations {
		byCanonical[obs.Canonical] = obs
	}
	promoted := byCanonical[fixture.apiURL("/v1/tickets")]
	if promoted.Method != "POST" || promoted.PromotedAssetID == nil || *promoted.PromotedAssetID != assetID || promoted.SeenCount != 1 {
		t.Fatalf("promoted observation = %+v", promoted)
	}
	for _, unprovenURL := range []string{fixture.apiURL("/v1/health"), "https://static." + fixture.baseHost + "/api/legacy-status"} {
		obs := byCanonical[unprovenURL]
		if obs.ID == 0 || obs.Method != "" || obs.PromotedAssetID != nil {
			t.Fatalf("method-unknown route did not stay an observation: %+v", obs)
		}
	}
	if got := fixture.countRows(t, `SELECT count(*) FROM exploration_anchors WHERE node_id=$1`, fixture.intentID); got != 1 {
		t.Fatalf("lineage anchors for the promoted asset = %d, want 1", got)
	}
	var summary string
	var source string
	var provenanceNode sql.NullInt64
	if err := fixture.manager.PG().QueryRow(`SELECT source, source_summary, source_node_id FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`,
		fixture.taskID, assetID).Scan(&source, &summary, &provenanceNode); err != nil {
		t.Fatalf("task asset provenance was not recorded: %v", err)
	}
	if source != "agent" || !provenanceNode.Valid || provenanceNode.Int64 != fixture.intentID {
		t.Fatalf("task asset provenance = (%q, %q, %+v), want the current intent", source, summary, provenanceNode)
	}

	// --- Run 2: repeated traffic run resumes after the shared (ts,id) export
	// cursor, so the already-examined bundle is not re-exported or re-analyzed.
	// The pipeline remains idempotent: identities, observation counts and
	// lineage anchors are unchanged.
	second, _ := callJSPipeline(t, tool, ctx, `{"source":"traffic"}`)
	if second.Exported != 0 || second.Analyzed != 0 || second.Failed != 0 || len(second.Files) != 0 {
		t.Fatalf("second traffic run summary = %+v, want the cursor to resume with nothing left to export (exported=0 analyzed=0 files=0)", second)
	}
	if got := len(fixture.jsFileRows(t)); got != 1 {
		t.Fatalf("repeated run left %d js_files rows, want 1", got)
	}
	if got := fixture.countRows(t, `SELECT count(*) FROM js_analysis_records r JOIN js_files f ON f.id=r.file_id WHERE f.task_id=$1`, fixture.taskID); got != 1 {
		t.Fatalf("repeated run left %d analysis records, want 1", got)
	}
	if got := fixture.countRows(t, `SELECT count(*) FROM recon_observations WHERE task_id=$1`, fixture.taskID); got != 3 {
		t.Fatalf("repeated run left %d observations, want 3", got)
	}
	if got := fixture.countRows(t, `SELECT count(*) FROM recon_observations WHERE task_id=$1 AND seen_count>1`, fixture.taskID); got != 0 {
		t.Fatalf("repeated run inflated observation seen counts")
	}
	if got := fixture.countRows(t, `SELECT count(*) FROM exploration_anchors WHERE node_id=$1`, fixture.intentID); got != 1 {
		t.Fatalf("repeated run duplicated lineage anchors: %d", got)
	}

	// --- Run 3: manifest selection over the task's own registered files.
	third, _ := callJSPipeline(t, tool, ctx, fmt.Sprintf(`{"source":"manifest","files":[%d]}`, file.ID))
	if third.Source != "manifest" || third.Selected != 1 || third.Analyzed != 1 || third.Failed != 0 || len(third.Files) != 1 {
		t.Fatalf("manifest run summary = %+v", third)
	}
	if third.Files[0].ID != file.ID || third.Files[0].RecordID != file.RecordID || third.Files[0].Promoted[0] != assetID {
		t.Fatalf("manifest run was not idempotent: %+v", third.Files[0])
	}

	// --- Archive and restore preserve the JavaScript records.
	archiveAndRestoreTask(t, fixture.manager, fixture.taskID)
	restoredFiles := fixture.jsFileRows(t)
	if len(restoredFiles) != 1 {
		t.Fatalf("restored js_files rows = %+v", restoredFiles)
	}
	restoredFile := restoredFiles[0]
	if restoredFile.SHA256 != file.SHA256 || restoredFile.Path != files[0].Path {
		t.Fatalf("restored file identity or pointer drifted: %+v", restoredFile)
	}
	restoredRecords, err := fixture.manager.PG().JavaScript().Records(restoredFile.ID)
	if err != nil || len(restoredRecords) != 1 || restoredRecords[0].Status != pgdb.JSStatusAnalyzed ||
		len(restoredRecords[0].SecretFindings) != 1 {
		t.Fatalf("restored analysis records = %+v err=%v", restoredRecords, err)
	}

	// The restored task's pipeline still runs and stays idempotent.
	fourth, _ := callJSPipeline(t, tool, ctx, fmt.Sprintf(`{"source":"manifest","files":[%d]}`, restoredFile.ID))
	if fourth.Analyzed != 1 || fourth.Failed != 0 || len(fourth.Files) != 1 ||
		fourth.Files[0].ID != restoredFile.ID || fourth.Files[0].RecordID != restoredRecords[0].ID ||
		fourth.Files[0].Promoted[0] != assetID {
		t.Fatalf("post-restore run was not idempotent: %+v", fourth)
	}
	if got := fixture.countRows(t, `SELECT count(*) FROM recon_observations WHERE task_id=$1`, fixture.taskID); got != 3 {
		t.Fatalf("post-restore observation count = %d, want 3", got)
	}

	// --- Hard delete removes the task's JavaScript rows and keeps the global asset.
	if err := fixture.manager.PG().DeleteTask(fixture.taskID); err != nil {
		t.Fatalf("delete js pipeline task: %v", err)
	}
	if got := fixture.countRows(t, `SELECT count(*) FROM js_files WHERE task_id=$1`, fixture.taskID); got != 0 {
		t.Fatalf("task delete left %d js_files rows", got)
	}
	if got := fixture.countRows(t, `SELECT count(*) FROM js_analysis_records r JOIN js_files f ON f.id=r.file_id WHERE f.task_id=$1`, fixture.taskID); got != 0 {
		t.Fatalf("task delete left %d analysis records", got)
	}
	if got := fixture.countRows(t, `SELECT count(*) FROM assets WHERE id=$1`, assetID); got != 1 {
		t.Fatalf("task delete removed the global endpoint asset")
	}
}

func archiveAndRestoreTask(t *testing.T, m *Manager, taskID int64) {
	t.Helper()
	pg := m.PG()
	if err := pg.SetPaused(taskID, true); err != nil {
		t.Fatalf("pause task before archiving: %v", err)
	}
	archive, err := pg.QueueTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := pg.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID {
		t.Fatalf("claim js pipeline archive job: %+v err=%v", claimed, err)
	}
	snapshot, err := pg.SnapshotTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.DataCounts["js_files"] == 0 || snapshot.DataCounts["js_analysis_records"] == 0 {
		t.Fatalf("archive snapshot omitted the JavaScript tables: %+v", snapshot.DataCounts)
	}
	if err := pg.CompleteTaskArchive(archive.ID, snapshot, "/tmp/js-pipeline-test.tar.zst", "stub", 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = pg.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != pgdb.Restoring {
		t.Fatalf("claim js pipeline restore job: %+v err=%v", claimed, err)
	}
	warnings, err := pg.RestoreTaskArchive(archive.ID, snapshot, 0)
	if err != nil {
		t.Fatalf("restore js pipeline task archive: %v (warnings=%v)", err, warnings)
	}
	if err := pg.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationJSPipelineManifestRejectsHostileSourcePaths(t *testing.T) {
	fixture := newJSPipelineFixture(t, true)
	enableJSPipelineForWorker(t, fixture.server)
	ctx := fixture.taskContext()

	goodBody := fmt.Sprintf("api.post(%q, {data: {ok: \"yes\"}});\n", fixture.apiURL("/v1/good"))
	seedPipelineJSExchange(t, fixture.manager, "jspipe-hostile-1", fixture.staticURL(), []byte(goodBody), jsPipelineSeedTS(t, fixture))
	tool := jsPipelineToolFor(t, fixture.server, ctx)
	first, _ := callJSPipeline(t, tool, ctx, `{"source":"traffic"}`)
	if first.Analyzed != 1 || len(first.Files) != 1 {
		t.Fatalf("good fixture run = %+v", first)
	}
	goodFileID := first.Files[0].ID

	jsDir := fixture.protectedJSDir()
	hostileCanary := "hostile-pointer-never-read-this-secret"
	decoy := filepath.Join(t.TempDir(), "decoy-secret.js")
	if err := os.WriteFile(decoy, []byte(hostileCanary), 0o600); err != nil {
		t.Fatal(err)
	}

	// A file registered for another task: never selectable from this task's manifest.
	otherTask, err := fixture.manager.PG().CreateTaskWithOptions("js pipeline other task", "foreign manifest row", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fixture.manager.PG().DeleteTask(otherTask.ID) })
	foreignDir := filepath.Join(fixture.manager.dir, "data", "protected", "tasks", fmt.Sprintf("%d", otherTask.ID), "js")
	if err := os.MkdirAll(foreignDir, 0o700); err != nil {
		t.Fatal(err)
	}
	foreignBody := "const foreign = 1;\n"
	foreignPath := filepath.Join(foreignDir, jsContentSHA(foreignBody)+".js")
	if err := os.WriteFile(foreignPath, []byte(hostileCanary), 0o600); err != nil {
		t.Fatal(err)
	}
	foreignFile, err := fixture.manager.PG().JavaScript().PutFile(pgdb.JSFile{
		TaskID: &otherTask.ID, URL: "https://foreign.example/foreign.js",
		SHA256: jsContentSHA(foreignBody), Path: foreignPath, Bytes: int64(len(foreignBody)),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Hostile pointers registered for THIS task: absolute escape, traversal,
	// symlink inside the protected directory, and an oversized body.
	if err := os.MkdirAll(jsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(jsDir, jsContentSHA(hostileCanary)+".js")
	if err := os.Symlink(decoy, symlinkPath); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	oversizedBody := strings.Repeat("x", 16<<20+1)
	hostile := []pgdb.JSFile{
		{TaskID: &fixture.taskID, URL: "https://static.example/absolute.js", SHA256: jsContentSHA("absolute"), Path: decoy, Bytes: int64(len(hostileCanary))},
		{TaskID: &fixture.taskID, URL: "https://static.example/traversal.js", SHA256: jsContentSHA("traversal"), Path: filepath.Join(jsDir, "..", "..", "..", "..", "..", "etc", "passwd"), Bytes: 1},
		{TaskID: &fixture.taskID, URL: "https://static.example/symlink.js", SHA256: jsContentSHA(hostileCanary), Path: symlinkPath, Bytes: int64(len(hostileCanary))},
		{TaskID: &fixture.taskID, URL: "https://static.example/oversized.js", SHA256: jsContentSHA(oversizedBody), Path: filepath.Join(jsDir, jsContentSHA(oversizedBody)+".js"), Bytes: int64(len(oversizedBody))},
	}
	if err := os.WriteFile(hostile[3].Path, []byte(oversizedBody), 0o600); err != nil {
		t.Fatal(err)
	}
	var hostileIDs []int64
	for _, row := range hostile {
		stored, putErr := fixture.manager.PG().JavaScript().PutFile(row)
		if putErr != nil {
			t.Fatalf("register hostile pointer %q: %v", row.Path, putErr)
		}
		hostileIDs = append(hostileIDs, stored.ID)
	}

	input := fmt.Sprintf(`{"source":"manifest","files":[%d, %d, %d, %d, %d, %d, 999999]}`,
		goodFileID, foreignFile.ID, hostileIDs[0], hostileIDs[1], hostileIDs[2], hostileIDs[3])
	result, err := tool.Call(ctx, json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("hostile manifest call failed: %v", err)
	}
	if result.IsError {
		t.Fatalf("hostile manifest run failed wholesale: %s", result.Flatten())
	}
	text := result.Flatten()
	var public jsPipelineResultJSON
	if err := json.Unmarshal([]byte(text), &public); err != nil {
		t.Fatalf("hostile manifest output is not JSON: %v: %s", err, text)
	}
	if public.Analyzed != 1 || public.Failed != 4 {
		t.Fatalf("hostile manifest summary = analyzed %d failed %d: %+v", public.Analyzed, public.Failed, public)
	}
	assertEnglishWarnings(t, public.Warnings)
	joined := strings.Join(public.Warnings, " ")
	for _, want := range []string{
		fmt.Sprintf("JavaScript file %d is not registered for this task", foreignFile.ID),
		"escapes the task's protected directory",
		"symlink",
		"size limit",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected a hostile-pointer warning mentioning %q; warnings=%q", want, joined)
		}
	}
	if strings.Contains(text, hostileCanary) {
		t.Fatalf("hostile manifest run leaked pointer-target content: %s", text)
	}
	if len(public.Files) != 1 || public.Files[0].ID != goodFileID {
		t.Fatalf("only the legitimate file may be analyzed: %+v", public.Files)
	}
	for _, id := range hostileIDs {
		records, recordsErr := fixture.manager.PG().JavaScript().Records(id)
		if recordsErr != nil || len(records) != 0 {
			t.Fatalf("hostile file %d produced %d records err=%v", id, len(records), recordsErr)
		}
	}
	records, err := fixture.manager.PG().JavaScript().Records(foreignFile.ID)
	if err != nil || len(records) != 0 {
		t.Fatalf("foreign-task file was analyzed through this task's manifest: %+v err=%v", records, err)
	}
	observations, err := fixture.manager.PG().Recon().ListObservations(&fixture.taskID, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, obs := range observations {
		if obs.Canonical != fixture.apiURL("/v1/good") {
			t.Fatalf("unexpected observation promoted from hostile input: %+v", obs)
		}
	}
}

func TestIntegrationJSPipelineCatalog(t *testing.T) {
	fixture := newJSPipelineFixture(t, false)
	row, err := fixture.server.m.PG().GetTool(jsPipelineToolName)
	if err != nil || row == nil {
		t.Fatalf("js_pipeline was not seeded into the discoverable catalog: row=%+v err=%v", row, err)
	}
	if !row.System || !row.Enabled || row.Deferred || !reflect.DeepEqual(row.Agents, []string{"worker"}) {
		t.Fatalf("js_pipeline default catalog binding = %+v", row)
	}
	tools, deferred := fixture.server.hostTools()
	if coreToolNamed(tools, jsPipelineToolName) == nil {
		t.Fatal("js_pipeline is absent from the production host-tool path")
	}
	if coreToolNamed(tools, reconRunToolName) == nil {
		t.Fatal("recon_run was displaced from the production host-tool path")
	}
	if agents, ok := deferred[jsPipelineToolName]; ok {
		t.Fatalf("js_pipeline must not be deferred: %v", agents)
	}
	if got := coreToolNamed(agent.ToolResolve(t.Context(), "worker", tools), jsPipelineToolName); got == nil {
		t.Fatal("default js_pipeline did not resolve for worker")
	}
	for _, agentKey := range []string{"mainagent", "planner", "auto", "pentest"} {
		if got := coreToolNamed(agent.ToolResolve(t.Context(), agentKey, tools), jsPipelineToolName); got != nil {
			t.Errorf("js_pipeline leaked to %s", agentKey)
		}
	}
	reconBefore, _ := fixture.server.m.PG().GetTool(reconRunToolName)
	var reconAgentsBefore []string
	if reconBefore != nil {
		reconAgentsBefore = append([]string{}, reconBefore.Agents...)
	}
	updatedAgents, _ := json.Marshal([]string{"worker"})
	if err := fixture.server.m.PG().UpdateTool(row.Key, row.Description, row.Schema, updatedAgents, true); err != nil {
		t.Fatalf("enable js_pipeline through the production tool update: %v", err)
	}
	tools, deferred = fixture.server.hostTools()
	if agents, ok := deferred[jsPipelineToolName]; ok {
		t.Fatalf("enabled js_pipeline must not be deferred: %v", agents)
	}
	if got := coreToolNamed(agent.ToolResolve(t.Context(), "worker", tools), jsPipelineToolName); got == nil {
		t.Fatal("enabled js_pipeline did not resolve through production ToolResolve")
	}
	if got := coreToolNamed(agent.ToolResolve(t.Context(), "planner", tools), jsPipelineToolName); got != nil {
		t.Fatal("enabled js_pipeline leaked to unbound planner")
	}
	// Preserving unrelated behavior: enabling js_pipeline must leave the
	// recon_run catalog row exactly as it was, whether or not another test
	// seeded it.
	reconAfter, _ := fixture.server.m.PG().GetTool(reconRunToolName)
	if reconAfter != nil && !reflect.DeepEqual(reconAfter.Agents, reconAgentsBefore) {
		t.Fatalf("enabling js_pipeline changed recon_run bindings: %v -> %v", reconAgentsBefore, reconAfter.Agents)
	}
}

func TestIntegrationJSPipelineRejectsUnusableRequests(t *testing.T) {
	t.Run("no task context", func(t *testing.T) {
		fixture := newJSPipelineFixture(t, true)
		enableJSPipelineForWorker(t, fixture.server)
		tool := jsPipelineToolFor(t, fixture.server, context.Background())
		result, err := tool.Call(context.Background(), json.RawMessage(`{"source":"traffic"}`), nil)
		if err != nil || !result.IsError {
			t.Fatalf("taskless call result = %q err=%v", result.Flatten(), err)
		}
		if !strings.Contains(result.Flatten(), "task") {
			t.Fatalf("taskless error does not explain the missing task context: %s", result.Flatten())
		}
		if got := len(fixture.jsFileRows(t)); got != 0 {
			t.Fatalf("taskless call persisted %d files", got)
		}
	})

	t.Run("traffic store unavailable", func(t *testing.T) {
		fixture := newJSPipelineFixture(t, false)
		enableJSPipelineForWorker(t, fixture.server)
		ctx := fixture.taskContext()
		tool := jsPipelineToolFor(t, fixture.server, ctx)
		result, err := tool.Call(ctx, json.RawMessage(`{"source":"traffic"}`), nil)
		if err != nil || !result.IsError {
			t.Fatalf("trafficless result = %q err=%v", result.Flatten(), err)
		}
		if !strings.Contains(result.Flatten(), "traffic") {
			t.Fatalf("trafficless error does not name the traffic store: %s", result.Flatten())
		}
		if got := len(fixture.jsFileRows(t)); got != 0 {
			t.Fatalf("trafficless call persisted %d files", got)
		}
	})

	t.Run("unknown source and malformed input", func(t *testing.T) {
		fixture := newJSPipelineFixture(t, true)
		enableJSPipelineForWorker(t, fixture.server)
		ctx := fixture.taskContext()
		tool := jsPipelineToolFor(t, fixture.server, ctx)
		result, err := tool.Call(ctx, json.RawMessage(`{"source":"urlscan"}`), nil)
		if err != nil || !result.IsError {
			t.Fatalf("unknown source result = %q err=%v", result.Flatten(), err)
		}
		result, err = tool.Call(ctx, json.RawMessage(`{"source":"manifest","files":[]}`), nil)
		if err != nil || !result.IsError {
			t.Fatalf("empty manifest result = %q err=%v", result.Flatten(), err)
		}
		result, err = tool.Call(ctx, json.RawMessage(`{"source":"manifest","files":[999999]}`), nil)
		if err != nil || !result.IsError {
			t.Fatalf("all-unknown manifest result = %q err=%v", result.Flatten(), err)
		}
		if got := len(fixture.jsFileRows(t)); got != 0 {
			t.Fatalf("rejected calls persisted %d files", got)
		}
	})

	t.Run("degraded source stays honest", func(t *testing.T) {
		fixture := newJSPipelineFixture(t, true)
		enableJSPipelineForWorker(t, fixture.server)
		ctx := fixture.taskContext()
		htmlBody := []byte("<!doctype html><html><body>not javascript</body></html>\n")
		seedPipelineJSExchange(t, fixture.manager, "jspipe-degraded", "https://static."+fixture.baseHost+"/error.js", htmlBody, jsPipelineSeedTS(t, fixture)+1)
		tool := jsPipelineToolFor(t, fixture.server, ctx)
		result, text := callJSPipeline(t, tool, ctx, `{"source":"traffic"}`)
		if strings.Contains(text, "not javascript") {
			t.Fatalf("degraded HTML body leaked into the public result: %s", text)
		}
		// The HTML error body is skipped by the exporter itself, so the run must
		// say it found nothing instead of pretending coverage.
		if result.Exported != 0 || result.Analyzed != 0 || len(result.Files) != 0 {
			t.Fatalf("degraded run pretended coverage: %+v", result)
		}
		if len(result.Warnings) == 0 || !strings.Contains(strings.Join(result.Warnings, " "), "No captured JavaScript") {
			t.Fatalf("degraded run did not warn about empty coverage: %+v", result)
		}
	})
}

// TestIntegrationJSPipelineRunSource: source=run analyzes files the worker
// downloaded into its intent working directory (curl bodies never reach the
// recording proxy). This is the path the 3h run's workers needed.
func TestIntegrationJSPipelineRunSource(t *testing.T) {
	fixture := newJSPipelineFixture(t, false)
	enableJSPipelineForWorker(t, fixture.server)
	ctx := fixture.taskContext()
	runDir := filepath.Join(fixture.manager.dir, "tasks", fmt.Sprintf("%d", fixture.taskID), fmt.Sprintf("i%d", fixture.intentID))
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("api.post(%q, {data: {}});\nconst routes = [%q];\n", fixture.apiURL("/v1/health"), fixture.apiURL("/v1/tickets"))
	if err := os.WriteFile(filepath.Join(runDir, "bundle.js"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := jsPipelineToolFor(t, fixture.server, ctx)
	run, text := callJSPipeline(t, tool, ctx, `{"source":"run","paths":["bundle.js"]}`)
	if run.Source != "run" || run.Selected != 1 || run.Analyzed != 1 || run.Failed != 0 {
		t.Fatalf("run summary = %+v text=%s", run, text)
	}
	if len(run.Files) != 1 || run.Files[0].URL != "file://bundle.js" || run.Files[0].SHA256 != jsContentSHA(body) {
		t.Fatalf("file pointer = %+v", run.Files)
	}
	// The same run must also feed the task's recon-observation ledger: tasks whose
	// JS never reached the pipeline (curl-only runs) had zero observations, which is
	// exactly the recon gap this source was added to close.
	observations, err := fixture.manager.PG().Recon().ListObservations(&fixture.taskID, "")
	if err != nil || len(observations) == 0 {
		t.Fatalf("source=run wrote no recon observations: %+v err=%v", observations, err)
	}
}

// source=run must not follow a symlinked parent directory out of the intent
// working directory: lexical Abs + final-component Lstat allowed
// runDir/link/secret.js with link -> outside to read outside the root.
func TestCollectRunJSFilesRejectsParentSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	runDir := filepath.Join(base, "run")
	protected := filepath.Join(base, "protected")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(runDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(runDir, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	const secretBody = "console.log('outside-secret-body');\n"
	if err := os.WriteFile(filepath.Join(outside, "secret.js"), []byte(secretBody), 0o644); err != nil {
		t.Fatal(err)
	}
	const okBody = "console.log('inside-ok');\n"
	if err := os.WriteFile(filepath.Join(runDir, "sub", "ok.js"), []byte(okBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(runDir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(runDir, "a", "b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.js"), filepath.Join(runDir, "link.js")); err != nil {
		t.Fatal(err)
	}

	files, warnings, err := collectRunJSFiles(1, runDir, protected, []string{
		"linkdir/secret.js",
		"a/b/secret.js",
		"link.js",
		"../outside/secret.js",
		"sub/ok.js",
	})
	if err != nil {
		t.Fatalf("collectRunJSFiles: %v", err)
	}
	if len(files) != 1 || files[0].URL != "file://sub/ok.js" {
		t.Fatalf("files = %+v, want only the in-root sub/ok.js", files)
	}
	if len(warnings) < 4 {
		t.Fatalf("warnings = %v, want one for each rejected escape", warnings)
	}
	secretSHA := sha256.Sum256([]byte(secretBody))
	secretPath := filepath.Join(protected, hex.EncodeToString(secretSHA[:])+".js")
	if _, err := os.Stat(secretPath); !os.IsNotExist(err) {
		t.Fatalf("outside secret body was copied into the protected root (stat err = %v)", err)
	}
	for _, file := range files {
		body, err := os.ReadFile(file.Path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "outside-secret-body") {
			t.Fatalf("protected file %s contains outside content", file.Path)
		}
	}
}
