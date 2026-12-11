package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"obsidra/db"
	"obsidra/traffic"
)

// browserImportFixture is the real server + PostgreSQL + traffic store the
// handler writes to. Auth is applied by the router, so the test calls the
// handler method directly.
type browserImportFixture struct {
	server  *Server
	task    *Task
	traffic *traffic.Traffic
}

func newBrowserImportFixture(t *testing.T) *browserImportFixture {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	tr, err := traffic.Open(filepath.Join(m.dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	m.traffic = tr
	if err := m.SetTrafficEnabled(false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.SetTrafficEnabled(false) }) //nolint:errcheck
	task, err := m.CreateTask("browser import", "test imported traffic", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid) //nolint:errcheck
		m.pg.DeleteTask(tid)                                         //nolint:errcheck
	})
	if _, err := task.Store.AddNode("fact", map[string]any{"summary": "task root"}, 0, "origin", "test", nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s, err := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.archiveWG.Wait()
	<-s.side.done
	return &browserImportFixture{server: s, task: task, traffic: tr}
}

func (f *browserImportFixture) post(t *testing.T, payload map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/traffic/import", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.server.browserImportExchange(w, r)
	return w
}

func browserImportPayload(taskID string, createIntent bool) map[string]any {
	return map[string]any{
		"task_id":       taskID,
		"create_intent": createIntent,
		"exchange": traffic.BrowserExchange{
			URL:             "https://import-test.example/api/items?x=1",
			Method:          "POST",
			Headers:         []traffic.ImportHeader{{Name: "Content-Type", Value: "application/json"}},
			Body:            `{"a":1}`,
			Status:          200,
			ResponseHeaders: []traffic.ImportHeader{{Name: "Content-Type", Value: "application/json"}},
			ResponseBody:    `{"ok":true}`,
		},
	}
}

type browserImportResponse struct {
	TrafficID string `json:"traffic_id"`
	New       bool   `json:"new"`
	HintID    int64  `json:"hint_id"`
	IntentID  int64  `json:"intent_id"`
}

func decodeBrowserImport(t *testing.T, rec *httptest.ResponseRecorder) browserImportResponse {
	t.Helper()
	var out browserImportResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	return out
}

func TestBrowserImportHandlerStoresOnceAndGatesIntent(t *testing.T) {
	f := newBrowserImportFixture(t)
	pg := f.server.m.pg

	// Recording off: an intent is refused up front and nothing is stored.
	rec := f.post(t, browserImportPayload(f.task.ID, true))
	if rec.Code != http.StatusConflict {
		t.Fatalf("intent with recording off: code=%d body=%s", rec.Code, rec.Body)
	}
	if n, _ := f.traffic.Count(); n != 0 {
		t.Fatalf("refused import stored %d rows", n)
	}

	// Recording off: importing for the graph hint is still allowed.
	rec = f.post(t, browserImportPayload(f.task.ID, false))
	if rec.Code != http.StatusOK {
		t.Fatalf("import without intent: code=%d body=%s", rec.Code, rec.Body)
	}
	first := decodeBrowserImport(t, rec)
	if !strings.HasPrefix(first.TrafficID, traffic.ImportedTrafficIDPrefix) || !traffic.IsImportedTrafficID(first.TrafficID) {
		t.Fatalf("traffic id lost provenance: %q", first.TrafficID)
	}
	if !first.New || first.HintID == 0 || first.IntentID != 0 {
		t.Fatalf("first import response: %+v", first)
	}
	var endpointID int64
	if err := pg.QueryRow(`SELECT id FROM assets WHERE type='endpoint' AND method='POST' AND url=$1`, "https://import-test.example/api/items?x=1").Scan(&endpointID); err == nil && endpointID > 0 {
		t.Cleanup(func() { pg.Exec(`DELETE FROM assets WHERE id=$1`, endpointID) }) //nolint:errcheck
	}
	hints, err := f.task.Store.ListByKind("hint", 10)
	if err != nil || len(hints) != 1 {
		t.Fatalf("hint nodes=%d err=%v", len(hints), err)
	}
	var hintPayload map[string]any
	if err := json.Unmarshal(hints[0].Payload, &hintPayload); err != nil {
		t.Fatal(err)
	}
	if hints[0].Origin != db.BrowserImportOrigin || hintPayload["traffic_id"] != first.TrafficID {
		t.Fatalf("hint not marked as browser import: %+v payload=%v", hints[0], hintPayload)
	}

	// With recording on the same bytes turn into a priority intent, still once.
	if err := f.server.m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	rec = f.post(t, browserImportPayload(f.task.ID, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("intent with recording on: code=%d body=%s", rec.Code, rec.Body)
	}
	second := decodeBrowserImport(t, rec)
	if second.TrafficID != first.TrafficID || second.New {
		t.Fatalf("second import response: %+v, want id=%q new=false", second, first.TrafficID)
	}
	if second.IntentID == 0 || second.HintID != first.HintID {
		t.Fatalf("intent import response: %+v", second)
	}
	if n, _ := f.traffic.Count(); n != 1 {
		t.Fatalf("duplicate import stored %d rows", n)
	}
	intent, err := f.task.Store.GetNode(second.IntentID)
	if err != nil {
		t.Fatal(err)
	}
	if intent.Kind != "intent" || intent.State != "open" || intent.Origin != db.BrowserImportOrigin || intent.Priority != 10 {
		t.Fatalf("intent not created as a browser import: %+v", intent)
	}
	var intentPayload map[string]any
	if err := json.Unmarshal(intent.Payload, &intentPayload); err != nil {
		t.Fatal(err)
	}
	if intentPayload["traffic_id"] != first.TrafficID {
		t.Fatalf("intent payload lost traffic id: %v", intentPayload)
	}
	roots, err := f.task.Store.ListByKind("fact", 10)
	if err != nil {
		t.Fatal(err)
	}
	var originID int64
	for _, root := range roots {
		if root.State == "origin" {
			originID = root.ID
		}
	}
	if originID == 0 {
		t.Fatal("fixture lost its origin fact")
	}
	var edges int
	if err := pg.QueryRow(`SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel='derived_from' AND dst_id=$3`, f.task.ExpID, originID, second.IntentID).Scan(&edges); err != nil {
		t.Fatal(err)
	}
	if edges != 1 {
		t.Fatalf("derived_from edges=%d, want 1", edges)
	}

	// Repeating the intent import is idempotent.
	rec = f.post(t, browserImportPayload(f.task.ID, true))
	if got := decodeBrowserImport(t, rec); rec.Code != http.StatusOK || got.IntentID != second.IntentID {
		t.Fatalf("repeat intent import: code=%d %+v", rec.Code, got)
	}

	// Validation and task lookup still fail cleanly after a successful import.
	bad := browserImportPayload(f.task.ID, false)
	bad["exchange"] = traffic.BrowserExchange{URL: "file:///tmp/fixture", Method: "GET"}
	if rec = f.post(t, bad); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid exchange: code=%d body=%s", rec.Code, rec.Body)
	}
	if rec = f.post(t, browserImportPayload("999999999", false)); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown task: code=%d body=%s", rec.Code, rec.Body)
	}

	// A manager built without the recording proxy has no traffic store.
	f.server.m.traffic = nil
	func() {
		defer func() { f.server.m.traffic = f.traffic }()
		if rec = f.post(t, browserImportPayload(f.task.ID, false)); rec.Code != http.StatusConflict {
			t.Fatalf("missing traffic store: code=%d body=%s", rec.Code, rec.Body)
		}
	}()

	if n, _ := f.traffic.Count(); n != 1 {
		t.Fatalf("final count=%d, want 1", n)
	}
}
