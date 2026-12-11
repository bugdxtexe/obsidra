package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	pgdb "obsidra/db"
)

// TR-5: taskAuthorizedJSHostSuffixes reports hasScope=false both when a
// task has zero scope rows and when the scope query errors. Both callers
// only failed closed on (hasScope && no suffixes), so either case fell
// through to ExportJavaScriptScoped with a nil suffix list — an unscoped
// export of the shared recorder, leaking other tasks' JavaScript.

type jsScopeErrConnector struct{}

func (jsScopeErrConnector) Connect(context.Context) (driver.Conn, error) {
	return nil, errors.New("stub: scope store unavailable")
}

func (jsScopeErrConnector) Driver() driver.Driver { return jsScopeErrDriver{} }

type jsScopeErrDriver struct{}

func (jsScopeErrDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("stub: scope store unavailable")
}

func swapBrokenScopeStore(t *testing.T, f *jsPipelineFixture) {
	t.Helper()
	broken := &pgdb.DB{DB: sql.OpenDB(jsScopeErrConnector{})}
	orig := f.manager.assets
	f.manager.assets = broken.Assets()
	t.Cleanup(func() { f.manager.assets = orig })
}

func seedJSForScopeTest(t *testing.T, f *jsPipelineFixture, id string) {
	t.Helper()
	body := `fetch("/api/things");`
	seedPipelineJSExchange(t, f.manager, id, f.staticURL(), []byte(body), jsPipelineSeedTS(t, f))
}

func TestJSPipelineTrafficFailsClosedWithZeroScopeRows(t *testing.T) {
	f := newJSPipelineFixture(t, true)
	// The shared fixture now seeds a scope row (legacy pipeline tests rely on
	// it); this test's precondition is precisely zero rows, so remove it.
	if _, err := f.manager.PG().Exec(`DELETE FROM task_scope WHERE task_id=$1`, f.taskID); err != nil {
		t.Fatalf("remove fixture scope row: %v", err)
	}
	enableJSPipelineForWorker(t, f.server)
	if scopes, err := f.manager.Assets().ListTaskScope(f.taskID); err != nil || len(scopes) != 0 {
		t.Fatalf("precondition: task scope rows = %v, err=%v; want zero rows", scopes, err)
	}
	seedJSForScopeTest(t, f, "jspipe-noscope-1")
	ctx := f.taskContext()
	tool := jsPipelineToolFor(t, f.server, ctx)
	out, _ := callJSPipeline(t, tool, ctx, `{"source":"traffic"}`)
	if out.Exported != 0 || out.Analyzed != 0 {
		t.Fatalf("zero-scope task exported unscoped traffic JS: %+v", out)
	}
	if rows := f.jsFileRows(t); len(rows) != 0 {
		t.Fatalf("zero-scope task registered js_files: %+v", rows)
	}
}

func TestAutoJSPipelineFailsClosedWithZeroScopeRows(t *testing.T) {
	f := newJSPipelineFixture(t, true)
	if _, err := f.manager.PG().Exec(`DELETE FROM task_scope WHERE task_id=$1`, f.taskID); err != nil {
		t.Fatalf("remove fixture scope row: %v", err)
	}
	seedJSForScopeTest(t, f, "jspipe-autonoscope-1")
	analyzed, promoted := f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 25)
	if analyzed != 0 || promoted != 0 {
		t.Fatalf("auto pipeline analyzed %d/promoted %d with zero scope rows, want fail-closed 0/0", analyzed, promoted)
	}
	if rows := f.jsFileRows(t); len(rows) != 0 {
		t.Fatalf("auto pipeline registered js_files with zero scope rows: %+v", rows)
	}
}

func TestJSPipelineTrafficFailsClosedOnScopeError(t *testing.T) {
	f := newJSPipelineFixture(t, true)
	enableJSPipelineForWorker(t, f.server)
	seedJSForScopeTest(t, f, "jspipe-scopeerr-1")
	swapBrokenScopeStore(t, f)
	ctx := f.taskContext()
	tool := jsPipelineToolFor(t, f.server, ctx)
	out, _ := callJSPipeline(t, tool, ctx, `{"source":"traffic"}`)
	if out.Exported != 0 || out.Analyzed != 0 {
		t.Fatalf("scope-error task exported unscoped traffic JS: %+v", out)
	}
	if rows := f.jsFileRows(t); len(rows) != 0 {
		t.Fatalf("scope-error task registered js_files: %+v", rows)
	}
}

func TestAutoJSPipelineFailsClosedOnScopeError(t *testing.T) {
	f := newJSPipelineFixture(t, true)
	seedJSForScopeTest(t, f, "jspipe-autoscopeerr-1")
	swapBrokenScopeStore(t, f)
	analyzed, promoted := f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 25)
	if analyzed != 0 || promoted != 0 {
		t.Fatalf("auto pipeline analyzed %d/promoted %d on scope error, want fail-closed 0/0", analyzed, promoted)
	}
	if rows := f.jsFileRows(t); len(rows) != 0 {
		t.Fatalf("auto pipeline registered js_files on scope error: %+v", rows)
	}
}
