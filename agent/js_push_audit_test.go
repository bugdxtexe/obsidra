package agent

import (
	"context"
	"strings"
	"testing"
)

// AF-01 regression: js_analysis_records.metadata is written by jsanalysis/deep RE as
// nested objects (metadata.classification.kind, metadata.deep_re.summary). The worker launch
// loader must read those shapes, exclude vendor/WAF bundles, and include deep-RE-only
// dossiers even when the record has no sinks or secret findings.
func TestWorkerJSDossierReadsDeepREDossier(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("audit-jspush-deepre", "Audit JS push deep RE", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()

	var fid int64
	sha := strings.Repeat("c", 64)
	if err := d.QueryRow(`INSERT INTO js_files(task_id,url,content_type,sha256,bytes,status) VALUES ($1,$2,'application/javascript',$3,100,200) RETURNING id`,
		task.ID, "https://app.example.com/static/app.js", sha).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	// What deepAnalyzeJSFile persists: metadata["deep_re"] = dossier with summary.
	meta := `{"classification":{"kind":"first_party"},"deep_re":{"analyzed_at":"2026-12-18T00:00:00Z","slices_analyzed":1,"total_modules":1,"summary":"AUTHZ-FLAW: client allows role=staff to call /api/admin/roles"}}`
	if _, err := d.Exec(`INSERT INTO js_analysis_records(file_id,analyzer,version,status,metadata) VALUES ($1,'jsanalysis','audit',$2,$3::jsonb)`, fid, "analyzed", meta); err != nil {
		t.Fatal(err)
	}

	block := loadWorkerJSDossier(context.Background(), d, task.ID, nil, "check admin roles")
	t.Logf("worker JS dossier block=%q", block)
	if block == "" || !strings.Contains(block, "AUTHZ-FLAW") {
		t.Errorf("deep_re dossier (metadata.deep_re.summary) was not pushed to the worker; block=%q", block)
	}
}

func TestWorkerJSDossierExcludesVendor(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("audit-jspush-vendor", "Audit JS push vendor", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()

	var fid int64
	sha := strings.Repeat("d", 64)
	if err := d.QueryRow(`INSERT INTO js_files(task_id,url,content_type,sha256,bytes,status) VALUES ($1,$2,'application/javascript',$3,100,200) RETURNING id`,
		task.ID, "https://app.example.com/static/vendor.js", sha).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	meta := `{"classification":{"kind":"vendor","vendor_name":"React"}}`
	if _, err := d.Exec(`INSERT INTO js_analysis_records(file_id,analyzer,version,status,sinks,metadata) VALUES ($1,'jsanalysis','audit',$2,$3::jsonb,$4::jsonb)`, fid, "analyzed", `[{"kind":"postMessage-wildcard","label":"vendor-noise-label"}]`, meta); err != nil {
		t.Fatal(err)
	}
	block := loadWorkerJSDossier(context.Background(), d, task.ID, nil, "test")
	t.Logf("block=%q", block)
	if strings.Contains(block, "vendor-noise-label") {
		t.Errorf("vendor bundle leaked into worker push dossier despite classification vendor")
	}
}
