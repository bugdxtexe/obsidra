package db

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func openJSAnalysisTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open isolated JavaScript analysis test database: %v", err)
	}
	// llm_records and llm_usage are created lazily in production (server
	// startup); the archive snapshot reads both, so follow the same
	// convention as the other archive tests here.
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("ensure LLM records table: %v", err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("ensure LLM usage table: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func jsContentHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func TestJSFilePutIsIdempotentPerTaskSHA(t *testing.T) {
	d := openJSAnalysisTestDB(t)
	store := d.JavaScript()
	task, err := d.CreateTask("js file identity", "one row per task and body hash", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	body := "console.log('task body');\n"
	sha := jsContentHash(body)
	protected := fmt.Sprintf("data/protected/tasks/%d/js/%s.js", task.ID, sha)
	first, err := store.PutFile(JSFile{
		TaskID: &task.ID, URL: "https://js.example/app.js", ContentType: "application/javascript",
		SHA256: sha, Path: protected, Bytes: int64(len(body)), Status: 200,
		Metadata: map[string]any{"capture_ids": []any{"a"}, "source": "traffic"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == 0 || first.TaskID == nil || *first.TaskID != task.ID {
		t.Fatalf("stored file identity is invalid: %+v", first)
	}
	if first.Path != protected || first.SHA256 != sha || first.Bytes != int64(len(body)) || first.Status != 200 {
		t.Fatalf("stored file metadata did not round trip: %+v", first)
	}
	if first.Metadata["source"] != "traffic" {
		t.Fatalf("stored file metadata=%+v", first.Metadata)
	}
	if first.CreatedAt.IsZero() || first.UpdatedAt.IsZero() || first.CapturedAt.IsZero() {
		t.Fatalf("stored file timestamps are missing: %+v", first)
	}

	// A duplicate capture of the same body under another URL is the same row:
	// identity stays (task, sha256), the representative URL refreshes, the
	// protected pointer never regresses, and metadata merges additively.
	alias, err := store.PutFile(JSFile{
		TaskID: &task.ID, URL: "https://js.example/alias.js", SHA256: strings.ToUpper(sha),
		Metadata: map[string]any{"capture_ids": []any{"b"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if alias.ID != first.ID {
		t.Fatalf("duplicate (task, sha) created a second row: %d vs %d", alias.ID, first.ID)
	}
	if alias.SHA256 != sha {
		t.Fatalf("content hash was not normalized: %q", alias.SHA256)
	}
	if alias.URL != "https://js.example/alias.js" {
		t.Fatalf("representative url was not refreshed: %+v", alias)
	}
	if alias.Path != protected {
		t.Fatalf("protected pointer was not retained: %+v", alias)
	}
	if alias.Bytes != int64(len(body)) {
		t.Fatalf("byte count regressed on alias put: %+v", alias)
	}
	if captures, _ := alias.Metadata["capture_ids"].([]any); len(captures) != 1 || captures[0] != "b" {
		t.Fatalf("metadata merge lost or duplicated captures: %+v", alias.Metadata)
	}
	if alias.Metadata["source"] != "traffic" {
		t.Fatalf("metadata merge dropped retained keys: %+v", alias.Metadata)
	}

	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM js_files WHERE task_id=$1 AND sha256=$2`, task.ID, sha).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("task file rows=%d, want 1", rows)
	}
	if _, err := d.Exec(`INSERT INTO js_files(task_id,url,sha256) VALUES($1,'https://js.example/dup.js',$2)`, task.ID, sha); err == nil {
		t.Fatal("the database accepted a duplicate (task, sha) row outside the store")
	}

	global, err := store.PutFile(JSFile{URL: "https://js.example/global.js", SHA256: sha, Bytes: int64(len(body))})
	if err != nil {
		t.Fatal(err)
	}
	if global.ID == first.ID || global.TaskID != nil {
		t.Fatalf("global identity collapsed into the task row: %+v", global)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM js_files WHERE id=$1`, global.ID) })

	badTask := int64(-1)
	invalid := []JSFile{
		{URL: "https://js.example/short.js", SHA256: "deadbeef"},
		{URL: "https://js.example/empty.js", SHA256: ""},
		{SHA256: sha},
		{URL: "https://js.example/task.js", SHA256: sha, TaskID: &badTask},
	}
	for _, file := range invalid {
		if _, err := store.PutFile(file); err == nil {
			t.Fatalf("invalid file was accepted: %+v", file)
		}
	}

	// The store persists pointers, never response bodies.
	var bodyColumns int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns
WHERE table_name='js_files' AND column_name IN ('body','content','raw')`).Scan(&bodyColumns); err != nil {
		t.Fatal(err)
	}
	if bodyColumns != 0 {
		t.Fatalf("js_files persists body content directly (%d columns)", bodyColumns)
	}
}

func TestJSPutRecordSameVersionPreservesDeepREMetadata(t *testing.T) {
	d := openJSAnalysisTestDB(t)
	store := d.JavaScript()
	task, err := d.CreateTask("js deep re metadata", "preserve dossier on same-version re-analysis", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	body := "console.log('deep re');\n"
	file, err := store.PutFile(JSFile{
		TaskID: &task.ID, URL: "https://js.example/deep.js",
		SHA256: jsContentHash(body), Bytes: int64(len(body)),
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.PutRecord(JSAnalysisRecord{
		FileID: file.ID, Analyzer: "jsanalysis", Version: "v3", Status: JSStatusAnalyzed,
		Metadata: map[string]any{
			"deep_re":        map[string]any{"partial": false, "summary": "completed dossier"},
			"deep_re_failed": map[string]any{"attempts": 1},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.PutRecord(JSAnalysisRecord{
		FileID: file.ID, Analyzer: "jsanalysis", Version: "v3", Status: JSStatusAnalyzed,
		Metadata: map[string]any{"source_map": map[string]any{"reference": "deep.js.map"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID {
		t.Fatalf("same-version re-analysis created a new record: first=%d second=%d", first.ID, second.ID)
	}
	if second.Metadata["deep_re"] == nil || second.Metadata["deep_re_failed"] == nil {
		t.Fatalf("same-version re-analysis erased deep_re metadata: %+v", second.Metadata)
	}
	if second.Metadata["source_map"] == nil {
		t.Fatalf("new metadata was not persisted: %+v", second.Metadata)
	}
}

func TestJSAnalysisRecordKeyReprocessing(t *testing.T) {
	d := openJSAnalysisTestDB(t)
	store := d.JavaScript()
	task, err := d.CreateTask("js record reprocessing", "one record per file, analyzer and version", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	bodyA := "export const a = 1;\n"
	bodyB := "export const b = 2;\n"
	fileA, err := store.PutFile(JSFile{TaskID: &task.ID, URL: "https://js.example/a.js", SHA256: jsContentHash(bodyA), Bytes: int64(len(bodyA))})
	if err != nil {
		t.Fatal(err)
	}
	fileB, err := store.PutFile(JSFile{TaskID: &task.ID, URL: "https://js.example/b.js", SHA256: jsContentHash(bodyB), Bytes: int64(len(bodyB))})
	if err != nil {
		t.Fatal(err)
	}

	first, err := store.PutRecord(JSAnalysisRecord{
		FileID: fileA.ID, Analyzer: "jsanalysis", Version: "v1", Status: JSStatusAnalyzed,
		Candidates:     []map[string]any{{"url": "https://api.example/users", "method": "POST", "source_file": fileA.URL, "line": 1}},
		Chunks:         []string{"https://js.example/chunk-a.js"},
		SecretFindings: []map[string]any{{"kind": "jwt", "source": fileA.URL, "file": fileA.URL, "line": 2, "fingerprint": "0123456789abcdef"}},
		Sinks:          []map[string]any{{"kind": "eval", "file": fileA.URL, "line": 3, "fingerprint": "fedcba9876543210"}},
		Counts:         map[string]any{"candidates": 1, "chunks": 1, "secrets": 1, "sinks": 1},
		Metadata:       map[string]any{"source_map": map[string]any{"reference": "a.js.map"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == 0 || first.FileID != fileA.ID || first.Status != JSStatusAnalyzed {
		t.Fatalf("stored record identity is invalid: %+v", first)
	}
	if len(first.Candidates) != 1 || first.Candidates[0]["url"] != "https://api.example/users" || first.Candidates[0]["method"] != "POST" {
		t.Fatalf("candidates did not round trip: %+v", first.Candidates)
	}
	if len(first.SecretFindings) != 1 || first.SecretFindings[0]["fingerprint"] != "0123456789abcdef" {
		t.Fatalf("secret findings did not round trip: %+v", first.SecretFindings)
	}
	if _, leaked := first.SecretFindings[0]["value"]; leaked {
		t.Fatal("a persisted secret finding exposed a value key")
	}
	if len(first.Sinks) != 1 || first.Sinks[0]["kind"] != "eval" {
		t.Fatalf("sinks did not round trip: %+v", first.Sinks)
	}
	if first.Chunks[0] != "https://js.example/chunk-a.js" {
		t.Fatalf("chunks did not round trip: %+v", first.Chunks)
	}
	if first.Counts["candidates"] != float64(1) || first.Metadata["source_map"] == nil {
		t.Fatalf("counts/metadata did not round trip: %+v %+v", first.Counts, first.Metadata)
	}
	if first.CreatedAt.IsZero() || first.UpdatedAt.IsZero() {
		t.Fatalf("record timestamps are missing: %+v", first)
	}

	// Reprocessing the same (file, analyzer, version) updates exactly one row.
	pending, err := store.PutRecord(JSAnalysisRecord{FileID: fileA.ID, Analyzer: "jsanalysis", Version: "v1", Status: JSStatusPending})
	if err != nil {
		t.Fatal(err)
	}
	if pending.ID != first.ID || pending.Status != JSStatusPending || len(pending.Candidates) != 0 {
		t.Fatalf("same-key reprocessing created a new row: %+v", pending)
	}
	degraded, err := store.PutRecord(JSAnalysisRecord{
		FileID: fileA.ID, Analyzer: "jsanalysis", Version: "v1", Status: JSStatusDegraded,
		Warnings: []string{"the source map could not be parsed."},
	})
	if err != nil {
		t.Fatal(err)
	}
	if degraded.ID != first.ID || degraded.Status != JSStatusDegraded || len(degraded.Warnings) != 1 {
		t.Fatalf("same-key reprocessing did not update in place: %+v", degraded)
	}
	if _, err := d.Exec(`INSERT INTO js_analysis_records(file_id,analyzer,version,status) VALUES($1,'jsanalysis','v1','pending')`, fileA.ID); err == nil {
		t.Fatal("the database accepted a duplicate (file, analyzer, version) row outside the store")
	}

	// A changed analyzer version reprocesses as a distinct record.
	if _, err := store.PutRecord(JSAnalysisRecord{FileID: fileA.ID, Analyzer: "jsanalysis", Version: "v2", Status: JSStatusAnalyzed}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutRecord(JSAnalysisRecord{FileID: fileA.ID, Analyzer: "secrets-only", Version: "v1", Status: JSStatusAnalyzed}); err != nil {
		t.Fatal(err)
	}
	recordsA, err := store.Records(fileA.ID)
	if err != nil || len(recordsA) != 3 {
		t.Fatalf("file A records=%+v err=%v", recordsA, err)
	}

	// A changed body is a new file identity and reprocesses independently.
	recordB, err := store.PutRecord(JSAnalysisRecord{FileID: fileB.ID, Analyzer: "jsanalysis", Version: "v1", Status: JSStatusAnalyzed})
	if err != nil {
		t.Fatal(err)
	}
	if recordB.ID == first.ID {
		t.Fatal("changed body reused the previous record row")
	}
	recordsB, err := store.Records(fileB.ID)
	if err != nil || len(recordsB) != 1 {
		t.Fatalf("file B records=%+v err=%v", recordsB, err)
	}
	var perKey int
	if err := d.QueryRow(`SELECT count(*) FROM js_analysis_records r
JOIN js_files f ON f.id=r.file_id WHERE f.task_id=$1 AND r.analyzer='jsanalysis' AND r.version='v1'`, task.ID).Scan(&perKey); err != nil {
		t.Fatal(err)
	}
	if perKey != 2 {
		t.Fatalf("records per (file, jsanalysis, v1)=%d, want exactly one per file", perKey)
	}

	files, err := store.Files(&task.ID)
	if err != nil || len(files) != 2 {
		t.Fatalf("task files=%+v err=%v", files, err)
	}

	invalid := []JSAnalysisRecord{
		{FileID: fileA.ID, Analyzer: "jsanalysis", Version: "v1", Status: "bogus"},
		{FileID: fileA.ID, Analyzer: "", Version: "v1", Status: JSStatusPending},
		{FileID: 0, Analyzer: "jsanalysis", Version: "v1", Status: JSStatusPending},
		{FileID: 999999999, Analyzer: "jsanalysis", Version: "v1", Status: JSStatusPending},
	}
	for _, record := range invalid {
		if _, err := store.PutRecord(record); err == nil {
			t.Fatalf("invalid record was accepted: %+v", record)
		}
	}
}

func snapshotJSArchiveForJSReview(t *testing.T, d *DB, taskID int64) (*TaskArchive, *TaskArchiveSnapshot) {
	t.Helper()
	if err := d.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID {
		t.Fatalf("claim JS archive fixture: archive=%+v err=%v", claimed, err)
	}
	snapshot, err := d.SnapshotTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	return archive, snapshot
}

func TestJSArchiveRestoreRemapsFileIDs(t *testing.T) {
	d := openJSAnalysisTestDB(t)
	store := d.JavaScript()
	task, err := d.CreateTask("js archive remap", "remap JS file ids during restore", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	bodyA, bodyB := "const a = 1;\n", "const b = 2;\n"
	fileA, err := store.PutFile(JSFile{TaskID: &task.ID, URL: "https://js.example/a.js", SHA256: jsContentHash(bodyA), Path: "data/protected/tasks/js/a.js", Bytes: int64(len(bodyA))})
	if err != nil {
		t.Fatal(err)
	}
	fileB, err := store.PutFile(JSFile{TaskID: &task.ID, URL: "https://js.example/b.js", SHA256: jsContentHash(bodyB), Path: "data/protected/tasks/js/b.js", Bytes: int64(len(bodyB))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutRecord(JSAnalysisRecord{
		FileID: fileA.ID, Analyzer: "jsanalysis", Version: "v1", Status: JSStatusAnalyzed,
		Candidates: []map[string]any{{"url": "https://api.example/users", "method": "POST", "line": 2}},
		Counts:     map[string]any{"candidates": 1},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutRecord(JSAnalysisRecord{
		FileID: fileB.ID, Analyzer: "jsanalysis", Version: "v1", Status: JSStatusDegraded,
		Warnings: []string{"the source map could not be parsed."},
	}); err != nil {
		t.Fatal(err)
	}

	archive, snapshot := snapshotJSArchiveForJSReview(t, d, task.ID)
	if snapshot.DataCounts["js_files"] != 2 || snapshot.DataCounts["js_analysis_records"] != 2 {
		t.Fatalf("JS snapshot counts=%v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["js_files"]) != 2 || rawRowCount(snapshot.Tables["js_analysis_records"]) != 2 {
		t.Fatalf("JS snapshot rows are missing: %v", snapshot.DataCounts)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/js-task.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	var hotFiles, hotRecords int
	if err := d.QueryRow(`SELECT (SELECT count(*) FROM js_files WHERE task_id=$1),
(SELECT count(*) FROM js_analysis_records r JOIN js_files f ON f.id=r.file_id WHERE f.task_id=$1)`, task.ID).Scan(&hotFiles, &hotRecords); err != nil {
		t.Fatal(err)
	}
	if hotFiles != 0 || hotRecords != 0 {
		t.Fatalf("archive compaction left hot JS rows: files=%d records=%d", hotFiles, hotRecords)
	}

	// Occupy file A's old id with an unrelated global row so restore must remap.
	var collisionID int64
	if err := d.QueryRow(`INSERT INTO js_files(id,task_id,url,sha256) VALUES($1,NULL,'https://other.example/global.js',$2) RETURNING id`,
		fileA.ID, jsContentHash("collision-body")).Scan(&collisionID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM js_files WHERE id=$1`, collisionID) })

	// The shared test DB accumulates orphan records from other tests/runs;
	// count them now so the post-restore assertion measures only THIS restore.
	var orphansBefore int
	if err := d.QueryRow(`SELECT count(*) FROM js_analysis_records r
WHERE NOT EXISTS (SELECT 1 FROM js_files f WHERE f.id=r.file_id AND f.task_id=$1)`, task.ID).Scan(&orphansBefore); err != nil {
		t.Fatal(err)
	}

	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("claim JS restore: archive=%+v err=%v", claimed, err)
	}
	warnings, err := d.RestoreTaskArchive(archive.ID, snapshot, 0)
	if err != nil {
		t.Fatalf("restore JS archive: %v (warnings=%v)", err, warnings)
	}
	if !strings.Contains(strings.Join(warnings, " "), fmt.Sprintf("JavaScript file ID %d was already taken", fileA.ID)) {
		t.Fatalf("collision remap warning missing: %q", warnings)
	}

	files, err := store.Files(&task.ID)
	if err != nil || len(files) != 2 {
		t.Fatalf("restored files=%+v err=%v", files, err)
	}
	restoredA, restoredB := JSFile{}, JSFile{}
	for _, file := range files {
		if file.SHA256 == fileA.SHA256 {
			restoredA = file
		}
		if file.SHA256 == fileB.SHA256 {
			restoredB = file
		}
	}
	if restoredA.ID == 0 || restoredA.ID == fileA.ID {
		t.Fatalf("colliding file id was not remapped: old=%d new=%d", fileA.ID, restoredA.ID)
	}
	if restoredA.Path != "data/protected/tasks/js/a.js" {
		t.Fatalf("restored protected pointer=%q", restoredA.Path)
	}
	if restoredB.ID != fileB.ID {
		t.Fatalf("uncollided file id changed: old=%d new=%d", fileB.ID, restoredB.ID)
	}

	recordsA, err := store.Records(restoredA.ID)
	if err != nil || len(recordsA) != 1 {
		t.Fatalf("remapped file A records=%+v err=%v", recordsA, err)
	}
	if recordsA[0].Status != JSStatusAnalyzed || len(recordsA[0].Candidates) != 1 || recordsA[0].Candidates[0]["url"] != "https://api.example/users" {
		t.Fatalf("remapped record content was lost: %+v", recordsA[0])
	}
	recordsB, err := store.Records(restoredB.ID)
	if err != nil || len(recordsB) != 1 || recordsB[0].Status != JSStatusDegraded || len(recordsB[0].Warnings) != 1 {
		t.Fatalf("file B record did not survive restore: %+v err=%v", recordsB, err)
	}
	var orphaned int
	if err := d.QueryRow(`SELECT count(*) FROM js_analysis_records r
WHERE NOT EXISTS (SELECT 1 FROM js_files f WHERE f.id=r.file_id AND f.task_id=$1)`, task.ID).Scan(&orphaned); err != nil {
		t.Fatal(err)
	}
	if orphaned != orphansBefore {
		t.Fatalf("restore left %d records pointing outside the task (before=%d)", orphaned, orphansBefore)
	}
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
}

func TestJSArchiveRestoreStrictDecodeAndBlankLegacyTables(t *testing.T) {
	seed := func(t *testing.T, d *DB) (*TaskArchive, *TaskArchiveSnapshot, JSFile) {
		task, err := d.CreateTask("js archive decode", "fail closed on malformed JS rows", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		body := "const x = 1;\n"
		file, err := d.JavaScript().PutFile(JSFile{TaskID: &task.ID, URL: "https://js.example/x.js", SHA256: jsContentHash(body), Bytes: int64(len(body))})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.JavaScript().PutRecord(JSAnalysisRecord{FileID: file.ID, Analyzer: "jsanalysis", Version: "v1", Status: JSStatusAnalyzed}); err != nil {
			t.Fatal(err)
		}
		archive, snapshot := snapshotJSArchiveForJSReview(t, d, task.ID)
		if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/js-decode.tar.zst", "abc", 10, 5); err != nil {
			t.Fatal(err)
		}
		return archive, snapshot, file
	}
	restore := func(t *testing.T, d *DB, archive *TaskArchive, snapshot *TaskArchiveSnapshot) ([]string, error) {
		if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
			t.Fatal(err)
		}
		claimed, err := d.ClaimTaskArchiveJob(t.Context())
		if err != nil || claimed == nil || claimed.State != Restoring {
			t.Fatalf("claim JS decode restore: archive=%+v err=%v", claimed, err)
		}
		return d.RestoreTaskArchive(archive.ID, snapshot, 0)
	}

	t.Run("blank legacy tables restore as zero rows", func(t *testing.T) {
		d := openJSAnalysisTestDB(t)
		archive, snapshot, _ := seed(t, d)
		snapshot.Tables["js_files"] = json.RawMessage("  \n\t")
		snapshot.Tables["js_analysis_records"] = json.RawMessage("")
		if _, err := restore(t, d, archive, snapshot); err != nil {
			t.Fatalf("blank legacy JS tables failed the restore: %v", err)
		}
		files, err := d.JavaScript().Files(&snapshot.TaskID)
		if err != nil || len(files) != 0 {
			t.Fatalf("blank legacy tables produced rows: %+v err=%v", files, err)
		}
		live, err := d.GetTask(snapshot.TaskID)
		if err != nil || live == nil {
			t.Fatalf("blank-table restore did not make the task live: %+v err=%v", live, err)
		}
		if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
			t.Fatal(err)
		}
	})

	for _, item := range []struct {
		name  string
		table string
	}{
		{"malformed records", "js_analysis_records"},
		{"malformed files", "js_files"},
	} {
		t.Run(item.name, func(t *testing.T) {
			d := openJSAnalysisTestDB(t)
			archive, snapshot, _ := seed(t, d)
			snapshot.Tables[item.table] = json.RawMessage(`[{"id":`)
			if _, err := restore(t, d, archive, snapshot); err == nil {
				t.Fatalf("malformed %s were silently restored or skipped", item.table)
			} else if !strings.Contains(err.Error(), item.table) {
				t.Fatalf("malformed row error omitted its table name: %v", err)
			}
			var archived, jsRows int
			if err := d.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1 AND archived_at IS NOT NULL AND deleted_at IS NOT NULL`, snapshot.TaskID).Scan(&archived); err != nil {
				t.Fatal(err)
			}
			if err := d.QueryRow(`SELECT count(*) FROM js_files WHERE task_id=$1`, snapshot.TaskID).Scan(&jsRows); err != nil {
				t.Fatal(err)
			}
			if archived != 1 || jsRows != 0 {
				t.Fatalf("malformed restore partially committed: archived=%d js_rows=%d", archived, jsRows)
			}
		})
	}
}

func TestJSHardDeleteCascadePreservesGlobalRows(t *testing.T) {
	d := openJSAnalysisTestDB(t)
	store := d.JavaScript()
	task, err := d.CreateTask("js delete cascade", "cascade task JS rows only", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskBody, globalBody := "const t = 1;\n", "const g = 2;\n"
	taskFile, err := store.PutFile(JSFile{TaskID: &task.ID, URL: "https://js.example/t.js", SHA256: jsContentHash(taskBody), Bytes: int64(len(taskBody))})
	if err != nil {
		t.Fatal(err)
	}
	globalFile, err := store.PutFile(JSFile{URL: "https://js.example/g.js", SHA256: jsContentHash(globalBody), Bytes: int64(len(globalBody))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM js_files WHERE id=$1`, globalFile.ID) })
	if _, err := store.PutRecord(JSAnalysisRecord{FileID: taskFile.ID, Analyzer: "jsanalysis", Version: "v1", Status: JSStatusAnalyzed}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutRecord(JSAnalysisRecord{FileID: globalFile.ID, Analyzer: "jsanalysis", Version: "v1", Status: JSStatusAnalyzed}); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	var taskRows, globalFiles, globalRecords int
	if err := d.QueryRow(`SELECT
 (SELECT count(*) FROM js_files WHERE task_id=$1)
+(SELECT count(*) FROM js_analysis_records r JOIN js_files f ON f.id=r.file_id WHERE f.task_id=$1),
 (SELECT count(*) FROM js_files WHERE id=$2),
 (SELECT count(*) FROM js_analysis_records WHERE file_id=$2)`, task.ID, globalFile.ID).Scan(&taskRows, &globalFiles, &globalRecords); err != nil {
		t.Fatal(err)
	}
	if taskRows != 0 || globalFiles != 1 || globalRecords != 1 {
		t.Fatalf("hard delete left task rows=%d global files=%d global records=%d", taskRows, globalFiles, globalRecords)
	}
}

// Review finding p2-js-04: the store kept one url per body, so when the same
// JavaScript was captured from several URLs (cache-busted copies, legacy paths,
// per-locale bundles) each upsert replaced the last one and the fact that they are
// the same code was lost - which is precisely what alias analysis needs.
func TestJSStoreKeepsEveryAliasOfABody(t *testing.T) {
	d := openJSAnalysisTestDB(t)
	store := d.JavaScript()
	body := []byte("function shared(){return 1;}")
	sum := sha256.Sum256(body)
	sha := hex.EncodeToString(sum[:])
	urls := []string{
		"https://cdn.example/app.js",
		"https://cdn.example/app.js?v=2",
		"https://legacy.example/js/app.js",
	}
	var fileID int64
	for _, url := range urls {
		file, err := store.PutFile(JSFile{URL: url, SHA256: sha, ContentType: "application/javascript", Bytes: int64(len(body))})
		if err != nil {
			t.Fatalf("put %s: %v", url, err)
		}
		fileID = file.ID
	}
	files, err := store.Files(nil)
	if err != nil {
		t.Fatalf("read files: %v", err)
	}
	var file JSFile
	for _, candidate := range files {
		if candidate.ID == fileID {
			file = candidate
		}
	}
	if file.ID == 0 {
		t.Fatalf("file %d not found after upserts", fileID)
	}
	if len(file.URLs) != len(urls) {
		t.Fatalf("aliases = %v, want all %d URLs of the same body", file.URLs, len(urls))
	}
	seen := map[string]bool{}
	for _, alias := range file.URLs {
		seen[alias] = true
	}
	for _, want := range urls {
		if !seen[want] {
			t.Fatalf("alias list %v is missing %q", file.URLs, want)
		}
	}
	// The original column still names one URL, and re-upserting does not duplicate.
	if file.URL == "" {
		t.Fatal("the primary url must stay populated")
	}
	if _, err := store.PutFile(JSFile{URL: urls[0], SHA256: sha, ContentType: "application/javascript"}); err != nil {
		t.Fatalf("re-put: %v", err)
	}
	files, err = store.Files(nil)
	if err != nil {
		t.Fatal(err)
	}
	var again JSFile
	for _, candidate := range files {
		if candidate.ID == fileID {
			again = candidate
		}
	}
	if len(again.URLs) != len(urls) {
		t.Fatalf("re-upserting an existing alias duplicated entries: %v", again.URLs)
	}
}
