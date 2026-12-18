package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// CompleteTaskArchive performs the hot-store compaction only after the external
// package has been fully written and checksummed. The task/exploration rows remain
// as minimal ID stubs; all heavyweight task-owned rows move into the package.
func (d *DB) CompleteTaskArchive(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	archivePath, sha256 string,
	originalSize, compressedSize int64,
) error {
	return d.CompleteTaskArchivePrepared(archiveID, snapshot, archivePath, sha256, originalSize, compressedSize, nil)
}

// TaskArchivePreparation is resolved after compaction has locked asset ownership.
// TrafficHosts is limited to the snapshot's candidates so late additions are not archived implicitly.
type TaskArchivePreparation struct {
	TrafficHosts []string
}

// CompleteTaskArchivePrepared lets reversible external cleanup stage against the
// same ownership snapshot as PostgreSQL compaction. prepare runs inside the transaction.
func (d *DB) CompleteTaskArchivePrepared(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	archivePath, sha256 string,
	originalSize, compressedSize int64,
	prepare func(TaskArchivePreparation) error,
) error {
	if snapshot == nil || snapshot.FormatVersion != TaskArchiveFormatVersion {
		return ErrTaskArchiveFormatMismatch
	}
	countsRaw, err := json.Marshal(snapshot.DataCounts)
	if err != nil {
		return err
	}
	statsRaw, err := json.Marshal(snapshot.AggregateStats)
	if err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(`SET LOCAL TIME ZONE 'UTC'`); err != nil {
		return err
	}
	var taskID, expID int64
	var state string
	if err := tx.QueryRow(`SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return err
	}
	if state != Archiving || taskID != snapshot.TaskID || expID != snapshot.ExplorationID {
		return fmt.Errorf("%w: archive snapshot identity/state mismatch", ErrTaskArchiveState)
	}
	var dependent int64
	err = tx.QueryRow(`SELECT child.id FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
WHERE relation.source_task_id=$1 LIMIT 1`, taskID).Scan(&dependent)
	if err == nil {
		return fmt.Errorf("%w: task %d", ErrTaskArchiveDependent, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// Block every writer of every row that belongs to the archive package before
	// comparing it with the snapshot. The first tables match the delete path's
	// lock order; SHARE ROW EXCLUSIVE conflicts with all DML, so live edits can
	// neither slip between the digest read and the DELETE nor appear only after
	// the snapshot was written to the package.
	if _, err := tx.Exec(archiveSnapshotLockTables); err != nil {
		return err
	}
	if snapshot.ConsistencyDigest == "" {
		return fmt.Errorf("%w: snapshot has no consistency digest", ErrTaskArchiveSnapshotChanged)
	}
	liveDigest, err := archiveLiveConsistencyDigest(tx, taskID, expID, snapshot.StreamedTables)
	if err != nil {
		return err
	}
	if liveDigest != snapshot.ConsistencyDigest {
		changed, diagnoseErr := archiveSnapshotMismatches(tx, taskID, expID, snapshot)
		if diagnoseErr != nil {
			return errors.Join(fmt.Errorf("%w: archive %d snapshot digest does not match live rows", ErrTaskArchiveSnapshotChanged, archiveID), diagnoseErr)
		}
		return fmt.Errorf("%w: archive %d snapshot digest does not match live rows; changed tables: %s", ErrTaskArchiveSnapshotChanged, archiveID, strings.Join(changed, ", "))
	}
	if prepare != nil {
		currentHosts, err := hostsForTaskDeletion(tx, taskID, expID)
		if err != nil {
			return err
		}
		candidates := make(map[string]struct{}, len(snapshot.ExclusiveHosts))
		for _, host := range snapshot.ExclusiveHosts {
			candidates[host] = struct{}{}
		}
		trafficHosts := make([]string, 0, len(currentHosts))
		for _, host := range currentHosts {
			if _, ok := candidates[host]; ok {
				trafficHosts = append(trafficHosts, host)
			}
		}
		if err := prepare(TaskArchivePreparation{TrafficHosts: trafficHosts}); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM intercept_pending WHERE COALESCE(task_id,'')=$1`, strconv.FormatInt(taskID, 10)); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1`, strconv.FormatInt(taskID, 10)); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2`, strconv.FormatInt(taskID, 10), expID); err != nil {
		return err
	}
	for _, table := range []string{"skill_usage", "tool_usage"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE task_id=$1 OR exploration_id=$2`, taskID, expID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM side_question_sessions WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	if err := retractDeletedTaskEvidenceQ(context.Background(), tx, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM findings WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM finding_cases WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`DELETE FROM recon_observations WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM recon_source_runs WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM js_analysis_records WHERE file_id IN (SELECT id FROM js_files WHERE task_id=$1)`, []any{taskID}},
		{`DELETE FROM js_files WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM browser_leases WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_relations WHERE task_id=$1 OR source_task_id=$1`, []any{taskID}},
		{`DELETE FROM task_asset_links WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_llm_profiles WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_scope WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_constraints WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM activity WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM exploration_nodes WHERE exploration_id=$1`, []any{expID}},
	} {
		if _, err := tx.Exec(statement.query, statement.args...); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE $1=ANY(task_ids)`, taskID); err != nil {
		return err
	}
	if len(snapshot.ExclusiveAssetIDs) > 0 {
		if _, err := tx.Exec(`DELETE FROM assets asset
WHERE asset.id=ANY($2::bigint[]) AND asset.company_id IS NULL
AND NOT EXISTS (SELECT 1 FROM tasks task WHERE task.id<>$1 AND task.deleted_at IS NULL AND task.id=ANY(asset.task_ids))
AND NOT EXISTS (
 SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id
 JOIN tasks task ON task.exploration_id=node.exploration_id
 WHERE anchor.asset_id=asset.id AND task.id<>$1 AND task.deleted_at IS NULL
) AND NOT EXISTS (
 SELECT 1 FROM recon_observations observation
 WHERE observation.promoted_asset_id=asset.id AND observation.task_id IS DISTINCT FROM $1
)`, taskID, snapshot.ExclusiveAssetIDs); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE explorations SET description='',goal='',status='open' WHERE id=$1`, expID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE tasks SET
 name='',category_id=NULL,description='',goal='',paused=true,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=NULL,active_llm_profile_id=NULL,llm_chain_revision=llm_chain_revision+1,
 company_id=NULL,parent_ref=NULL,timeout_seconds=0,coverage_enabled=true,pinned_at=NULL,
 first_run_at=NULL,deadline_at=NULL,archived_at=now(),deleted_at=now()
WHERE id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE task_archives SET
	 state=$2,phase='ready',progress=100,error='',archive_path=$3,sha256=$4,
	 original_size=$5,compressed_size=$6,data_counts=$7,aggregate_stats=$8,
	 format_version=$9,archived_at=now(),warnings='[]'
WHERE id=$1`, archiveID, ArchiveReady, archivePath, sha256, originalSize, compressedSize,
		string(countsRaw), string(statsRaw), snapshot.FormatVersion); err != nil {
		return err
	}
	return tx.Commit()
}

// RestoreTaskArchive restores PostgreSQL rows from a verified manifest. It is
// idempotent for accounting/traffic retry scenarios and returns non-fatal
// warnings for global objects that intentionally are not recreated.
func (d *DB) RestoreTaskArchive(archiveID int64, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64) ([]string, error) {
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, nil)
}

// RestoreTaskArchiveWithLLMRecords restores a v2 package whose heavyweight LLM
// record history is stored as a sequence of JSON objects outside manifest.json.
func (d *DB) RestoreTaskArchiveWithLLMRecords(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	remainingTimeoutSeconds int64,
	llmRecords io.Reader,
) ([]string, error) {
	if llmRecords == nil {
		return nil, errors.New("nil streamed LLM record reader")
	}
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, llmRecords)
}

func (d *DB) restoreTaskArchive(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	remainingTimeoutSeconds int64,
	llmRecords io.Reader,
) ([]string, error) {
	if snapshot == nil || !IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return nil, ErrTaskArchiveFormatMismatch
	}
	streamedLLMRecords := snapshot.StreamedTables["llm_records"]
	if (len(snapshot.StreamedTables) > 0 && snapshot.FormatVersion < 2) ||
		len(snapshot.StreamedTables) > 1 ||
		(len(snapshot.StreamedTables) == 1 && streamedLLMRecords != TaskArchiveLLMRecordsPath) {
		return nil, fmt.Errorf("%w: unsupported streamed table metadata", ErrTaskArchiveFormatMismatch)
	}
	if streamedLLMRecords != "" && llmRecords == nil {
		return nil, fmt.Errorf("%w: streamed LLM records are missing", ErrTaskArchiveFormatMismatch)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return nil, err
	}
	var taskID, expID int64
	var state string
	if err := tx.QueryRow(`SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return nil, err
	}
	if state != Restoring || taskID != snapshot.TaskID || expID != snapshot.ExplorationID {
		return nil, fmt.Errorf("%w: restore snapshot identity/state mismatch", ErrTaskArchiveState)
	}
	warnings := []string{}
	assetMap, assetWarnings, err := restoreArchiveAssets(tx, taskID, snapshot.Tables["assets"])
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, assetWarnings...)

	// The task row exists as an archived stub. Restore its global references only
	// when the current instance still owns them; never recreate categories/profiles.
	taskRows, err := decodeArchiveRows(snapshot.Tables["tasks"])
	if err != nil || len(taskRows) != 1 {
		return nil, fmt.Errorf("restore task row: expected one row: %w", err)
	}
	taskRow := taskRows[0]
	categoryID, _ := jsonInt64(taskRow["category_id"])
	if categoryID > 0 && !rowExists(tx, "task_categories", categoryID) {
		taskRow["category_id"] = nil
		warnings = append(warnings, fmt.Sprintf("Task category %d deleted; restored as uncategorized", categoryID))
	}
	companyID, _ := jsonInt64(taskRow["company_id"])
	if companyID > 0 && !rowExists(tx, "companies", companyID) {
		taskRow["company_id"] = nil
		warnings = append(warnings, fmt.Sprintf("Task company %d deleted; company link skipped", companyID))
	}
	for _, key := range []string{"llm_profile_id", "active_llm_profile_id"} {
		profileID, _ := jsonInt64(taskRow[key])
		if profileID > 0 && !rowExists(tx, "llm_profiles", profileID) {
			taskRow[key] = nil
			warnings = append(warnings, fmt.Sprintf("LLM profile %d deleted; removed from the task config", profileID))
		}
	}
	if err := restoreExplorationStub(tx, snapshot.Tables["explorations"], expID); err != nil {
		return nil, err
	}
	if err := restoreTaskStub(tx, taskRow, taskID, remainingTimeoutSeconds); err != nil {
		return nil, err
	}

	remappedTables, err := remapArchiveAssetReferences(snapshot.Tables, assetMap)
	if err != nil {
		return nil, err
	}
	remappedTables["findings"], err = normalizeArchivedFindingVersions(remappedTables["findings"])
	if err != nil {
		return nil, err
	}
	// Insert graph rows in foreign-key order. The archived stub has no graph rows,
	// so an ID conflict signals external corruption and must stop the restore.
	for _, table := range []string{"exploration_nodes", "exploration_edges", "exploration_anchors", "task_constraints", "activity"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	for _, table := range []string{"recon_source_runs", "recon_observations"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	// Captured JavaScript identity first, then its analysis records with the
	// restored file ids remapped. Records referencing a file outside the
	// archive are corruption and stop the restore transaction.
	jsFileMap, jsWarnings, err := restoreArchiveJSFiles(tx, taskID, remappedTables["js_files"])
	if err != nil {
		return nil, fmt.Errorf("restore js_files: %w", err)
	}
	warnings = append(warnings, jsWarnings...)
	if err := remapArchiveJSRecords(remappedTables, jsFileMap); err != nil {
		return nil, fmt.Errorf("restore js_analysis_records: %w", err)
	}
	if err := insertArchiveRows(tx, "js_analysis_records", remappedTables["js_analysis_records"]); err != nil {
		return nil, fmt.Errorf("restore js_analysis_records: %w", err)
	}
	if warning, err := restoreTaskRelations(tx, taskID, remappedTables["task_relations"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	for _, table := range []string{"side_question_sessions", "side_question_requests"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if warning, err := restoreTaskScopes(tx, remappedTables["task_scope"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	if warning, err := restoreTaskLLMProfiles(tx, remappedTables["task_llm_profiles"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	for _, table := range []string{"task_asset_links", "findings", "finding_receipts", "findings_events", "finding_cases", "finding_case_members"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if err := restoreFindingEscalations(tx, remappedTables["finding_escalations"]); err != nil {
		return nil, fmt.Errorf("restore finding_escalations: %w", err)
	}
	if retestWarnings, err := restoreFindingRetests(tx, remappedTables["finding_retests"]); err != nil {
		return nil, fmt.Errorf("restore finding_retests: %w", err)
	} else {
		warnings = append(warnings, retestWarnings...)
	}
	// Browser leases reference the restored graph rows and findings. Dangling
	// links are nulled with warnings instead of resurrecting foreign ids.
	leaseWarnings, err := restoreArchiveBrowserLeases(tx, taskID, remappedTables["browser_leases"])
	if err != nil {
		return nil, fmt.Errorf("restore browser_leases: %w", err)
	}
	warnings = append(warnings, leaseWarnings...)
	if err := restoreFindingTrafficTx(tx, snapshot); err != nil {
		return nil, fmt.Errorf("restore finding traffic: %w", err)
	}
	if streamedLLMRecords != "" {
		count, err := insertArchiveJSONSequenceRows(tx, "llm_records", llmRecords)
		if err != nil {
			return nil, fmt.Errorf("restore llm_records: %w", err)
		}
		if expected := snapshot.DataCounts["llm_records"]; count != expected {
			return nil, fmt.Errorf("restore llm_records: row count %d does not match manifest %d", count, expected)
		}
	} else if err := insertArchiveRows(tx, "llm_records", remappedTables["llm_records"]); err != nil {
		return nil, fmt.Errorf("restore llm_records: %w", err)
	}
	for _, table := range []string{"llm_usage", "skill_usage", "tool_usage"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if err := restoreInterceptRows(tx, remappedTables["intercept_pending"]); err != nil {
		return nil, err
	}
	warningsRaw, _ := json.Marshal(warnings)
	if _, err := tx.Exec(`UPDATE task_archives SET warnings=$2,phase='database_restored',progress=85,error='' WHERE id=$1`, archiveID, string(warningsRaw)); err != nil {
		return nil, err
	}
	return warnings, tx.Commit()
}

func restoreExplorationStub(tx *sql.Tx, raw json.RawMessage, expID int64) error {
	_, err := tx.Exec(`UPDATE explorations current SET
 description=archived.description,goal=archived.goal,status=archived.status,
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::explorations,$2::json) archived
WHERE current.id=$1 AND archived.id=$1`, expID, string(firstArchiveRow(raw)))
	return err
}

func restoreTaskStub(tx *sql.Tx, row map[string]any, taskID, remaining int64) error {
	raw, err := json.Marshal(row)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE tasks current SET
 name=archived.name,category_id=archived.category_id,description=archived.description,goal=archived.goal,
 status=archived.status,paused=archived.paused,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=archived.llm_profile_id,active_llm_profile_id=archived.active_llm_profile_id,
 llm_chain_revision=archived.llm_chain_revision,company_id=archived.company_id,parent_ref=archived.parent_ref,
 timeout_seconds=archived.timeout_seconds,plan_heartbeat_seconds=archived.plan_heartbeat_seconds,
 coverage_enabled=archived.coverage_enabled,pinned_at=archived.pinned_at,first_run_at=archived.first_run_at,
 deadline_at=CASE WHEN archived.paused AND $3>0 THEN now()+make_interval(secs=>$3::double precision)
                  ELSE archived.deadline_at END,
 deleted_at=NULL,archived_at=NULL,completed_at=archived.completed_at,
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::tasks,$2::json) archived
WHERE current.id=$1 AND archived.id=$1`, taskID, string(raw), remaining)
	return err
}

func firstArchiveRow(raw json.RawMessage) json.RawMessage {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || len(rows) == 0 {
		return json.RawMessage("{}")
	}
	return rows[0]
}

func decodeArchiveRows(raw json.RawMessage) ([]map[string]any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var rows []map[string]any
	if err := decoder.Decode(&rows); err != nil {
		return nil, err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return nil, errors.New("archive contains multiple JSON values")
		}
		return nil, err
	}
	return rows, nil
}

func rowExists(tx *sql.Tx, table string, id int64) bool {
	if table != "task_categories" && table != "llm_profiles" && table != "companies" && table != "tasks" && table != "assets" && table != "js_files" {
		return false
	}
	var exists bool
	logDiscarded(fmt.Sprintf("restore rowExists table=%s id=%d", table, id), tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM `+table+` WHERE id=$1)`, id).Scan(&exists))
	return exists
}

func insertArchiveRows(tx *sql.Tx, table string, raw json.RawMessage) error {
	allowed := map[string]bool{
		"exploration_nodes": true, "exploration_edges": true, "exploration_anchors": true,
		"task_constraints": true, "activity": true, "task_asset_links": true, "findings": true,
		"finding_receipts": true, "findings_events": true, "finding_cases": true,
		"finding_case_members": true, "finding_escalations": true, "finding_retests": true,
		"recon_source_runs": true, "recon_observations": true, "js_analysis_records": true,
		"llm_records": true, "llm_usage": true, "skill_usage": true, "tool_usage": true,
		"side_question_sessions": true, "side_question_requests": true,
	}
	if !allowed[table] {
		return fmt.Errorf("archive restore table %q is not allowed", table)
	}
	count := rawRowCount(raw)
	if count < 0 {
		return fmt.Errorf("archive restore table %q has malformed rows", table)
	}
	if count == 0 {
		return nil
	}
	// json_populate_recordset writes NULL for a column the archived row does not mention, which
	// bypasses the column default. An archive written before a NOT NULL column existed therefore
	// failed to restore ("null value in column description violates not-null constraint"). Fill
	// what the current schema requires so old archives keep restoring, and name the column when
	// nothing sensible can be filled instead of surfacing a raw SQLSTATE.
	normalized, err := fillRequiredArchiveColumns(tx, table, raw)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO `+table+` SELECT * FROM json_populate_recordset(NULL::`+table+`,$1::json)`, string(normalized))
	return err
}

// archiveColumn is one NOT NULL column of a table being restored.
type archiveColumn struct {
	name       string
	dataType   string
	hasDefault bool
}

// requiredArchiveColumns reads the NOT NULL columns of a table from the live schema, so the
// restore follows the database rather than a list that has to be kept in sync by hand.
func requiredArchiveColumns(tx *sql.Tx, table string) ([]archiveColumn, error) {
	rows, err := tx.Query(`SELECT column_name, data_type, column_default IS NOT NULL
		FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = $1 AND is_nullable = 'NO'
		ORDER BY ordinal_position`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []archiveColumn
	for rows.Next() {
		var c archiveColumn
		if err := rows.Scan(&c.name, &c.dataType, &c.hasDefault); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// archiveDefaultJSON returns a value for a required column the archived row did not carry. It is
// only ever called for a column that is NOT NULL, so the choice is between a harmless empty value
// and failing the whole restore.
func archiveDefaultJSON(c archiveColumn) (json.RawMessage, bool) {
	switch c.dataType {
	case "text", "character varying", "character", "citext", "name":
		return json.RawMessage(`""`), true
	case "json", "jsonb":
		return json.RawMessage(`{}`), true
	case "smallint", "integer", "bigint", "numeric", "real", "double precision":
		return json.RawMessage(`0`), true
	case "boolean":
		return json.RawMessage(`false`), true
	case "timestamp with time zone", "timestamp without time zone":
		return json.RawMessage(`"` + time.Now().UTC().Format(time.RFC3339Nano) + `"`), true
	case "date":
		return json.RawMessage(`"` + time.Now().UTC().Format("2006-01-02") + `"`), true
	case "ARRAY":
		return json.RawMessage(`[]`), true
	}
	return nil, false
}

// fillRequiredArchiveColumns normalizes archived rows against the current schema.
func fillRequiredArchiveColumns(tx *sql.Tx, table string, raw json.RawMessage) (json.RawMessage, error) {
	columns, err := requiredArchiveColumns(tx, table)
	if err != nil {
		return nil, err
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("archive restore table %q has malformed rows: %w", table, err)
	}
	changed := false
	for _, row := range rows {
		for _, c := range columns {
			if v, ok := row[c.name]; ok && string(bytes.TrimSpace(v)) != "null" {
				continue
			}
			fill, ok := archiveDefaultJSON(c)
			if !ok {
				return nil, fmt.Errorf("archive restore: %s.%s is required but the archived row has no value for it, and no safe default exists for type %s",
					table, c.name, c.dataType)
			}
			row[c.name] = fill
			changed = true
		}
	}
	if !changed {
		return raw, nil
	}
	return json.Marshal(rows)
}

func insertArchiveJSONSequenceRows(tx *sql.Tx, table string, reader io.Reader) (int64, error) {
	if table != "llm_records" {
		return 0, fmt.Errorf("archive streamed restore table %q is not allowed", table)
	}
	statement, err := tx.Prepare(`INSERT INTO llm_records SELECT * FROM json_populate_record(NULL::llm_records,$1::json)`)
	if err != nil {
		return 0, err
	}
	defer statement.Close()
	decoder := json.NewDecoder(reader)
	var count int64
	for {
		var raw json.RawMessage
		if err := decoder.Decode(&raw); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return 0, err
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return 0, errors.New("streamed archive row must be a JSON object")
		}
		if _, err := statement.Exec(string(trimmed)); err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

func restoreArchiveAssets(tx *sql.Tx, taskID int64, raw json.RawMessage) (map[int64]int64, []string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, nil, err
	}
	mapping := make(map[int64]int64, len(rows))
	warnings := []string{}
	for _, row := range rows {
		oldID, ok := jsonInt64(row["id"])
		if !ok || oldID <= 0 {
			return nil, nil, errors.New("archived asset has invalid id")
		}
		if companyID, ok := jsonInt64(row["company_id"]); ok && companyID > 0 && !rowExists(tx, "companies", companyID) {
			row["company_id"] = nil
			row["company_source"] = "explicit"
			warnings = append(warnings, fmt.Sprintf("Company %d of asset %d was deleted; restored as unowned", companyID, oldID))
		}
		if existing, found, err := findArchiveAssetNaturalID(tx, row); err != nil {
			return nil, nil, err
		} else if found {
			mapping[oldID] = existing
			if _, err := tx.Exec(`UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2`, taskID, existing); err != nil {
				return nil, nil, err
			}
			continue
		}
		candidate := oldID
		if rowExists(tx, "assets", oldID) {
			if err := tx.QueryRow(`SELECT nextval(pg_get_serial_sequence('assets','id'))`).Scan(&candidate); err != nil {
				return nil, nil, err
			}
			row["id"] = candidate
			warnings = append(warnings, fmt.Sprintf("Asset ID %d was already taken; restored as %d", oldID, candidate))
		}
		row["task_ids"] = mergeJSONTaskID(row["task_ids"], taskID)
		assetRaw, _ := json.Marshal(row)
		res, err := tx.Exec(`INSERT INTO assets SELECT * FROM json_populate_record(NULL::assets,$1::json) ON CONFLICT DO NOTHING`, string(assetRaw))
		if err != nil {
			return nil, nil, err
		}
		inserted, _ := res.RowsAffected()
		if inserted == 0 {
			existing, found, findErr := findArchiveAssetNaturalID(tx, row)
			if findErr != nil || !found {
				return nil, nil, errors.Join(findErr, fmt.Errorf("could not restore asset %d", oldID))
			}
			candidate = existing
			if _, err := tx.Exec(`UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2`, taskID, existing); err != nil {
				return nil, nil, err
			}
		}
		mapping[oldID] = candidate
	}
	return mapping, warnings, nil
}

func mergeJSONTaskID(value any, taskID int64) []int64 {
	out := []int64{}
	seen := map[int64]bool{}
	if values, ok := value.([]any); ok {
		for _, item := range values {
			if id, ok := jsonInt64(item); ok && id > 0 && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	if !seen[taskID] {
		out = append(out, taskID)
	}
	return out
}

// restoreArchiveJSFiles restores task-scoped captured JavaScript identity rows.
// A row whose natural identity (task, sha256) already exists maps onto the
// existing row so restore is idempotent; a taken numeric id is reallocated with
// a warning. The returned mapping translates archived ids to restored ids.
func restoreArchiveJSFiles(tx *sql.Tx, taskID int64, raw json.RawMessage) (map[int64]int64, []string, error) {
	mapping := map[int64]int64{}
	warnings := []string{}
	// Blank or missing legacy tables restore as zero rows; present data must
	// still decode strictly.
	if len(bytes.TrimSpace(raw)) == 0 {
		return mapping, warnings, nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, nil, err
	}
	for _, row := range rows {
		oldID, ok := jsonInt64(row["id"])
		if !ok || oldID <= 0 {
			return nil, nil, errors.New("archived JavaScript file has an invalid id")
		}
		sha := strings.ToLower(strings.TrimSpace(mustString(row["sha256"])))
		if !jsFileSHA256Pattern.MatchString(sha) {
			return nil, nil, errors.New("archived JavaScript file has an invalid content hash")
		}
		var existing int64
		err := tx.QueryRow(`SELECT id FROM js_files WHERE task_id IS NOT DISTINCT FROM $1 AND sha256=$2`, taskID, sha).Scan(&existing)
		if err == nil {
			mapping[oldID] = existing
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, nil, err
		}
		candidate := oldID
		if rowExists(tx, "js_files", oldID) {
			if err := tx.QueryRow(`SELECT nextval(pg_get_serial_sequence('js_files','id'))`).Scan(&candidate); err != nil {
				return nil, nil, err
			}
			row["id"] = candidate
			warnings = append(warnings, fmt.Sprintf("JavaScript file ID %d was already taken; restored as %d", oldID, candidate))
		}
		row["task_id"] = taskID
		encoded, err := json.Marshal(row)
		if err != nil {
			return nil, nil, err
		}
		res, err := tx.Exec(`INSERT INTO js_files SELECT * FROM json_populate_record(NULL::js_files,$1::json) ON CONFLICT DO NOTHING`, string(encoded))
		if err != nil {
			return nil, nil, err
		}
		inserted, _ := res.RowsAffected()
		if inserted == 0 {
			// Another writer won the natural identity while this restore ran;
			// the winner is the same body, so map onto it.
			if err := tx.QueryRow(`SELECT id FROM js_files WHERE task_id IS NOT DISTINCT FROM $1 AND sha256=$2`, taskID, sha).Scan(&candidate); err != nil {
				return nil, nil, errors.Join(err, fmt.Errorf("could not restore JavaScript file %d", oldID))
			}
		}
		mapping[oldID] = candidate
	}
	return mapping, warnings, nil
}

// mustString coerces an archived JSON value to its string form, defaulting to "".
func mustString(value any) string {
	text, _ := value.(string)
	return text
}

// restoreArchiveBrowserLeases restores task-scoped browser lease rows. Blank
// or missing legacy tables restore as zero rows; present rows must decode
// strictly. A taken numeric id is reallocated with a warning. Intent and
// finding links that no longer resolve are nulled with warnings, so a restore
// never resurrects foreign references; the schema's endpoint key CHECK refuses
// crafted bearer-shaped metadata, failing the restore transaction closed.
func restoreArchiveBrowserLeases(tx *sql.Tx, taskID int64, raw json.RawMessage) ([]string, error) {
	warnings := []string{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return warnings, nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		oldID, ok := jsonInt64(row["id"])
		if !ok || oldID <= 0 {
			return nil, errors.New("archived browser lease has an invalid id")
		}
		for _, reference := range []struct {
			column string
			label  string
			query  string
		}{
			{"finding_id", "Finding", `SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1)`},
			{"intent_id", "Intent node", `SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1)`},
		} {
			referenceID, ok := jsonInt64(row[reference.column])
			if !ok || referenceID <= 0 {
				continue
			}
			var exists bool
			if err := tx.QueryRow(reference.query, referenceID).Scan(&exists); err != nil {
				return nil, err
			}
			if !exists {
				row[reference.column] = nil
				warnings = append(warnings, fmt.Sprintf(
					"%s %d of browser lease %d was deleted; restored without the %s link",
					reference.label, referenceID, oldID, strings.ToLower(reference.label)))
			}
		}
		row["task_id"] = taskID
		candidate := oldID
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM browser_leases WHERE id=$1)`, oldID).Scan(&exists); err != nil {
			return nil, err
		}
		if exists {
			if err := tx.QueryRow(`SELECT nextval(pg_get_serial_sequence('browser_leases','id'))`).Scan(&candidate); err != nil {
				return nil, err
			}
			row["id"] = candidate
			warnings = append(warnings, fmt.Sprintf("Browser lease ID %d was already taken; restored as %d", oldID, candidate))
		}
		neutralizeArchivedLeaseRow(row, taskID, candidate)
		encoded, err := json.Marshal(row)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`INSERT INTO browser_leases SELECT * FROM json_populate_record(NULL::browser_leases,$1::json)`, string(encoded)); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

// neutralizeArchivedLeaseRow makes a restored lease an honest historical record.
//
// A lease row describes a live engine holding a profile on THIS installation. Copying
// one out of an archive verbatim brought back a non-terminal status, a future
// expiry and the SOURCE installation's absolute artifact_root/profile_path: the server
// would then MkdirAll/Chmod 0700 that directory on the next open by lease id and write
// sidecars, checkpoints and evidence into it, so a crafted archive could aim a lease at
// any directory. The data dir is not known at this layer - and should not be - so the
// paths are not rebased: they are dropped, and the row is marked released, which is
// what it is. A fresh open allocates new paths.
func neutralizeArchivedLeaseRow(row map[string]any, taskID, leaseID int64) {
	row["status"] = BrowserLeaseStatusReleased
	row["expires_at"] = nil
	row["awaiting_operation"] = ""
	row["artifact_root"] = ""
	row["endpoint"] = map[string]any{}
	// Terminal status frees the (engine, profile) pair, so this placeholder cannot
	// collide with a live lease; it exists only to keep the row's shape valid.
	row["profile_path"] = fmt.Sprintf("restored/task-%d/lease-%d", taskID, leaseID)
}

// remapArchiveJSRecords rewrites archived analysis records so file_id points at
// the restored file rows. Blank or missing legacy tables pass through; present
// rows must decode strictly and reference only files inside the archive.
func remapArchiveJSRecords(tables map[string]json.RawMessage, mapping map[int64]int64) error {
	if len(bytes.TrimSpace(tables["js_analysis_records"])) == 0 {
		return nil
	}
	rows, err := decodeArchiveRows(tables["js_analysis_records"])
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	for _, row := range rows {
		old, ok := jsonInt64(row["file_id"])
		if !ok || old <= 0 {
			return errors.New("archived JavaScript analysis record has an invalid file id")
		}
		replacement, exists := mapping[old]
		if !exists {
			return fmt.Errorf("archived JavaScript analysis record references file %d outside the archive", old)
		}
		row["file_id"] = replacement
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	tables["js_analysis_records"] = encoded
	return nil
}

func findArchiveAssetNaturalID(tx *sql.Tx, row map[string]any) (int64, bool, error) {
	typeName, _ := row["type"].(string)
	stringValue := func(key string) string {
		value, _ := row[key].(string)
		return value
	}
	var query string
	var args []any
	switch typeName {
	case "root_domain":
		query, args = `SELECT id FROM assets WHERE type='root_domain' AND domain=$1`, []any{stringValue("domain")}
	case "ip":
		query, args = `SELECT id FROM assets WHERE type='ip' AND ip=$1`, []any{stringValue("ip")}
	case "subdomain":
		query, args = `SELECT id FROM assets WHERE type='subdomain' AND domain=$1 AND COALESCE(record_type,'')=$2`, []any{stringValue("domain"), stringValue("record_type")}
	case "app":
		if bundle := stringValue("bundle_id"); bundle != "" {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id=$1`, []any{bundle}
		} else {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id IS NULL AND app_name=$1`, []any{stringValue("app_name")}
		}
	case "service":
		if stringValue("service_type") == "http" {
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='http' AND url=$1`, []any{stringValue("url")}
		} else {
			port, _ := jsonInt64(row["port"])
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='other' AND COALESCE(domain,'')=$1 AND COALESCE(ip,'')=$2 AND port=$3 AND service_name=$4`, []any{stringValue("domain"), stringValue("ip"), port, stringValue("service_name")}
		}
	case "endpoint":
		query, args = `SELECT id FROM assets WHERE type='endpoint' AND url=$1 AND method=$2`, []any{stringValue("url"), stringValue("method")}
	default:
		return 0, false, fmt.Errorf("unsupported archived asset type %q", typeName)
	}
	var id int64
	err := tx.QueryRow(query, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

func remapArchiveAssetReferences(tables map[string]json.RawMessage, mapping map[int64]int64) (map[string]json.RawMessage, error) {
	out := make(map[string]json.RawMessage, len(tables))
	for name, raw := range tables {
		out[name] = raw
	}
	for _, table := range []string{"exploration_anchors", "task_asset_links"} {
		rows, err := decodeArchiveRows(tables[table])
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if old, ok := jsonInt64(row["asset_id"]); ok {
				if replacement, exists := mapping[old]; exists {
					row["asset_id"] = replacement
				}
			}
		}
		data, mErr := json.Marshal(rows)
		logDiscarded(fmt.Sprintf("remapArchiveAssetReferences marshal table=%s", table), mErr)
		out[table] = data
	}
	var rows []map[string]any
	var err error
	if len(bytes.TrimSpace(tables["recon_observations"])) > 0 {
		rows, err = decodeArchiveRows(tables["recon_observations"])
		if err != nil {
			return nil, err
		}
	}
	for _, row := range rows {
		value, present := row["promoted_asset_id"]
		if !present || value == nil {
			continue
		}
		old, ok := jsonInt64(value)
		if !ok || old <= 0 {
			return nil, errors.New("archived recon observation has invalid promoted asset id")
		}
		if replacement, exists := mapping[old]; exists {
			row["promoted_asset_id"] = replacement
		} else {
			row["promoted_asset_id"] = nil
		}
	}
	if len(rows) > 0 {
		out["recon_observations"], err = json.Marshal(rows)
		if err != nil {
			return nil, err
		}
	}
	for _, table := range []string{"exploration_nodes", "findings"} {
		rows, err := decodeArchiveRows(tables[table])
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			key := "asset_ids"
			container := row
			if table == "exploration_nodes" {
				payload, ok := row["payload"].(map[string]any)
				if !ok {
					continue
				}
				container = payload
			}
			if values, ok := container[key].([]any); ok {
				for i, value := range values {
					if old, ok := jsonInt64(value); ok {
						if replacement, exists := mapping[old]; exists {
							values[i] = replacement
						}
					}
				}
				container[key] = values
			}
		}
		data, mErr := json.Marshal(rows)
		logDiscarded(fmt.Sprintf("remapArchiveAssetReferences marshal table=%s", table), mErr)
		out[table] = data
	}
	return out, nil
}

func restoreTaskRelations(tx *sql.Tx, taskID int64, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	for _, row := range rows {
		sourceID, ok := jsonInt64(row["source_task_id"])
		if !ok || !liveTaskExists(tx, sourceID) {
			warnings = append(warnings, fmt.Sprintf("Source task %d unavailable; inheritance skipped", sourceID))
			continue
		}
		created, _ := row["created_at"].(string)
		if _, err := tx.Exec(`INSERT INTO task_relations(task_id,source_task_id,created_at) VALUES($1,$2,COALESCE($3::timestamptz,now())) ON CONFLICT DO NOTHING`, taskID, sourceID, nilIfEmptyString(created)); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

func restoreTaskScopes(tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	kept := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		if companyID, ok := jsonInt64(row["company_id"]); ok && companyID > 0 && !rowExists(tx, "companies", companyID) {
			warnings = append(warnings, fmt.Sprintf("Company %d deleted; linked scope skipped", companyID))
			continue
		}
		kept = append(kept, row)
	}
	if len(kept) == 0 {
		return warnings, nil
	}
	encoded, _ := json.Marshal(kept)
	_, err = tx.Exec(`INSERT INTO task_scope SELECT * FROM json_populate_recordset(NULL::task_scope,$1::json) ON CONFLICT DO NOTHING`, string(encoded))
	return warnings, err
}

func restoreTaskLLMProfiles(tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	position := 0
	for _, row := range rows {
		profileID, ok := jsonInt64(row["profile_id"])
		if !ok || !rowExists(tx, "llm_profiles", profileID) {
			warnings = append(warnings, fmt.Sprintf("LLM profile %d deleted; config chain entry skipped", profileID))
			continue
		}
		taskID, _ := jsonInt64(row["task_id"])
		status, _ := row["status"].(string)
		lastError, _ := row["last_error"].(string)
		exhaustedAt, _ := row["exhausted_at"].(string)
		createdAt, _ := row["created_at"].(string)
		updatedAt, _ := row["updated_at"].(string)
		if _, err := tx.Exec(`INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
	VALUES($1,$2,$3,$4,NULLIF($5,''),$6::timestamptz,COALESCE($7::timestamptz,now()),COALESCE($8::timestamptz,now()))
	ON CONFLICT DO NOTHING`, taskID, profileID, position, status, lastError,
			nilIfEmptyString(exhaustedAt), nilIfEmptyString(createdAt), nilIfEmptyString(updatedAt)); err != nil {
			return nil, err
		}
		position++
	}
	return warnings, nil
}

func restoreInterceptRows(tx *sql.Tx, raw json.RawMessage) error {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return err
	}
	for _, row := range rows {
		// Archives predating approval snapshots lack this NOT NULL column.
		if source, _ := row["decision_source"].(string); source == "" {
			source = "unknown"
			if row["rule_id"] != nil {
				source = "rule"
			} else if reason, _ := row["reason"].(string); strings.HasPrefix(reason, "[model]") {
				source = "model"
			}
			row["decision_source"] = source
		}
		if status, _ := row["status"].(string); status == "pending" {
			row["status"] = "timeout"
			row["reason"] = "approval timed out while the task was archiving"
			row["decided_at"] = time.Now().UTC()
			if audit, ok := row["audit"].(map[string]any); ok {
				audit["effective_action"] = "deny"
				audit["decision_reason"] = "approval timed out while the task was archiving"
				audit["execution_status"] = "not_executed"
			}
		} else if audit, ok := row["audit"].(map[string]any); ok && audit["execution_status"] == "awaiting_result" {
			// An archived run cannot resume its former result callback.
			audit["execution_status"] = "unknown"
		}
	}
	if len(rows) == 0 {
		return nil
	}
	encoded, _ := json.Marshal(rows)
	_, err = tx.Exec(`INSERT INTO intercept_pending SELECT * FROM json_populate_recordset(NULL::intercept_pending,$1::json)`, string(encoded))
	return err
}

func liveTaskExists(tx *sql.Tx, id int64) bool {
	var exists bool
	logDiscarded(fmt.Sprintf("restore liveTaskExists id=%d", id), tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, id).Scan(&exists))
	return exists
}

func nilIfEmptyString(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

// CompleteTaskArchiveRestore removes compact metadata after every external
// component has been verified and the package has been consumed.
func (d *DB) CompleteTaskArchiveRestore(archiveID int64) error {
	res, err := d.Exec(`DELETE FROM task_archives archive USING tasks task
WHERE archive.id=$1 AND archive.task_id=task.id AND task.deleted_at IS NULL AND task.archived_at IS NULL`, archiveID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return ErrTaskArchiveState
	}
	return nil
}

// DeleteTaskArchiveStub permanently removes the cold task after its package has
// been staged for deletion. Dependency protection is rechecked transactionally.
func (d *DB) DeleteTaskArchiveStub(archiveID int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	var taskID, expID int64
	var state string
	if err := tx.QueryRow(`SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return err
	}
	if state != Deleting {
		return ErrTaskArchiveState
	}
	var dependent int64
	err = tx.QueryRow(`SELECT task_id FROM task_archives WHERE id<>$1 AND $2=ANY(source_task_ids) LIMIT 1`, archiveID, taskID).Scan(&dependent)
	if err == nil {
		return fmt.Errorf("%w: task %d", ErrTaskArchiveDeleteBlocked, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM tasks WHERE id=$1 AND archived_at IS NOT NULL`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		return err
	}
	return tx.Commit()
}

// restoreFindingEscalations restores archived finding_escalations rows, nulling
// any dangling parent_finding reference whose target finding no longer exists.
func restoreFindingEscalations(tx *sql.Tx, raw json.RawMessage) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	for _, row := range rows {
		parentID, ok := jsonInt64(row["parent_finding"])
		if !ok || parentID <= 0 {
			continue
		}
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1)`, parentID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			row["parent_finding"] = nil
		}
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	return insertArchiveRows(tx, "finding_escalations", encoded)
}

// restoreFindingRetests restores archived finding_retests rows, nulling any
// conversation_id that no longer exists or is already bound to another retest.
func restoreFindingRetests(tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	var warnings []string
	usedConv := map[int64]bool{}
	for _, row := range rows {
		convID, ok := jsonInt64(row["conversation_id"])
		if !ok || convID <= 0 {
			continue
		}
		var canBind bool
		if !usedConv[convID] {
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM conversations WHERE id=$1)
AND NOT EXISTS(SELECT 1 FROM finding_retests WHERE conversation_id=$1)`, convID).Scan(&canBind); err != nil {
				return nil, err
			}
		}
		if !canBind {
			row["conversation_id"] = nil
			warnings = append(warnings, fmt.Sprintf("Retest conversation %d unavailable; restored without conversation link", convID))
		} else {
			usedConv[convID] = true
		}
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return nil, err
	}
	return warnings, insertArchiveRows(tx, "finding_retests", encoded)
}

// ArchivedAggregateStats returns compact summaries used by global dashboards so
// cold data does not disappear from historical totals.
func (d *DB) ArchivedAggregateStats() ([]json.RawMessage, error) {
	rows, err := d.Query(`SELECT archive.aggregate_stats
FROM task_archives archive
JOIN tasks task ON task.id=archive.task_id
WHERE task.archived_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var raw json.RawMessage
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, rows.Err()
}
