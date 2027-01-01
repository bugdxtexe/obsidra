package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	pgdb "obsidra/db"
	"obsidra/ingest"
	"obsidra/jsanalysis"
	"obsidra/traffic"
)

// The built-in js_pipeline host tool: one synchronous owner for the whole
// JavaScript workflow of the current RunInfo task. It exports newly captured
// JavaScript bodies from recorded traffic into the task's protected root (or
// re-analyzes files already registered for that task), persists versioned
// analysis records through the JS store, and promotes only endpoints whose
// HTTP verb the body itself evidences. Inputs are never arbitrary filesystem
// reads — traffic selection goes through the traffic exporter and manifest
// selection only accepts this task's own registered files, with every
// protected pointer revalidated before it is read. Public results carry file
// and record pointers, candidate counts, typed non-promotions and warnings;
// raw JavaScript bodies and secret values never leave the pipeline.

const jsPipelineToolName = "js_pipeline"

// jsRetryMu serializes retry/backfill selection+attempt bookkeeping within the
// process so the startup backfill goroutine and the discovery loop do not pick
// the same js_files row twice and burn two attempts on one upgrade pass.
var jsRetryMu sync.Mutex

// jsTaskLocks serializes all JS pipeline work (auto, manual, backfill) per
// task so the startup upgrade goroutine and discovery/manual runs cannot
// analyze and integrate the same bundle concurrently.
var jsTaskLocks sync.Map // int64 -> *sync.Mutex

func lockJSTask(taskID int64) func() {
	v, _ := jsTaskLocks.LoadOrStore(taskID, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// jsPipelineMaxBodyBytes bounds one analyzed body read so a synchronous run
// cannot be blown up by a tampered or pathological protected file.
const jsPipelineMaxBodyBytes = 16 << 20

// jsPipelineDefaultLimit and jsPipelineMaxLimit bound the traffic export.
const (
	jsPipelineDefaultLimit = 100
	// jsPipelineRunMaxFiles bounds one source=run selection.
	jsPipelineRunMaxFiles = 200
	jsPipelineMaxLimit    = 1000
	// Failed/degraded analysis records are retried by the automatic loop, but
	// bounded so a permanently malformed bundle cannot burn budget forever.
	jsPipelineAutoRetryMaxAttempts = 3
	// Retry/upgrade budget per discovery cycle. Version upgrades (v1 -> v2)
	// re-analyze existing bundles from protected storage; 25 matches the new
	// bundle discovery rate so old source maps and secrets are not stranded.
	jsPipelineAutoRetryPerCycle = 25
)

// jsProtectedSHAName is the only file name shape the protected task root
// holds: the body's own SHA-256 plus the .js suffix.
var jsProtectedSHAName = regexp.MustCompile(`^[0-9a-f]{64}\.js$`)

// TR-9: per-task incremental export cursors + lazy-fetch negative cache,
// process-local (the discovery loop is a single goroutine; the pipeline tool
// may race it, hence the mutexes). A cursor is the last (ts,id) exchange
// examined for one export kind. Raw JS and inline-script exports advance
// independently and only after a successful page: a failed export keeps its
// cursor so the next cycle retries the same span instead of skipping it.
type jsExportCursorState struct {
	raw    traffic.JavaScriptCursor
	inline traffic.JavaScriptCursor
}

const (
	jsExportCursorRaw    = "raw"
	jsExportCursorInline = "inline"
)

var (
	jsExportCursorMu sync.Mutex
	jsExportCursors  = map[int64]jsExportCursorState{}
	jsLazyMissMu     sync.Mutex
	jsLazyMisses     = map[string]time.Time{}
)

const jsLazyMissTTL = 30 * time.Minute

func jsExportCursorsFor(taskID int64) (raw, inline traffic.JavaScriptCursor) {
	jsExportCursorMu.Lock()
	defer jsExportCursorMu.Unlock()
	state := jsExportCursors[taskID]
	return state.raw, state.inline
}

func jsCursorComesAfter(next, current traffic.JavaScriptCursor) bool {
	if next.TS != current.TS {
		return next.TS > current.TS
	}
	return next.ID > current.ID
}

func jsAdvanceExportCursor(taskID int64, kind string, next traffic.JavaScriptCursor) {
	if taskID <= 0 || (next.TS == 0 && next.ID == "") {
		return
	}
	jsExportCursorMu.Lock()
	defer jsExportCursorMu.Unlock()
	state := jsExportCursors[taskID]
	var current traffic.JavaScriptCursor
	switch kind {
	case jsExportCursorRaw:
		current = state.raw
	case jsExportCursorInline:
		current = state.inline
	default:
		return
	}
	if !jsCursorComesAfter(next, current) {
		return
	}
	switch kind {
	case jsExportCursorRaw:
		state.raw = next
	case jsExportCursorInline:
		state.inline = next
	}
	jsExportCursors[taskID] = state
}

func jsLazyMissRecent(url string) bool {
	jsLazyMissMu.Lock()
	defer jsLazyMissMu.Unlock()
	exp, ok := jsLazyMisses[url]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(jsLazyMisses, url)
		return false
	}
	return true
}

func jsMarkLazyMiss(url string) {
	jsLazyMissMu.Lock()
	defer jsLazyMissMu.Unlock()
	if len(jsLazyMisses) > 8192 {
		now := time.Now()
		for k, exp := range jsLazyMisses {
			if now.After(exp) {
				delete(jsLazyMisses, k)
			}
		}
	}
	jsLazyMisses[url] = time.Now().Add(jsLazyMissTTL)
}

// jsTools builds the synchronous JavaScript pipeline and reverse-engineering workbench host tools.
func (s *Server) jsTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolJSPipeline(),
		s.toolJSInventory(),
		s.toolJSRead(),
		s.toolJSSearch(),
		s.toolJSDeepAnalyze(),
		s.toolJSDepConfCheck(),
	}
}

// protectedJSDir returns the task's protected JavaScript root. The traffic
// exporter creates and hardens this layout itself; the pipeline only ever
// selects it from the current run's task id.
func (s *Server) protectedJSDir(taskID int64) string {
	return filepath.Join(s.m.dir, "data", "protected", "tasks", strconv.FormatInt(taskID, 10), "js")
}

// jsPipelineFileOut is the public per-file summary: durable pointers, counts
// and warnings. No body content and no secret value ever appears here.
type jsPipelineFileOut struct {
	ID                 int64                           `json:"id"`
	URL                string                          `json:"url"`
	SHA256             string                          `json:"sha256"`
	Bytes              int64                           `json:"bytes"`
	Status             int                             `json:"status"`
	RecordID           int64                           `json:"record_id"`
	RecordStatus       string                          `json:"record_status"`
	Classification     string                          `json:"classification,omitempty"`
	ModulesCount       int                             `json:"modules_count,omitempty"`
	DepLeadsCount      int                             `json:"dep_leads_count,omitempty"`
	DataflowLeadsCount int                             `json:"dataflow_leads_count,omitempty"`
	TopHypotheses      []jsanalysis.ContractHypothesis `json:"top_hypotheses,omitempty"`
	Counts             map[string]int                  `json:"counts"`
	Promoted           []int64                         `json:"promoted"`
	Unpromoted         []jsanalysis.Unpromoted         `json:"unpromoted"`
	Warnings           []string                        `json:"warnings,omitempty"`
}

// jsPipelineRunOut is the whole run's public result.
type jsPipelineRunOut struct {
	TaskID   int64               `json:"task_id"`
	Source   string              `json:"source"`
	Exported int                 `json:"exported,omitempty"`
	Selected int                 `json:"selected,omitempty"`
	Analyzed int                 `json:"analyzed"`
	Failed   int                 `json:"failed"`
	Files    []jsPipelineFileOut `json:"files"`
	Totals   map[string]int      `json:"totals"`
	Warnings []string            `json:"warnings,omitempty"`
}

func newJSPipelineRun(taskID int64, source string) jsPipelineRunOut {
	return jsPipelineRunOut{
		TaskID:   taskID,
		Source:   source,
		Files:    []jsPipelineFileOut{},
		Totals:   map[string]int{"files": 0, "candidates": 0, "chunks": 0, "secrets": 0, "sinks": 0, "promoted": 0, "unpromoted": 0},
		Warnings: []string{},
	}
}

func newJSPipelineFile(file pgdb.JSFile) jsPipelineFileOut {
	return jsPipelineFileOut{
		ID:         file.ID,
		URL:        file.URL,
		SHA256:     file.SHA256,
		Bytes:      file.Bytes,
		Status:     file.Status,
		Counts:     map[string]int{"candidates": 0, "chunks": 0, "secrets": 0, "sinks": 0},
		Promoted:   []int64{},
		Unpromoted: []jsanalysis.Unpromoted{},
	}
}

// jsCountField coerces one persisted count (JSONB numbers decode as float64)
// into an int without ever fabricating a value.
func jsCountField(counts map[string]any, key string) int {
	switch value := counts[key].(type) {
	case int:
		return value
	case int64:
		return int(value)
	case float64:
		return int(value)
	default:
		return 0
	}
}

func jsRecordCounts(record pgdb.JSAnalysisRecord) map[string]int {
	counts := map[string]int{"candidates": 0, "chunks": 0, "secrets": 0, "privileged_secrets": 0, "sinks": 0}
	for _, key := range []string{"candidates", "chunks", "secrets", "privileged_secrets", "sinks"} {
		counts[key] = jsCountField(record.Counts, key)
	}
	for _, key := range []string{"http_calls", "endpoint_params", "auth_endpoints", "hidden_params", "graphql_ops", "server_actions", "hypotheses"} {
		if value := jsCountField(record.Counts, key); value > 0 {
			counts[key] = value
		}
	}
	return counts
}

// analyzeJSFile runs analyze -> persist -> promote for one registered file.
// The returned entry always carries the durable pointers that exist; the
// returned error explains what stopped the file short of full coverage.
func (s *Server) analyzeJSFile(ctx context.Context, taskID int64, runInfo agent.RunInfo, file pgdb.JSFile) (jsPipelineFileOut, error) {
	out := newJSPipelineFile(file)
	body, err := s.readProtectedJSBody(taskID, file.Path)
	if err != nil {
		return out, fmt.Errorf("JavaScript file %d could not be read from protected storage: %v.", file.ID, err)
	}
	result, analyzeErr := jsanalysis.Analyze(file, body, jsanalysis.Options{
		BaseURL:   file.URL,
		Workspace: s.protectedJSDir(taskID),
	})
	// A failed analysis is still persisted as an honest failed record; the
	// pipeline reports it instead of pretending the file was never seen.
	record, putErr := s.m.PG().JavaScript().PutRecord(result.Analysis)
	if putErr != nil {
		return out, fmt.Errorf("The analysis record for JavaScript file %d could not be persisted: %v.", file.ID, putErr)
	}
	s.carryDeepREMetadata(ctx, file.ID, record.ID)
	out.RecordID = record.ID
	out.RecordStatus = record.Status
	out.Classification = result.Classification.Kind
	out.ModulesCount = len(result.Modules)
	out.DepLeadsCount = len(result.DependencyLeads)
	out.DataflowLeadsCount = len(result.DataflowLeads)
	if len(result.Contracts.Hypotheses) > 0 {
		n := min(len(result.Contracts.Hypotheses), 5)
		out.TopHypotheses = append(out.TopHypotheses, result.Contracts.Hypotheses[:n]...)
	}
	out.Counts = jsRecordCounts(record)
	out.Warnings = append(out.Warnings, result.Warnings...)
	if analyzeErr != nil {
		return out, fmt.Errorf("JavaScript file %d failed analysis: %v.", file.ID, analyzeErr)
	}
	promotion, promoteErr := jsanalysis.PromoteCandidates(ctx, s.m.PG().Recon(), result, ingest.Request{
		Store:     s.m.Assets(),
		TaskID:    taskID,
		OwnerNode: runInfo.IntentID,
		Worker:    "agent",
		// A host extracted from a captured bundle is evidence, not a target the
		// operator authorised: promoting it must not widen the task's scope.
		NoAutoScope: true,
		Anchor: func(assetID int64) error {
			return s.m.PG().Exploration(runInfo.ExplorationID).Anchor(runInfo.IntentID, assetID)
		},
	})
	for _, promoted := range promotion.Results {
		out.Promoted = append(out.Promoted, promoted.ID)
	}
	out.Unpromoted = promotion.Unpromoted
	out.Warnings = append(out.Warnings, promotion.Warnings...)
	if promoteErr != nil {
		return out, fmt.Errorf("The endpoint promotion for JavaScript file %d failed: %v.", file.ID, promoteErr)
	}
	return out, nil
}

// runJSPipelineFiles processes already-selected files into the run summary.
func (s *Server) runJSPipelineFiles(ctx context.Context, runInfo agent.RunInfo, files []pgdb.JSFile, run *jsPipelineRunOut) {
	unlock := lockJSTask(runInfo.TaskID)
	defer unlock()
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			run.Warnings = append(run.Warnings, fmt.Sprintf("The JavaScript pipeline was cancelled while processing file %d: %v.", file.ID, err))
			return
		}
		entry, err := s.analyzeJSFile(ctx, runInfo.TaskID, runInfo, file)
		if err != nil {
			run.Failed++
			run.Warnings = append(run.Warnings, err.Error())
			continue
		}
		run.Analyzed++
		run.Files = append(run.Files, entry)
		run.Totals["files"]++
		for key, value := range entry.Counts {
			run.Totals[key] += value
		}
		run.Totals["promoted"] += len(entry.Promoted)
		run.Totals["unpromoted"] += len(entry.Unpromoted)
		// AF-14: manual js_pipeline runs share the automatic lane's
		// post-analysis integration (mining hints, lazy fetch, integration
		// marker) instead of leaving those bundles half-integrated.
		s.integrateJSFileAnalysis(ctx, runInfo.TaskID, runInfo.ExplorationID, file, entry)
	}
}

// markJSPipelineIntegrated records that post-analysis integration (mining
// hints + lazy fetch) completed for one analysis record. The auto-loop SHA
// dedupe only skips records carrying this marker, so a crash after analysis
// does not strand the bundle without its hints.
func (s *Server) markJSPipelineIntegrated(ctx context.Context, taskID, recordID int64) {
	if s == nil || s.m == nil || s.m.PG() == nil || taskID <= 0 || recordID <= 0 {
		return
	}
	blob, _ := json.Marshal(map[string]any{"completed_at": time.Now().UTC().Format(time.RFC3339)})
	if _, err := s.m.PG().ExecContext(ctx, `
UPDATE js_analysis_records
SET metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{pipeline_integration}', $1::jsonb, true),
    updated_at = NOW()
WHERE id = $2
  AND file_id IN (SELECT id FROM js_files WHERE task_id = $3)`, string(blob), recordID, taskID); err != nil {
		log.Printf("[js-pipeline] mark integration complete task %d record %d failed: %v", taskID, recordID, err)
	}
}

// carryDeepREMetadata preserves a completed/partial deep-RE dossier and its
// failure backoff when a newer analyzer version writes a fresh record for the
// same file. Deep-RE readers inspect only the latest record, so without this an
// analyzer upgrade would re-send the bundle to the LLM and orphan the dossier.
func (s *Server) carryDeepREMetadata(ctx context.Context, fileID, newRecordID int64) {
	if s == nil || s.m == nil || s.m.PG() == nil || fileID <= 0 || newRecordID <= 0 {
		return
	}
	var raw []byte
	err := s.m.PG().QueryRowContext(ctx, `
SELECT metadata FROM js_analysis_records
WHERE file_id=$1 AND id<>$2
  AND (COALESCE(metadata,'{}'::jsonb) ? 'deep_re' OR COALESCE(metadata,'{}'::jsonb) ? 'deep_re_failed')
ORDER BY updated_at DESC, id DESC
LIMIT 1`, fileID, newRecordID).Scan(&raw)
	if err != nil || len(raw) == 0 {
		return
	}
	var meta map[string]any
	if json.Unmarshal(raw, &meta) != nil {
		return
	}
	carry := map[string]any{}
	for _, key := range []string{"deep_re", "deep_re_failed"} {
		if v, ok := meta[key]; ok && v != nil {
			carry[key] = v
		}
	}
	if len(carry) == 0 {
		return
	}
	blob, err := json.Marshal(carry)
	if err != nil {
		return
	}
	_, _ = s.m.PG().ExecContext(ctx, `UPDATE js_analysis_records
SET metadata = COALESCE(metadata, '{}'::jsonb) || $2::jsonb
WHERE id=$1`, newRecordID, string(blob))
}

// integrateJSFileAnalysis is the single post-success hook used by the manual
// and automatic pipelines: emit deduped mining hints, opportunistically fetch
// lazy chunks/source maps, then mark the record integrated.
func (s *Server) integrateJSFileAnalysis(ctx context.Context, taskID, expID int64, file pgdb.JSFile, entry jsPipelineFileOut) {
	if s == nil || entry.RecordID <= 0 {
		return
	}
	s.emitJSMiningHintsAndFetchLazy(ctx, taskID, expID, file, entry)
	s.markJSPipelineIntegrated(ctx, taskID, entry.RecordID)
}

// retryFailedJSAnalyses repairs failed/degraded analysis records, records from
// an older analyzer version, and analyzed records whose post-analysis
// integration never completed. It operates on the task's registered js_files
// (protected bodies remain present), so a failure stranded after the traffic
// export cursor moved past the bundle is still retried. Attempts are bounded
// per js_files row.
func (s *Server) retryFailedJSAnalyses(ctx context.Context, taskID, expID int64, limit int) (analyzed, promoted int) {
	analyzed, promoted, _, _ = s.retryFailedJSAnalysesProgress(ctx, taskID, expID, limit)
	return analyzed, promoted
}

// retryFailedJSAnalysesProgress is retryFailedJSAnalyses plus the number of
// files actually attempted, so a caller can distinguish "nothing eligible"
// from "eligible files were attempted but all failed".
func (s *Server) retryFailedJSAnalysesProgress(ctx context.Context, taskID, expID int64, limit int) (analyzed, promoted, attempted int, err error) {
	if s == nil || s.m == nil || s.m.PG() == nil || s.m.PG().JavaScript() == nil || taskID <= 0 {
		return 0, 0, 0, nil
	}
	if limit <= 0 || limit > jsPipelineAutoRetryPerCycle {
		limit = jsPipelineAutoRetryPerCycle
	}
	jsRetryMu.Lock()
	defer jsRetryMu.Unlock()
	rows, err := s.m.PG().QueryContext(ctx, `
SELECT f.id
FROM js_files f
LEFT JOIN LATERAL (
    SELECT id, version, status, metadata
    FROM js_analysis_records
    WHERE file_id = f.id
    ORDER BY updated_at DESC, id DESC
    LIMIT 1
) r ON true
WHERE f.task_id = $1
  AND (
    r.id IS NULL
    OR r.version <> $4
    OR r.status IN ('failed', 'degraded')
    OR (r.status = 'analyzed' AND COALESCE(r.metadata->'pipeline_integration'->>'completed_at', '') = '')
  )
  AND (
    COALESCE((f.metadata->>'auto_retry_attempts')::int, 0) < $2
  )
ORDER BY (CASE WHEN lower(split_part(f.url,'?',1)) LIKE '%.map' THEN 0 ELSE 1 END), f.id DESC
LIMIT $3`, taskID, jsPipelineAutoRetryMaxAttempts, limit, jsanalysis.DefaultAnalyzerVersion)
	if err != nil {
		log.Printf("[js-pipeline] failed-record retry query task %d failed: %v", taskID, err)
		return 0, 0, 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if len(ids) == 0 {
		return 0, 0, 0, nil
	}
	registered, ferr := s.m.PG().JavaScript().Files(&taskID)
	if ferr != nil {
		return 0, 0, 0, ferr
	}
	byID := make(map[int64]pgdb.JSFile, len(registered))
	for _, f := range registered {
		byID[f.ID] = f
	}
	runInfo := agent.RunInfo{TaskID: taskID, ExplorationID: expID}
	for _, fileID := range ids {
		if ctx.Err() != nil {
			break
		}
		file, ok := byID[fileID]
		if !ok {
			continue
		}
		attempted++
		if _, berr := s.m.PG().ExecContext(ctx, `
UPDATE js_files
SET metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{auto_retry_attempts}',
    to_jsonb(COALESCE((metadata->>'auto_retry_attempts')::int, 0) + 1), true)
WHERE id = $1 AND task_id = $2`, fileID, taskID); berr != nil {
			log.Printf("[js-pipeline] retry attempt bookkeeping task %d file %d failed: %v", taskID, fileID, berr)
			return analyzed, promoted, attempted, berr
		}
		entry, aerr := s.analyzeJSFile(ctx, taskID, runInfo, file)
		if aerr != nil {
			log.Printf("[js-pipeline] retry of file %d failed: %v", fileID, aerr)
			continue
		}
		analyzed++
		promoted += len(entry.Promoted)
		s.integrateJSFileAnalysis(ctx, taskID, expID, file, entry)
	}
	return analyzed, promoted, attempted, nil
}

// taskAuthorizedJSHostSuffixes collects all authorized host suffixes for a task,
// expanding company-scoped rows via company_scope so company-linked tasks (like
// HackerOne programs) never pass an empty hostSuffixes slice to ExportJavaScriptScoped
// (which would otherwise export JavaScript captured by concurrent tasks).
//
// hasScope=false conflates three cases — no scope rows, a scope-query
// error, and missing stores — and every caller must treat it as fail
// closed: passing the nil suffix list onward exports the shared recorder
// unscoped.
func (s *Server) taskAuthorizedJSHostSuffixes(taskID int64) (suffixes []string, hasScope bool) {
	if s == nil || s.m == nil || taskID <= 0 {
		return nil, false
	}
	as := s.m.Assets()
	if as == nil {
		return nil, false
	}
	scopes, err := as.ListTaskScope(taskID)
	if err != nil || len(scopes) == 0 {
		return nil, false
	}
	seen := map[string]bool{}
	add := func(raw string) {
		d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "*."))
		if d == "" || strings.ContainsAny(d, "/%_*") || seen[d] {
			return
		}
		seen[d] = true
		suffixes = append(suffixes, d)
	}
	for _, sc := range scopes {
		if sc.Kind == "company" && sc.CompanyID != nil && *sc.CompanyID > 0 && s.m.PG() != nil {
			if cRules, cerr := s.m.PG().Companies().GetScope(*sc.CompanyID); cerr == nil {
				for _, cr := range cRules {
					if cr.Domain != "" {
						add(cr.Domain)
					} else if cr.Value != "" {
						add(cr.Value)
					}
				}
			}
		}
		if sc.Domain != "" {
			add(sc.Domain)
		} else if sc.Value != "" {
			add(sc.Value)
		}
	}
	return suffixes, true
}

func (s *Server) jsRecordAllowedForTask(taskID int64, rawURL string) bool {
	if taskID <= 0 || s == nil || s.m == nil || s.m.Assets() == nil {
		return true
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return false
	}
	allowed, aerr := s.m.Assets().TaskAllowsHostAuthorized(taskID, u.Hostname())
	if aerr != nil || !allowed {
		return false
	}
	excluded, _, xerr := s.m.Assets().TaskExcludesURL(taskID, rawURL)
	return xerr == nil && !excluded
}

// taskAllowsBackgroundFetch reports whether a task is still active enough for
// background JS analysis to make outbound requests (lazy chunks/source maps).
// Paused, deleted, and terminal tasks must not generate target traffic.
func (s *Server) taskAllowsBackgroundFetch(taskID int64) bool {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return false
	}
	var paused bool
	var status string
	if err := s.m.pg.QueryRow(`SELECT COALESCE(paused,false), COALESCE(status,'')
FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&paused, &status); err != nil {
		return false
	}
	if paused {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "done", "failed", "timeout", "cancelled", "canceled":
		return false
	}
	return true
}

// autoRunTaskJSPipeline exports newly captured in-scope JavaScript bundles for one task,
// skips any SHA-256 that already has a persisted js_analysis_records row, analyzes the
// remaining bundles, and syncs newly discovered routes into canonical_routes.
func (s *Server) autoRunTaskJSPipeline(ctx context.Context, taskID, expID int64, limit int) (analyzed, promoted int) {
	if s == nil || s.m == nil || s.m.PG() == nil || s.m.Traffic() == nil || taskID <= 0 {
		return 0, 0
	}
	unlock := lockJSTask(taskID)
	defer unlock()
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	hostSuffixes, hasScope := s.taskAuthorizedJSHostSuffixes(taskID)
	if !hasScope || len(hostSuffixes) == 0 {
		// Fail closed: no scope rows OR the scope query failed (both are
		// hasScope=false), or scope rows carry no domain suffixes (IP/app
		// only). Never fall back to an unscoped export across the shared
		// traffic DB. Deep RE below only reads files already registered
		// for this task, so it is safe to keep running.
		repairAnalyzed, repairPromoted := s.retryFailedJSAnalyses(ctx, taskID, expID, jsPipelineAutoRetryPerCycle)
		s.autoDeepRETaskJS(ctx, taskID, expID)
		return repairAnalyzed, repairPromoted
	}
	var sinceTS int64
	if trow, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && trow != nil && trow.CreatedAt > 0 {
		sinceTS = trow.CreatedAt
	}
	// TR-9: incremental export uses a stable (ts,id) cursor per kind. Raw JS
	// and inline-script exports advance independently and only on success; a
	// failed export keeps its old cursor so the next cycle retries the same
	// span instead of advancing past unseen bundles. The SHA dedupe below
	// still prevents re-analysis after a process restart resets these
	// process-local cursors to the task-creation floor.
	rawCursor, inlineCursor := jsExportCursorsFor(taskID)
	rawPage, rawErr := s.m.Traffic().ExportJavaScriptScopedPage(ctx, limit, s.protectedJSDir(taskID), hostSuffixes, sinceTS, rawCursor)
	if rawErr != nil {
		log.Printf("[js-pipeline] raw JavaScript export failed for task %d: %v", taskID, rawErr)
		rawPage = traffic.JavaScriptPage{}
	} else {
		jsAdvanceExportCursor(taskID, jsExportCursorRaw, rawPage.Cursor)
	}
	// Also export inline <script>, __NEXT_DATA__/__NUXT__ state, and <link rel="modulepreload">
	// blocks from captured in-scope HTML pages, using its own cursor.
	inlinePage, inlineErr := s.m.Traffic().ExportInlineScriptsScopedPage(ctx, limit, s.protectedJSDir(taskID), hostSuffixes, sinceTS, inlineCursor)
	if inlineErr != nil {
		log.Printf("[js-pipeline] inline JavaScript export failed for task %d: %v", taskID, inlineErr)
		inlinePage = traffic.JavaScriptPage{}
	} else {
		jsAdvanceExportCursor(taskID, jsExportCursorInline, inlinePage.Cursor)
	}
	records := append(append([]traffic.JSRecord{}, rawPage.Records...), inlinePage.Records...)
	if len(records) == 0 {
		// Even if no new raw JS arrived, run bounded background deep RE on any pending first-party bundles.
		repairAnalyzed, repairPromoted := s.retryFailedJSAnalyses(ctx, taskID, expID, jsPipelineAutoRetryPerCycle)
		s.autoDeepRETaskJS(ctx, taskID, expID)
		return repairAnalyzed, repairPromoted
	}
	store := s.m.PG().JavaScript()
	runInfo := agent.RunInfo{TaskID: taskID, ExplorationID: expID}
	for _, rec := range records {
		if ctx.Err() != nil {
			break
		}
		if rec.SHA256 == "" || (hasScope && !s.jsRecordAllowedForTask(taskID, rec.URL)) {
			continue
		}
		// Skip bundles whose analysis completed AND whose post-analysis
		// integration (hints/lazy fetch) completed. Failed, degraded, or
		// half-integrated records are retried instead of being skipped forever.
		var doneCount int
		if err := s.m.PG().QueryRowContext(ctx, `
SELECT COUNT(*) FROM js_files f
JOIN js_analysis_records r ON r.file_id = f.id
WHERE f.task_id = $1 AND f.sha256 = $2
  AND r.status = 'analyzed'
  AND r.version = $3
  AND COALESCE(r.metadata->'pipeline_integration'->>'completed_at', '') <> ''`, taskID, rec.SHA256, jsanalysis.DefaultAnalyzerVersion).Scan(&doneCount); err != nil {
			log.Printf("[js-pipeline] already-analyzed count task %d failed: %v", taskID, err)
		}
		if doneCount > 0 {
			continue
		}
		capturedAt := time.Time{}
		if rec.TS > 0 {
			capturedAt = time.Unix(rec.TS, 0).UTC()
		}
		file, ferr := store.PutFile(pgdb.JSFile{
			TaskID:      &taskID,
			URL:         rec.URL,
			ContentType: rec.ContentType,
			SHA256:      rec.SHA256,
			Path:        rec.Path,
			Bytes:       rec.Bytes,
			Status:      rec.Status,
			Metadata:    map[string]any{"source_exchange": rec.ID, "auto_discovered": true},
			CapturedAt:  capturedAt,
		})
		if ferr != nil {
			continue
		}
		entry, aerr := s.analyzeJSFile(ctx, taskID, runInfo, file)
		if aerr != nil {
			continue
		}
		analyzed++
		promoted += len(entry.Promoted)
		s.integrateJSFileAnalysis(ctx, taskID, expID, file, entry)
	}
	if analyzed > 0 {
		_, _ = s.m.PG().SyncReconObservationsToCanonical(ctx, taskID)
	}
	// Repair records stranded by a transient failure even when the export
	// cursor will never revisit them.
	repairAnalyzed, repairPromoted := s.retryFailedJSAnalyses(ctx, taskID, expID, jsPipelineAutoRetryPerCycle)
	analyzed += repairAnalyzed
	promoted += repairPromoted
	if repairAnalyzed > 0 {
		_, _ = s.m.PG().SyncReconObservationsToCanonical(ctx, taskID)
	}
	// Run bounded automatic background deep LLM reverse-engineering on newly
	// discovered first-party bundles so auth/logic/API/sink dossiers land in the graph.
	s.autoDeepRETaskJS(ctx, taskID, expID)
	return analyzed, promoted
}

// emitJSMiningHintsAndFetchLazy turns high-signal JS analysis records (secrets,
// postMessage listeners, GraphQL ops, gRPC services, cloud buckets, exposed .js.map)
// into deduped planner hints and opportunistically fetches up to 15 uncached
// in-scope lazy chunks or source maps (from at most 16 candidates) through the
// capture proxy so the chunk graph expands automatically on subsequent
// discovery cycles; redirects are re-authorized per hop.
func (s *Server) emitJSMiningHintsAndFetchLazy(ctx context.Context, taskID, expID int64, file pgdb.JSFile, entry jsPipelineFileOut) {
	if s == nil || s.m == nil || s.m.PG() == nil || entry.RecordID <= 0 {
		return
	}
	var chunksRaw, secretsRaw, sinksRaw, metaRaw []byte
	err := s.m.PG().QueryRowContext(ctx, `
SELECT chunks, secret_findings, sinks, metadata
FROM js_analysis_records WHERE id = $1`, entry.RecordID).Scan(&chunksRaw, &secretsRaw, &sinksRaw, &metaRaw)
	if err != nil {
		return
	}
	var chunks []string
	var secrets, sinks []map[string]any
	var meta map[string]any
	_ = json.Unmarshal(chunksRaw, &chunks)
	_ = json.Unmarshal(secretsRaw, &secrets)
	_ = json.Unmarshal(sinksRaw, &sinks)
	_ = json.Unmarshal(metaRaw, &meta)

	// Skip planner hint noise for third-party vendor libraries and WAF/bot-defense scripts.
	if entry.Classification == jsanalysis.BundleVendor || entry.Classification == jsanalysis.BundleWAFBot {
		return
	}

	// 1. Collect high-signal non-secret leads for a compact planner hint.
	highlights := make([]string, 0, 12)
	if len(secrets) > 0 {
		kinds := map[string]int{}
		privilegedJWT, publicJWT := 0, 0
		for _, sec := range secrets {
			k, _ := sec["kind"].(string)
			if k == "jwt" {
				if p, _ := sec["privileged"].(bool); p {
					privilegedJWT++
					continue
				}
				if risk, _ := sec["risk"].(string); risk == "public" {
					publicJWT++
					continue
				}
			}
			if k != "" {
				kinds[k]++
			}
		}
		var parts []string
		if privilegedJWT > 0 {
			parts = append(parts, fmt.Sprintf("PRIVILEGED_JWT x%d", privilegedJWT))
		}
		if publicJWT > 0 {
			parts = append(parts, fmt.Sprintf("public_jwt x%d", publicJWT))
		}
		kindNames := make([]string, 0, len(kinds))
		for k := range kinds {
			kindNames = append(kindNames, k)
		}
		sort.Strings(kindNames)
		for _, k := range kindNames {
			parts = append(parts, fmt.Sprintf("%s x%d", k, kinds[k]))
		}
		highlights = append(highlights, "secrets("+strings.Join(parts, ", ")+")")
	}
	sinkLabels := map[string][]string{}
	for _, sk := range sinks {
		k, _ := sk["kind"].(string)
		switch k {
		case "postMessage-listener", "postMessage-wildcard", "graphql-operation", "grpc-service", "websocket-endpoint", "trpc-procedure", "cloud-storage", "client-auth-gate":
			lbl, _ := sk["label"].(string)
			if lbl == "" {
				lbl = k
			}
			if len(sinkLabels[k]) < 5 {
				sinkLabels[k] = append(sinkLabels[k], lbl)
			}
		}
	}
	for k, vals := range sinkLabels {
		highlights = append(highlights, fmt.Sprintf("%s: %s", k, strings.Join(vals, ", ")))
	}
	// Surface dependency-confusion & private-registry leads.
	if depRaw, ok := meta["dependency_confusion"]; ok {
		if b, merr := json.Marshal(depRaw); merr == nil {
			var leads []jsanalysis.DependencyLead
			if json.Unmarshal(b, &leads) == nil && len(leads) > 0 {
				var pkgs []string
				for _, l := range leads {
					if len(pkgs) >= 5 {
						break
					}
					pkgs = append(pkgs, l.Package+"("+l.Kind+")")
				}
				highlights = append(highlights, "dep_confusion_candidates: "+strings.Join(pkgs, ", "))
			}
		}
	}
	// Surface structural dataflow leads (postMessage origin flaws, CSPT, DOM XSS, redirect validators, crypto).
	if dfRaw, ok := meta["dataflow_leads"]; ok {
		if b, merr := json.Marshal(dfRaw); merr == nil {
			var flows []jsanalysis.DataflowLead
			if json.Unmarshal(b, &flows) == nil && len(flows) > 0 {
				var hi []string
				for _, fl := range flows {
					if fl.Severity == "high" || fl.Severity == "medium" {
						if len(hi) < 5 {
							hi = append(hi, fmt.Sprintf("%s@L%d(%s)", fl.Kind, fl.Line, fl.Label))
						}
					}
				}
				if len(hi) > 0 {
					highlights = append(highlights, "dataflows: "+strings.Join(hi, ", "))
				}
			}
		}
	}
	// Surface deterministic JS contract hypotheses: endpoint/parameter/auth-flag
	// bindings with a ranked class prior and the negative controls still needed.
	// These are leads for proof, never findings.
	if cRaw, ok := meta["contracts"]; ok {
		if b, merr := json.Marshal(cRaw); merr == nil {
			var contracts jsanalysis.ContractReport
			if json.Unmarshal(b, &contracts) == nil {
				if len(contracts.Hypotheses) > 0 {
					var leads []string
					for _, h := range contracts.Hypotheses {
						if len(leads) >= 5 {
							break
						}
						lead := fmt.Sprintf("%s %s %s", h.Class, h.Method, h.Endpoint)
						if h.Param != "" {
							lead += " [" + h.Param + "]"
						}
						lead += fmt.Sprintf(" p=%.2f", h.Confidence)
						leads = append(leads, lead)
					}
					highlights = append(highlights, "contract_hypotheses: "+strings.Join(leads, ", "))
				}
				if len(contracts.GraphQL) > 0 {
					highlights = append(highlights, fmt.Sprintf("graphql_ops x%d", len(contracts.GraphQL)))
				}
				if len(contracts.ServerActions) > 0 {
					highlights = append(highlights, fmt.Sprintf("server_actions x%d", len(contracts.ServerActions)))
				}
				if len(contracts.AuthEndpoints) > 0 {
					highlights = append(highlights, fmt.Sprintf("client_auth_flags x%d", len(contracts.AuthEndpoints)))
				}
			}
		}
	}

	var fetchTargets []string
	seenTarget := map[string]bool{}
	addTarget := func(u string) {
		if u == "" || seenTarget[u] || len(fetchTargets) >= 16 {
			return
		}
		if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			seenTarget[u] = true
			fetchTargets = append(fetchTargets, u)
		}
	}
	hasDeclaredMap := false
	if sm, ok := meta["source_map"].(map[string]any); ok {
		smURL, _ := sm["url"].(string)
		recovered, _ := sm["recovered"].(bool)
		if strings.HasPrefix(smURL, "http://") || strings.HasPrefix(smURL, "https://") {
			hasDeclaredMap = true
			highlights = append(highlights, "source_map: "+smURL)
			addTarget(smURL)
		} else if recovered || smURL == "inline-data-uri" || strings.HasPrefix(smURL, "data:") {
			hasDeclaredMap = true
		}
	}
	// Opportunistically probe `<bundle>.js.map` on first-party bundles when no
	// sourceMappingURL header was embedded (common in stripped production builds).
	if !hasDeclaredMap && entry.Classification == jsanalysis.BundleFirstParty {
		if u, uerr := url.Parse(file.URL); uerr == nil {
			p := strings.ToLower(u.Path)
			if strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".mjs") {
				probe := *u
				probe.Path = u.Path + ".map"
				probe.RawPath = ""
				probe.Fragment = ""
				addTarget(probe.String())
			}
		}
	}
	for _, ch := range chunks {
		addTarget(ch)
	}

	if expID > 0 && len(highlights) > 0 {
		dedup := fmt.Sprintf("jsmine|%s", file.SHA256)
		var existing int
		if err := s.m.PG().QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' AND payload->>'dedup_key'=$2`, expID, dedup).Scan(&existing); err != nil {
			log.Printf("[js-mine] dedup count exp %d failed: %v", expID, err)
		}
		if existing == 0 {
			text := fmt.Sprintf("JS mining leads from %s (file_id=%d, %d endpoints promoted — inspect with js_read/js_deep_analyze/js_depconf_check): %s",
				file.URL, file.ID, len(entry.Promoted), strings.Join(highlights, " | "))
			_, _ = s.m.PG().Exploration(expID).AddNode("hint", map[string]any{
				"text": text, "dedup_key": dedup, "js_file_id": file.ID, "js_url": file.URL,
			}, 0, "active", "discovery", nil)
		}
	}

	// 2. Opportunistically fetch authorized, not-yet-captured lazy chunks / source maps
	// through the capture proxy so the next cycle expands the JS graph automatically.
	if len(fetchTargets) == 0 || s.m.Traffic() == nil || s.m.Assets() == nil {
		return
	}
	// Paused or terminal tasks must not keep making outbound requests to the
	// target just because a background analyzer upgrade re-ran a bundle.
	if !s.taskAllowsBackgroundFetch(taskID) {
		return
	}
	proxyRaw := s.m.Traffic().ProxyAddr()
	if signed := s.m.CaptureProxyURLForTask(taskID, false); signed != "" {
		proxyRaw = signed
	}
	proxyURL, perr := url.Parse(proxyRaw)
	if perr != nil {
		return
	}
	client := s.jsLazyFetchHTTPClient(taskID, proxyURL)
	fetched := 0
	for _, rawURL := range fetchTargets {
		if fetched >= 15 || ctx.Err() != nil {
			break
		}
		u, uerr := url.Parse(rawURL)
		if uerr != nil || u.Hostname() == "" {
			continue
		}
		if allowed, aerr := s.m.Assets().TaskAllowsHostAuthorized(taskID, u.Hostname()); aerr != nil || !allowed {
			continue
		}
		if excluded, _, xerr := s.m.Assets().TaskExcludesURL(taskID, rawURL); xerr != nil || excluded {
			continue
		}
		var seen int
		if err := s.m.PG().QueryRowContext(ctx, `SELECT COUNT(*) FROM js_files WHERE task_id=$1 AND url=$2`, taskID, rawURL).Scan(&seen); err != nil {
			log.Printf("[js-mine] lazy-fetch seen count task %d failed: %v", taskID, err)
		}
		if seen > 0 {
			continue
		}
		// TR-9: a URL that 404'd (missing .js.map probes are the common case)
		// stays negative-cached so every discovery cycle does not refetch it.
		if jsLazyMissRecent(rawURL) {
			continue
		}
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if rerr != nil {
			continue
		}
		resp, derr := client.Do(req)
		if derr != nil || resp == nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			jsMarkLazyMiss(rawURL)
			continue
		}
		fetched++
	}
}

// jsLazyFetchHTTPClient builds the capture-proxy client for opportunistic JS
// chunk/source-map fetches. CheckRedirect re-runs task host authorization on
// every hop, refuses non-HTTP(S) schemes and embedded credentials, and blocks
// an HTTPS->HTTP downgrade; an authorized cross-host redirect (bundle host ->
// in-scope CDN) is still followed through the same proxy.
func (s *Server) jsLazyFetchHTTPClient(taskID int64, proxyURL *url.URL) *http.Client {
	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("refusing more than 10 redirects")
		}
		if req.URL == nil || req.URL.Hostname() == "" {
			return fmt.Errorf("refusing redirect without a destination host")
		}
		scheme := strings.ToLower(req.URL.Scheme)
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("refusing redirect to unsupported scheme %q", req.URL.Scheme)
		}
		if req.URL.User != nil {
			return fmt.Errorf("refusing redirect with embedded credentials")
		}
		if len(via) > 0 && via[len(via)-1].URL != nil &&
			strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && scheme != "https" {
			return fmt.Errorf("refusing HTTPS to %s redirect downgrade", scheme)
		}
		if s == nil || s.m == nil || s.m.Assets() == nil {
			return fmt.Errorf("redirect host authorization is unavailable")
		}
		allowed, aerr := s.m.Assets().TaskAllowsHostAuthorized(taskID, req.URL.Hostname())
		if aerr != nil {
			return fmt.Errorf("redirect host authorization lookup failed: %w", aerr)
		}
		if !allowed {
			return fmt.Errorf("redirect to unauthorized host %s refused", req.URL.Hostname())
		}
		excluded, _, xerr := s.m.Assets().TaskExcludesURL(taskID, req.URL.String())
		if xerr != nil {
			return fmt.Errorf("redirect path exclusion lookup failed: %w", xerr)
		}
		if excluded {
			return fmt.Errorf("redirect to excluded path %s refused", req.URL.Path)
		}
		return nil
	}
	return client
}

// toolJSPipeline builds the synchronous pipeline host tool.
func (s *Server) toolJSPipeline() actool.CoreTool {
	return wrTool(jsPipelineToolName,
		"Analyze the current task's captured JavaScript in one synchronous pass: export new bodies from recorded traffic into the task's protected storage (source=traffic, the default) or re-analyze files already registered for this task (source=manifest with file ids), persist versioned analysis records, bind endpoint parameters/client auth flags/verbs/GraphQL/server-action ids into ranked contract hypotheses with required negative controls, and promote only endpoints whose HTTP verb the body itself evidences - every other hosted route stays a recon observation. Returns public file and record pointers with candidate and contract counts, top hypotheses and warnings; never returns JavaScript bodies or secret values.",
		objSchema(map[string]any{
			"source": map[string]any{"type": "string", "enum": []string{"traffic", "manifest", "run"}, "default": "traffic", "description": "input selection: traffic exports newly captured JavaScript into the task's protected root; manifest re-analyzes js_files already registered for this task; run analyzes .js files you downloaded into this intent's working directory (pass paths)"},
			"paths":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "source=run only: paths relative to the intent working directory (the .js files you saved), at most 200"},
			"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "default": 100, "description": "maximum traffic files to export (source=traffic only)"},
			"files":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "js_files ids registered for the current task, as returned by a previous run (source=manifest only)"},
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var args struct {
				Source string   `json:"source"`
				Limit  int      `json:"limit"`
				Files  []int64  `json:"files"`
				Paths  []string `json:"paths"`
			}
			if err := json.Unmarshal(input, &args); err != nil {
				return actool.Errorf("invalid js_pipeline input"), nil
			}
			source := strings.TrimSpace(args.Source)
			if source == "" {
				source = "traffic"
			}
			if source != "traffic" && source != "manifest" && source != "run" {
				return actool.Errorf("js_pipeline source must be traffic, manifest or run"), nil
			}
			if s == nil || s.m == nil || s.m.PG() == nil {
				return actool.Errorf("js_pipeline storage is unavailable"), nil
			}
			runInfo := agent.RunInfoFrom(ctx)
			if runInfo.TaskID <= 0 {
				return actool.Errorf("js_pipeline requires a task context, so it can only run from a task run"), nil
			}
			run := newJSPipelineRun(runInfo.TaskID, source)

			switch source {
			case "traffic":
				tr := s.m.Traffic()
				if tr == nil {
					return actool.Errorf("js_pipeline needs recorded traffic, but the traffic recording store is unavailable"), nil
				}
				limit := args.Limit
				if limit <= 0 {
					limit = jsPipelineDefaultLimit
				}
				if limit > jsPipelineMaxLimit {
					limit = jsPipelineMaxLimit
				}
				// Scope the export to THIS task's world: hosts in the declared task scope
				// plus a capture-time floor at task creation. The recorder is shared, so an
				// unscoped scan pulls other tasks' JavaScript — and after a lab restart it
				// pulls the PREVIOUS task's poisoned responses on the same hostname.
				var hostSuffixes []string
				var hasScope bool
				var sinceTS int64
				if runInfo.TaskID > 0 {
					hostSuffixes, hasScope = s.taskAuthorizedJSHostSuffixes(runInfo.TaskID)
					if trow, ok := s.m.Task(strconv.FormatInt(runInfo.TaskID, 10)); ok && trow != nil && trow.CreatedAt > 0 {
						sinceTS = trow.CreatedAt
					}
				}
				if !hasScope || len(hostSuffixes) == 0 {
					// Fail closed on no scope rows and on scope-query error
					// alike (both are hasScope=false): an unscoped export
					// would pull other tasks' JavaScript from the shared
					// recorder.
					run.Warnings = append(run.Warnings, "No domain scope rules exist on this task yet, so traffic JS export was skipped to prevent cross-task leakage.")
					return jsonResult(run)
				}
				// AF-14: manual export shares the automatic lane's per-task
				// (ts,id) cursors so repeated calls drain older bundles and do
				// not re-export the same newest window; a failed export does not
				// advance its cursor.
				rawCursor, inlineCursor := jsExportCursorsFor(runInfo.TaskID)
				rawPage, err := tr.ExportJavaScriptScopedPage(ctx, limit, s.protectedJSDir(runInfo.TaskID), hostSuffixes, sinceTS, rawCursor)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				jsAdvanceExportCursor(runInfo.TaskID, jsExportCursorRaw, rawPage.Cursor)
				records := append([]traffic.JSRecord{}, rawPage.Records...)
				inlinePage, ierr := tr.ExportInlineScriptsScopedPage(ctx, limit, s.protectedJSDir(runInfo.TaskID), hostSuffixes, sinceTS, inlineCursor)
				if ierr != nil {
					run.Warnings = append(run.Warnings, fmt.Sprintf("Inline JavaScript export failed: %v.", ierr))
				} else {
					jsAdvanceExportCursor(runInfo.TaskID, jsExportCursorInline, inlinePage.Cursor)
					records = append(records, inlinePage.Records...)
				}
				if hasScope && runInfo.TaskID > 0 {
					filtered := records[:0]
					for _, rec := range records {
						if s.jsRecordAllowedForTask(runInfo.TaskID, rec.URL) {
							filtered = append(filtered, rec)
						}
					}
					records = filtered
				}
				run.Exported = len(records)
				if len(records) == 0 {
					run.Warnings = append(run.Warnings, "No captured JavaScript was found in recorded traffic, so there was nothing to analyze.")
				}
				store := s.m.PG().JavaScript()
				for _, record := range records {
					if err := ctx.Err(); err != nil {
						run.Warnings = append(run.Warnings, fmt.Sprintf("The JavaScript pipeline was cancelled while exporting: %v.", err))
						break
					}
					capturedAt := time.Time{}
					if record.TS > 0 {
						capturedAt = time.Unix(record.TS, 0).UTC()
					}
					file, err := store.PutFile(pgdb.JSFile{
						TaskID:      &runInfo.TaskID,
						URL:         record.URL,
						ContentType: record.ContentType,
						SHA256:      record.SHA256,
						Path:        record.Path,
						Bytes:       record.Bytes,
						Status:      record.Status,
						Metadata:    map[string]any{"source_exchange": record.ID},
						CapturedAt:  capturedAt,
					})
					if err != nil {
						run.Failed++
						run.Warnings = append(run.Warnings, fmt.Sprintf("The JavaScript capture from %q could not be registered: %v.", record.URL, err))
						continue
					}
					files := []pgdb.JSFile{file}
					s.runJSPipelineFiles(ctx, runInfo, files, &run)
				}
			case "run":
				if runInfo.IntentID <= 0 {
					return actool.Errorf("js_pipeline source=run needs a worker intent run: planner and chat runs have no intent working directory"), nil
				}
				if len(args.Paths) == 0 {
					return actool.Errorf("js_pipeline source=run needs paths: the .js files you downloaded into the intent working directory"), nil
				}
				runDir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(runInfo.TaskID, 10), "i"+strconv.FormatInt(runInfo.IntentID, 10))
				files, warnings, err := collectRunJSFiles(runInfo.TaskID, runDir, s.protectedJSDir(runInfo.TaskID), args.Paths)
				run.Warnings = append(run.Warnings, warnings...)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				run.Selected = len(files)
				if len(files) == 0 {
					return actool.Errorf("js_pipeline found no analyzable JavaScript in the run selection: pass paths relative to the intent working directory"), nil
				}
				store := s.m.PG().JavaScript()
				for _, candidate := range files {
					if err := ctx.Err(); err != nil {
						run.Warnings = append(run.Warnings, fmt.Sprintf("The JavaScript pipeline was cancelled while processing the run selection: %v.", err))
						break
					}
					file, err := store.PutFile(candidate)
					if err != nil {
						run.Failed++
						run.Warnings = append(run.Warnings, fmt.Sprintf("The run-selected JavaScript %q could not be registered: %v.", candidate.URL, err))
						continue
					}
					s.runJSPipelineFiles(ctx, runInfo, []pgdb.JSFile{file}, &run)
				}
			case "manifest":
				if len(args.Files) == 0 {
					return actool.Errorf("js_pipeline manifest selection is empty; pass the file ids returned by a previous run"), nil
				}
				registered, err := s.m.PG().JavaScript().Files(&runInfo.TaskID)
				if err != nil {
					return actool.Errorf("the task's registered JavaScript files could not be listed"), nil
				}
				byID := make(map[int64]pgdb.JSFile, len(registered))
				for _, file := range registered {
					byID[file.ID] = file
				}
				selected := make([]pgdb.JSFile, 0, len(args.Files))
				seen := map[int64]bool{}
				for _, id := range args.Files {
					if id <= 0 || seen[id] {
						if id <= 0 {
							run.Warnings = append(run.Warnings, "A requested JavaScript file id was not a positive number, so it was skipped.")
						}
						continue
					}
					seen[id] = true
					file, known := byID[id]
					if !known {
						run.Warnings = append(run.Warnings, fmt.Sprintf("JavaScript file %d is not registered for this task, so it was skipped.", id))
						continue
					}
					selected = append(selected, file)
				}
				run.Selected = len(selected)
				if len(selected) == 0 {
					return actool.Errorf("none of the requested JavaScript files are registered for this task, so nothing was analyzed"), nil
				}
				s.runJSPipelineFiles(ctx, runInfo, selected, &run)
			}
			if run.Analyzed > 0 {
				if _, serr := s.m.PG().SyncReconObservationsToCanonical(ctx, runInfo.TaskID); serr != nil {
					run.Warnings = append(run.Warnings, fmt.Sprintf("Canonical sync after JavaScript analysis failed: %v.", serr))
				}
			}
			return jsonResult(run)
		})
}

// collectRunJSFiles reads JavaScript a worker downloaded into its intent working
// directory (curl bodies never reach the recording proxy). Paths are relative to
// runDir; absolute paths, escapes, symlinks, non-JS extensions and oversized files
// are rejected with a warning. Accepted bodies are copied content-addressed into
// the task's protected JS root and returned ready for analysis.
func collectRunJSFiles(taskID int64, runDir, protectedDir string, paths []string) ([]pgdb.JSFile, []string, error) {
	runDir = filepath.Clean(runDir)
	root, err := filepath.Abs(runDir)
	if err != nil {
		return nil, nil, fmt.Errorf("the intent working directory could not be resolved")
	}
	// Resolve the working directory itself (it may legitimately live under a
	// symlinked temp path), then confine every lookup to that resolved root.
	// os.Root refuses any path component that escapes the root, including a
	// symlinked parent directory inside the working tree.
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, nil, fmt.Errorf("the intent working directory could not be resolved")
	}
	rootFS, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("the intent working directory could not be opened")
	}
	defer rootFS.Close()
	if err := os.MkdirAll(protectedDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("the protected JavaScript directory could not be created: %w", err)
	}
	var files []pgdb.JSFile
	var warnings []string
	seen := map[string]bool{}
	for _, rel := range paths {
		if len(files) >= jsPipelineRunMaxFiles {
			warnings = append(warnings, "The run selection exceeded 200 files; the rest were skipped.")
			break
		}
		rel = strings.TrimSpace(rel)
		if rel == "" {
			warnings = append(warnings, "An empty JavaScript path was skipped.")
			continue
		}
		if filepath.IsAbs(rel) {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q is absolute; only paths inside the intent working directory are accepted.", rel))
			continue
		}
		clean := filepath.Clean(rel)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q leaves the intent working directory and was skipped.", rel))
			continue
		}
		// Reject a symlink in any component of the parent chain, not only a
		// symlink at the final component: runDir/link/secret.js with link ->
		// /outside used to pass the lexical Abs check and read outside.
		if err := verifyRunJSPathChain(rootFS, clean); err != nil {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q is not a regular file, so it was skipped.", rel))
			continue
		}
		switch strings.ToLower(filepath.Ext(clean)) {
		case ".js", ".mjs", ".cjs":
		default:
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q is not a .js/.mjs/.cjs file, so it was skipped.", rel))
			continue
		}
		file, err := rootFS.Open(clean)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q could not be read, so it was skipped.", rel))
			continue
		}
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			_ = file.Close()
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q is not a regular file, so it was skipped.", rel))
			continue
		}
		if info.Size() <= 0 || info.Size() > jsPipelineMaxBodyBytes {
			_ = file.Close()
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q is empty or larger than the 16 MiB analysis limit, so it was skipped.", rel))
			continue
		}
		body, err := io.ReadAll(io.LimitReader(file, jsPipelineMaxBodyBytes+1))
		_ = file.Close()
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q could not be read, so it was skipped.", rel))
			continue
		}
		if len(body) > jsPipelineMaxBodyBytes {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q is larger than the 16 MiB analysis limit, so it was skipped.", rel))
			continue
		}
		sum := sha256.Sum256(body)
		sha := hex.EncodeToString(sum[:])
		if seen[sha] {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q duplicates an already-selected body and was skipped.", rel))
			continue
		}
		seen[sha] = true
		path := filepath.Join(protectedDir, sha+".js")
		if err := os.WriteFile(path, body, 0o600); err != nil {
			warnings = append(warnings, fmt.Sprintf("JavaScript path %q could not be stored for analysis.", rel))
			continue
		}
		task := taskID
		files = append(files, pgdb.JSFile{
			TaskID:      &task,
			URL:         "file://" + filepath.ToSlash(clean),
			ContentType: "application/javascript",
			SHA256:      sha,
			Path:        path,
			Bytes:       int64(len(body)),
			Status:      200,
			Metadata:    map[string]any{"source": "run_dir", "path": filepath.ToSlash(clean)},
			CapturedAt:  time.Now().UTC(),
		})
	}
	return files, warnings, nil
}

// verifyRunJSPathChain checks every component of clean beneath rootFS with
// Lstat: no component may be a symlink, every parent must be a directory and
// the final component must be a regular file. rootFS.Open then confines the
// actual read to the resolved working directory even if a component is
// swapped concurrently.
func verifyRunJSPathChain(rootFS *os.Root, clean string) error {
	parts := strings.Split(clean, string(filepath.Separator))
	current := ""
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if current == "" {
			current = part
		} else {
			current = filepath.Join(current, part)
		}
		info, err := rootFS.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("path component is a symlink")
		}
		if i == len(parts)-1 {
			if !info.Mode().IsRegular() {
				return errors.New("final component is not a regular file")
			}
			continue
		}
		if !info.IsDir() {
			return errors.New("parent component is not a directory")
		}
	}
	return nil
}

// trustedDirectoryChain verifies every component of the task's protected
// JavaScript root below the manager data root (data/protected/tasks/<id>/js)
// is a real directory and not a symlink — exactly the components the traffic
// exporter hardened when it created the layout. Ancestors above the data root
// belong to the instance's own directory layout and are not part of the
// pointer's trust boundary.
func (s *Server) trustedDirectoryChain(dir string) error {
	anchor := filepath.Clean(s.m.dir)
	base := filepath.Clean(dir)
	rel, err := filepath.Rel(anchor, base)
	if err != nil || rel == "" || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return errors.New("the task's protected JavaScript directory is not inside the data root, so the body was not read")
	}
	current := anchor
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return errors.New("the task's protected JavaScript directory could not be inspected, so the body was not read")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("the task's protected JavaScript directory contains a symlink, so the body was not read")
		}
		if !info.IsDir() {
			return errors.New("the task's protected JavaScript directory is not a directory, so the body was not read")
		}
	}
	return nil
}

// readProtectedJSBody reads one registered JavaScript body for the task. The
// recorded pointer must name a SHA-addressed regular 0600 file directly inside
// the task's protected root; traversal, symlinks, foreign names and oversized
// bodies are rejected without reading a byte.
func (s *Server) readProtectedJSBody(taskID int64, path string) ([]byte, error) {
	dir := s.protectedJSDir(taskID)
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("the recorded JavaScript pointer is empty, so the body was not read")
	}
	clean := filepath.Clean(path)
	rel, err := filepath.Rel(dir, clean)
	if err != nil || rel == "" || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, errors.New("the recorded JavaScript pointer escapes the task's protected directory, so the body was not read")
	}
	if !jsProtectedSHAName.MatchString(rel) {
		return nil, errors.New("the recorded JavaScript pointer is not a SHA-addressed JavaScript file inside the task's protected directory, so the body was not read")
	}
	if err := s.trustedDirectoryChain(dir); err != nil {
		return nil, err
	}
	target := filepath.Join(dir, rel)
	info, err := os.Lstat(target)
	if err != nil {
		return nil, errors.New("the protected JavaScript file could not be inspected, so the body was not read")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("the protected JavaScript file is a symlink, so the body was not read")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("the protected JavaScript file is not a regular file, so the body was not read")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		return nil, errors.New("the protected JavaScript file has unsafe permissions, so the body was not read")
	}
	if info.Size() > jsPipelineMaxBodyBytes {
		return nil, errors.New("the protected JavaScript file exceeds the analysis size limit, so the body was not read")
	}
	body, err := os.ReadFile(target)
	if err != nil {
		return nil, errors.New("the protected JavaScript file could not be read, so it was not analyzed")
	}
	return body, nil
}

// seedJSTools keeps js_pipeline and the deep JS reverse-engineering workbench
// tools discoverable and deferred, bound to the worker by default.
func (s *Server) seedJSTools() {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	agents := json.RawMessage(`["worker"]`)
	for _, tool := range s.jsTools() {
		schema, _ := json.Marshal(tool.InputSchema())
		if err := s.m.PG().SeedTool(tool.Name(), tool.Description(), schema, agents); err != nil {
			continue
		}
		// All existing JS tools stay immediately visible to bound workers.
		if _, err := s.m.PG().Exec(`UPDATE tools SET deferred=false WHERE key=$1 AND system=true`, tool.Name()); err != nil {
			log.Printf("[js-tools] seed deferred=false for %s failed: %v", tool.Name(), err)
		}
	}
	const flag = "js_pipeline_worker_binding_v1"
	if v, _, _ := s.m.PG().GetSetting(flag); v != "true" {
		if err := s.m.PG().AddAgentToToolBinding("worker", []string{jsPipelineToolName}); err == nil {
			_ = s.m.PG().SetSetting(flag, "true")
		}
	}
	const wbFlag = "js_workbench_worker_binding_v1"
	if v, _, _ := s.m.PG().GetSetting(wbFlag); v != "true" {
		wbTools := []string{
			jsInventoryToolName,
			jsReadToolName,
			jsSearchToolName,
			jsDeepAnalyzeToolName,
			jsDepConfCheckToolName,
		}
		if err := s.m.PG().AddAgentToToolBinding("worker", wbTools); err == nil {
			_ = s.m.PG().SetSetting(wbFlag, "true")
		}
	}
}
