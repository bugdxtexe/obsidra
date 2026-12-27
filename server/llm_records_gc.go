package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"
)

// LLM-records garbage collection.
//
// llm_records stores full request/response bodies (including raw wire captures)
// for every LLM call, so it grows much faster than the lightweight llm_usage
// ledger. Without a cap it can fill the database disk and take the server down.
// The reaper prunes by age and then by a hard row cap; both limits are settings.
const (
	llmRecordsGCInterval = time.Hour
	llmRecordsPruneBatch = 500
	// Bound the work per pass so a huge backlog cannot hold a transaction or loop
	// indefinitely; the next hourly pass continues where this one stopped.
	maxLLMRecordsPruneBatches = 200

	settingLLMRecordsRetentionDays = "llm_record_retention_days"
	settingLLMRecordsMaxRows       = "llm_record_max_rows"

	// 7 days and 15k rows: at ~580 KB/row observed in production this caps the
	// table around 9 GB while keeping several hours of high-volume call history.
	defaultLLMRecordsRetentionDays = 7
	defaultLLMRecordsMaxRows       = 15_000

	minLLMRecordsRetentionDays = 1
	maxLLMRecordsRetentionDays = 3650
	minLLMRecordsMaxRows       = 100
	maxLLMRecordsMaxRows       = 1_000_000
)

func (s *Server) llmRecordsGCDelay() time.Duration {
	if s.llmRecordsGCInterval > 0 {
		return s.llmRecordsGCInterval
	}
	return llmRecordsGCInterval
}

// runLLMRecordsGC prunes once at startup and then on a fixed cadence until the
// process context is cancelled.
func (s *Server) runLLMRecordsGC(ctx context.Context) {
	if _, _, err := s.pruneLLMRecords(ctx); err != nil && ctx.Err() == nil {
		log.Printf("[llmrec] prune failed: %v", err)
	}
	ticker := time.NewTicker(s.llmRecordsGCDelay())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, _, err := s.pruneLLMRecords(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[llmrec] prune failed: %v", err)
			}
		}
	}
}

func (s *Server) pruneLLMRecords(ctx context.Context) (expired, overflow int64, err error) {
	pg := s.programsDB()
	if pg == nil {
		return 0, 0, nil
	}
	retentionDays := s.llmRecordsRetentionDays()
	maxRows := s.llmRecordsMaxRows()
	olderThan := time.Duration(retentionDays) * 24 * time.Hour
	for i := 0; i < maxLLMRecordsPruneBatches; i++ {
		n, perr := pg.PruneLLMRecords(ctx, olderThan, llmRecordsPruneBatch)
		if perr != nil {
			return expired, overflow, perr
		}
		expired += n
		if n < llmRecordsPruneBatch {
			break
		}
	}
	for i := 0; i < maxLLMRecordsPruneBatches; i++ {
		n, perr := pg.PruneLLMRecordsToLimit(ctx, maxRows, llmRecordsPruneBatch)
		if perr != nil {
			return expired, overflow, perr
		}
		overflow += n
		if n < llmRecordsPruneBatch {
			break
		}
	}
	if expired > 0 || overflow > 0 {
		rows, oldest, newest, bytes, serr := pg.LLMRecordStats(ctx)
		if serr != nil {
			log.Printf("[llmrec] pruned %d expired (retention %dd) and %d over the %d-row cap (stats unavailable: %v)",
				expired, retentionDays, overflow, maxRows, serr)
			return expired, overflow, nil
		}
		log.Printf("[llmrec] pruned %d expired (retention %dd) and %d over the %d-row cap; %d rows remain (%s), oldest %s newest %s",
			expired, retentionDays, overflow, maxRows, rows, humanBytes(bytes),
			oldest.UTC().Format(time.RFC3339), newest.UTC().Format(time.RFC3339))
	}
	return expired, overflow, nil
}

func (s *Server) llmRecordsRetentionDays() int {
	return s.intSetting(settingLLMRecordsRetentionDays, defaultLLMRecordsRetentionDays,
		minLLMRecordsRetentionDays, maxLLMRecordsRetentionDays)
}

func (s *Server) llmRecordsMaxRows() int {
	return s.intSetting(settingLLMRecordsMaxRows, defaultLLMRecordsMaxRows,
		minLLMRecordsMaxRows, maxLLMRecordsMaxRows)
}

type llmRecordsStatsView struct {
	Rows          int    `json:"rows"`
	Oldest        string `json:"oldest,omitempty"`
	Newest        string `json:"newest,omitempty"`
	ApproxBytes   int64  `json:"approx_bytes"`
	RetentionDays int    `json:"retention_days"`
	MaxRows       int    `json:"max_rows"`
}

func (s *Server) llmRecordsStats(ctx context.Context) (llmRecordsStatsView, error) {
	view := llmRecordsStatsView{
		RetentionDays: s.llmRecordsRetentionDays(),
		MaxRows:       s.llmRecordsMaxRows(),
	}
	pg := s.programsDB()
	if pg == nil {
		return view, nil
	}
	rows, oldest, newest, bytes, err := pg.LLMRecordStats(ctx)
	if err != nil {
		return view, err
	}
	view.Rows = rows
	view.ApproxBytes = bytes
	if rows > 0 {
		view.Oldest = oldest.UTC().Format(time.RFC3339)
		view.Newest = newest.UTC().Format(time.RFC3339)
	}
	return view, nil
}

func (s *Server) registerLLMRecords(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/settings/llm-records", s.llmRecordsSettingsGet)
	mux.HandleFunc("PUT /api/settings/llm-records", s.llmRecordsSettingsPut)
}

func (s *Server) llmRecordsSettingsGet(w http.ResponseWriter, r *http.Request) {
	view, err := s.llmRecordsStats(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, view)
}

func (s *Server) llmRecordsSettingsPut(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		RetentionDays *int `json:"retention_days"`
		MaxRows       *int `json:"max_rows"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if req.RetentionDays == nil && req.MaxRows == nil {
		writeErr(w, 400, "pass retention_days or max_rows")
		return
	}
	if req.RetentionDays != nil {
		v := *req.RetentionDays
		if v < minLLMRecordsRetentionDays || v > maxLLMRecordsRetentionDays {
			writeErr(w, 400, fmt.Sprintf("retention_days must be between %d and %d",
				minLLMRecordsRetentionDays, maxLLMRecordsRetentionDays))
			return
		}
	}
	if req.MaxRows != nil {
		v := *req.MaxRows
		if v < minLLMRecordsMaxRows || v > maxLLMRecordsMaxRows {
			writeErr(w, 400, fmt.Sprintf("max_rows must be between %d and %d",
				minLLMRecordsMaxRows, maxLLMRecordsMaxRows))
			return
		}
	}
	if req.RetentionDays != nil {
		if err := pg.SetSetting(settingLLMRecordsRetentionDays, strconv.Itoa(*req.RetentionDays)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.MaxRows != nil {
		if err := pg.SetSetting(settingLLMRecordsMaxRows, strconv.Itoa(*req.MaxRows)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	view, err := s.llmRecordsStats(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, view)
}
