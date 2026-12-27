package server

import (
	"net/http"
)

// findingReceiptsHandler lists host-recorded artifact receipts for one finding.
func (s *Server) findingReceiptsHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	receipts, err := s.m.pg.FindingReceipts(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to read finding receipts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"finding_id": id, "receipts": receipts})
}
