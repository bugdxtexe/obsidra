package server

import (
	"net/http"
	"strconv"
	"strings"

	"obsidra/db"
)

// taskGoalProofs lists the committed proof claims for one goal and re-verifies
// each digest against the current goal/evidence payloads. A later edit that
// invalidates a proof is reported as verified=false with the reason.
func (s *Server) taskGoalProofs(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	gid, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("gid")), 10, 64)
	if err != nil || gid <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid goal id")
		return
	}
	node, err := t.Store.GetNode(gid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to read goal")
		return
	}
	if node == nil || node.Kind != db.KindGoal {
		writeErr(w, http.StatusNotFound, "goal not found")
		return
	}
	proofs, err := t.Store.GoalProofs(r.Context(), gid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to read goal proofs")
		return
	}
	out := make([]map[string]any, 0, len(proofs))
	for _, p := range proofs {
		verified, detail, verr := t.Store.VerifyGoalProof(r.Context(), p.ID)
		if verr != nil {
			verified = false
			detail = "proof could not be verified"
		}
		out = append(out, map[string]any{
			"id": p.ID, "goal_node_id": p.GoalNodeID, "evidence_node_id": p.EvidenceNodeID,
			"goal_digest": p.GoalDigest, "evidence_digest": p.EvidenceDigest,
			"reason": p.Reason, "actor": p.Actor, "created_at": p.CreatedAt,
			"verified": verified, "verify_detail": detail,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id": taskID, "goal_id": gid, "proofs": out,
	})
}
