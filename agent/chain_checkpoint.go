package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"obsidra-sdk/harness"
	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// FactSubtypeChainCheckpoint marks a structured multi-stage handover fact node so
// a continuation worker resumes at Hop N+1 with exact traffic IDs, live account/token
// state, hydrated handoff files, and ruled-out dead ends instead of losing progress.
const FactSubtypeChainCheckpoint = "chain_checkpoint"

// ChainCheckpoint is the durable handover payload for a mid-chain worker.
type ChainCheckpoint struct {
	IntentID      int64    `json:"intent_id"`
	CurrentRung   *int     `json:"current_rung,omitempty"`
	ProvenRungs   []string `json:"proven_rungs"`
	TrafficIDs    []string `json:"traffic_ids,omitempty"`
	LiveState     string   `json:"live_state,omitempty"`
	ArtifactPaths []string `json:"artifact_paths,omitempty"`
	NextHop       string   `json:"next_hop"`
	RuledOut      []string `json:"ruled_out,omitempty"`
}

func (c ChainCheckpoint) EffectiveRung() int {
	if c.CurrentRung != nil && *c.CurrentRung >= 1 && *c.CurrentRung <= 4 {
		return *c.CurrentRung
	}
	n := len(nonEmptyTrimmed(c.ProvenRungs))
	if n > 4 {
		return 4
	}
	return n
}

func (c ChainCheckpoint) Validate() error {
	if c.CurrentRung != nil && (*c.CurrentRung < 1 || *c.CurrentRung > 4) {
		return fmt.Errorf("current_rung must be 1..4 (Rung 0 / confirmed defenses and disproven dead ends must be recorded via record_fact, not record_chain_checkpoint)")
	}
	if len(nonEmptyTrimmed(c.ProvenRungs)) == 0 {
		return fmt.Errorf("proven_rungs requires at least one confirmed Rung 1–4 security break")
	}
	if strings.TrimSpace(c.NextHop) == "" {
		return fmt.Errorf("next_hop is required so the continuation worker knows where to resume")
	}
	return nil
}

func (c ChainCheckpoint) CompactSummary() string {
	rungs := nonEmptyTrimmed(c.ProvenRungs)
	first := ""
	if len(rungs) > 0 {
		first = clipChainStr(rungs[len(rungs)-1], 110)
	}
	return fmt.Sprintf("Chain checkpoint (intent #%d, Rung %d, %d step(s)): %s -> next: %s",
		c.IntentID, c.EffectiveRung(), len(rungs), first, clipChainStr(c.NextHop, 110))
}

// ParseChainCheckpointNode extracts a ChainCheckpoint from a fact node if present.
func ParseChainCheckpointNode(n *db.Node) (ChainCheckpoint, bool) {
	if n == nil || n.Kind != db.KindFact || len(n.Payload) == 0 {
		return ChainCheckpoint{}, false
	}
	var p struct {
		Subtype    string           `json:"subtype"`
		Checkpoint *ChainCheckpoint `json:"checkpoint"`
	}
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != FactSubtypeChainCheckpoint || p.Checkpoint == nil {
		return ChainCheckpoint{}, false
	}
	return *p.Checkpoint, true
}

// RenderChainCheckpointBlock formats a checkpoint verbatim for push-injection into
// a continuation worker's launch prompt.
func RenderChainCheckpointBlock(nodeID int64, cp ChainCheckpoint) string {
	return renderChainCheckpointBlockWithHydrated(nodeID, cp, nil)
}

func renderChainCheckpointBlockWithHydrated(nodeID int64, cp ChainCheckpoint, hydrated map[string]string) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("\n\n### Chain continuation checkpoint #%d (currently at Rung %d — resume directly at next_hop; do NOT re-prove completed rungs)\n", nodeID, cp.EffectiveRung()))
	b.WriteString("Proven rungs:\n")
	for _, r := range nonEmptyTrimmed(cp.ProvenRungs) {
		b.WriteString("  - " + clipChainStr(r, 240) + "\n")
	}
	if tids := nonEmptyTrimmed(cp.TrafficIDs); len(tids) > 0 {
		b.WriteString("Proving traffic IDs (inspect via traffic_get): " + strings.Join(tids, ", ") + "\n")
	}
	if ls := strings.TrimSpace(cp.LiveState); ls != "" {
		b.WriteString("Live state (accounts/tokens/objects): " + clipChainStr(ls, 380) + "\n")
	}
	if len(hydrated) > 0 {
		b.WriteString("Hydrated handoff artifacts copied into your workspace (ready to read directly):\n")
		for orig, dst := range hydrated {
			b.WriteString(fmt.Sprintf("  - %s (copied from %s)\n", dst, orig))
		}
	}
	b.WriteString("Next hop to execute NOW: " + clipChainStr(cp.NextHop, 360) + "\n")
	if ro := nonEmptyTrimmed(cp.RuledOut); len(ro) > 0 {
		b.WriteString("Already ruled out (do not repeat):\n")
		for _, r := range ro {
			b.WriteString("  - " + clipChainStr(r, 200) + "\n")
		}
	}
	return b.String()
}

var checkpointTaskFilePathRe = regexp.MustCompile(`[^\s"',;()<>]+/tasks/([0-9]+)/i[0-9]+/[^\s"',;()<>]+`)

// hydrateCheckpointArtifacts safely copies referenced regular files from prior
// runs of the SAME task (listed in cp.ArtifactPaths or mentioned in cp.LiveState)
// into <runDir>/_handoff/ so continuation workers can read live cookies, tokens,
// and scripts without hitting cross-directory sandbox blocks.
func hydrateCheckpointArtifacts(cp ChainCheckpoint, workDir string, taskID int64, runDir string) map[string]string {
	if workDir == "" || taskID <= 0 || runDir == "" {
		return nil
	}
	taskRoot := filepath.Clean(filepath.Join(workDir, "tasks", fmt.Sprintf("%d", taskID)))
	taskPrefix := taskRoot + string(os.PathSeparator)
	var candidates []string
	seen := map[string]bool{}
	addCand := func(p string) {
		p = strings.TrimRight(strings.TrimSpace(p), ".,:;")
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		candidates = append(candidates, p)
	}
	for _, p := range cp.ArtifactPaths {
		addCand(p)
	}
	for _, m := range checkpointTaskFilePathRe.FindAllString(cp.LiveState+"\n"+cp.NextHop, 16) {
		addCand(m)
	}
	if len(candidates) == 0 {
		return nil
	}
	handoffDir := filepath.Join(runDir, "_handoff")
	hydrated := map[string]string{}
	const maxFiles = 8
	const maxFileBytes = 2 << 20 // 2 MiB cap per artifact file
	for _, rawPath := range candidates {
		if len(hydrated) >= maxFiles {
			break
		}
		cleanSrc := filepath.Clean(rawPath)
		if !strings.HasPrefix(cleanSrc, taskPrefix) {
			continue
		}
		fi, err := os.Lstat(cleanSrc)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > maxFileBytes {
			continue
		}
		// Resolve symlinks on parent dirs too so nothing escapes taskRoot.
		realSrc, err := filepath.EvalSymlinks(cleanSrc)
		if err != nil {
			continue
		}
		realRoot, err := filepath.EvalSymlinks(taskRoot)
		if err != nil || !strings.HasPrefix(realSrc, realRoot+string(os.PathSeparator)) {
			continue
		}
		if err := os.MkdirAll(handoffDir, 0o755); err != nil {
			break
		}
		// Disambiguate filename with parent run dir (e.g. i3555_token.json).
		parentRun := filepath.Base(filepath.Dir(cleanSrc))
		baseName := filepath.Base(cleanSrc)
		dstName := parentRun + "_" + baseName
		dstPath := filepath.Join(handoffDir, dstName)
		if copyRegularFile(realSrc, dstPath, maxFileBytes) == nil {
			hydrated[rawPath] = dstPath
		}
	}
	return hydrated
}

func copyRegularFile(src, dst string, maxBytes int64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, io.LimitReader(in, maxBytes))
	return err
}

// renderContinuationCheckpointBlock checks whether intent references a prior
// ChainCheckpoint (explicit continuation_checkpoint_id or via derived_from parent)
// and renders it for launch-time push injection.
func renderContinuationCheckpointBlock(ts *db.ExplorationStore, intent *db.Node) string {
	return renderContinuationCheckpointBlockWithHandoff(ts, intent, "", 0, "")
}

func renderContinuationCheckpointBlockWithHandoff(ts *db.ExplorationStore, intent *db.Node, workDir string, taskID int64, runDir string) string {
	if ts == nil || intent == nil || len(intent.Payload) == 0 {
		return ""
	}
	var p struct {
		ContinuationCheckpointID int64 `json:"continuation_checkpoint_id"`
	}
	_ = json.Unmarshal(intent.Payload, &p)
	if p.ContinuationCheckpointID > 0 {
		if n, err := ts.GetNodeWithSources(p.ContinuationCheckpointID); err == nil {
			if cp, ok := ParseChainCheckpointNode(n); ok {
				hydrated := hydrateCheckpointArtifacts(cp, workDir, taskID, runDir)
				return renderChainCheckpointBlockWithHydrated(n.ID, cp, hydrated)
			}
		}
	}
	// Fallback: check direct upstream derived_from parents for a checkpoint fact.
	edges, err := ts.Edges(2000)
	if err != nil {
		return ""
	}
	for _, e := range edges {
		if e.To == intent.ID && e.Rel == db.RelDerivedFrom {
			if n, gerr := ts.GetNode(e.From); gerr == nil {
				if cp, ok := ParseChainCheckpointNode(n); ok {
					hydrated := hydrateCheckpointArtifacts(cp, workDir, taskID, runDir)
					return renderChainCheckpointBlockWithHydrated(n.ID, cp, hydrated)
				}
			}
		}
	}
	return ""
}

func (t *ToolSet) recordChainCheckpoint() actool.CoreTool {
	return t.writeExpTool("record_chain_checkpoint",
		"Persist a structured multi-stage chain handover checkpoint ONLY when you have at least a verified Rung 1–4 security primitive/break and need a continuation worker to resume directly at next_hop. NEVER use this for Rung 0 confirmed defenses or disproven dead ends (use record_fact instead). Pass current_rung (1..4), proven_rungs, exact traffic_ids, live_state, artifact_paths (workspace files like cookie jars/tokens to auto-copy into the continuation worker's _handoff/ dir), next_hop, and ruled_out dead ends.",
		obj(map[string]any{
			"current_rung":   map[string]any{"type": "integer", "minimum": 1, "maximum": 4, "description": "highest verified rung reached (1=verified primitive, 2=artifact pivot, 3=consequential impact, 4=attacker-complete chain). Must be 1..4; never log Rung 0 defenses here."},
			"proven_rungs":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "confirmed Rung 1–4 steps already proven (include exact URLs/values)"},
			"traffic_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "recorded traffic exchange IDs proving the earlier rungs"},
			"live_state":     str("reusable live state: leased test account roles, active tokens/object IDs, workspace script paths"),
			"artifact_paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional workspace file paths (cookie jars, token JSONs, PoC scripts) to auto-hydrate into the continuation worker's _handoff/ directory"},
			"next_hop":       str("exact next request/pivot/hypothesis the continuation worker should execute immediately"),
			"ruled_out":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "paths/payloads already disproven so continuation does not repeat them"},
		}, "proven_rungs", "next_hop"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var cp ChainCheckpoint
			if err := json.Unmarshal(in, &cp); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cp.IntentID = t.ownerNode
			if err := cp.Validate(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			payload := map[string]any{
				"subtype":      FactSubtypeChainCheckpoint,
				"current_rung": cp.EffectiveRung(),
				"checkpoint":   cp,
				"summary":      cp.CompactSummary(),
				"confidence":   "observed",
				"evidence":     strings.Join(nonEmptyTrimmed(cp.TrafficIDs), ", "),
			}
			id, err := t.ts.AddNode(db.KindFact, payload, 7, "confirmed", t.worker, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.ownerNode > 0 {
				_ = t.ts.Link(t.ownerNode, db.RelYields, id)
			}
			t.writes.Facts++
			return jsonResult(map[string]any{"checkpoint_node_id": id, "current_rung": cp.EffectiveRung(), "summary": cp.CompactSummary()})
		})
}

// harvestFallbackChainCheckpoint guarantees that a truncated worker (timeout or
// max_turns) that produced facts/findings never drops its mid-chain state even if
// it failed to call record_chain_checkpoint during wrap-up.
func harvestFallbackChainCheckpoint(ts *db.ExplorationStore, intentID int64, roundText string, wrote WriteCounts) int64 {
	if ts == nil || intentID <= 0 || wrote.Total() == 0 {
		return 0
	}
	fids, err := ts.FactsYielded(intentID)
	if err != nil {
		return 0
	}
	var rungs []string
	for _, fid := range fids {
		n, nerr := ts.GetNode(fid)
		if nerr != nil || n == nil {
			continue
		}
		if _, isCP := ParseChainCheckpointNode(n); isCP {
			return n.ID // worker already recorded an explicit checkpoint
		}
		var p struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(n.Payload, &p) == nil && strings.TrimSpace(p.Summary) != "" {
			rungs = append(rungs, fmt.Sprintf("fact#%d: %s", n.ID, clipChainStr(p.Summary, 180)))
		}
	}
	if len(rungs) == 0 {
		return 0
	}
	nextHop := strings.TrimSpace(roundText)
	if nextHop == "" {
		nextHop = fmt.Sprintf("Inspect facts %v and continue from the latest proven rung on intent #%d.", fids, intentID)
	}
	cp := ChainCheckpoint{
		IntentID:    intentID,
		ProvenRungs: rungs,
		NextHop:     clipChainStr(nextHop, 300),
	}
	payload := map[string]any{
		"subtype":    FactSubtypeChainCheckpoint,
		"checkpoint": cp,
		"summary":    cp.CompactSummary(),
		"confidence": "observed",
		"auto":       true,
	}
	id, err := ts.AddNode(db.KindFact, payload, 6, "confirmed", "system", nil)
	if err != nil {
		return 0
	}
	_ = ts.Link(intentID, db.RelYields, id)
	return id
}

// harvestCapConclusion guarantees a written conclusion on every capped run that
// left neither a text summary nor persisted facts. A fallback checkpoint covers
// the facts case; this covers the empty-cap case and asset/finding-only runs
// with an explicit incomplete conclusion so the next planner round never sees
// a silent dead intent.
func harvestCapConclusion(ts *db.ExplorationStore, intentID int64, roundText string, reason harness.TerminalReason, wrote WriteCounts) int64 {
	if ts == nil || intentID <= 0 || strings.TrimSpace(roundText) != "" || wrote.Facts > 0 {
		return 0
	}
	summary := fmt.Sprintf("Run ended by %s without a written conclusion and without persisted facts; treat this intent as incomplete, inspect its trace, and re-dispatch a narrower step if still worth pursuing.", string(reason))
	id, err := ts.AddNode(db.KindFact, map[string]any{
		"summary": summary, "subtype": "cap_conclusion", "confidence": "observed",
		"terminal_reason": string(reason),
	}, 4, "confirmed", "system", nil)
	if err != nil {
		return 0
	}
	_ = ts.Link(intentID, db.RelYields, id)
	return id
}

// collectUnresumedChainCheckpoints returns active chain_checkpoint fact nodes
// that have not yet been referenced by any intent's continuation_checkpoint_id,
// sorted by highest verified rung first (then newest id).
func collectUnresumedChainCheckpoints(factNodes, intentNodes []*db.Node, limit int) []map[string]any {
	resumed := map[int64]bool{}
	for _, in := range intentNodes {
		if in == nil || len(in.Payload) == 0 {
			continue
		}
		var p struct {
			ContinuationCheckpointID int64 `json:"continuation_checkpoint_id"`
		}
		// A failed/blocked/stopped continuation did not resume the chain; only a
		// live or completed continuation owns the checkpoint.
		if (in.State == "open" || in.State == "running" || in.State == "done") &&
			json.Unmarshal(in.Payload, &p) == nil && p.ContinuationCheckpointID > 0 {
			resumed[p.ContinuationCheckpointID] = true
		}
	}
	type item struct {
		nodeID int64
		rung   int
		cp     ChainCheckpoint
	}
	var pending []item
	for _, fn := range factNodes {
		if fn == nil || resumed[fn.ID] {
			continue
		}
		cp, ok := ParseChainCheckpointNode(fn)
		if !ok {
			continue
		}
		if cp.EffectiveRung() < 1 {
			continue
		}
		pending = append(pending, item{nodeID: fn.ID, rung: cp.EffectiveRung(), cp: cp})
	}
	if len(pending) == 0 {
		return nil
	}
	// Sort highest rung first, then newest checkpoint node ID first.
	for i := 0; i < len(pending); i++ {
		for j := i + 1; j < len(pending); j++ {
			if pending[j].rung > pending[i].rung ||
				(pending[j].rung == pending[i].rung && pending[j].nodeID > pending[i].nodeID) {
				pending[i], pending[j] = pending[j], pending[i]
			}
		}
	}
	if limit > 0 && len(pending) > limit {
		pending = pending[:limit]
	}
	out := make([]map[string]any, 0, len(pending))
	for _, it := range pending {
		row := map[string]any{
			"checkpoint_node_id": it.nodeID,
			"source_intent_id":   it.cp.IntentID,
			"current_rung":       it.rung,
			"proven_rungs_count": len(nonEmptyTrimmed(it.cp.ProvenRungs)),
			"next_hop":           clipChainStr(it.cp.NextHop, 200),
		}
		if ls := strings.TrimSpace(it.cp.LiveState); ls != "" {
			row["live_state"] = clipChainStr(ls, 160)
		}
		if len(it.cp.TrafficIDs) > 0 {
			row["traffic_ids"] = nonEmptyTrimmed(it.cp.TrafficIDs)
		}
		out = append(out, row)
	}
	return out
}
