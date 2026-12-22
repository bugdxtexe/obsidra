package agent

// cold-digest §4/§5/§7: the Compactor ties the pure algorithms (coldgraph.go)
// to the store (db/digest.go) and the LLM. It runs in two modes:
//
//	maintain — cheap, synchronous, once per planner round: bump round_no,
//	           recompute hot/cold, stamp/clear cold_since_round (§2.3). This is
//	           the bookkeeping the planner does anyway; it never calls the LLM.
//	minor/major — background, off the planner hot path (§7): group cold nodes
//	           and compress each ≥2 block into a digest via the LLM. minor folds
//	           only the not-yet-covered cold set (tiered append); major re-derives
//	           the whole grouping from source and merges fragments (§5.1/§5.2),
//	           reusing bodies whose signature is unchanged (§5.3).
//
// Concurrency: one compaction per task at a time (mutex), ≥cooldown between runs,
// and a commit-time liveness recheck drops any member that revived while the body
// was being generated so a digest never covers a hot node.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"obsidra-sdk/llm"
	"obsidra-sdk/transcript"
	"obsidra/db"
)

// Compactor performs background cold-node compaction for many explorations.
type Compactor struct {
	prov     llm.Provider
	model    string
	params   coldParams
	n, m     int           // minor / major thresholds (§7 N=20, M=8)
	cooldown time.Duration // min gap between compactions per task (§7 60s)
	maxDur   time.Duration // hard cap on one background compaction

	mu      sync.Mutex
	running map[int64]bool
	lastRun map[int64]time.Time
}

// NewCompactor builds a compactor. prov/model are used for the §4 body LLM call
// (same model the agent runs on, per §4). A nil Compactor is a safe no-op.
func NewCompactor(prov llm.Provider, model string) *Compactor {
	return &Compactor{
		prov:   prov,
		model:  model,
		params: defaultColdParams(),
		// n/cooldown bound how much background summary spend one exploration can
		// generate. Measured live: 1,477 compactor calls ($1.06) at a 60s cooldown,
		// re-summarising blocks that had barely changed. Compacting at 35 cold nodes
		// no more than once every five minutes halves that spend while keeping the
		// context window bounded (the run-level ceiling still forces the fold).
		n:        35,
		m:        8,
		cooldown: 5 * time.Minute,
		maxDur:   5 * time.Minute,
		running:  map[int64]bool{},
		lastRun:  map[int64]time.Time{},
	}
}

// OnPlannerRound is the single entry the planner calls each wake-up. It bumps the
// round, maintains the cold stamps synchronously, then (if a threshold is hit and
// no compaction is running / cooling down) launches a background compaction that
// outlives this planner round.
func (c *Compactor) OnPlannerRound(ctx context.Context, ts *db.ExplorationStore) {
	if c == nil || c.prov == nil || ts == nil {
		return
	}
	round, uncompressed, activeDigests, err := c.maintain(ts)
	if err != nil {
		log.Printf("[compaction] maintain exp=%d: %v", ts.ID(), err)
		return
	}
	needMinor := uncompressed >= c.n
	needMajor := activeDigests >= c.m
	if !needMinor && !needMajor {
		return
	}
	if !c.tryStart(ts.ID()) {
		return // already running, or within cooldown — the derived state is eventually consistent, compress next round
	}
	go func() {
		defer c.finish(ts.ID())
		bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.maxDur)
		defer cancel()
		// Compression is a bare provider call (compress calls prov.Complete directly) and
		// does not go through agentcore's session loop, so the ctx has no session id;
		// gateways that do prompt caching/sticky routing by session-id header (opencode
		// zen returns 400 when x-opencode-session is missing) never receive that header.
		// Add an id stable per exploration here: every compression request of the same
		// exploration shares it, which both supplies the header and lets llmrec attribute
		// this call's tokens back to that exploration (it could not record them before).
		bg = transcript.WithSessionID(bg, fmt.Sprintf("exp%d-compactor", ts.ID()))
		if needMajor {
			c.major(bg, ts)
		} else {
			c.minor(bg, ts)
		}
	}()
	_ = round
}

// maintain bumps round_no, recomputes hot/cold over the whole graph, and applies
// the cold_since_round stamp/clear ops (§2.3). Returns the new round plus the
// counts that drive the trigger: how many eligible-cold nodes are not yet covered
// (minor) and how many active digests exist (major).
func (c *Compactor) maintain(ts *db.ExplorationStore) (round int64, uncompressed, activeDigests int, err error) {
	round, err = ts.BumpRound()
	if err != nil {
		return
	}
	g, _, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	hot := g.hotSet()
	structCold := g.structuralCold(hot)
	ops := computeStampOps(structCold, stamps, round)
	if err = ts.ApplyStampOps(toDBStampOps(ops)); err != nil {
		return
	}
	applyStampsInPlace(stamps, ops)
	elig := g.eligibleCold(structCold, stamps, round, c.params)
	covered, err := ts.CoveredMembers()
	if err != nil {
		return
	}
	for id := range elig {
		if _, ok := covered[id]; !ok {
			uncompressed++
		}
	}
	ad, err := ts.ActiveDigests()
	if err != nil {
		return
	}
	activeDigests = len(ad)
	return
}

// minor folds the not-yet-covered eligible-cold set into new digest segments
// (tiered append, §5). Existing digests are untouched.
func (c *Compactor) minor(ctx context.Context, ts *db.ExplorationStore) {
	round, err := ts.RoundNo()
	if err != nil {
		return
	}
	g, nodeByID, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	cvers, err := ts.ContentVersions()
	if err != nil {
		return
	}
	covered, err := ts.CoveredMembers()
	if err != nil {
		return
	}
	hot := g.hotSet()
	elig := g.eligibleCold(g.structuralCold(hot), stamps, round, c.params)
	uncompressed := map[int64]bool{}
	for id := range elig {
		if _, ok := covered[id]; !ok {
			uncompressed[id] = true
		}
	}
	blocks := g.group(uncompressed, c.params)
	if len(blocks) == 0 {
		return // this batch has no ≥2 connected/shared-parent block — nothing to fold (§7)
	}
	for _, b := range blocks {
		c.foldBlock(ctx, ts, g, b, nodeByID, cvers, c.generationFor(b, nil))
	}
	// A minor may have pushed the segment count over M → merge in the same run.
	if ad, e := ts.ActiveDigests(); e == nil && len(ad) >= c.m {
		c.major(ctx, ts)
	}
}

// major re-derives the whole grouping from source over ALL eligible-cold nodes
// (§5.1 re-derive from source), then reconciles against the active digests by signature:
// unchanged blocks keep their digest (no LLM), stale digests are superseded, and
// new/changed blocks are compressed afresh. This is where tiered fragments of one
// direction merge and where "later became connected" blocks unify (§5.2).
func (c *Compactor) major(ctx context.Context, ts *db.ExplorationStore) {
	round, err := ts.RoundNo()
	if err != nil {
		return
	}
	g, nodeByID, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	cvers, err := ts.ContentVersions()
	if err != nil {
		return
	}
	active, err := ts.ActiveDigests()
	if err != nil {
		return
	}
	hot := g.hotSet()
	elig := g.eligibleCold(g.structuralCold(hot), stamps, round, c.params)
	blocks := g.group(elig, c.params)

	bySig := map[string]*db.Node{}
	for _, d := range active {
		sig, _ := digestSigGen(d)
		bySig[sig] = d
	}
	desired := map[string]bool{}
	var toCreate []block
	for _, b := range blocks {
		sig := blockSignature(b, cvers)
		desired[sig] = true
		if _, ok := bySig[sig]; ok {
			continue // unchanged → reuse the existing digest, skip LLM (§5.3)
		}
		toCreate = append(toCreate, b)
	}
	// (Supersede happens after the folds below — see staleDigestsToSupersede.)
	// Fold FIRST, supersede after (AG-10): the old code superseded stale
	// digests before compressing their replacements, so a failed LLM call
	// left those members with NO covering digest at all. AddDigest does not
	// forbid a transient double cover (CoveredMembers dedupes to the lowest
	// digest id), so folding first is safe: members stay covered throughout,
	// and a stale digest whose members include a failed fold is kept.
	failedMembers := map[int64]bool{}
	for _, b := range toCreate {
		if !c.foldBlock(ctx, ts, g, b, nodeByID, cvers, c.generationFor(b, active)) {
			for _, m := range b.Members {
				failedMembers[m] = true
			}
		}
	}
	if stale := staleDigestsToSupersede(active, desired, failedMembers); len(stale) > 0 {
		if err := ts.SupersedeDigests(stale); err != nil {
			log.Printf("[compaction] supersede exp=%d: %v", ts.ID(), err)
		}
	}
}

// staleDigestsToSupersede lists active digests no longer desired whose
// members were all folded successfully (none in failedMembers).
func staleDigestsToSupersede(active []*db.Node, desired map[string]bool, failedMembers map[int64]bool) []int64 {
	var stale []int64
	for _, d := range active {
		sig, _ := digestSigGen(d)
		if desired[sig] {
			continue
		}
		keep := false
		for _, m := range digestMemberIDs(d) {
			if failedMembers[m] {
				keep = true
				break
			}
		}
		if !keep {
			stale = append(stale, d.ID)
		}
	}
	return stale
}

// memberVersionsChanged reports whether any member's content version differs
// between the grouping-time read and the commit-time re-read (AG-10).
func memberVersionsChanged(members []int64, before, after map[int64]int) bool {
	for _, m := range members {
		bv, bok := before[m]
		av, aok := after[m]
		if !bok || !aok || bv != av {
			return true
		}
	}
	return false
}

// foldBlock compresses one block and writes its digest — with a commit-time
// liveness recheck (§ concurrency): between grouping and write the graph may have
// changed, so any member that has since gone hot (revived) is dropped from the
// covers set. If the block dissolves below K it is skipped. Content versions
// are re-read at commit (AG-10): a member edited since grouping aborts the
// fold rather than digesting stale text under a fresh signature. Reports
// whether the digest was written, so major can defer superseding stale
// digests whose replacements failed.
func (c *Compactor) foldBlock(ctx context.Context, ts *db.ExplorationStore, g *coldGraph, b block, nodeByID map[int64]*db.Node, cvers map[int64]int, generation int) bool {
	body, err := c.compress(ctx, g, b, nodeByID)
	if err != nil {
		log.Printf("[compaction] compress exp=%d block=%v: %v", ts.ID(), b.Members, err)
		return false
	}
	// Re-read fresh state and drop any member that revived while we compressed.
	fresh, _, err := loadColdGraph(ts)
	if err != nil {
		return false
	}
	freshVers, verr := ts.ContentVersions()
	if verr != nil {
		log.Printf("[compaction] content versions exp=%d: %v", ts.ID(), verr)
		return false
	}
	if memberVersionsChanged(b.Members, cvers, freshVers) {
		return false // a member changed under us — next round re_derives grouping + body
	}
	freshHot := fresh.hotSet()
	members := make([]int64, 0, len(b.Members))
	for _, mID := range b.Members {
		if !freshHot[mID] {
			members = append(members, mID)
		}
	}
	if len(members) < c.params.K {
		return false // block revived out from under us — leave those nodes hot, don't fold
	}
	final := block{Members: members, Anchors: b.Anchors}
	payload := digestPayload(body, final, nodeByID, generation, blockSignature(final, freshVers))
	if _, err := ts.AddDigest(payload, members); err != nil {
		log.Printf("[compaction] add digest exp=%d: %v", ts.ID(), err)
		return false
	}
	return true
}

// generationFor computes a digest's re-digest generation (§1): 1 for a fresh fold; for a major
// merge, max(generation) over the active digests that overlap this block's
// members, +1.
func (c *Compactor) generationFor(b block, active []*db.Node) int {
	if len(active) == 0 {
		return 1
	}
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	best := 0
	for _, d := range active {
		_, gen := digestSigGen(d)
		for _, m := range digestMemberIDs(d) {
			if memberSet[m] {
				if gen > best {
					best = gen
				}
				break
			}
		}
	}
	return best + 1
}

// tryStart acquires the per-task compaction lock, honoring the cooldown.
func (c *Compactor) tryStart(expID int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running[expID] {
		return false
	}
	if t, ok := c.lastRun[expID]; ok && time.Since(t) < c.cooldown {
		return false
	}
	c.running[expID] = true
	return true
}

func (c *Compactor) finish(expID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running[expID] = false
	c.lastRun[expID] = time.Now()
}

// --- helpers: db ↔ coldgraph ---

// Cold-graph load bounds (AG-10): maintain() runs synchronously on the
// planner hot path, so the graph load is paginated and hard-capped instead of
// the old unbounded 1<<30-row pull. Past the caps the view is truncated (and
// logged) — compaction of the visible prefix still works; the tail simply
// stays unfolded until the graph shrinks or the caps are raised.
const (
	maxColdGraphNodes = 20_000
	maxColdGraphEdges = 40_000
)

// coldEdgesPageSize bounds one EdgesPageAfter query. The tuple cursor
// (src_id, rel, dst_id) resumes mid-src, so a page ending inside one src
// group no longer skips that group's remainder (AG-10 residual: the old
// src-granular cursor skipped any src with more edges than a page); the
// size is now purely a per-query row bound, not a correctness limit.
const coldEdgesPageSize = 5_000

// edgesPageAfterFunc is one tuple-cursor page fetch (db EdgesPageAfter
// semantics): edges strictly after the (src_id, rel, dst_id) cursor, in
// that order, and the cursor to resume from.
type edgesPageAfterFunc func(after db.EdgeCursor, limit int) ([]db.Edge, db.EdgeCursor, error)

func edgeCursorOf(e db.Edge) db.EdgeCursor {
	return db.EdgeCursor{SrcID: e.From, Rel: e.Rel, DstID: e.To}
}

// edgeCursorAfter reports whether cursor a sorts strictly after b in
// (src_id, rel, dst_id) order.
func edgeCursorAfter(a, b db.EdgeCursor) bool {
	if a.SrcID != b.SrcID {
		return a.SrcID > b.SrcID
	}
	if a.Rel != b.Rel {
		return a.Rel > b.Rel
	}
	return a.DstID > b.DstID
}

// loadEdgesPaged iterates tuple-cursor pages until a short page, the cap,
// or a non-advancing cursor (stall guard against a broken fetcher looping
// forever). capped reports the hard maxColdGraphEdges stop was hit.
func loadEdgesPaged(fetch edgesPageAfterFunc, pageSize, cap int) ([]db.Edge, bool, error) {
	if pageSize <= 0 {
		pageSize = coldEdgesPageSize
	}
	var out []db.Edge
	var after db.EdgeCursor
	for len(out) < cap {
		limit := pageSize
		if remain := cap - len(out); remain < limit {
			limit = remain
		}
		page, next, err := fetch(after, limit)
		if err != nil {
			return nil, false, err
		}
		if len(page) == 0 {
			break
		}
		if !edgeCursorAfter(next, after) {
			// Returned cursor did not advance (e.g. a fetcher echoing
			// the input cursor): fall back to the last edge's own
			// tuple. If even that does not advance, the page is a
			// replay — discard it and stop, never spin.
			next = edgeCursorOf(page[len(page)-1])
			if !edgeCursorAfter(next, after) {
				break
			}
		}
		out = append(out, page...)
		if len(page) < limit {
			break // short page = last page
		}
		after = next
	}
	return out, len(out) >= cap, nil
}

// loadColdGraph reads the exploration's nodes + edges (paginated, bounded)
// and builds the cold-graph view plus an id→node index (for
// summaries/payload during compression).
func loadColdGraph(ts *db.ExplorationStore) (*coldGraph, map[int64]*db.Node, error) {
	var nodes []*db.Node
	for page := 1; len(nodes) < maxColdGraphNodes; page++ {
		batch, total, err := ts.NodesPage(db.NodeFilter{Asc: true}, page, 200)
		if err != nil {
			return nil, nil, err
		}
		nodes = append(nodes, batch...)
		if len(batch) == 0 || len(nodes) >= total {
			break
		}
	}
	if len(nodes) >= maxColdGraphNodes {
		log.Printf("[compaction] cold graph node load capped at %d (exp=%d); older/newer tail excluded this round", maxColdGraphNodes, ts.ID())
	}
	edges, capped, err := loadEdgesPaged(ts.EdgesPageAfter, coldEdgesPageSize, maxColdGraphEdges)
	if err != nil {
		return nil, nil, err
	}
	if capped {
		log.Printf("[compaction] cold graph edge load capped at %d (exp=%d)", maxColdGraphEdges, ts.ID())
	}
	cgNodes := make([]cgNode, 0, len(nodes))
	byID := make(map[int64]*db.Node, len(nodes))
	for _, n := range nodes {
		cgNodes = append(cgNodes, cgNode{ID: n.ID, Kind: n.Kind, State: n.State})
		byID[n.ID] = n
	}
	cgEdges := make([]cgEdge, 0, len(edges))
	for _, e := range edges {
		cgEdges = append(cgEdges, cgEdge{From: e.From, Rel: e.Rel, To: e.To})
	}
	return newColdGraph(cgNodes, cgEdges), byID, nil
}

func toDBStampOps(ops []stampOp) []db.StampOp {
	out := make([]db.StampOp, len(ops))
	for i, o := range ops {
		out[i] = db.StampOp{ID: o.ID, Set: o.Set, Round: o.Round}
	}
	return out
}

// applyStampsInPlace folds the just-applied ops into the in-memory stamp map so
// eligibility can be computed immediately without a re-read.
func applyStampsInPlace(stamps map[int64]*int64, ops []stampOp) {
	for _, o := range ops {
		if o.Set {
			r := o.Round
			stamps[o.ID] = &r
		} else {
			stamps[o.ID] = nil
		}
	}
}

// --- helpers: digest payload ---

// digestPayload builds the digest node payload (cold-digest §1): the body, the
// member ids split by kind (restore cache; source of truth is the covers edges),
// the anchor ids, the generation, and the change-detection signature.
func digestPayload(body string, b block, nodeByID map[int64]*db.Node, generation int, signature string) map[string]any {
	var facts, intents []int64
	for _, m := range b.Members {
		if n := nodeByID[m]; n != nil && n.Kind == db.KindIntent {
			intents = append(intents, m)
		} else {
			facts = append(facts, m)
		}
	}
	return map[string]any{
		"body":       body,
		"member_ids": map[string]any{"facts": facts, "intents": intents},
		"anchor_ids": b.Anchors,
		"generation": generation,
		"signature":  signature,
	}
}

func digestSigGen(n *db.Node) (string, int) {
	var p struct {
		Signature  string `json:"signature"`
		Generation int    `json:"generation"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Signature, p.Generation
}

func digestMemberIDs(n *db.Node) []int64 {
	var p struct {
		MemberIDs struct {
			Facts   []int64 `json:"facts"`
			Intents []int64 `json:"intents"`
		} `json:"member_ids"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return append(append([]int64{}, p.MemberIDs.Facts...), p.MemberIDs.Intents...)
}

// --- helpers: compression input + LLM (§4) ---

func nodeSummary(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok {
			return s
		}
		if t, ok := p["text"].(string); ok {
			return t
		}
	}
	return ""
}

func nodeConfidence(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if c, ok := p["confidence"].(string); ok {
			return c
		}
	}
	return ""
}

// compressionInputMaxRunes caps one summarizer call's input (~3-4k tokens):
// blocks larger than this are chunked member-by-member (AG-10) instead of
// overflowing the small summarizer with a mega-block.
const compressionInputMaxRunes = 12_000

// nodeCompressionExtra renders a member's clipped detail, evidence, and
// traffic refs for the §4 input (AG-10: digests built from one-line summaries
// alone dropped the evidence and IDs a planner needs to trust a conclusion).
func nodeCompressionExtra(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) != nil {
		return ""
	}
	var parts []string
	if d, ok := p["detail"].(string); ok && strings.TrimSpace(d) != "" {
		parts = append(parts, "detail: "+clipChainStr(d, 600))
	}
	switch ev := p["evidence"].(type) {
	case string:
		if strings.TrimSpace(ev) != "" {
			parts = append(parts, "evidence: "+clipChainStr(ev, 400))
		}
	case map[string]any: // finding payloads carry evidence as {by, poc}
		if poc, ok := ev["poc"].(string); ok && strings.TrimSpace(poc) != "" {
			parts = append(parts, "evidence: "+clipChainStr(poc, 400))
		}
	}
	if refs := trafficRefsFromPayload(p); len(refs) > 0 {
		parts = append(parts, "traffic_refs: "+strings.Join(refs, ","))
	}
	if len(parts) == 0 {
		return ""
	}
	return " | " + strings.Join(parts, " | ")
}

// trafficRefsFromPayload extracts traffic/exchange IDs from a node payload's
// traffic_refs value (strings, or ref objects carrying traffic_id/id).
func trafficRefsFromPayload(p map[string]any) []string {
	raw, ok := p["traffic_refs"].([]any)
	if !ok {
		return nil
	}
	var refs []string
	for _, item := range raw {
		switch v := item.(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				refs = append(refs, strings.TrimSpace(v))
			}
		case map[string]any:
			for _, key := range []string{"traffic_id", "snapshot_id", "id"} {
				if s, ok := v[key].(string); ok && strings.TrimSpace(s) != "" {
					refs = append(refs, strings.TrimSpace(s))
					break
				}
			}
		}
		if len(refs) >= 20 {
			break
		}
	}
	return refs
}

// compressionMemberLine renders one member row; shared by the input builder
// and the chunk sizer so both measure exactly the same text.
func compressionMemberLine(m int64, n *db.Node) string {
	kind := "fact"
	if n != nil && n.Kind == db.KindIntent {
		kind = "intent"
	}
	state := ""
	if n != nil {
		state = n.State
	}
	line := fmt.Sprintf("- #%d [%s/%s] %s", m, kind, state, nodeSummary(n))
	if conf := nodeConfidence(n); conf != "" {
		line += fmt.Sprintf(" (confidence=%s)", conf)
	}
	return line + nodeCompressionExtra(n)
}

// buildCompressionInput renders the connected sub-graph for the §4 prompt:
// member nodes (summary + clipped detail/evidence/traffic refs + id + kind +
// state + confidence), the internal blood edges among members, and — for a
// §3.1 shared-parent group — the anchor parents as context ("shared parent
// #p"), which are NOT members.
func buildCompressionInput(g *coldGraph, b block, nodeByID map[int64]*db.Node) string {
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	var sb strings.Builder
	sb.WriteString("[Member nodes (to compress)]:\n")
	for _, m := range b.Members {
		sb.WriteString(compressionMemberLine(m, nodeByID[m]))
		sb.WriteByte('\n')
	}
	// internal edges among members
	var edgeLines []string
	for _, m := range b.Members {
		for _, to := range g.children[m] {
			if memberSet[to] {
				edgeLines = append(edgeLines, fmt.Sprintf("- #%d produced/derived→ #%d", m, to))
			}
		}
	}
	if len(edgeLines) > 0 {
		sb.WriteString("\n[Lineage edges among members (parent→child)]:\n")
		sort.Strings(edgeLines)
		sb.WriteString(strings.Join(edgeLines, "\n"))
		sb.WriteByte('\n')
	}
	if len(b.Anchors) > 0 {
		sb.WriteString("\n[Shared parent / context anchor (not a member; used only to understand which intent these results were explored from)]:\n")
		for _, a := range b.Anchors {
			n := nodeByID[a]
			state := ""
			if n != nil {
				state = n.State
			}
			fmt.Fprintf(&sb, "- #%d [%s] %s\n", a, state, nodeSummary(n))
		}
	}
	return sb.String()
}

// chunkBlockForCompression splits a block into member chunks whose rendered
// §4 inputs each stay under compressionInputMaxRunes (AG-10). Anchors ride
// along on every chunk as context. A single member larger than the cap forms
// its own chunk (its fields are already clipped).
func chunkBlockForCompression(b block, nodeByID map[int64]*db.Node) []block {
	if len(b.Members) == 0 {
		return nil
	}
	var chunks []block
	var cur []int64
	curRunes := 0
	flush := func() {
		if len(cur) > 0 {
			chunks = append(chunks, block{Members: cur, Anchors: b.Anchors})
			cur = nil
			curRunes = 0
		}
	}
	for _, m := range b.Members {
		lineRunes := len([]rune(compressionMemberLine(m, nodeByID[m]))) + 1
		if len(cur) > 0 && curRunes+lineRunes > compressionInputMaxRunes {
			flush()
		}
		cur = append(cur, m)
		curRunes += lineRunes
	}
	flush()
	return chunks
}

// compress runs the §4 body LLM call on one block. Uses the same model the agent
// runs on; thinking disabled (a pure summarization step). Mega-blocks are
// chunked (AG-10): each chunk is compressed separately and the chunk bodies
// joined, so no single call sees an unbounded block.
func (c *Compactor) compress(ctx context.Context, g *coldGraph, b block, nodeByID map[int64]*db.Node) (string, error) {
	chunks := chunkBlockForCompression(b, nodeByID)
	if len(chunks) == 0 {
		return c.tryCompress(ctx, buildCompressionInput(g, b, nodeByID))
	}
	if len(chunks) == 1 {
		return c.tryCompress(ctx, buildCompressionInput(g, chunks[0], nodeByID))
	}
	var bodies []string
	for _, chunk := range chunks {
		body, err := c.tryCompress(ctx, buildCompressionInput(g, chunk, nodeByID))
		if err != nil {
			return "", err
		}
		bodies = append(bodies, body)
	}
	return strings.Join(bodies, "\n\n"), nil
}

// tryCompress runs one summarizer call (with the empty-retry escalation) on a
// single rendered input.
func (c *Compactor) tryCompress(ctx context.Context, input string) (string, error) {
	// A summarizer call can come back 200-with-no-text: a provider hiccup, a reasoning
	// model that spent a tight output budget on thinking, or a gateway silently
	// substituting/refusing. Observed live as four consecutive
	// "[compaction] compress ...: empty body from model" rounds on one exploration —
	// every one dropped the whole round with nothing compressed and no diagnostic, so
	// the graph grew unbounded while looking "configured correctly".
	// Escalate the output budget once (1500 is tight once reasoning is involved) and
	// report WHAT happened (stop reason, token usage, served model) when it still fails.
	budgets := []int{1500, 4000}
	var lastStop string
	var lastUsage llm.Usage
	for i, budget := range budgets {
		req := llm.CompletionRequest{
			System:          []string{compressionSystemPrompt},
			Messages:        []llm.Message{llm.UserText(input)},
			MaxTokens:       budget,
			Thinking:        "disabled",
			ReasoningEffort: "low",
		}
		msg, stop, usage, err := c.prov.Complete(ctx, req)
		if err != nil {
			return "", err
		}
		body := strings.TrimSpace(msg.Text())
		if body != "" {
			if i > 0 {
				log.Printf("[compaction] empty first attempt recovered with max_tokens=%d (model=%s)", budget, usage.ActualModel)
			}
			return body, nil
		}
		lastStop, lastUsage = stop, usage
	}
	return "", fmt.Errorf("empty body from model (stop=%q in=%d out=%d model=%q); %d output budgets tried — provider returned no text for the summarizer prompt",
		lastStop, lastUsage.InputTokens, lastUsage.OutputTokens, lastUsage.ActualModel, len(budgets))
}

// compressionSystemPrompt is the §4 body prompt.
const compressionSystemPrompt = `You are compressing a group of [mutually related] exploration nodes into one consolidated conclusion (body), so the Planner can quickly grasp "what this slice has established".

The input is a connected sub-graph:
- Nodes: each one is the summary of an intent or fact (one sentence), with its id, type (intent/fact), state, and confidence (if any).
- Relations: the lineage edges between nodes (A derived from B / A produced B), showing how they chain together.
- If the nodes have no direct lineage edges between them but belong to the same upstream intent (that upstream intent is given separately as "shared parent #p"), consolidate them as "what this intent (#p) explored" — the shared parent is only a context anchor, not a member being compressed.

From that, write a body:
1. Consolidate, don't enumerate: follow the relations and string the causality together (which fact prompted which intent, which intent produced which conclusion), telling "what this slice of exploration concluded" rather than copying each summary again.
2. Keep the distinctions: conclusions that differ from each other must each be stated clearly; don't mash them into one vague sentence.
3. Keep the evidence strength: mark conclusions that carry confidence as observed / inferred; for inferred negative or doubtful conclusions, make clear they are only inferences and can be re-checked — do not write them as settled fact.
4. Include ids: after each conclusion, note the source node ids (e.g. "... (#12,#28)") so the Planner can map back to the original nodes by id.
5. State positively and write only what is in the input: don't fill gaps, don't introduce judgments the input does not contain.
6. Length adapts to content: short when there are few conclusions, and long enough when there are many distinct ones — but always clearly shorter than the sum of all input summaries.

Output only the body text itself.`
