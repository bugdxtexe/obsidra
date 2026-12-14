package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"obsidra-sdk/llm"
	"obsidra-sdk/transcript"

	"obsidra/agent"
	"obsidra/db"
	"obsidra/notify"
)

// Dreamer background consolidation (P1-16 port from ARTEX), gated by
// OBSIDRA_DREAMER following the OBSIDRA_RSI_LESSONS flag style:
//
//	on (default)   claim and reflect; publish the batch, promote candidates
//	               into the task graph and admit advice as RSI lessons
//	shadow         claim and reflect; store the candidate batch only —
//	               no graph writebacks, no lesson admission
//	off            no passes are claimed
//
// The loop mirrors runHuntMemoryGC: a fixed cadence on the server context,
// started next to it in New. The database lease (ClaimDreamerPass) fences
// overlapping server processes; this single goroutine serializes passes
// within the process.
func dreamerMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("OBSIDRA_DREAMER"))) {
	case "off":
		return "off"
	case "shadow":
		return "shadow"
	case "on", "":
		return "on"
	default:
		return "on"
	}
}

const dreamerInterval = time.Minute

func (s *Server) runDreamer(ctx context.Context) {
	ticker := time.NewTicker(dreamerInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if dreamerMode() == "off" || s.m == nil || s.m.pg == nil {
				continue
			}
			for _, task := range s.m.List() {
				if ctx.Err() != nil {
					return
				}
				if !s.dreamerTaskActive(task) {
					continue
				}
				id, err := strconv.ParseInt(task.ID, 10, 64)
				if err != nil {
					continue
				}
				claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
				if err != nil || claim == nil {
					continue
				}
				passCtx, cancel := context.WithTimeout(s.engine.execContextFor(ctx, task.ID), 5*time.Minute)
				stop := context.AfterFunc(ctx, cancel)
				s.runDreamerPass(passCtx, task, *claim, nil)
				cancel()
				stop()
			}
		}
	}
}

func (s *Server) dreamerTaskActive(t *Task) bool {
	l := t.lifecycleSnapshot()
	// NOTE: t.Status is never "running" in memory (engine run state lives in
	// the engine started-set; DB status stays 'created' until terminal), so
	// the gate must key on engine state, not the lifecycle status string.
	if l.Paused || l.Queued || s.engine == nil {
		return false
	}
	return s.engine.Started(t.ID) && !s.engine.IsPaused(t.ID) && !s.engine.IsDeleting(t.ID) && !s.engine.isSettling(t.ID)
}

func dreamerCommitStatus(atCommit bool, err error) string {
	switch {
	case atCommit && err != nil:
		return "commit_unknown"
	case err != nil:
		return "storage_error"
	case !atCommit:
		return "canceled"
	default:
		return ""
	}
}

// override is a fake provider used by tests; production always constructs a
// tool-free provider from the current task's model profile.
func (s *Server) runDreamerPass(parent context.Context, t *Task, claim db.DreamerClaim, override llm.Provider) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	code := "canceled"
	defer func() {
		if code != "" {
			log.Printf("[dreamer] task %d pass failed code=%s tokens=%d/%d", claim.TaskID, code, claim.InputTokens, claim.OutputTokens)
		}
		if code == "" {
			return // Successful commits include usage.
		}
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		if err := s.m.pg.FinishDreamerAttempt(cleanup, claim, code); err != nil {
			log.Printf("[dreamer] could not confirm usage for task %d (%s)", claim.TaskID, code)
		}
	}()
	profile, revision, err := s.m.pg.DreamerModel(ctx, claim.TaskID)
	if err != nil || profile == nil {
		code = "model_unavailable"
		return
	}
	cfg, ok := s.loadProfileConfig(profile.ID)
	if !ok {
		code = "model_unavailable"
		return
	}
	// Bounded provider retries stay ON (SDK defaults): the dreamer provider
	// is a private instance whose rate limiter is not shared with the pool,
	// so on seat-capped gateways (2 concurrent) an unretried burst 429s every
	// pass while planner/workers hold the seat. The 2-minute pass context
	// still bounds the whole attempt; pass-level single-shot semantics hold.
	cfg.MaxTokens = 8192
	// Reflection is extraction, not deep reasoning: a thinking-enabled
	// profile at max effort burns the whole output cap thinking and the
	// JSON never lands (observed live: 8192/8192, incomplete completion).
	cfg.ThinkingType = "disabled"
	cfg.ReasoningEffort = ""
	claim.Model, claim.ModelRevision = profile, revision
	engineOK := func() bool {
		return s.engine == nil || (!s.engine.IsPaused(t.ID) && !s.engine.IsDeleting(t.ID) && !s.engine.isSettling(t.ID))
	}
	valid := func() bool {
		state, err := s.m.pg.DreamerSettings(ctx, claim.TaskID)
		switch {
		case err != nil:
			log.Printf("[dreamer] task %d valid: settings err=%v", claim.TaskID, err)
			return false
		case !state.Enabled:
			log.Printf("[dreamer] task %d valid: disabled", claim.TaskID)
			return false
		case state.Revision != claim.Revision:
			log.Printf("[dreamer] task %d valid: revision %d != claim %d", claim.TaskID, state.Revision, claim.Revision)
			return false
		}
		current, rev, err := s.m.pg.DreamerModel(ctx, claim.TaskID)
		switch {
		case err != nil || current == nil:
			log.Printf("[dreamer] task %d valid: model err=%v nil=%v", claim.TaskID, err, current == nil)
			return false
		case *current != *profile:
			log.Printf("[dreamer] task %d valid: profile changed", claim.TaskID)
			return false
		case rev != revision:
			log.Printf("[dreamer] task %d valid: chain revision %d != %d", claim.TaskID, rev, revision)
			return false
		case !engineOK():
			log.Printf("[dreamer] task %d valid: engine not ok", claim.TaskID)
			return false
		}
		return true
	}
	if !valid() {
		return
	}
	// Disable/model changes are checked during the request as well as at publish.
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if !valid() {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-done }()
	snapshot, processed, err := s.dreamerSnapshot(ctx, t)
	claim.ActivityIDs = processed
	next := claim.Cursor
	for _, id := range processed {
		if id > next {
			next = id
		}
	}
	if err != nil {
		code = "source_error"
		return
	}
	if len(snapshot.Sources) == 0 {
		if ctx.Err() == nil && valid() {
			code = dreamerCommitStatus(s.m.pg.PublishDreamerPass(ctx, claim, next, "", nil, nil))
		}
		return
	}
	provider := override
	if provider == nil {
		provider, err = cfg.NewProvider()
		if err != nil {
			code = "model_unavailable"
			return
		}
	}
	if ctx.Err() != nil || !valid() {
		return
	}
	// Attach a session id so session-header gateways (OpenCode Go requires
	// x-opencode-session, else 400 MissingSessionID) receive the header the
	// pool path sends: the quota transport reads it from context, and a
	// direct Complete call bypasses the session loop that normally sets it.
	reflectCtx := transcript.WithSessionID(ctx, "dreamer-"+transcript.NewSessionID())
	result, used, err := (agent.Dreamer{Enabled: true, Provider: provider}).Reflect(reflectCtx, snapshot)
	claim.InputTokens, claim.OutputTokens = used.InputTokens, used.OutputTokens
	if ctx.Err() != nil || !valid() {
		return
	}
	if err != nil || result == nil {
		code = "reflection_failed"
		log.Printf("[dreamer] task %d reflection error: %v", claim.TaskID, err)
		return
	}
	// Blindspots are deduplicated before anything is marshalled or published:
	// drop any that repeat an already-open intent (or an earlier blindspot in
	// this batch). Publish requires writebacks to match proposals 1:1, so the
	// filter must run on the proposals themselves.
	if kept, ferr := s.filterDreamerBlindspots(ctx, t, result.Proposals); ferr != nil {
		code = "reflection_failed"
		return
	} else {
		result.Proposals = kept
	}
	payload, err := json.Marshal(result)
	if err != nil {
		code = "reflection_failed"
		return
	}
	input, _ := json.Marshal(snapshot.Sources)
	hash := sha256.Sum256(input)
	// Shadow mode stores the display batch only. Writebacks (graph nodes and,
	// inside PublishDreamerPass, advice-lesson admission) happen only in "on".
	var writebacks []db.DreamerWriteback
	if dreamerMode() == "on" {
		writebacks = dreamerWritebacks(result)
	}
	code = dreamerCommitStatus(s.m.pg.PublishDreamerPass(ctx, claim, next, hex.EncodeToString(hash[:]), payload, writebacks))
}

// dreamerWritebacks routes each candidate of a published review to its
// write-back, chosen when the lead is produced from the candidate's own kind:
// recovered observations and proposed links are recorded as facts; notes
// about missing information open an exploration direction.
func dreamerWritebacks(review *agent.DreamerReview) []db.DreamerWriteback {
	out := make([]db.DreamerWriteback, 0, len(review.Proposals))
	for _, proposal := range review.Proposals {
		out = append(out, dreamerWriteback(proposal))
	}
	return out
}

// dreamerWriteback mirrors the record_fact and add_intent contracts: facts
// carry the evidence and keep the conservative inferred/unverified labels,
// because a recovered candidate proves what was recorded, not that a claim
// is true. Intent summaries trace to the origin fact at publication.
func dreamerWriteback(proposal agent.DreamerProposal) db.DreamerWriteback {
	// Intent write-backs carry the class derived from their text when one is
	// recognisable: the worker prompt and EV estimate key off vuln_class, and a
	// classless blindspot intent left the worker with no class guidance at all.
	intentPayload := func() map[string]any {
		p := map[string]any{"summary": proposal.Text}
		if cls := db.IntentClassFromSummary(proposal.Text); cls != "" {
			p["vuln_class"] = cls
			p["vuln_class_source"] = "derived-from-summary"
		}
		return p
	}
	if proposal.Kind == "advice" {
		return db.DreamerWriteback{Kind: db.KindIntent, Payload: intentPayload()}
	}
	if proposal.Kind == "blindspot" {
		p := intentPayload()
		p["dreamer_kind"] = "blindspot"
		return db.DreamerWriteback{Kind: db.KindIntent, Payload: p}
	}
	quotes := make([]string, 0, len(proposal.Evidence))
	for _, citation := range proposal.Evidence {
		quotes = append(quotes, citation.Quote)
	}
	payload := map[string]any{
		"summary":         proposal.Text,
		"evidence":        strings.Join(quotes, "\n"),
		"confidence":      "inferred",
		"source":          "inference",
		"provenance":      "unverified",
		"provenance_note": "recovered by Dreamer; evidence quotes the stored candidate batch verbatim",
	}
	if proposal.Kind == "relation" {
		payload["relation"] = proposal.Relation
		payload["from_fact_id"] = proposal.FromFactID
		payload["to_fact_id"] = proposal.ToFactID
	}
	return db.DreamerWriteback{Kind: db.KindFact, Payload: payload}
}

func (s *Server) dreamerSnapshot(ctx context.Context, t *Task) (agent.DreamerSnapshot, []int64, error) {
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return agent.DreamerSnapshot{}, nil, err
	}
	out := agent.DreamerSnapshot{TaskID: id, Status: "running"}
	// Fail closed if credentials cannot be loaded. Source records are projected,
	// scrubbed and bounded before any LLM request or display persistence.
	// Obsidra's TaskCredentials has no context variant; the pass context still
	// bounds the model call and every other read here.
	creds, err := s.m.pg.TaskCredentials(id)
	if err != nil {
		return out, nil, err
	}
	secrets := []string{}
	for _, c := range creds {
		if c.Password != "" {
			secrets = append(secrets, c.Password)
		}
	}
	clean := func(text string) string {
		for _, secret := range secrets {
			text = strings.ReplaceAll(text, secret, notify.Redacted)
		}
		return notify.SafeText(text, secrets, 192)
	}
	appendSource := func(source agent.DreamerSource) bool {
		if source.Text == "" || source.Origin == "dreamer" {
			return true
		}
		if !utf8.ValidString(source.Origin) || len(source.Origin) > 128 {
			source.Origin = source.Kind
		}
		candidate := append(out.Sources, source)
		raw, _ := json.Marshal(candidate)
		if len(raw) > 24*1024 {
			return false
		}
		out.Sources = candidate
		return true
	}
	rows, err := s.m.pg.QueryContext(ctx, `SELECT id,COALESCE(worker,''),COALESCE(kind,''),
CASE WHEN kind='thinking' THEN '' ELSE left(COALESCE(detail,''),4096) END,
CASE WHEN kind='thinking' THEN '' ELSE left(COALESCE(summary,''),1024) END,created_at
FROM activity a WHERE exploration_id=$1 AND COALESCE(kind,'') NOT IN ('thinking','usage') AND COALESCE(worker,'')<>'dreamer'
AND NOT EXISTS(SELECT 1 FROM task_dreamer_activity seen WHERE seen.task_id=$2 AND seen.activity_id=a.id)
ORDER BY id LIMIT 20`, t.ExpID, id)
	if err != nil {
		return out, nil, err
	}
	var processed []int64
	for rows.Next() {
		var record int64
		var worker, kind, detail, summary string
		var at time.Time
		if err := rows.Scan(&record, &worker, &kind, &detail, &summary, &at); err != nil {
			rows.Close()
			return out, nil, err
		}
		if kind != "thinking" && kind != "usage" && worker != "dreamer" {
			if detail == "" {
				detail = summary
			}
			if worker == "" {
				worker = "activity"
			}
			if !appendSource(agent.DreamerSource{TaskID: id, Kind: "activity", ID: record, Origin: worker, RecordedAt: at.Format(time.RFC3339Nano), Text: clean(detail)}) {
				break
			}
		}
		processed = append(processed, record)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, nil, err
	}
	if len(out.Sources) == 0 {
		return out, processed, nil
	}
	facts, err := s.m.pg.QueryContext(ctx, `SELECT id,COALESCE(origin,'fact'),COALESCE(payload->>'summary',''),COALESCE(payload->>'confidence',''),COALESCE(payload->>'source',''),COALESCE(payload->>'provenance',''),COALESCE(payload->>'provenance_note',''),created_at
FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND COALESCE(origin,'')<>'dreamer' ORDER BY id DESC LIMIT 8`, t.ExpID)
	if err != nil {
		return out, nil, err
	}
	defer facts.Close()
	for facts.Next() {
		var record int64
		var origin, summary, confidence, source, provenance, note string
		var at time.Time
		if err := facts.Scan(&record, &origin, &summary, &confidence, &source, &provenance, &note, &at); err != nil {
			return out, nil, err
		}
		if strings.TrimSpace(summary) == "" {
			continue
		}
		if origin == "" {
			origin = "fact"
		}
		summary = clean(summary)
		for _, qualifier := range []struct{ name, value string }{{"confidence", confidence}, {"source", source}, {"provenance", provenance}, {"provenance_note", note}} {
			if qualifier.value != "" {
				summary += "\n" + qualifier.name + "=" + clean(qualifier.value)
			}
		}
		if !appendSource(agent.DreamerSource{TaskID: id, Kind: "fact", ID: record, Origin: origin, RecordedAt: at.Format(time.RFC3339Nano), Text: summary}) {
			break
		}
	}
	if err := facts.Err(); err != nil {
		return out, nil, err
	}
	facts.Close()

	// Intent records let blindspot judgment see what was already dispatched
	// (and skipped), not just the newest activity window. Appended last so
	// the 24 KiB window budget prefers fresh activity/facts.
	intents, err := s.m.pg.QueryContext(ctx, `SELECT id,COALESCE(origin,'intent'),COALESCE(state,''),COALESCE(priority,0),
COALESCE(payload->>'vuln_class',payload->>'class',''),COALESCE(payload->>'summary','')
FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND COALESCE(origin,'')<>'dreamer'
ORDER BY id DESC LIMIT 12`, t.ExpID)
	if err != nil {
		return out, nil, err
	}
	defer intents.Close()
	for intents.Next() {
		var record int64
		var origin, state, class, summary string
		var priority int
		if err := intents.Scan(&record, &origin, &state, &priority, &class, &summary); err != nil {
			return out, nil, err
		}
		if strings.TrimSpace(summary) == "" {
			continue
		}
		if origin == "" {
			origin = "intent"
		}
		text := "intent #" + strconv.FormatInt(record, 10)
		if class != "" {
			text += " [" + clean(class) + "]"
		}
		text += " " + clean(summary) + " (state=" + state + ", priority=" + strconv.Itoa(priority) + ")"
		if !appendSource(agent.DreamerSource{TaskID: id, Kind: "intent", ID: record, Origin: origin, Text: text}) {
			break
		}
	}
	if err := intents.Err(); err != nil {
		return out, nil, err
	}

	// Deterministic coverage inventory: context for gap judgment (not
	// citable). Failures degrade to no inventory rather than failing the pass.
	out.Inventory = s.dreamerInventory(ctx, t)
	return out, processed, nil
}

// dreamerInventory renders compact coverage counts for the exploration:
// node kinds/states, dispatched intent classes, linked asset shapes.
// Bounded output; any query error yields "" (pass proceeds without it).
func (s *Server) dreamerInventory(ctx context.Context, t *Task) string {
	var b strings.Builder
	rows, err := s.m.pg.QueryContext(ctx, `SELECT kind,state,count(*) FROM exploration_nodes
WHERE exploration_id=$1 GROUP BY kind,state ORDER BY kind,state`, t.ExpID)
	if err != nil {
		return ""
	}
	defer rows.Close()
	var parts []string
	for rows.Next() {
		var kind, state string
		var n int
		if err := rows.Scan(&kind, &state, &n); err != nil {
			return ""
		}
		parts = append(parts, fmt.Sprintf("%s/%s=%d", kind, state, n))
	}
	if rows.Err() != nil || len(parts) == 0 {
		return ""
	}
	b.WriteString("nodes: " + strings.Join(parts, " "))
	rows.Close()

	var classParts []string
	crows, err := s.m.pg.QueryContext(ctx, `SELECT COALESCE(NULLIF(payload->>'vuln_class',''),NULLIF(payload->>'class',''),'(unclassed)') AS c, count(*)
FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' GROUP BY c ORDER BY count(*) DESC LIMIT 8`, t.ExpID)
	if err == nil {
		defer crows.Close()
		for crows.Next() {
			var c string
			var n int
			if err := crows.Scan(&c, &n); err == nil && n > 0 {
				classParts = append(classParts, fmt.Sprintf("%s=%d", c, n))
			}
		}
		crows.Close()
	}
	if len(classParts) > 0 {
		b.WriteString("; intent classes dispatched: " + strings.Join(classParts, ", "))
	}
	var assetCount int
	if taskID, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
		_ = s.m.pg.QueryRowContext(ctx, `SELECT count(*) FROM assets WHERE $1 = ANY(task_ids)`, taskID).Scan(&assetCount)
	}
	if assetCount > 0 {
		b.WriteString(fmt.Sprintf("; linked assets=%d", assetCount))
	}
	return b.String()
}

// normalizeIntentText folds case/whitespace so a blindspot repeating an open
// intent's summary (or an earlier blindspot) is caught despite cosmetic edits.
func normalizeIntentText(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

// filterDreamerBlindspots drops blindspot proposals whose text duplicates an
// existing open/running intent summary or an earlier blindspot in the batch.
// Non-blindspot proposals always pass through unchanged.
func (s *Server) filterDreamerBlindspots(ctx context.Context, t *Task, proposals []agent.DreamerProposal) ([]agent.DreamerProposal, error) {
	hasBlindspot := false
	for _, p := range proposals {
		if p.Kind == "blindspot" {
			hasBlindspot = true
			break
		}
	}
	if !hasBlindspot {
		return proposals, nil
	}
	existing, err := s.openIntentSummaries(ctx, t.ExpID)
	if err != nil {
		return nil, err
	}
	return dedupeBlindspots(proposals, existing), nil
}

func (s *Server) openIntentSummaries(ctx context.Context, expID int64) (map[string]bool, error) {
	out := map[string]bool{}
	rows, err := s.m.pg.QueryContext(ctx, `SELECT COALESCE(payload->>'summary','') FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running')`, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var summary string
		if err := rows.Scan(&summary); err != nil {
			return nil, err
		}
		if n := normalizeIntentText(summary); n != "" {
			out[n] = true
		}
	}
	return out, rows.Err()
}

func dedupeBlindspots(proposals []agent.DreamerProposal, existing map[string]bool) []agent.DreamerProposal {
	seen := map[string]bool{}
	out := make([]agent.DreamerProposal, 0, len(proposals))
	for _, p := range proposals {
		if p.Kind == "blindspot" {
			n := normalizeIntentText(p.Text)
			if existing[n] || seen[n] {
				continue
			}
			seen[n] = true
		}
		out = append(out, p)
	}
	return out
}
