// Package llmrec implements a recording decorator for llm.Provider. It intercepts
// every Stream call, captures the full request and accumulated response, and
// persists them to PostgreSQL for later inspection.
package llmrec

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"log"
	"strings"
	"sync"
	"time"

	"obsidra-sdk/llm"
	"obsidra-sdk/transcript"
	"obsidra/db"
	"obsidra/smsredact"
)

type taskIDContextKey struct{}
type workerContextKey struct{}

// WithTaskID attaches the owning task registry id to an LLM call. Session ids
// are based on exploration ids, which are not interchangeable with task ids.
func WithTaskID(ctx context.Context, taskID string) context.Context {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return ctx
	}
	return context.WithValue(ctx, taskIDContextKey{}, taskID)
}

// TaskIDFrom returns the explicit task registry id attached by the task runtime.
func TaskIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	taskID, _ := ctx.Value(taskIDContextKey{}).(string)
	return strings.TrimSpace(taskID)
}

// WithWorker overrides the agent-lane ("worker") label for an LLM call. The lane
// is normally parsed from the transcript session id (exp<N>-<role>); calls made
// outside the engine's worker/planner sessions — e.g. the intercept fallback judge
// — carry no such session, so they attach their lane explicitly here. This lets the
// usage ledger single out that spend (worker='judge') for the config page.
func WithWorker(ctx context.Context, worker string) context.Context {
	worker = strings.TrimSpace(worker)
	if worker == "" {
		return ctx
	}
	return context.WithValue(ctx, workerContextKey{}, worker)
}

// WorkerFrom is the exported read side of the lane label attached by WithWorker,
// so a caller (or a test) can assert its own usage attribution instead of
// silently recording an empty worker.
func WorkerFrom(ctx context.Context) string { return workerFrom(ctx) }

// workerFrom returns the explicit lane override, or "" when none is set.
func workerFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	worker, _ := ctx.Value(workerContextKey{}).(string)
	return strings.TrimSpace(worker)
}

// messageRedactor, when set, scrubs a request's message history before it is stored.
// The process sets it once at startup; nil means store everything verbatim.
var (
	messageRedactorMu sync.RWMutex
	messageRedactor   func([]llm.Message) []llm.Message
)

// SetMessageRedactor installs the scrubber applied to recorded request bodies. An
// llm_records row keeps the full message list of every call, so a credential a tool
// revealed is otherwise stored again on every later turn - and exported with the
// task archive - long after the reveal was authorised.
func SetMessageRedactor(redact func([]llm.Message) []llm.Message) {
	messageRedactorMu.Lock()
	defer messageRedactorMu.Unlock()
	messageRedactor = redact
}

// redactMessages applies the installed scrubber, if any.
func redactMessages(messages []llm.Message) []llm.Message {
	messageRedactorMu.RLock()
	redact := messageRedactor
	messageRedactorMu.RUnlock()
	if redact == nil || len(messages) == 0 {
		return messages
	}
	return redact(messages)
}

// stringRedactor, when set, scrubs a raw stored string directly. It is the
// string-shaped sibling of messageRedactor: wire captures and error text are
// not llm.Message values, so the message scrubber cannot be applied to them
// as-is (IN-11).
var stringRedactor func(string) string

// SetStringRedactor installs the scrubber for raw captured strings (raw
// request/response bodies, response text, error strings). When unset,
// redactString derives string scrubbing from the message redactor instead.
func SetStringRedactor(redact func(string) string) {
	messageRedactorMu.Lock()
	defer messageRedactorMu.Unlock()
	stringRedactor = redact
}

// redactString scrubs one string with the installed scrubbers. An explicit
// string redactor wins; otherwise the message redactor is applied to the
// string wrapped in a synthetic text block, which handles redactors that
// pattern-match text content.
func redactString(s string) string {
	if s == "" {
		return s
	}
	messageRedactorMu.RLock()
	strRedact := stringRedactor
	msgRedact := messageRedactor
	messageRedactorMu.RUnlock()
	if strRedact != nil {
		return strRedact(s)
	}
	if msgRedact == nil {
		return s
	}
	wrapped := []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock(s)}}}
	out := msgRedact(wrapped)
	if len(out) == 1 && len(out[0].Content) == 1 {
		return out[0].Content[0].Text
	}
	return s
}

// withheldSecrets returns the payload fragments the installed message
// redactor removes from messages: for each changed text field, the removed
// middle (common-prefix/suffix diff) and the whole original field. These are
// the exact strings that must also disappear from raw wire captures, where
// the production (account) redactor would never see them as tool_result
// blocks (IN-11).
func withheldSecrets(messages []llm.Message) []string {
	if len(messages) == 0 {
		return nil
	}
	redacted := redactMessages(messages)
	if len(redacted) != len(messages) {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if len(s) < 4 || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	var walkBlocks func(orig, red []llm.ContentBlock)
	walkBlocks = func(orig, red []llm.ContentBlock) {
		for i := range orig {
			if i >= len(red) {
				break
			}
			for _, pair := range [][2]string{
				{orig[i].Text, red[i].Text},
				{orig[i].Thinking, red[i].Thinking},
				{string(orig[i].Input), string(red[i].Input)},
			} {
				a, b := pair[0], pair[1]
				if a == b || a == "" {
					continue
				}
				add(removedMiddle(a, b))
				add(a)
			}
			walkBlocks(orig[i].Content, red[i].Content)
		}
	}
	for i := range messages {
		walkBlocks(messages[i].Content, redacted[i].Content)
	}
	// SMS results are withheld wholesale, but codes/links from them are also
	// passed to follow-up tools or echoed by the model. Add those values as
	// explicit taints so raw wire JSON and later notices lose them too.
	for secret := range smsredact.SecretsFromMessages(messages) {
		add(secret)
	}
	// Longest first, so a whole-field secret is replaced before a fragment
	// of it could partially match.
	sortStringsByLenDesc(out)
	return out
}

func removedMiddle(orig, redacted string) string {
	prefix := 0
	for prefix < len(orig) && prefix < len(redacted) && orig[prefix] == redacted[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(orig)-prefix && suffix < len(redacted)-prefix &&
		orig[len(orig)-1-suffix] == redacted[len(redacted)-1-suffix] {
		suffix++
	}
	return orig[prefix : len(orig)-suffix]
}

func sortStringsByLenDesc(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && len(s[j]) > len(s[j-1]); j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// scrubForStore applies every installed scrubber to one stored string: the
// string/message redactor, then exact replacement of each withheld payload
// fragment extracted from the request history (IN-11).
func scrubForStore(s string, secrets []string) string {
	if s == "" {
		return s
	}
	s = redactString(s)
	seen := map[string]bool{}
	var variants []string
	for _, secret := range secrets {
		for _, variant := range smsredact.JSONVariants(secret) {
			if len(variant) >= 4 && !seen[variant] {
				seen[variant] = true
				variants = append(variants, variant)
			}
		}
	}
	sortStringsByLenDesc(variants)
	for _, variant := range variants {
		s = strings.ReplaceAll(s, variant, "[withheld]")
	}
	return s
}

// Recorder wraps an llm.Provider and records every completion call.
type Recorder struct {
	inner llm.Provider
	pg    *db.DB
	model string // model name (from config, not in CompletionRequest)
	prof  string // LLM profile name (from llm_profiles)
	// thinkingType / reasoningEffort are profile-level thinking params (thinking on/off and
	// effort). the SDK's buildBody() injects them into the real HTTP body from the provider
	// config, so they are absent from CompletionRequest; the Recorder keeps a copy for serialization.
	thinkingType    string
	reasoningEffort string
	enabled         func() bool // reports whether recording is currently on; nil = always record
}

// Wrap returns a Provider that records calls to pg when enabled() reports true.
// profName is the LLM profile name (e.g. "default"); may be empty. thinkingType /
// reasoningEffort are the config-level thinking params actually sent to the API
// (empty = not sent). A nil enabled predicate records unconditionally.
func Wrap(inner llm.Provider, pg *db.DB, model, profName, thinkingType, reasoningEffort string, enabled func() bool) *Recorder {
	return &Recorder{
		inner: inner, pg: pg, model: model, prof: profName,
		thinkingType: thinkingType, reasoningEffort: reasoningEffort, enabled: enabled,
	}
}

// parseSession extracts task id and worker role from session strings like
// "exp1-worker-i3" → ("1", "worker") or "exp2-planner" → ("2", "planner").
func parseSession(s string) (taskID, worker string) {
	// format: exp<N>-<role>[-suffix]
	if !strings.HasPrefix(s, "exp") {
		return "", ""
	}
	rest := s[3:] // after "exp"
	// split task number
	i := strings.IndexByte(rest, '-')
	if i < 0 {
		return rest, ""
	}
	taskID = rest[:i]
	rest = rest[i+1:]
	// worker role is up to the next '-' (e.g. "worker" from "worker-i3")
	if j := strings.IndexByte(rest, '-'); j >= 0 {
		worker = rest[:j]
	} else {
		worker = rest
	}
	return taskID, worker
}

// Stream implements llm.Provider. It delegates to the inner provider, accumulates
// the streamed events to reconstruct the response, and records the full exchange.
//
// The session identifier (e.g. "exp1-worker-i3") is carried on ctx by the the SDK
// harness via transcript.WithSessionID; reading it per-call is race-free even when
// planner and multiple workers share one Recorder instance.
func (r *Recorder) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	// Body recording (the heavy debug trace: full request/response) is gated by the
	// llm_record setting. Lightweight usage metering always runs — it powers token
	// stats and must be complete even for interrupted/failed runs, so it is NOT
	// gated. Only body serialization + response accumulation are skipped when off.
	recordBodies := r.enabled == nil || r.enabled()
	start := time.Now()
	session := transcript.SessionIDFrom(ctx)
	parsedID, worker := parseSession(session)
	if ov := workerFrom(ctx); ov != "" {
		worker = ov
	}
	expID := db.ParseExpID(parsedID)
	taskID := TaskIDFrom(ctx)
	if taskID == "" {
		// Backward compatibility for non-task callers. For task calls, the task
		// runtime always supplies the registry id explicitly.
		taskID = parsedID
	}

	// Serialize the request only when storing bodies (this is the expensive part).
	// Alongside it, attach a Capture so the HTTP transport can hand back the
	// untouched wire bodies — the normalized view below cannot reconstruct them
	// (tool schemas are dropped, tool_use blocks never reach this layer, and the
	// SSE framing is already decoded). See capture.go.
	reqBody := ""
	var capt *Capture
	if recordBodies {
		reqBody = r.serializeRequest(req)
		ctx, capt = NewCapture(ctx)
	}

	return func(yield func(llm.StreamEvent, error) bool) {
		var (
			textBuf     strings.Builder
			thinkingBuf strings.Builder
			usage       llm.Usage
			stopReason  string
			streamErr   error
			draining    bool
			// consumerStopped keeps the pre-existing contract: a call the consumer cut
			// short is metered with status "error", even though draining lets the
			// provider finish so the billed cost is still captured.
			consumerStopped bool
		)

		finished := false
		finish := func(err error) {
			if finished {
				return
			}
			finished = true
			status := "ok"
			if err != nil {
				status = "error"
			}
			// Lightweight metering row — always written.
			r.recordUsage(taskID, expID, worker, session, usage, int(time.Since(start).Milliseconds()), status)
			// Heavy trace row — only when body recording is on.
			if recordBodies {
				r.record(req, session, taskID, worker, reqBody, capt, start, textBuf.String(), thinkingBuf.String(), usage, stopReason, err)
			}
		}
		defer func() { finish(ctx.Err()) }()

		for ev, err := range r.inner.Stream(ctx, req) {
			if err != nil {
				streamErr = err
				finish(streamErr)
				if !yield(ev, err) {
					return
				}
				return
			}
			// Always track usage (cheap); accumulate text/thinking only for bodies.
			switch ev.Type {
			case llm.SETextDelta:
				if recordBodies {
					textBuf.WriteString(ev.Text)
				}
			case llm.SEThinkingDelta:
				if recordBodies {
					thinkingBuf.WriteString(ev.Text)
				}
			case llm.SEMessageStart:
				foldStreamUsage(&usage, ev)
			case llm.SEMessageDelta:
				if ev.StopReason != "" {
					stopReason = ev.StopReason
				}
				foldStreamUsage(&usage, ev)
			}
			// The consumer stopped (typically once it has the tool call it wanted).
			// Keep draining instead of returning: the provider reports token usage and
			// the billed cost on the FINAL event, so returning here recorded the call as
			// unpriced while a provider figure was still in flight. Once the consumer
			// has said stop, the outer yield must never be called again — the drain
			// branch below runs before it, not after.
			if draining {
				continue
			}
			if !yield(ev, err) {
				draining = true
				consumerStopped = true
				continue
			}
		}

		// Stream completed normally. If the consumer had walked away, keep the status
		// the metering always reported for that case while still storing the drained usage.
		if consumerStopped && streamErr == nil {
			streamErr = errConsumerStopped
		}
		finish(streamErr)
	}
}

// foldStreamUsage folds one usage-carrying stream event into the running
// total. IN-10: providers ECHO the input side — Anthropic reports input/cache
// on both message_start and message_delta (see obsidra-sdk/llm anthropic.go
// parser + accumulate.go, whose Accumulator folds both events with
// MergeEcho). Folding with Add double-counted input and cache tokens on every
// streaming call. MergeEcho takes the max per echoed field and adds only the
// output side, which is exact for both the echo and the partition shapes.
func foldStreamUsage(usage *llm.Usage, ev llm.StreamEvent) {
	switch ev.Type {
	case llm.SEMessageStart, llm.SEMessageDelta:
		usage.MergeEcho(ev.Usage)
	}
}

// Complete implements the atomic completion path while preserving the same
// usage metering, normalized body recording and raw wire capture as Stream.
func (r *Recorder) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	recordBodies := r.enabled == nil || r.enabled()
	start := time.Now()
	session := transcript.SessionIDFrom(ctx)
	parsedID, worker := parseSession(session)
	if ov := workerFrom(ctx); ov != "" {
		worker = ov
	}
	expID := db.ParseExpID(parsedID)
	taskID := TaskIDFrom(ctx)
	if taskID == "" {
		taskID = parsedID
	}

	reqBody := ""
	var capt *Capture
	if recordBodies {
		reqBody = r.serializeRequest(req)
		ctx, capt = NewCapture(ctx)
	}

	msg, stopReason, usage, err := r.inner.Complete(ctx, req)
	status := "ok"
	if err != nil {
		status = "error"
	}
	r.recordUsage(taskID, expID, worker, session, usage, int(time.Since(start).Milliseconds()), status)
	if recordBodies {
		r.record(req, session, taskID, worker, reqBody, capt, start, msg.Text(), thinkingText(msg), usage, stopReason, err)
	}
	return msg, stopReason, usage, err
}

func thinkingText(msg llm.Message) string {
	var b strings.Builder
	for _, block := range msg.Content {
		if block.Type == llm.BlockThinking && block.Thinking != "" {
			b.WriteString(block.Thinking)
		}
	}
	return b.String()
}

// recordUsage appends one lightweight metering row to llm_usage (no bodies). Skips
// zero-token calls with no model, which carry nothing worth metering.
func (r *Recorder) recordUsage(taskID string, expID int64, worker, session string, usage llm.Usage, latencyMs int, status string) {
	if r.pg == nil {
		return
	}
	if r.model == "" && usage.InputTokens == 0 && usage.OutputTokens == 0 &&
		usage.CacheReadTokens == 0 && usage.CacheWriteTokens == 0 {
		return
	}
	cost, costSource := Cost(r.model, usage)
	err := r.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID:        taskID,
		ExplorationID: expID,
		Worker:        worker,
		SessionID:     session,
		Model:         r.model,
		ActualModel:   usage.ActualModel,
		GenerationID:  usage.GenerationID,
		ProfileName:   r.prof,
		LatencyMs:     latencyMs,
		InputTokens:   usage.InputTokens,
		OutputTokens:  usage.OutputTokens,
		CacheRead:     usage.CacheReadTokens,
		CacheWrite:    usage.CacheWriteTokens,
		Status:        status,
		CostUSD:       cost,
		CostSource:    costSource,
	})
	if err != nil {
		log.Printf("[llmusage] insert: %v", err)
	}
}

// record persists one LLM call to PostgreSQL before the provider stream returns.
// Keeping the write inside the owning task operation means task deletion can
// drain calls and then remove records without a late async insert recreating one.
func (r *Recorder) record(req llm.CompletionRequest, session, taskID, worker, reqBody string, capt *Capture, start time.Time, text, thinking string, usage llm.Usage, stopReason string, streamErr error) {
	rec := r.buildRecord(req, session, taskID, worker, reqBody, capt, start, text, thinking, usage, stopReason, streamErr)
	if r.pg == nil {
		return
	}
	if err := r.pg.InsertLLMRecord(rec); err != nil {
		log.Printf("[llmrec] insert: %v", err)
	}
}

// buildRecord assembles the row to store, scrubbing every free-text field
// (IN-11): the normalized response text/thinking, the error string and the
// raw wire captures all pass through the installed redactors plus the
// withheld-payload fragments extracted from the request history. The
// normalized request body (reqBody) was already redacted at serialization.
func (r *Recorder) buildRecord(req llm.CompletionRequest, session, taskID, worker, reqBody string, capt *Capture, start time.Time, text, thinking string, usage llm.Usage, stopReason string, streamErr error) *db.LLMRecord {
	latency := int(time.Since(start).Milliseconds())
	status := "ok"
	errMsg := ""
	if streamErr != nil {
		status = "error"
		errMsg = streamErr.Error()
	}
	secrets := withheldSecrets(req.Messages)

	// Build response body JSON from scrubbed text.
	resp := map[string]any{
		"text":        scrubForStore(text, secrets),
		"stop_reason": stopReason,
		"usage": map[string]int{
			"input_tokens":       usage.InputTokens,
			"output_tokens":      usage.OutputTokens,
			"cache_read_tokens":  usage.CacheReadTokens,
			"cache_write_tokens": usage.CacheWriteTokens,
		},
	}
	if thinking != "" {
		resp["thinking"] = scrubForStore(thinking, secrets)
	}
	respBody, _ := json.Marshal(resp)

	return &db.LLMRecord{
		SessionID:    session,
		TaskID:       taskID,
		Worker:       worker,
		Model:        r.model,
		ProfileName:  r.prof,
		LatencyMs:    latency,
		InputTokens:  usage.InputTokens,
		OutputTokens: usage.OutputTokens,
		CacheRead:    usage.CacheReadTokens,
		CacheWrite:   usage.CacheWriteTokens,
		Status:       status,
		Error:        scrubForStore(errMsg, secrets),
		RequestBody:  reqBody,
		ResponseBody: string(respBody),
		// Raw wire bodies; empty when the transport did not fill the Capture
		// (e.g. a provider dialing through a client without the capture hook, or
		// a call that failed before any HTTP request went out). Scrubbed with
		// the same redactors before store (IN-11) — these are the fields that
		// previously bypassed the message redactor entirely.
		RawRequest:  scrubForStore(capt.RawRequest(), secrets),
		RawResponse: scrubForStore(capt.RawResponse(), secrets),
	}
}

// serializeRequest builds a JSON representation of the completion request.
func (r *Recorder) serializeRequest(req llm.CompletionRequest) string {
	m := map[string]any{
		"system":     req.System,
		"messages":   redactMessages(req.Messages),
		"max_tokens": req.MaxTokens,
	}
	// Record the thinking params actually sent on this call. type takes the effective value:
	// a per-request req.Thinking override outranks the profile-level thinkingType (same rule
	// as the SDK's buildBody, e.g. compaction summaries force disabled); effort has no
	// per-request override, so take the profile value. Omit the field when both are empty.
	effType := r.thinkingType
	if req.Thinking != "" {
		effType = req.Thinking
	}
	if effType != "" || r.reasoningEffort != "" {
		m["thinking"] = map[string]string{"type": effType, "effort": r.reasoningEffort}
	}
	if len(req.Tools) > 0 {
		// Store tool names only (full schemas are huge).
		names := make([]string, len(req.Tools))
		for i, t := range req.Tools {
			names[i] = t.Name
		}
		m["tools"] = names
		m["tools_count"] = len(req.Tools)
	}
	if req.Temperature != nil {
		m["temperature"] = *req.Temperature
	}
	if len(req.Stop) > 0 {
		m["stop"] = req.Stop
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// errConsumerStopped marks a metering row whose call the consumer abandoned early
// (the provider stream itself completed). Status stays "error" for those rows, as it
// always has, while the drained usage keeps the provider-reported cost.
var errConsumerStopped = errors.New("consumer stopped the stream early")
