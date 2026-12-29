package agent

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"obsidra-sdk/agentcore"
	"obsidra-sdk/harness"
	"obsidra-sdk/llm"
	"obsidra/db"
	"obsidra/intercept"
	"obsidra/sidequestion"
	"obsidra/smsredact"
)

// captureRun drives one agent turn-to-completion over Session.Prompt and emits a
// coalesced ActivityRecord per execution step (tool_use / tool_result / text /
// thinking / result). It is shared by every LLM agent in the system (worker,
// planner, …) so their execution is visible instead of a black box — the old
// agentcore.Run discarded every event. The emitted records carry only
// Kind/Tool/ToolUseID/IsError/Summary/Detail; the caller's emit fills in
// IntentID/Worker. Returns the final assistant text + terminal error.
//
// KindText/KindThinking arrive as streaming deltas (one event per fragment); a
// contiguous run is coalesced into a single record so the trace shows whole
// messages, not dozens of fragments.
func captureRun(ctx context.Context, opts agentcore.Options, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)
	return captureRunSession(ctx, s, input, emit)
}

// captureRunSession is captureRun over an existing session, so a caller can run
// multiple prompts on the SAME conversation (e.g. a settlement round that reuses
// the worker's accumulated context after the main run hit max_turns).
func captureRunSession(ctx context.Context, s *agentcore.Session, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	ctx, auditTrace := intercept.WithTrace(ctx, input, approvalHistory(s.Messages()))
	defer auditTrace.Finish()
	var reason harness.TerminalReason
	// Seed the redaction set from the full session history: on a resumed
	// conversation the model can echo a credential revealed in an earlier turn,
	// and that echo must not reach the activity stream in clear either. The
	// judge-history path re-learns the same set (learnAccountSecrets), so the
	// two stay in sync by construction.
	accountSecrets := learnAccountSecrets(s.Messages())
	smsSecrets := learnSMSSecrets(s.Messages())
	accountUses := map[string]json.RawMessage{}
	rec := func(r db.Activity) {
		r = sanitizeAccountActivity(r, accountSecrets)
		r = sanitizeSMSActivity(r, smsSecrets)
		if r.Kind == "text" || r.Kind == "tool_result" {
			auditTrace.Append(db.InterceptContextEntry{Kind: r.Kind, Tool: r.Tool, ToolUseID: r.ToolUseID, Text: r.Detail, IsError: r.IsError})
		}
		if emit != nil {
			emit(r)
		}
	}
	toolNames := map[string]string{} // tool_use id -> name, to label results

	var tbuf strings.Builder
	var tkind string
	flush := func() {
		if tbuf.Len() == 0 {
			return
		}
		s := strings.TrimSpace(tbuf.String())
		k := tkind
		tbuf.Reset()
		tkind = ""
		if s != "" {
			rec(db.Activity{Kind: k, Summary: firstLine(s, 200), Detail: s})
		}
	}
	addDelta := func(kind, text string) {
		if text == "" {
			return
		}
		if tkind != "" && tkind != kind {
			flush()
		}
		tkind = kind
		tbuf.WriteString(text)
	}
	lastTool := &runTrace{startedAt: time.Now()}
	var lastUsage *llm.Usage

	var finalText string
	var rerr error
	for ev, err := range s.Prompt(ctx, input) {
		if err != nil {
			flush()
			if ctx.Err() != nil { // engine/user cancellation, not a provider failure
				sum, detail := terminalText(ctx, &harness.Terminal{Reason: reason, Err: ctx.Err()}, lastTool)
				rec(activityWithUsage(db.Activity{Kind: "result", Summary: firstLine(sum, 400), Detail: detail}, lastUsage))
				return smsredact.Redact(finalText, smsSecrets), reason, ctx.Err()
			}
			rec(activityWithUsage(db.Activity{Kind: "result", IsError: true, Summary: "execution error: " + err.Error(), Detail: err.Error()}, lastUsage))
			return smsredact.Redact(finalText, smsSecrets), reason, err
		}
		switch ev.Kind {
		case harness.KindToolUse:
			if ev.ToolUse == nil {
				continue
			}
			toolNames[ev.ToolUse.ID] = ev.ToolUse.Name
			in := string(ev.ToolUse.Input)
			if ev.ToolUse.Name == accountToolName {
				recordAccountSecrets(ev.ToolUse.Input, accountSecrets)
				accountUses[ev.ToolUse.ID] = append(json.RawMessage(nil), ev.ToolUse.Input...)
				in = accountToolCaptureInput(ev.ToolUse.Input)
			} else if ev.ToolUse.Name == smsInboxToolName {
				in = smsToolInputCapture(in)
			}
			in = smsredact.RedactJSON(in, smsSecrets)
			flush()
			lastTool.start(ev.ToolUse.ID, ev.ToolUse.Name, in)
			auditTrace.Start(ev.ToolUse.ID, ev.ToolUse.Name, json.RawMessage(in))
			rec(db.Activity{Kind: "tool_use", Tool: ev.ToolUse.Name, ToolUseID: ev.ToolUse.ID,
				Summary: ev.ToolUse.Name + " " + firstLine(in, 200), Detail: in})
		case harness.KindToolResult:
			if ev.ToolResult == nil {
				continue
			}
			out := blocksText(ev.ToolResult.Content)
			toolName := toolNames[ev.ToolResult.ToolUseID]
			if toolName == accountToolName {
				recordAccountSecrets([]byte(out), accountSecrets)
				out = accountToolResultCapture(accountUses[ev.ToolResult.ToolUseID], out, ev.ToolResult.IsError, accountSecrets)
				delete(accountUses, ev.ToolResult.ToolUseID)
			} else if toolName == smsInboxToolName {
				smsredact.RecordFromToolResultOutput(out, smsSecrets)
				out = smsToolResultCapture(out, ev.ToolResult.IsError)
			}
			out = smsredact.Redact(out, smsSecrets)
			flush()
			lastTool.done(ev.ToolResult.ToolUseID)
			auditTrace.Complete(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError)
			rec(db.Activity{Kind: "tool_result", Tool: toolName, ToolUseID: ev.ToolResult.ToolUseID,
				IsError: ev.ToolResult.IsError, Summary: toolResultSummary(out, ev.ToolResult.IsError, 200), Detail: out})
		case harness.KindText:
			addDelta("text", ev.Text)
		case harness.KindThinking:
			addDelta("thinking", ev.Text)
		case harness.KindUsage:
			// live cumulative token usage (per model turn). Emitted as a non-rendered
			// "usage" activity carrying only the token fields; the UI uses the latest
			// one for a running session's live token count. Don't flush() here — the
			// buffered final-answer text must stay for the KindResult de-dup.
			if ev.Usage != nil {
				u := *ev.Usage
				lastUsage = &u
				rec(db.Activity{Kind: "usage",
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
			}
		case harness.KindResult:
			if ev.Terminal != nil {
				if ev.Terminal.Reason != harness.ReasonAbortedStreaming {
					sidequestion.Finish(ctx, ev.Terminal.Messages)
				}
				finalText = ev.Terminal.Text
				reason = ev.Terminal.Reason
				// the buffered tail text usually equals Terminal.Text (final answer);
				// drop it to avoid a duplicate record, the result row carries it.
				if tkind == "text" && strings.TrimSpace(tbuf.String()) == strings.TrimSpace(ev.Terminal.Text) {
					tbuf.Reset()
					tkind = ""
				}
				flush() // flush any trailing thinking / non-final text
				sum, detail := ev.Terminal.Text, ev.Terminal.Text
				if sum == "" || ev.Terminal.Reason == harness.ReasonAbortedTools || ev.Terminal.Reason == harness.ReasonAbortedStreaming {
					sum, detail = terminalText(ctx, ev.Terminal, lastTool)
				}
				u := ev.Terminal.Usage // cumulative token usage for this session
				rec(db.Activity{Kind: "result", IsError: ev.Terminal.Err != nil,
					Summary: firstLine(sum, 400), Detail: detail,
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
				if ev.Terminal.Err != nil {
					rerr = ev.Terminal.Err
				}
			}
		}
	}
	flush() // safety: any unflushed text if the stream ended without KindResult
	return smsredact.Redact(finalText, smsSecrets), reason, rerr
}

func activityWithUsage(activity db.Activity, usage *llm.Usage) db.Activity {
	if usage == nil {
		return activity
	}
	u := *usage
	activity.InputTokens = &u.InputTokens
	activity.OutputTokens = &u.OutputTokens
	activity.CacheReadTokens = &u.CacheReadTokens
	activity.CacheWriteTokens = &u.CacheWriteTokens
	return activity
}

// blocksText concatenates the text of a tool-result's content blocks.
func blocksText(blocks []llm.ContentBlock) string {
	var b strings.Builder
	for _, bl := range blocks {
		if bl.Type == llm.BlockText && bl.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(bl.Text)
		}
	}
	return b.String()
}

// firstLine returns a single-line, rune-capped preview for the summary column.
func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if before, _, found := strings.Cut(s, "\n"); found {
		s = before
	}
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}

// toolResultSummary produces the short activity summary for a tool result.
// Untrusted target output is fenced and error payloads often start with a
// markdown heading, so a raw firstLine would hide the actual error behind
// "<UNTRUSTED_TARGET_DATA ...>" or "### Error". Strip the fence for the summary
// (the full fenced body remains in Detail), prefer a structured error field,
// and skip heading-only lines so the trace shows the real failure reason.
func toolResultSummary(s string, isError bool, max int) string {
	body := strings.TrimSpace(s)
	if i := strings.Index(body, untrustedOpenPrefix); i >= 0 {
		if gt := strings.Index(body[i:], ">"); gt >= 0 {
			body = strings.TrimSpace(body[i+gt+1:])
		}
	}
	if i := strings.Index(body, untrustedCloseTag); i >= 0 {
		body = strings.TrimSpace(body[:i])
	}
	if isError {
		var payload struct {
			Error string `json:"error"`
		}
		if json.Unmarshal([]byte(body), &payload) == nil && strings.TrimSpace(payload.Error) != "" {
			return firstLine(payload.Error, max)
		}
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			line = strings.TrimSpace(strings.TrimLeft(line, "#"))
			if line == "" || strings.EqualFold(line, "error") {
				continue
			}
			return firstLine(line, max)
		}
	}
	return firstLine(body, max)
}

// learnAccountSecrets rebuilds the account-secret redaction set from a full
// message history: every account-tool call contributes its input and its
// paired result contributes its output, so credentials revealed in earlier
// turns are known again when a conversation resumes. captureRunSession seeds
// its activity sanitizer with it and approvalHistory redacts the judge context
// with it, so the two can never drift apart.
func learnAccountSecrets(messages []llm.Message) map[string]bool {
	known := map[string]bool{}
	accountCalls := map[string]bool{}
	for _, message := range messages {
		for _, block := range message.Content {
			switch block.Type {
			case llm.BlockToolUse:
				if block.Name == accountToolName {
					accountCalls[block.ID] = true
					recordAccountSecrets(block.Input, known)
				}
			case llm.BlockToolResult:
				if accountCalls[block.ToolUseID] {
					recordAccountSecrets([]byte(blocksText(block.Content)), known)
				}
			}
		}
	}
	return known
}

// Preserve the recorded session's visible messages, excluding thinking blocks.
// This is audit context; the judge receives only bounded, paired execution
// evidence selected from it, never assistant prose or thinking blocks.
func approvalHistory(messages []llm.Message) []db.InterceptContextEntry {
	known := learnAccountSecrets(messages)
	smsSecrets := smsredact.SecretsFromMessages(messages)
	// Index of the account-tool calls, so their history entries render as
	// secret-free metadata instead of the raw input/output.
	accountCalls := map[string]bool{}
	smsCalls := map[string]bool{}
	uses := map[string]json.RawMessage{}

	var entries []db.InterceptContextEntry
	for _, message := range messages {
		for _, block := range message.Content {
			entry := db.InterceptContextEntry{Kind: string(message.Role)}
			switch block.Type {
			case llm.BlockText:
				entry.Text = block.Text
			case llm.BlockToolUse:
				entry.Kind, entry.Tool, entry.ToolUseID, entry.Text = "tool_use", block.Name, block.ID, string(block.Input)
				if block.Name == smsInboxToolName {
					smsCalls[block.ID] = true
					entry.Text = smsToolInputCapture(entry.Text)
				} else if block.Name == accountToolName {
					accountCalls[block.ID] = true
					uses[block.ID] = block.Input
					entry.Text = accountToolCaptureInput(block.Input)
				}
			case llm.BlockToolResult:
				entry.Kind, entry.ToolUseID, entry.Text, entry.IsError = "tool_result", block.ToolUseID, blocksText(block.Content), block.IsError
				if accountCalls[block.ToolUseID] {
					entry.Text = accountToolResultCapture(uses[block.ToolUseID], blocksText(block.Content), block.IsError, known)
				} else if smsCalls[block.ToolUseID] {
					entry.Text = smsToolResultCapture(blocksText(block.Content), block.IsError)
				}
			default:
				continue
			}
			entry.Text = redactAccountSecrets(entry.Text, known)
			entry.Text = smsredact.Redact(entry.Text, smsSecrets)
			entries = append(entries, entry)
		}
	}
	return entries
}
