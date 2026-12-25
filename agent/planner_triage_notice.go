package agent

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"obsidra-sdk/harness"
	"obsidra-sdk/llm"
	"obsidra/db"
)

// plannerTriageNoticeHooks pushes triage-feedback hints that were created after
// the planner round started into the running round. The round-opening overview
// is a snapshot: in task 122 the triager created hint #31799 (finding 382,
// primitive race, "keep this primitive alive…") at 11:50:05, three minutes after
// the round-23 overview, and the planner never re-read the overview before the
// round was interrupted at 11:53:48 — the hint was never seen.
//
// Before each planner tool call the hook checks for a triage-feedback hint newer
// than the round start that is still open; the first one blocks that call with
// the hint text so the planner resolves it (dispatch a bounded intent or
// dismiss_triage_feedback) instead of continuing to read. Each finding is
// announced once per round.
type plannerTriageNoticeHooks struct {
	inner     harness.HookRunner
	tsx       *ToolSet
	since     time.Time
	mu        sync.Mutex
	announced map[int64]bool
}

func newPlannerTriageNoticeHooks(inner harness.HookRunner, tsx *ToolSet, since time.Time) *plannerTriageNoticeHooks {
	return &plannerTriageNoticeHooks{inner: inner, tsx: tsx, since: since, announced: map[int64]bool{}}
}

func (h *plannerTriageNoticeHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if msg := h.pendingNotice(); msg != "" {
		return true, msg, nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h *plannerTriageNoticeHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h *plannerTriageNoticeHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}

// pendingNotice returns a block message for the newest open triage-feedback hint
// created after the round started that has not been announced yet.
func (h *plannerTriageNoticeHooks) pendingNotice() string {
	if h == nil || h.tsx == nil || h.tsx.ts == nil {
		return ""
	}
	hints, err := h.tsx.ts.ListByKind(db.KindHint, 100)
	if err != nil || len(hints) == 0 {
		return ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := len(hints) - 1; i >= 0; i-- {
		n := hints[i]
		if n == nil || n.Kind != db.KindHint || !n.CreatedAt.After(h.since) {
			continue
		}
		for _, e := range h.tsx.triageFeedbackEntries([]*db.Node{n}) {
			fid := payloadInt64(e["finding_id"])
			if fid <= 0 || h.announced[fid] {
				continue
			}
			disp, _ := e["disposition"].(string)
			if d := strings.TrimSpace(disp); d != "" && d != "open" {
				continue
			}
			if strings.TrimSpace(disp) == "" {
				disp = "open"
			}
			h.announced[fid] = true
			var b strings.Builder
			fmt.Fprintf(&b, "[triage feedback notice] A triage-feedback hint for finding #%d was created after this round started (verdict=%v, disposition=%s) — resolve it in this round; this tool call was not executed. %v", fid, e["verdict"], disp, e["text"])
			if s, _ := e["suggested_next_test"].(string); strings.TrimSpace(s) != "" {
				fmt.Fprintf(&b, " Suggested next test: %s", s)
			}
			b.WriteString(" → dispatch one bounded intent (follow_up_finding_id / escalation_finding_id for this finding) or dismiss_triage_feedback(finding_id, reason).")
			return b.String()
		}
	}
	return ""
}
