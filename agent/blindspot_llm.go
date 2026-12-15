package agent

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"time"

	"obsidra-sdk/llm"
	"obsidra-sdk/transcript"
	"obsidra/llmrec"
)

// Tier-1 blindspot synthesis: when deterministic Tier-0 triggers fire, an LLM
// turns the evidence pack into at most three concrete, evidence-cited
// divergence directives. Deterministic output always stands on its own —
// any LLM failure (rate limit, timeout, uncited or overlong output) falls
// back to the Tier-0 text unchanged. Fires only on real triggers (never on
// periodic-only rounds) and at most once per blindspotLLMCooldownRounds
// planner rounds per exploration.

const blindspotLLMCooldownRounds = 4
const blindspotLLMMaxRunes = 2400

var blindspotCitationRe = regexp.MustCompile(`#(\d+)`)

const blindspotLLMSystemPrompt = `You are the blindspot reviewer for an autonomous security-testing planner. You receive a compact evidence pack of computed facts (counts, stuck findings, blocked hypotheses, stall/tool-error totals) with numeric IDs.

Write at most 3 short directives telling the planner exactly how to diverge this round (dispatch, revive, or stop wasting effort on a route). Rules:
- Every directive MUST cite at least one evidence ID from the pack in the form #123.
- Only use numbers and IDs that appear in the pack. Never invent findings, hosts, or counts.
- Be specific: name the class/host/finding/tool and the action. No generic advice ("consider other classes" is a failure).
- Plain text bullets, one per line, no preamble.`

// blindspotLLMSection returns the Tier-1 addition for a fired audit, or ""
// when gated off, cooled down, unavailable, or invalid (deterministic text
// then stands alone). sig must come from computeBlindspot on the same overview.
func (p *Planner) blindspotLLMSection(ctx context.Context, expID int64, round int, sig blindspotSignals) string {
	if p == nil || p.prov == nil || sig.text == "" || sig.evidence == "" {
		return ""
	}
	real := false
	for _, t := range sig.triggers {
		if t != "periodic" {
			real = true
			break
		}
	}
	if !real {
		return ""
	}
	p.blindMu.Lock()
	if p.blindLastLLM == nil {
		p.blindLastLLM = map[int64]int{}
	}
	if last, ok := p.blindLastLLM[expID]; ok && round-last < blindspotLLMCooldownRounds {
		p.blindMu.Unlock()
		return ""
	}
	p.blindLastLLM[expID] = round
	p.blindMu.Unlock()

	callCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	// Direct Complete call outside agentcore's session loop: gateways that
	// route by session header (OpenCode Go: 400 MissingSessionID) otherwise
	// reject every synthesis and silently fall back to Tier-0.
	callCtx = transcript.WithSessionID(callCtx, "blindspot-llm-"+transcript.NewSessionID())
	if ri := RunInfoFrom(ctx); ri.TaskID > 0 {
		callCtx = llmrec.WithTaskID(callCtx, strconv.FormatInt(ri.TaskID, 10))
	}
	callCtx = llmrec.WithWorker(callCtx, "blindspot_llm")
	req := llm.CompletionRequest{
		System:    []string{blindspotLLMSystemPrompt},
		Messages:  []llm.Message{llm.UserText("Evidence pack:\n" + sig.evidence)},
		MaxTokens: 1200,
		Thinking:  "disabled",
	}
	msg, _, _, err := p.prov.Complete(callCtx, req)
	if err != nil {
		log.Printf("[blindspot-llm] exp=%d triggers=%v synthesis failed, deterministic fallback: %v", expID, sig.triggers, err)
		return ""
	}
	body, ok := validateBlindspotLLM(msg.Text(), sig.ids)
	if !ok {
		log.Printf("[blindspot-llm] exp=%d triggers=%v synthesis rejected by validator, deterministic fallback", expID, sig.triggers)
		return ""
	}
	log.Printf("[blindspot-llm] exp=%d triggers=%v directives accepted (%d runes)", expID, sig.triggers, len([]rune(body)))
	return "\n- **Targeted divergence (evidence-cited)**: " + strings.ReplaceAll(body, "\n", "\n  ")
}

// validateBlindspotLLM enforces the Tier-1 contract: non-empty, bounded
// length, and at least one #id citation that exists in the evidence pack.
// Returns the trimmed body when valid.
func validateBlindspotLLM(text string, ids map[int64]bool) (string, bool) {
	body := strings.TrimSpace(text)
	if body == "" || len([]rune(body)) > blindspotLLMMaxRunes {
		return "", false
	}
	for _, m := range blindspotCitationRe.FindAllStringSubmatch(body, -1) {
		var id int64
		if _, err := fmt.Sscan(m[1], &id); err == nil && ids[id] {
			return body, true
		}
	}
	return "", false
}
