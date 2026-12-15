package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"

	"obsidra/db"
)

// MatchPolicy evaluates the sealed snapshot's rule list instead of the live
// interceptor cache. The guard calls this after validating the snapshot so a
// concurrent rule edit (or stale cache) can never make a call pass under a
// policy revision that forbids it. Regex compilation errors are returned to
// the caller, which fails closed.
func (i *Interceptor) MatchPolicy(snap PolicySnapshot, workingDir, toolName string, input []byte) (Decision, bool, error) {
	rules := make([]compiledRule, 0, len(snap.Rules))
	for _, pr := range snap.Rules {
		cr := compiledRule{InterceptRule: db.InterceptRule{
			ID:             pr.ID,
			Name:           pr.Name,
			Enabled:        true,
			Priority:       pr.Priority,
			MatchTarget:    pr.MatchTarget,
			MatchType:      pr.MatchType,
			Pattern:        pr.Pattern,
			Action:         pr.Action,
			Message:        pr.Message,
			TimeoutEnabled: pr.TimeoutEnabled,
			TimeoutSeconds: pr.TimeoutSeconds,
			TimeoutAction:  pr.TimeoutAction,
		}}
		if pr.MatchType == "regex" {
			re, err := regexp.Compile(pr.Pattern)
			if err != nil {
				return Decision{}, false, fmt.Errorf("sealed rule %q (%d): %w", pr.Name, pr.ID, err)
			}
			cr.re = re
		}
		rules = append(rules, cr)
	}
	for _, r := range rules {
		if ruleMatches(r, toolName, input, workingDir) {
			msg := r.Message
			if msg == "" {
				msg = defaultMessage(r.Action, r.Name)
			}
			configJSON, _ := json.Marshal(r.InterceptRule)
			return Decision{
				RuleName: r.Name, ConfigDigest: digestInput(configJSON),
				Action:         r.Action,
				Message:        msg,
				RuleID:         r.ID,
				TimeoutEnabled: r.TimeoutEnabled,
				TimeoutSeconds: r.TimeoutSeconds,
				TimeoutAction:  r.TimeoutAction,
			}, true, nil
		}
	}
	return Decision{}, false, nil
}

// JudgePolicy runs the LLM fallback judge from the sealed snapshot's judge
// config/prompt rather than reading live settings. It returns (Decision, true)
// when the judge is enabled, wired and produced a verdict.
func (i *Interceptor) JudgePolicy(snap PolicySnapshot, ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	cfg := JudgeConfig{
		Enabled:           snap.Judge.Enabled,
		ProfileID:         snap.Judge.ProfileID,
		Prompt:            snap.Judge.Prompt,
		TimeoutSeconds:    snap.Judge.TimeoutSeconds,
		FailAction:        snap.Judge.FailAction,
		AskTimeoutSeconds: snap.Judge.AskTimeoutSeconds,
		AskTimeoutAction:  snap.Judge.AskTimeoutAction,
	}
	return i.judgeWithConfig(ctx, cfg, tool, arguments)
}
