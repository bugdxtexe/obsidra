package agent

import (
	"regexp"
	"strings"
)

// DefaultHuntGoal is the goal a task gets when the operator supplied only targets:
// the operator asked for this one sentence, so the goal stays at it. Escalation and
// report-narrowing rules belong to the goals agent's own output, not the default.
const DefaultHuntGoal = "Find as many exploitable security issues as possible."

// DefaultHuntSuccessCriteria is the observable completion condition for the
// default open-ended hunt goal: a single finding cannot satisfy it.
const DefaultHuntSuccessCriteria = "All open/running intents have drained and the target's in-scope surface is exhausted (coverage complete when enabled), with reproducible evidence and demonstrated impact recorded for each discovered exploitable issue."

// GoalMode is how a task's goals were resolved at creation.
type GoalMode string

const (
	GoalModeProvided    GoalMode = "provided"
	GoalModeDescription GoalMode = "description"
	GoalModeDefault     GoalMode = "default"
	GoalModeNone        GoalMode = "none"
)

// GoalPlan is the resolved goal source for one task creation.
type GoalPlan struct {
	Mode GoalMode
	Text string
}

var (
	goalPlanURL    = regexp.MustCompile(`(?i)https?://[^\s]+`)
	goalPlanIPCIDR = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b`)
	goalPlanHost   = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b`)
	goalPlanLabels = regexp.MustCompile(`(?i)\b(?:in[\s-]?scope|out[\s-]?of[\s-]?scope|scope|targets?|domains?|urls?|ips?|cidrs?|notes?|assets?|program|bounty)\b`)
	goalPlanPunct  = regexp.MustCompile(`[\s,;:|/\\\-–—*#>\[\]\(\)"'` + "`" + `]+`)
	goalPlanVerb   = regexp.MustCompile(`(?i)\b(?:recon\w*|test\w*|exploit\w*|report\w*|assess\w*|hunt\w*|find\w*|verify\w*|audit\w*|map\w*|enumerat\w*|scan\w*|review\w*|check\w*)\b`)
)

// DescriptionIsTargetsOnly reports whether a description carries targets but no real
// objective: after removing URLs, hosts, IPs/CIDRs, scope labels and list punctuation,
// fewer than five informative words remain. This is a code decision on purpose — the
// default goal must not depend on a model's judgement.
func DescriptionIsTargetsOnly(description string) bool {
	d := strings.TrimSpace(description)
	if d == "" {
		return false
	}
	d = goalPlanURL.ReplaceAllString(d, " ")
	d = goalPlanIPCIDR.ReplaceAllString(d, " ")
	d = goalPlanHost.ReplaceAllString(d, " ")
	d = goalPlanLabels.ReplaceAllString(d, " ")
	d = goalPlanPunct.ReplaceAllString(d, " ")
	// An objective verb makes the text a task description even when it is short:
	// "recon only, no exploitation" is a constraint, not a bare target list.
	if goalPlanVerb.MatchString(d) {
		return false
	}
	words := 0
	for _, w := range strings.Fields(d) {
		if len([]rune(w)) >= 2 {
			words++
		}
	}
	return words < 5
}

// PlanGoal resolves how a task's goals will be produced.
func PlanGoal(goal, description string) GoalPlan {
	if g := strings.TrimSpace(goal); g != "" {
		return GoalPlan{Mode: GoalModeProvided, Text: g}
	}
	if strings.TrimSpace(description) == "" {
		return GoalPlan{Mode: GoalModeNone}
	}
	if DescriptionIsTargetsOnly(description) {
		return GoalPlan{Mode: GoalModeDefault, Text: DefaultHuntGoal}
	}
	return GoalPlan{Mode: GoalModeDescription}
}
