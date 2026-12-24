package agent

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/llmpool"
)

// IntentTier selects execution budget, compaction ceiling, sub-probe capability,
// and LLM pool routing preference per intent.
type IntentTier string

const (
	TierStandard        IntentTier = "standard"
	TierScout           IntentTier = "scout"
	TierChainLead       IntentTier = "chain_lead"
	TierAltVendor       IntentTier = "alt_vendor"
	TierCandidatePrereq IntentTier = "candidate_prereq"
)

// NormalizeIntentTier validates a tier string, returning "" when unknown.
func NormalizeIntentTier(raw string) IntentTier {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "scout", "scout_fast", "fast":
		return TierScout
	case "chain_lead", "general", "deep", "deep_flagship":
		return TierChainLead
	case "alt_vendor", "recheck", "second_opinion":
		return TierAltVendor
	case "candidate_prereq", "candidate", "prerequisite_first":
		return TierCandidatePrereq
	case "standard":
		return TierStandard
	default:
		return ""
	}
}

// chainCueRe matches multi-step chain language at a word boundary. The old
// substring "escalate " needed a trailing space, so a bare "escalate" or
// "escalate:" summary missed (AG-11).
var chainCueRe = regexp.MustCompile(`\b(multi-hop|multi-stage|chain into|escalat\w*)`)

// chainNegationPhrases veto chain inference for the whole summary: the
// planner explicitly ruling OUT escalation must not be keyword-promoted.
var chainNegationPhrases = []string{
	"do not escalate", "don't escalate", "never escalate", "not escalate",
	"no escalation", "do not chain", "no multi-hop", "not multi-hop",
	"no multi-stage", "not multi-stage", "single-hop only",
}

// tierTextHasChainCue reports whether the (lowercased) summary carries a
// non-negated chain cue.
func tierTextHasChainCue(low string) bool {
	for _, phrase := range chainNegationPhrases {
		if strings.Contains(low, phrase) {
			return false
		}
	}
	for _, loc := range chainCueRe.FindAllStringIndex(low, -1) {
		if !goalMentionNegated(low, loc[0], loc[1]-loc[0]) {
			return true
		}
	}
	return false
}

// ResolveIntentTier determines the execution tier for an intent from its explicit
// payload tier field and class-agnostic structural work-shape cues (escalation
// finding, continuation checkpoint, priority/grounded/cost_units, scout profiling,
// prerequisite closure, or doubtful-negative re-check).
func ResolveIntentTier(intent *db.Node) IntentTier {
	return ResolveIntentTierWithStore(nil, intent)
}

// Age thresholds for the deterministic escalation ladder (P2): an INFERRED
// scout that has waited over 10m is no longer a cheap probe, and an INFERRED
// standard that has waited over 25m earns the chain_lead budget. Thresholds
// are strict (age must EXCEED them); the two bumps never cascade in one
// resolution (a stale scout becomes standard, not chain_lead).
const (
	tierAgeScoutBumpAt    = 10 * time.Minute
	tierAgeStandardBumpAt = 25 * time.Minute
)

// ageBumpedTier applies the age ladder to an inferred tier. An unknown age
// (zero CreatedAt) or a negative age (clock skew) never bumps.
func ageBumpedTier(tier IntentTier, createdAt, now time.Time) IntentTier {
	if createdAt.IsZero() {
		return tier
	}
	age := now.Sub(createdAt)
	switch tier {
	case TierStandard:
		if age > tierAgeStandardBumpAt {
			return TierChainLead
		}
	case TierScout:
		if age > tierAgeScoutBumpAt {
			return TierStandard
		}
	}
	return tier
}

// ResolveIntentTierWithStore extends ResolveIntentTier with graph-parent signals
// (auto-promoting to chain_lead when the intent derives directly from a chain
// checkpoint, a verified capability, or an existing vulnerability node) and
// the age-based ladder: a tier inferred (never an explicit structured tier,
// AG-11) is bumped by intent age — standard->chain_lead past 25m,
// scout->standard past 10m. An explicit tier field is authoritative and is
// returned exactly as resolved, whatever the intent's age.
func ResolveIntentTierWithStore(ts *db.ExplorationStore, intent *db.Node) IntentTier {
	tier, explicit := resolveIntentTierRaw(ts, intent)
	if explicit || intent == nil {
		return tier
	}
	return ageBumpedTier(tier, intent.CreatedAt, time.Now())
}

// resolveIntentTierRaw is the pre-ladder resolution: payload tier / structural
// cues / graph parents. The bool reports whether an explicit structured tier
// field was present (present-but-invalid counts as explicit: it resolves to
// standard instead of falling through to inference, and is not age-bumped).
func resolveIntentTierRaw(ts *db.ExplorationStore, intent *db.Node) (IntentTier, bool) {
	if intent == nil || len(intent.Payload) == 0 {
		return TierStandard, false
	}
	var p struct {
		Tier                     string  `json:"tier"`
		Summary                  string  `json:"summary"`
		EscalationFindingID      int64   `json:"escalation_finding_id"`
		ContinuationCheckpointID int64   `json:"continuation_checkpoint_id"`
		HypothesisID             int64   `json:"hypothesis_id"`
		Grounded                 bool    `json:"grounded"`
		CostUnits                float64 `json:"cost_units"`
	}
	if json.Unmarshal(intent.Payload, &p) != nil {
		return TierStandard, false
	}
	// Structured tier is authoritative (AG-11): a present tier field decides
	// the tier on its own — valid values normalize, anything else (including
	// an explicit "standard" the planner set to override keyword inference)
	// resolves to standard instead of falling through to summary heuristics.
	if strings.TrimSpace(p.Tier) != "" {
		if t := NormalizeIntentTier(p.Tier); t != "" {
			return t, true
		}
		return TierStandard, true
	}
	// Strong structural chain signals (class-agnostic): continuation checkpoint,
	// escalation finding, high-priority grounded lead, or declared multi-step cost.
	if p.EscalationFindingID > 0 || p.ContinuationCheckpointID > 0 {
		return TierChainLead, false
	}
	if p.CostUnits >= 2.0 || (p.Grounded && intent.Priority >= 8) {
		return TierChainLead, false
	}
	low := strings.ToLower(p.Summary)
	// Chain cues before scout cues (AG-11): a summary carrying both shapes is
	// a chain lead that happens to start with profiling, not a 4-minute scout.
	if tierTextHasChainCue(low) {
		return TierChainLead, false
	}
	if strings.Contains(low, "delta-scout") || strings.Contains(low, "4-minute scout") ||
		strings.Contains(low, "scout only") || strings.Contains(low, "profile host") ||
		strings.HasPrefix(strings.TrimSpace(low), "scout ") {
		return TierScout, false
	}
	if strings.Contains(low, "re-check") || strings.Contains(low, "recheck") ||
		strings.Contains(low, "second opinion") || strings.Contains(low, "alt_vendor") {
		return TierAltVendor, false
	}
	if strings.Contains(low, "candidate prerequisite") || strings.Contains(low, "prerequisite-first") ||
		strings.Contains(low, "needs_evidence") {
		return TierCandidatePrereq, false
	}
	// Graph-parent auto-promotion: if this intent derives from a chain checkpoint,
	// a verified capability, or an existing finding, promote to chain_lead automatically
	// without requiring the planner to remember magic phrases or tier="chain_lead".
	if ts != nil && intent.ID > 0 {
		// Targeted parent-edge query (AG-11): only edges touching this intent,
		// not a fixed 2000-edge scan that missed parents on large tasks.
		if edges, err := ts.EdgesTouching([]int64{intent.ID}); err == nil {
			hasNonOriginParent := false
			for _, e := range edges {
				if e.To != intent.ID || e.Rel != db.RelDerivedFrom {
					continue
				}
				n, gerr := ts.GetNode(e.From)
				if gerr != nil || n == nil {
					continue
				}
				if n.Kind == db.KindFinding {
					return TierChainLead, false
				}
				if n.Kind == db.KindFact {
					if _, isCP := ParseChainCheckpointNode(n); isCP {
						return TierChainLead, false
					}
					if capNode, isCap := isCapabilityNode(n); isCap && capNode.Verified {
						return TierChainLead, false
					}
					if n.State != "origin" {
						hasNonOriginParent = true
					}
				}
			}
			// Cold, ungrounded low-effort exploration (cost_units <= 0.5 or low priority
			// with no parent/hypothesis) automatically runs as a fast bounded scout.
			if (p.CostUnits > 0 && p.CostUnits <= 0.5) ||
				(intent.Priority > 0 && intent.Priority <= 4 && !p.Grounded && p.HypothesisID == 0 && !hasNonOriginParent) {
				return TierScout, false
			}
		}
	} else if p.CostUnits > 0 && p.CostUnits <= 0.5 {
		return TierScout, false
	}
	return TierStandard, false
}

// TierSubprobeLimits returns (maxConcurrent, maxTotal) for spawn_subprobe by
// execution tier. All active testing tiers except fast read-only scout and
// alt_vendor get bounded sub-probe offload so noisy chores never blow main context.
func TierSubprobeLimits(tier IntentTier) (maxConcurrent int, maxTotal int) {
	switch tier {
	case TierChainLead, TierCandidatePrereq:
		return subprobeMaxConcurrent, subprobeMaxTotal
	case TierStandard:
		return 1, 3
	default:
		return 0, 0
	}
}

// buildCanonicalIntentPayloadFields extracts canonical coordinate links, execution
// tier, and continuation checkpoint references so they are persisted onto the
// intent node payload and readable at worker launch and settlement time.
func buildCanonicalIntentPayloadFields(it intentItem) map[string]any {
	out := map[string]any{}
	if hid := pid(it.HypothesisID); hid > 0 {
		out["hypothesis_id"] = hid
	}
	if rid := pid(it.RouteID); rid > 0 {
		out["route_id"] = rid
	}
	if iid := pid(it.InputID); iid > 0 {
		out["input_id"] = iid
	}
	// Persist even an explicit standard (AG-11): structured tier is
	// authoritative, and omitting "standard" let keyword inference override
	// a planner's deliberate standard choice.
	if tier := NormalizeIntentTier(it.Tier); tier != "" {
		out["tier"] = string(tier)
	}
	if it.ContinuationCheckpointID > 0 {
		out["continuation_checkpoint_id"] = it.ContinuationCheckpointID
	}
	return out
}

// TierBudget returns the effective wall-clock duration, compaction window, and
// llmpool preference for one intent tier.
func TierBudget(tier IntentTier, defaultRunTimeout time.Duration, modelWindow int) (time.Duration, int, llmpool.Preference) {
	baseWin := workerCompactionWindow(modelWindow)
	switch tier {
	case TierScout:
		win := baseWin
		if win <= 0 || win > 32_000 {
			win = 32_000
		}
		return 4 * time.Minute, win, llmpool.PreferenceFast
	case TierChainLead:
		dur := defaultRunTimeout
		if dur <= 0 || dur < 60*time.Minute {
			dur = 60 * time.Minute // AG-11: zero clamps UP to the tier default, not unlimited
		}
		if dur > 90*time.Minute {
			dur = 90 * time.Minute
		}
		win := 128_000
		if modelWindow > 0 && modelWindow < win {
			win = modelWindow
		}
		if baseWin > win {
			win = baseWin
		}
		return dur, win, llmpool.PreferenceDefault
	case TierCandidatePrereq:
		dur := defaultRunTimeout
		if dur <= 0 || dur < 25*time.Minute {
			dur = 25 * time.Minute // AG-11: zero clamps UP to the tier default, not unlimited
		}
		win := 96_000
		if modelWindow > 0 && modelWindow < win {
			win = modelWindow
		}
		if baseWin > win {
			win = baseWin
		}
		return dur, win, llmpool.PreferenceDefault
	case TierAltVendor:
		return defaultRunTimeout, baseWin, llmpool.PreferenceAltVendor
	default:
		return defaultRunTimeout, baseWin, llmpool.PreferenceDefault
	}
}

func tierGuidanceBlock(tier IntentTier) string {
	switch tier {
	case TierScout:
		return "\n\n### Execution tier: SCOUT (4 minutes, read-only profiling)\n" +
			"You are a fast, bounded 4-minute scout. Do NOT run deep exploitation or heavy fuzzing. Your only job is to profile the surface quickly: identify tech stack, WAF/CDN, authentication scheme (JWT/cookies/SSO/OAuth), API style (REST/GraphQL/gRPC), JS bundle entrypoints, and highest-value custom routes. Persist newly discovered endpoints with `insert_assets` and one compact structured profile via `record_fact`, then stop."
	case TierChainLead:
		return "\n\n### Execution tier: CHAIN LEAD (extended budget + sub-probe offload)\n" +
			"You own a high-value multi-stage exploit chain with a 60–90 minute wall-clock budget and wider reasoning window. Keep your main context clean: use `spawn_subprobe` (max 2 concurrent, 3–4 minute bounded fast probes) for noisy chores (JS bundle mining, endpoint/param fuzzing, WAF bypass sweeps, single-request checks) so raw command dumps do not trigger compaction before Hop 3–4. Bank every proven rung immediately via `record_fact` / `record_capability` citing exact `traffic_get` IDs. Before finishing, or if the budget is about to expire, call `record_chain_checkpoint` with proven_rungs, traffic_ids, live_state, next_hop and ruled_out; every capped run must leave a written conclusion (a checkpoint or a clean negative record_fact)."
	case TierAltVendor:
		return "\n\n### Execution tier: ALT-VENDOR SECOND OPINION\n" +
			"You are running on an alternate model family to independently re-check a prior negative or stalled direction. Do not rubber-stamp the earlier conclusion: verify the exact assumption that failed (edge vs backend 403, missing header/content-type, alternate HTTP method, different role/tenant) with a fresh paired control request."
	case TierCandidatePrereq:
		return "\n\n### Execution tier: CANDIDATE PREREQUISITE-FIRST\n" +
			"You are running a CANDIDATE prerequisite-first pass: a vulnerable primitive is already observed, but one specific attacker prerequisite remains unresolved (e.g. victim UUID/identifier acquisition, delivery vector, or credential liveness). Work ONLY on resolving that exact prerequisite first—do NOT polish reports or brainstorm unrelated escalations while it is unresolved. Never count reading victim identifiers from Account B's own session as attacker acquisition. Systematically test attacker-reachable sources (list/search/autocomplete/sharing/public profiles/JS bundles/GraphQL/error & redirect leaks/predictability). If reachable: bind the acquisition traffic with `bind_finding_traffic` and complete the proof. If all plausible attacker-reachable sources fail: record a clean disproof fact via `record_fact` listing every checked source so the finding can be closed."
	default:
		return ""
	}
}
