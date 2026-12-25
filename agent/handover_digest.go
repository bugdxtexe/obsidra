package agent

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"obsidra/db"
)

// Deterministic escalation + handover digests (P2/P4). Both are pure
// functions of the intent nodes (plus injected clock / prior lines) so the
// planner-facing sections of graphOverviewData are testable without a
// database and can never grow line counts with graph size: buckets are
// fixed, ids per bucket are capped, exhausted entries and priors are
// top-N capped, and a hard line cap truncates as a backstop.

// escalationDigestMaxLines: header + one line per age bucket, by construction.
const escalationDigestMaxLines = 5

// handoverMaxLines is the P4 budget: the whole handover section stays within
// the sapper-style 150-line commander-state digest (by construction it is
// ~22 lines; the cap is a hard backstop).
const handoverMaxLines = 150

const (
	handoverMaxExhausted  = 10
	handoverMaxPriors     = 5
	maxDigestIDsPerBucket = 10
	maxRunningHostsListed = 5
)

// ageBucketIndex maps an intent age to its ladder bucket:
// 0 = <10m, 1 = 10-25m, 2 = 25-45m, 3 = >45m. Negative ages (clock skew,
// fabricated future timestamps) land in the fresh bucket.
func ageBucketIndex(age time.Duration) int {
	switch {
	case age < 10*time.Minute:
		return 0
	case age < 25*time.Minute:
		return 1
	case age < 45*time.Minute:
		return 2
	default:
		return 3
	}
}

var ageBucketLabels = [4]string{"<10m", "10-25m", "25-45m", ">45m"}

// intentAgeBuckets groups intent nodes in the given states by age bucket.
// Ids inside a bucket are ascending for deterministic output.
func intentAgeBuckets(nodes []*db.Node, now time.Time, states ...string) [4][]*db.Node {
	want := map[string]bool{}
	for _, s := range states {
		want[s] = true
	}
	var buckets [4][]*db.Node
	for _, n := range nodes {
		if n == nil || !want[n.State] {
			continue
		}
		// Running intents age from the claim (actual run time); open intents age
		// from creation (queue wait). Counting the queue wait as run time made a
		// worker that had just started look like a >45m park-and-close candidate
		// (a worker that waited 68m for a slot, ran 6m, was killed by kill_work).
		start := n.CreatedAt
		if n.State == "running" && n.ClaimedAt != nil && !n.ClaimedAt.IsZero() {
			start = *n.ClaimedAt
		}
		idx := ageBucketIndex(now.Sub(start))
		buckets[idx] = append(buckets[idx], n)
	}
	for i := range buckets {
		sort.Slice(buckets[i], func(a, b int) bool { return buckets[i][a].ID < buckets[i][b].ID })
	}
	return buckets
}

// digestIDList renders "#id" tokens capped at maxDigestIDsPerBucket with an
// explicit remainder note, so a bucket line stays one short line.
func digestIDList(ns []*db.Node) string {
	shown := ns
	if len(shown) > maxDigestIDsPerBucket {
		shown = shown[:maxDigestIDsPerBucket]
	}
	parts := make([]string, 0, len(shown))
	for _, n := range shown {
		parts = append(parts, fmt.Sprintf("#%d", n.ID))
	}
	s := strings.Join(parts, ", ")
	if len(ns) > maxDigestIDsPerBucket {
		s += fmt.Sprintf(", … (+%d more)", len(ns)-maxDigestIDsPerBucket)
	}
	return s
}

// escalationDigest (P2) renders the age-ladder prescription for every
// open/running intent: fresh work is left alone, 10-25m work gets a nudge
// toward a new angle, 25-45m work is tier-up material, and >45m work is a
// park-and-close candidate (close exhausted-with-reason unless a checkpoint
// or finding justifies resuming it).
func escalationDigest(nodes []*db.Node, now time.Time) []string {
	header := "ESCALATION (open/running intents by age; prescribed action per bucket):"
	buckets := intentAgeBuckets(nodes, now, "open", "running")
	total := 0
	for _, b := range buckets {
		total += len(b)
	}
	if total == 0 {
		return []string{header, "  no open or running intents — nothing to escalate."}
	}
	actions := [4]string{
		"fresh — leave running; nudge a new angle if still no yield at 10m.",
		"nudge — steer a new angle or dispatch a fresh-angle intent.",
		"tier-up — re-dispatch at chain_lead tier (or steer with a deeper budget).",
		"park-and-close candidate — close as exhausted-with-reason unless a checkpoint/finding justifies resuming.",
	}
	lines := []string{header}
	for i, b := range buckets {
		line := fmt.Sprintf("  %s (n=%d): %s", ageBucketLabels[i], len(b), actions[i])
		if len(b) > 0 {
			line += " ids: " + digestIDList(b)
		}
		lines = append(lines, line)
	}
	return lines
}

// nodePayloadStringMap decodes a node payload for digest rendering; a
// malformed payload yields an empty map (the digest degrades, never fails).
func nodePayloadStringMap(n *db.Node) map[string]any {
	var p map[string]any
	if n == nil || len(n.Payload) == 0 {
		return map[string]any{}
	}
	_ = json.Unmarshal(n.Payload, &p)
	if p == nil {
		return map[string]any{}
	}
	return p
}

// intentCloseReason extracts the recorded close reason for an exhausted or
// blocked intent: the typed BlockedReason column first, then payload keys.
func intentCloseReason(n *db.Node) string {
	if n != nil && strings.TrimSpace(n.BlockedReason) != "" {
		return firstLine(n.BlockedReason, 160)
	}
	p := nodePayloadStringMap(n)
	for _, k := range []string{"blocked_reason", "close_reason", "reason"} {
		if v, ok := p[k].(string); ok && strings.TrimSpace(v) != "" {
			return firstLine(v, 160)
		}
	}
	return ""
}

// handoverDigest (P4) is the post-compaction state digest: open intents by
// age bucket (the P2 buckets, open state only), the newest exhausted/blocked
// intents with their recorded reasons, and the top hunt-memory prior lines
// when the caller could supply them. Empty inputs produce explicit "none"
// lines, never an empty or partial section.
func handoverDigest(nodes []*db.Node, priors []string, now time.Time) []string {
	lines := []string{"HANDOVER (post-compaction digest; fetch full detail via node_detail(id)):"}

	open := intentAgeBuckets(nodes, now, "open")
	openTotal := 0
	for _, b := range open {
		openTotal += len(b)
	}
	lines = append(lines, "open intents by age:")
	if openTotal == 0 {
		lines = append(lines, "  none")
	} else {
		for i, b := range open {
			if len(b) == 0 {
				continue
			}
			lines = append(lines, fmt.Sprintf("  %s: n=%d ids: %s", ageBucketLabels[i], len(b), digestIDList(b)))
		}
	}

	var stalled []*db.Node
	for _, n := range nodes {
		if n != nil && (n.State == "exhausted" || n.State == "blocked") {
			stalled = append(stalled, n)
		}
	}
	sort.Slice(stalled, func(a, b int) bool {
		if !stalled[a].CreatedAt.Equal(stalled[b].CreatedAt) {
			return stalled[a].CreatedAt.After(stalled[b].CreatedAt)
		}
		return stalled[a].ID > stalled[b].ID
	})
	if len(stalled) > handoverMaxExhausted {
		stalled = stalled[:handoverMaxExhausted]
	}
	lines = append(lines, fmt.Sprintf("recent exhausted/blocked (newest %d, with reasons):", len(stalled)))
	if len(stalled) == 0 {
		lines = append(lines, "  none")
	} else {
		for _, n := range stalled {
			gist, _ := nodePayloadStringMap(n)["summary"].(string)
			reason := intentCloseReason(n)
			if reason == "" {
				reason = "no reason recorded"
			}
			lines = append(lines, fmt.Sprintf("  #%d [%s] %s — %s", n.ID, n.State, firstLine(gist, 120), reason))
		}
	}

	if len(priors) > 0 {
		lines = append(lines, "top hunt-memory priors (guidance, not proof):")
		shown := priors
		if len(shown) > handoverMaxPriors {
			shown = shown[:handoverMaxPriors]
		}
		for _, p := range shown {
			lines = append(lines, "  prior: "+firstLine(p, 160))
		}
	}

	if len(lines) > handoverMaxLines {
		lines = append(lines[:handoverMaxLines-1], fmt.Sprintf("  … (truncated at %d lines; fetch detail via node_detail/list_facts)", handoverMaxLines))
	}
	return lines
}

// formatRunningByHost renders per-host running-intent counts deterministically
// (count desc, then host asc), capped with an explicit remainder note.
func formatRunningByHost(counts map[string]int) string {
	if len(counts) == 0 {
		return ""
	}
	hosts := make([]string, 0, len(counts))
	for h := range counts {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(a, b int) bool {
		if counts[hosts[a]] != counts[hosts[b]] {
			return counts[hosts[a]] > counts[hosts[b]]
		}
		return hosts[a] < hosts[b]
	})
	shown := hosts
	if len(shown) > maxRunningHostsListed {
		shown = shown[:maxRunningHostsListed]
	}
	parts := make([]string, 0, len(shown))
	for _, h := range shown {
		parts = append(parts, fmt.Sprintf("%s=%d", h, counts[h]))
	}
	s := "running per host: " + strings.Join(parts, ", ")
	if len(hosts) > maxRunningHostsListed {
		s += fmt.Sprintf(", +(%d more hosts)", len(hosts)-maxRunningHostsListed)
	}
	return s
}

// payloadAssetIDs extracts anchor asset ids from an intent payload, mirroring
// compactIntents' key fallbacks (asset_ids, then target_ids, then target_id).
func payloadAssetIDs(n *db.Node) []int64 {
	p := nodePayloadStringMap(n)
	for _, k := range []string{"asset_ids", "target_ids"} {
		if arr, ok := p[k].([]any); ok {
			var ids []int64
			for _, v := range arr {
				if f, ok := v.(float64); ok && f > 0 {
					ids = append(ids, int64(f))
				}
			}
			if len(ids) > 0 {
				return ids
			}
		}
	}
	if f, ok := p["target_id"].(float64); ok && f > 0 {
		return []int64{int64(f)}
	}
	return nil
}

// huntPriorLines formats hunt-memory clusters as one-line priors for the
// handover digest. Callers supply clusters only when memory is wired.
func huntPriorLines(clusters []db.HuntMemoryCluster) []string {
	var lines []string
	for _, c := range clusters {
		line := fmt.Sprintf("%s attempts=%d successes=%d failures=%d last=%s",
			c.Cluster, c.Attempts, c.Successes, c.Failures, string(c.LastOutcome))
		if note := firstLine(c.LastNote, 120); note != "" {
			line += " — " + note
		}
		lines = append(lines, line)
	}
	return lines
}
