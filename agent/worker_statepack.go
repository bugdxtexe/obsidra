package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"obsidra/db"
)

// Fresh-context worker mode (opt-in): instead of resuming the prior transcript
// for a re-run intent, the worker starts a clean session and receives this
// state pack. Authenticated browser/HTTP state lives server-side (browser
// lease, recording proxy), so cookies and tokens survive the restart — what
// is dropped is the transcript bulk that made median call context ~56k tokens.
// Tradeoff: skill-gated tool unlocks seeded from history are not replayed.

const statePackMaxRunes = 2400

func truncateRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// intentPayloadText extracts the human-readable objective from an intent
// node's JSON payload, preferring well-known summary fields.
func intentPayloadText(payload []byte) string {
	if len(payload) == 0 {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err == nil {
		for _, k := range []string{"title", "objective", "text", "description", "summary", "name"} {
			if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return truncateRunes(strings.TrimSpace(string(payload)), 500)
}

// buildWorkerStatePack assembles the fresh-context briefing from the
// exploration graph (root goal, this intent, active digests). Nil-safe: with
// no store it still returns the guidance header so the worker knows the mode.
func buildWorkerStatePack(ts *db.ExplorationStore, intent *db.Node) string {
	var b strings.Builder
	b.WriteString("[Fresh-context state pack — this session intentionally starts clean and does NOT load the prior transcript. Rebuild state from the graph and tools below; authenticated browser/HTTP state persists server-side, so re-open browser_session to continue with existing cookies.]")
	if ts != nil {
		if desc, goal, err := ts.Root(); err == nil {
			if strings.TrimSpace(goal) != "" {
				fmt.Fprintf(&b, "\nTask goal: %s", truncateRunes(strings.TrimSpace(goal), 400))
			}
			if strings.TrimSpace(desc) != "" {
				fmt.Fprintf(&b, "\nTask: %s", truncateRunes(strings.TrimSpace(desc), 400))
			}
		}
	}
	if intent != nil {
		if txt := intentPayloadText(intent.Payload); txt != "" {
			fmt.Fprintf(&b, "\nIntent: %s", truncateRunes(txt, 600))
		}
		if len(intent.Anchors) > 0 {
			fmt.Fprintf(&b, "\nAnchored assets: %v", intent.Anchors)
		}
	}
	if ts != nil {
		if digs, err := ts.ActiveDigests(); err == nil {
			for i, d := range digs {
				if i >= 5 {
					break
				}
				if txt := intentPayloadText(d.Payload); txt != "" {
					fmt.Fprintf(&b, "\nDigest: %s", truncateRunes(txt, 250))
				}
			}
		}
	}
	if ts != nil {
		seen := map[int64]bool{}
		if intent != nil {
			if ids, err := ts.FactsYielded(intent.ID); err == nil && len(ids) > 0 {
				if nodes, err := ts.NodesByIDs(ids); err == nil && len(nodes) > 0 {
					b.WriteString("\nFacts already yielded by this intent:")
					for i, n := range nodes {
						if i >= 8 {
							break
						}
						seen[n.ID] = true
						if txt := intentPayloadText(n.Payload); txt != "" {
							fmt.Fprintf(&b, "\n- %s", truncateRunes(txt, 200))
						}
					}
				}
			}
		}
		if facts, err := ts.ListByKind("fact", 8); err == nil && len(facts) > 0 {
			b.WriteString("\nRecent facts:")
			added := 0
			for _, f := range facts {
				if seen[f.ID] {
					continue
				}
				if txt := intentPayloadText(f.Payload); txt != "" {
					fmt.Fprintf(&b, "\n- %s", truncateRunes(txt, 200))
					added++
				}
				if added >= 8 {
					break
				}
			}
		}
	}
	guidance := "\nFirst actions: rebuild state (task graph, this intent's facts/assets, task findings), re-open browser_session to reuse the authenticated session, and do not repeat probes already recorded as facts."
	body := b.String()
	// Guidance is the last thing the worker reads — reserve its space instead
	// of letting the overall cap truncate it away.
	if room := statePackMaxRunes - len([]rune(guidance)); len([]rune(body)) > room {
		if room < 0 {
			room = 0
		}
		body = string([]rune(body)[:room])
	}
	return body + guidance
}
