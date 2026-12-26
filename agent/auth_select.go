package agent

// Selection integrity for planner-visible graph text. A target controls how
// much text its pages make agents write down; a plain newest-N window lets
// those facts evict platform-tied observations. Authenticated facts get the
// main share of the window; unauthenticated facts share a hard cap.
//
// Ported from BaaRai/ARTEX agent/auth_select.go (AGPL-3.0), adapted to
// Obsidra's compactNode payload fields.

const (
	recentFactsCap           = 20
	recentUnverifiedFactsCap = 6
)

// authSelect returns at most total items in their original order. The first
// authenticated items and at most secondary unauthenticated items are kept;
// unused authenticated capacity is not borrowed by unauthenticated items.
func authSelect[T any](items []T, authenticated func(T) bool, total, secondary int) []T {
	others := 0
	for _, it := range items {
		if !authenticated(it) {
			others++
		}
	}
	others = min(others, secondary)
	main := total - others
	out := make([]T, 0, min(len(items), total))
	for _, it := range items {
		left := &others
		if authenticated(it) {
			left = &main
		}
		if *left > 0 {
			*left--
			out = append(out, it)
		}
	}
	return out
}

// authenticatedFactEntry reports whether the platform tied a compact fact to
// recorded work or operator input. A target response, an inferred fact, or an
// explicitly unverified fact is not authenticated; the agent's own outcome
// word never counts.
func authenticatedFactEntry(p map[string]any) bool {
	if p == nil {
		return false
	}
	if state, _ := p["state"].(string); state == "origin" {
		return true
	}
	source, _ := p["source"].(string)
	provenance, _ := p["provenance"].(string)
	confidence, _ := p["confidence"].(string)
	if source == factSourceTargetResponse || provenance == factProvenanceUnverified ||
		confidence == "inferred" {
		return false
	}
	return provenance == factProvenanceRecorded || provenance == factProvenanceOperator
}

// selectRecentFactEntries applies authSelect to compact graph facts.
func selectRecentFactEntries(entries []map[string]any) []map[string]any {
	return authSelect(entries, authenticatedFactEntry, recentFactsCap, recentUnverifiedFactsCap)
}
