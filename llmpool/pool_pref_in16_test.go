package llmpool

import (
	"context"
	"testing"

	"obsidra-sdk/llm"
)

// IN-16: PreferenceFast must never demote the RankActive head below lower
// ranks. Preferences reorder only within an equal-rank group.
func TestPreferenceFastNeverDemotesRankActive(t *testing.T) {
	p := New([]*Member{
		{ID: 1, Name: "primary-glm", Model: "glm-5.3", Rank: RankActive},
		{ID: 2, Name: "backup-glm", Model: "glm-5.3-pro", Rank: 10},
		{ID: 3, Name: "ds-flash", Model: "deepseek-flash", Rank: 5},
		{ID: 4, Name: "claude-sonnet", Model: "claude-sonnet-4-6", Rank: 4},
	}, NewRegistry(nil, nil))
	req := llm.CompletionRequest{}

	fast := p.orderForContext(WithPreference(context.Background(), PreferenceFast), req)
	if fast[0].ID != 1 {
		t.Fatalf("fast head = %d, want RankActive member 1 (never demoted)", fast[0].ID)
	}
	if len(fast) != 4 {
		t.Fatalf("fast len = %d, want 4", len(fast))
	}
	// Alt-vendor likewise keeps the active head first.
	alt := p.orderForContext(WithPreference(context.Background(), PreferenceAltVendor), req)
	if alt[0].ID != 1 {
		t.Fatalf("alt-vendor head = %d, want RankActive member 1 (never demoted)", alt[0].ID)
	}
}

// IN-16: within one rank group, fast members come first; members of other
// rank groups keep their relative position.
func TestPreferenceFastReordersWithinRankGroupOnly(t *testing.T) {
	p := New([]*Member{
		{ID: 1, Name: "head", Model: "glm-5.3", Rank: RankActive},
		{ID: 2, Name: "slow-a", Model: "glm-5.3-pro", Rank: 10},
		{ID: 3, Name: "fast-a", Model: "deepseek-flash", Rank: 10},
		{ID: 4, Name: "slow-b", Model: "claude-sonnet-4-6", Rank: 10},
		{ID: 5, Name: "fast-low", Model: "qwen-flash", Rank: 1},
	}, NewRegistry(nil, nil))
	fast := p.orderForContext(WithPreference(context.Background(), PreferenceFast), llm.CompletionRequest{})
	want := []int64{1, 3, 2, 4, 5}
	if len(fast) != len(want) {
		t.Fatalf("fast len = %d, want %d", len(fast), len(want))
	}
	for i, id := range want {
		if fast[i].ID != id {
			t.Fatalf("fast order[%d] = %d, want %d (full order %v)", i, fast[i].ID, id, idsOf(fast))
		}
	}
}

// IN-16: alt-vendor anchors to the TRUE head member (chain head before
// rotation), not to ordered[0] after equal-rank rotation.
func TestPreferenceAltVendorAnchorsToTrueHead(t *testing.T) {
	p := New([]*Member{
		{ID: 1, Name: "glm-head", Model: "glm-5.3", Rank: 10},
		{ID: 2, Name: "claude-peer", Model: "claude-sonnet-4-6", Rank: 10},
		{ID: 3, Name: "glm-peer", Model: "glm-5.3-pro", Rank: 10},
		{ID: 4, Name: "ds-low", Model: "deepseek-chat", Rank: 5},
	}, NewRegistry(nil, nil))
	req := llm.CompletionRequest{}
	// Prime one round-robin tick so rotateGroups rotates the rank-10 group:
	// ordered[0] becomes the claude peer. The true head is still member 1 (glm).
	_ = p.order(req)
	alt := p.orderForContext(WithPreference(context.Background(), PreferenceAltVendor), req)
	if ModelFamily(alt[0].Model) == ModelFamily("glm-5.3") {
		t.Fatalf("alt-vendor head = %d (%s), anchored to rotated head; want a non-glm member of the top group first", alt[0].ID, alt[0].Model)
	}
	if len(alt) != 4 {
		t.Fatalf("alt len = %d, want 4", len(alt))
	}
}

func idsOf(ms []*Member) []int64 {
	out := make([]int64, len(ms))
	for i, m := range ms {
		out[i] = m.ID
	}
	return out
}
