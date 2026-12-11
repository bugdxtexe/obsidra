package llmpool

import (
	"context"
	"testing"

	"obsidra-sdk/llm"
)

func TestPoolOrderHonorsFastAndAltVendorPreferences(t *testing.T) {
	p := New([]*Member{
		{ID: 1, Name: "primary-glm", Model: "glm-5.3", Rank: RankActive},
		{ID: 2, Name: "backup-glm", Model: "glm-5.3-pro", Rank: 10},
		{ID: 3, Name: "ds-flash", Model: "deepseek-flash", Rank: 5},
		{ID: 4, Name: "claude-sonnet", Model: "claude-sonnet-4-6", Rank: 4},
	}, NewRegistry(nil, nil))

	req := llm.CompletionRequest{}

	// Default preserves normal chain head.
	def := p.orderForContext(context.Background(), req)
	if def[0].ID != 1 {
		t.Fatalf("default head = %d, want 1", def[0].ID)
	}

	// IN-16: preferences reorder within rank groups only and never demote the
	// RankActive head. ds-flash (#3, rank 5) is the only fast model and sits in
	// its own singleton group, so the fast order keeps the active head first.
	fast := p.orderForContext(WithPreference(context.Background(), PreferenceFast), req)
	if fast[0].ID != 1 || len(fast) != 4 {
		t.Fatalf("fast order = %d (len %d), want RankActive head=1 len=4", fast[0].ID, len(fast))
	}

	// Alt-vendor likewise never demotes the RankActive head (#1 stays first);
	// it only reorders alternate-vendor members within their own rank groups.
	alt := p.orderForContext(WithPreference(context.Background(), PreferenceAltVendor), req)
	if alt[0].ID != 1 {
		t.Fatalf("alt_vendor head = %d (%s), want RankActive head 1 retained", alt[0].ID, alt[0].Model)
	}
	if len(alt) != 4 {
		t.Fatalf("alt_vendor len = %d, want all 4 members retained for failover", len(alt))
	}
}
