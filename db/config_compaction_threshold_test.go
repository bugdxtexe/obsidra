package db

import "testing"

// TestProfileCompactionThresholdRoundTrip pins the compaction_threshold_tokens
// column through both column lists and all three SaveProfile SQL branches.
func TestProfileCompactionThresholdRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	id, err := d.SaveProfile(&LLMProfile{
		Name: "t-compact-threshold", Format: "openai", Model: "m", APIKey: "k",
		ContextWindowK: 200, MaxTokens: 8192, CompactionThresholdTokens: 150000,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	p, err := d.ProfileByID(id)
	if err != nil || p == nil {
		t.Fatalf("ProfileByID: %v, p=%v", err, p)
	}
	if p.CompactionThresholdTokens != 150000 {
		t.Fatalf("keyed load: compaction_threshold_tokens=%d, want 150000", p.CompactionThresholdTokens)
	}
	if p.MaxTokens != 8192 || p.ContextWindowK != 200 {
		t.Fatalf("keyed load: neighboring columns shifted: max_tokens=%d context_window_k=%d", p.MaxTokens, p.ContextWindowK)
	}

	ps, err := d.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	var found *LLMProfile
	for _, x := range ps {
		if x.ID == id {
			found = x
		}
	}
	if found == nil {
		t.Fatal("profile missing from ListProfiles")
	}
	if found.CompactionThresholdTokens != 150000 {
		t.Fatalf("list load: compaction_threshold_tokens=%d, want 150000", found.CompactionThresholdTokens)
	}

	// Blank-key update branch.
	p.APIKey = ""
	p.CompactionThresholdTokens = 120000
	if _, err := d.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	after, err := d.ProfileByID(id)
	if err != nil || after == nil {
		t.Fatalf("reload: %v", err)
	}
	if after.CompactionThresholdTokens != 120000 {
		t.Fatalf("after blank-key update: compaction_threshold_tokens=%d, want 120000", after.CompactionThresholdTokens)
	}
	if after.APIKey != "k" {
		t.Fatalf("blank key on update must keep the stored one, got %q", after.APIKey)
	}

	// Keyed update branch.
	after.APIKey = "newkey"
	after.CompactionThresholdTokens = 90000
	if _, err := d.SaveProfile(after); err != nil {
		t.Fatal(err)
	}
	final, err := d.ProfileByID(id)
	if err != nil || final == nil {
		t.Fatalf("reload keyed: %v", err)
	}
	if final.CompactionThresholdTokens != 90000 {
		t.Fatalf("after keyed update: compaction_threshold_tokens=%d, want 90000", final.CompactionThresholdTokens)
	}
	if final.APIKey != "newkey" {
		t.Fatalf("keyed update did not replace key")
	}
}

// A profile saved without the new field reads back as 0 = automatic thresholds.
func TestProfileCompactionThresholdDefaults(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	id, err := d.SaveProfile(&LLMProfile{Name: "t-compact-default", Format: "openai", Model: "m", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	p, err := d.ProfileByID(id)
	if err != nil || p == nil {
		t.Fatalf("ProfileByID: %v", err)
	}
	if p.CompactionThresholdTokens != 0 {
		t.Fatalf("default compaction_threshold_tokens=%d, want 0", p.CompactionThresholdTokens)
	}
}
