package server

import "testing"

func TestMobileWalkCandidatesPicksSafeUntappedClickables(t *testing.T) {
	nodes := []MobileUINode{
		{Text: "Back", Clickable: true, Enabled: true},
		{Text: "", Clickable: true, Enabled: true},
		{Text: "Delete", Clickable: true, Enabled: false},
		{Text: "Edit", Clickable: true, Enabled: true, Editable: true},
		{Text: "Password", Clickable: true, Enabled: true, Password: true},
		{Description: "Settings", Clickable: true, Enabled: true},
		{Text: "Home", Clickable: false, Enabled: true},
	}
	got := mobileWalkCandidates(nodes, map[int]bool{0: true}, 0)
	if len(got) != 1 || got[0] != 5 {
		t.Fatalf("candidates = %v, want [5]", got)
	}
	// With nothing tapped, 0 and 5 qualify; limit caps the list.
	if g := mobileWalkCandidates(nodes, nil, 1); len(g) != 1 || g[0] != 0 {
		t.Fatalf("limited candidates = %v, want [0]", g)
	}
}

func TestMobileScreenSummaryCountsAndTexts(t *testing.T) {
	s := &MobileUISnapshot{ID: "snap1", Fingerprint: "fp1", Nodes: []MobileUINode{
		{Text: "Welcome", Clickable: false},
		{Text: "Sign in", Clickable: true},
		{Description: "Menu", Clickable: true},
		{Text: "", Clickable: true},
	}}
	m := mobileScreenSummary(s)
	if m["snapshot_id"] != "snap1" || m["fingerprint"] != "fp1" || m["nodes"] != 4 || m["clickables"] != 3 {
		t.Fatalf("summary = %v", m)
	}
	texts, _ := m["texts"].([]string)
	if len(texts) != 3 || texts[0] != "Welcome" || texts[1] != "Sign in" || texts[2] != "Menu" {
		t.Fatalf("texts = %v", texts)
	}
}
