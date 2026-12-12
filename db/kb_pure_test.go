package db

import (
	"strings"
	"testing"
)

func TestKBTokenizeWordsAndCJK(t *testing.T) {
	got := kbTokenize("SQL Injection 注入 attack!")
	want := map[string]bool{"sql": true, "injection": true, "attack": true, "注": true, "入": true}
	if len(got) != len(want) {
		t.Fatalf("tokens %v, want %v", got, want)
	}
	for _, tok := range got {
		if !want[tok] {
			t.Fatalf("unexpected token %q in %v", tok, got)
		}
	}
}

func TestKBTokenizeEmptyAndPunct(t *testing.T) {
	if got := kbTokenize("  !!!  "); len(got) != 0 {
		t.Fatalf("tokens %v, want none", got)
	}
}

func TestKBScoreTitleMatchBeatsDetailOnly(t *testing.T) {
	titleHit := KBEntry{Title: "SSRF out-of-band callback", Description: "confirm blind ssrf", Detail: "use a listener token"}
	detailHit := KBEntry{Title: "Misc notes", Description: "assorted", Detail: "ssrf confirmation steps live here"}
	q := "ssrf callback"
	if s1, s2 := kbScore(q, titleHit), kbScore(q, detailHit); !(s1 > s2) {
		t.Fatalf("title hit score %v should beat detail-only %v", s1, s2)
	}
}

func TestKBScoreZeroOnNoOverlap(t *testing.T) {
	e := KBEntry{Title: "alpha", Description: "beta", Detail: "gamma"}
	if s := kbScore("zzzqqq", e); s != 0 {
		t.Fatalf("score %v, want 0", s)
	}
}

func TestKBValidateTags(t *testing.T) {
	for _, tags := range [][]string{{"web", "ssrf"}, {"a-b_c1"}, {}} {
		if err := validateKBTags(tags); err != nil {
			t.Fatalf("tags %v rejected: %v", tags, err)
		}
	}
	for _, tags := range [][]string{{"Web"}, {"bad tag"}, {"-lead"}, {strings.Repeat("a", 300)}} {
		if err := validateKBTags(tags); err == nil {
			t.Fatalf("tags %q accepted, want rejection", tags)
		}
	}
}

func TestKBDefaultSeedEntriesWellFormed(t *testing.T) {
	entries := DefaultKBEntries()
	if len(entries) < 4 {
		t.Fatalf("seed entries %d, want >= 4", len(entries))
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if strings.TrimSpace(e.Title) == "" || strings.TrimSpace(e.Description) == "" {
			t.Fatalf("seed entry missing title/description: %+v", e)
		}
		if seen[e.Title] {
			t.Fatalf("duplicate seed title %q", e.Title)
		}
		seen[e.Title] = true
		if err := validateKBTags(e.Tags); err != nil {
			t.Fatalf("seed %q tags invalid: %v", e.Title, err)
		}
		if len(e.Detail) == 0 || len(e.Detail) > 2000 {
			t.Fatalf("seed %q detail length %d out of bounds", e.Title, len(e.Detail))
		}
	}
}
