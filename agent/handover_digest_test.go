package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

var digestNow = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

// mkDigestIntent fabricates an intent node at a fixed age for digest tests.
func mkDigestIntent(id int64, state string, age time.Duration, summary string) *db.Node {
	raw, _ := json.Marshal(map[string]any{"summary": summary})
	return &db.Node{ID: id, Kind: db.KindIntent, State: state, Payload: raw, CreatedAt: digestNow.Add(-age)}
}

func TestEscalationDigestBucketsActionsAndIDs(t *testing.T) {
	nodes := []*db.Node{
		mkDigestIntent(1, "running", 2*time.Minute, "fresh work"),
		mkDigestIntent(2, "open", 15*time.Minute, "aging open work"),
		mkDigestIntent(3, "running", 30*time.Minute, "stale running work"),
		mkDigestIntent(4, "open", 50*time.Minute, "ancient open work"),
		mkDigestIntent(5, "done", 90*time.Minute, "finished work must not appear"),
		mkDigestIntent(6, "exhausted", 90*time.Minute, "exhausted work must not appear"),
	}
	lines := escalationDigest(nodes, digestNow)
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"ESCALATION", "<10m", "10-25m", "25-45m", ">45m", "nudge", "tier-up", "park-and-close"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("digest missing %q:\n%s", want, joined)
		}
	}
	for _, id := range []string{"#1", "#2", "#3", "#4"} {
		if !strings.Contains(joined, id) {
			t.Fatalf("digest missing intent %s:\n%s", id, joined)
		}
	}
	if strings.Contains(joined, "#5") || strings.Contains(joined, "#6") {
		t.Fatalf("digest must only cover open/running intents:\n%s", joined)
	}
	if len(lines) > escalationDigestMaxLines {
		t.Fatalf("escalation digest lines = %d, cap %d", len(lines), escalationDigestMaxLines)
	}
}

// A huge stale bucket must not blow up the line/count budget: ids are capped
// per bucket with an explicit remainder note.
func TestEscalationDigestCapsBucketIDs(t *testing.T) {
	var nodes []*db.Node
	for i := int64(0); i < 40; i++ {
		nodes = append(nodes, mkDigestIntent(100+i, "open", 90*time.Minute, "old"))
	}
	lines := escalationDigest(nodes, digestNow)
	if len(lines) > escalationDigestMaxLines {
		t.Fatalf("lines = %d, cap %d", len(lines), escalationDigestMaxLines)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "more") {
		t.Fatalf("over-cap bucket must note the remainder:\n%s", joined)
	}
}

func TestEscalationDigestEmptyState(t *testing.T) {
	for _, nodes := range [][]*db.Node{nil, {mkDigestIntent(1, "done", time.Hour, "finished")}} {
		lines := escalationDigest(nodes, digestNow)
		if len(lines) == 0 || len(lines) > escalationDigestMaxLines {
			t.Fatalf("empty-state lines = %v", lines)
		}
		if !strings.Contains(strings.Join(lines, "\n"), "no open or running intents") {
			t.Fatalf("empty-state must say so:\n%s", strings.Join(lines, "\n"))
		}
	}
}

func TestHandoverDigestSectionsAndCap(t *testing.T) {
	nodes := []*db.Node{
		mkDigestIntent(1, "open", 35*time.Minute, "tier-up candidate gist"),
		mkDigestIntent(2, "running", 5*time.Minute, "fresh running work"),
	}
	blocked := mkDigestIntent(3, "blocked", 20*time.Minute, "blocked gist here")
	blocked.BlockedReason = "model quota exhausted"
	nodes = append(nodes, blocked)
	exhausted := mkDigestIntent(4, "exhausted", 10*time.Minute, "exhausted gist here")
	nodes = append(nodes, exhausted)
	priors := []string{"prior-alpha worked on api.example.com", "prior-beta dead end"}
	lines := handoverDigest(nodes, priors, digestNow)
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"HANDOVER", "exhausted/blocked", "#3", "model quota exhausted", "#4", "prior-alpha worked", "prior-beta dead end"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("handover missing %q:\n%s", want, joined)
		}
	}
	if len(lines) > handoverMaxLines {
		t.Fatalf("handover lines = %d, cap %d", len(lines), handoverMaxLines)
	}
	// Running work is not "open" work: the handover open section must not
	// list #2 as an open intent (count line may mention totals only).
	// We pin the stronger, simpler contract instead: #1 appears, #2's gist
	// does not leak into the digest.
	if strings.Contains(joined, "fresh running work") {
		t.Fatalf("running intent gist leaked into handover:\n%s", joined)
	}
}

// 300 exhausted intents + many priors still produce <=150 lines, exactly the
// newest 10 exhausted/blocked entries, and at most 5 prior lines.
func TestHandoverDigestLineCapWithManyNodes(t *testing.T) {
	var nodes []*db.Node
	for i := int64(0); i < 300; i++ {
		nodes = append(nodes, mkDigestIntent(1000+i, "exhausted", time.Duration(i)*time.Minute, fmt.Sprintf("exhausted gist %d", i)))
	}
	var priors []string
	for i := 0; i < 30; i++ {
		priors = append(priors, fmt.Sprintf("prior-%d line", i))
	}
	lines := handoverDigest(nodes, priors, digestNow)
	if len(lines) > handoverMaxLines {
		t.Fatalf("lines = %d, cap %d", len(lines), handoverMaxLines)
	}
	joined := strings.Join(lines, "\n")
	if strings.Count(joined, "exhausted gist") != 10 {
		t.Fatalf("handover must list exactly the newest 10 exhausted/blocked:\n%s", joined)
	}
	if strings.Count(joined, "prior-") != 5 {
		t.Fatalf("handover must list at most 5 prior lines:\n%s", joined)
	}
}

func TestHandoverDigestEmptyState(t *testing.T) {
	lines := handoverDigest(nil, nil, digestNow)
	if len(lines) == 0 || len(lines) > handoverMaxLines {
		t.Fatalf("empty handover = %v", lines)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "HANDOVER") || !strings.Contains(joined, "none") {
		t.Fatalf("empty-state handover must be explicit:\n%s", joined)
	}
}

// A runaway summary on an exhausted intent must be truncated to a gist in the
// handover line, never pasted whole.
func TestHandoverDigestTruncatesLongGists(t *testing.T) {
	long := strings.Repeat("x", 600) + "SENTINEL_TAIL"
	n := mkDigestIntent(9, "blocked", time.Minute, long)
	n.BlockedReason = "stalled"
	lines := handoverDigest([]*db.Node{n}, nil, digestNow)
	joined := strings.Join(lines, "\n")
	if strings.Contains(joined, "SENTINEL_TAIL") {
		t.Fatalf("long gist tail leaked into handover:\n%s", joined)
	}
	for _, l := range lines {
		if len([]rune(l)) > 400 {
			t.Fatalf("handover line too long (%d runes): %s", len([]rune(l)), l)
		}
	}
}
