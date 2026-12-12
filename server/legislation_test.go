package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

func TestLegislationProposalsFromClusters(t *testing.T) {
	clusters := []db.HuntMemoryCluster{
		{Cluster: "sqli/time-based", Attempts: 5, Successes: 1, Failures: 3, Variants: 2, LastOutcome: db.HuntFailed, LastNote: "pg_sleep timed out everywhere"},
		{Cluster: "ssrf/oob", Attempts: 3, Successes: 2, Failures: 1, Variants: 1, LastOutcome: db.HuntWorked, LastNote: "callback hit in 2s"},
		{Cluster: "xss/reflected", Attempts: 2, Successes: 0, Failures: 2, Variants: 1, LastOutcome: db.HuntFailed},
		{Cluster: "idor/enumerable", Attempts: 4, Successes: 2, Failures: 3, Variants: 3, LastOutcome: db.HuntWorked},
		{Cluster: "", Attempts: 9, Successes: 0, Failures: 9},
	}
	got := proposalsFromClusters(clusters)
	titles := map[string]db.LegislationProposal{}
	for _, p := range got {
		titles[p.Title] = p
		if p.Kind != "kb" {
			t.Errorf("proposal %q kind=%q, want kb", p.Title, p.Kind)
		}
		if len(p.Title) > 200 || strings.TrimSpace(p.Description) == "" || len(p.Description) > 500 {
			t.Errorf("proposal %q shape out of KB bounds: desc len %d", p.Title, len(p.Description))
		}
	}
	wantTitles := []string{
		"Avoid sqli/time-based: repeated dead ends",
		"Technique that worked: ssrf/oob",
		"Avoid idor/enumerable: repeated dead ends",
		"Technique that worked: idor/enumerable",
	}
	if len(got) != len(wantTitles) {
		t.Fatalf("got %d proposals %v, want %d %v", len(got), got, len(wantTitles), wantTitles)
	}
	for _, w := range wantTitles {
		if _, ok := titles[w]; !ok {
			t.Errorf("missing proposal %q in %v", w, got)
		}
	}
	avoid := titles["Avoid sqli/time-based: repeated dead ends"]
	if !strings.Contains(avoid.Detail, "3") || !strings.Contains(avoid.Detail, "pg_sleep timed out") {
		t.Errorf("avoid detail missing counts/last note: %q", avoid.Detail)
	}
	if avoid.Basis["cluster"] != "sqli/time-based" || avoid.Basis["failures"] != 3 || avoid.Basis["attempts"] != 5 {
		t.Errorf("avoid basis malformed: %v", avoid.Basis)
	}
	joinedTags := strings.Join(avoid.Tags, ",")
	if !strings.Contains(joinedTags, "sqli") || !strings.Contains(joinedTags, "time-based") || !strings.Contains(joinedTags, "legislation") {
		t.Errorf("avoid tags = %v, want legislation + cluster parts", avoid.Tags)
	}
	worked := titles["Technique that worked: ssrf/oob"]
	if !strings.Contains(worked.Detail, "2") {
		t.Errorf("worked detail missing success count: %q", worked.Detail)
	}
}

func TestLegislationProposalsFromClustersEmptyAndBelowThreshold(t *testing.T) {
	if got := proposalsFromClusters(nil); len(got) != 0 {
		t.Fatalf("nil clusters produced %d proposals, want 0", len(got))
	}
	got := proposalsFromClusters([]db.HuntMemoryCluster{
		{Cluster: "csrf", Attempts: 3, Successes: 0, Failures: 2},
		{Cluster: "race", Attempts: 1, Successes: 1, Failures: 0},
	})
	if len(got) != 0 {
		t.Fatalf("below-threshold clusters produced %+v, want none", got)
	}
}

// PG lifecycle: seed hunt memory for a unique cluster, generate, and check
// the pending proposals land exactly once (second run dedupes).
func TestGenerateLegislationProposalsPG(t *testing.T) {
	e := newInsightEnv(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	class := "leg" + suffix[len(suffix)-8:]
	host := fmt.Sprintf("leg-gen-%s.test", suffix)
	avoidTitle := ""
	workedTitle := ""
	// Blind channel keeps the cluster name two-part and unique per run.
	for i := 0; i < 3; i++ {
		if err := e.pg.RecordHuntMemory(context.Background(), db.HuntMemoryEntry{
			ScopeHost: host, VulnClass: class, Technique: "blind probe", Outcome: db.HuntFailed, Note: "no signal",
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := e.pg.RecordHuntMemory(context.Background(), db.HuntMemoryEntry{
			ScopeHost: host, VulnClass: class, Technique: "oob probe", Outcome: db.HuntWorked, Note: "callback seen",
		}); err != nil {
			t.Fatal(err)
		}
	}
	clusters, err := e.pg.SearchHuntMemoryClusters(context.Background(), db.HuntMemoryQuery{Host: host})
	if err != nil || len(clusters) == 0 {
		t.Fatalf("seeded clusters = %+v err=%v", clusters, err)
	}
	// clusters[0] ordering is not guaranteed to be the dead-end cluster;
	// pick by outcome so the titles match what the generator must produce.
	for _, c := range clusters {
		if c.Failures >= 3 {
			avoidTitle = fmt.Sprintf("Avoid %s: repeated dead ends", c.Cluster)
		}
		if c.Successes >= 2 {
			workedTitle = fmt.Sprintf("Technique that worked: %s", c.Cluster)
		}
	}
	if avoidTitle == "" || workedTitle == "" {
		t.Fatalf("seeded clusters missing dead/worked pair: %+v", clusters)
	}
	t.Cleanup(func() {
		_, _ = e.pg.Exec(`DELETE FROM legislation_proposals WHERE title=$1 OR title=$2`, avoidTitle, workedTitle)
		_, _ = e.pg.Exec(`DELETE FROM hunt_memory WHERE scope_host=$1`, host)
	})

	inserted, err := GenerateLegislationProposals(context.Background(), e.pg)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if inserted < 1 {
		t.Fatalf("first generate inserted %d, want >= 1 (seeded dead cluster)", inserted)
	}
	pending, err := e.pg.ListLegislationProposals(context.Background(), "pending", 100)
	if err != nil {
		t.Fatal(err)
	}
	countTitle := func(title string) int {
		n := 0
		for _, p := range pending {
			if p.Title == title {
				n++
			}
		}
		return n
	}
	if countTitle(avoidTitle) != 1 {
		t.Fatalf("pending %q count != 1; pending titles: %v", avoidTitle, pending)
	}

	// Second run: the same proposals are already pending, so dedupe must
	// keep exactly one row per title.
	if _, err := GenerateLegislationProposals(context.Background(), e.pg); err != nil {
		t.Fatalf("second generate: %v", err)
	}
	pending, err = e.pg.ListLegislationProposals(context.Background(), "pending", 100)
	if err != nil {
		t.Fatal(err)
	}
	if countTitle(avoidTitle) != 1 {
		t.Fatalf("after second generate pending %q count = %d, want 1", avoidTitle, countTitle(avoidTitle))
	}
}

// The startup loop runs the generator once shortly after boot (shortened
// here) without any manual call.
func TestLegislationGeneratorLoopRunsPG(t *testing.T) {
	e := newInsightEnv(t)
	oldDelay, oldInterval := legislationGenDelay, legislationGenInterval
	legislationGenDelay, legislationGenInterval = time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { legislationGenDelay, legislationGenInterval = oldDelay, oldInterval })

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	class := "legloop" + suffix[len(suffix)-6:]
	host := fmt.Sprintf("leg-loop-%s.test", suffix)
	for i := 0; i < 3; i++ {
		if err := e.pg.RecordHuntMemory(context.Background(), db.HuntMemoryEntry{
			ScopeHost: host, VulnClass: class, Technique: "time-based probe", Outcome: db.HuntFailed,
		}); err != nil {
			t.Fatal(err)
		}
	}
	clusters, err := e.pg.SearchHuntMemoryClusters(context.Background(), db.HuntMemoryQuery{Host: host})
	if err != nil || len(clusters) == 0 {
		t.Fatalf("seeded clusters = %+v err=%v", clusters, err)
	}
	title := fmt.Sprintf("Avoid %s: repeated dead ends", clusters[0].Cluster)
	t.Cleanup(func() {
		_, _ = e.pg.Exec(`DELETE FROM legislation_proposals WHERE title=$1`, title)
		_, _ = e.pg.Exec(`DELETE FROM hunt_memory WHERE scope_host=$1`, host)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.s.runLegislationGenerator(ctx)

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		pending, err := e.pg.ListLegislationProposals(context.Background(), "pending", 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range pending {
			if p.Title == title {
				return // the loop generated it
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("legislation loop did not create pending proposal %q within 10s", title)
}
