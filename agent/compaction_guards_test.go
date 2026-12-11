package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	llm "obsidra-sdk/llm"
	"obsidra/db"
)

// The §4 compression input must carry each member's detail, evidence, and
// traffic refs (clipped), not summaries alone (AG-10).
func TestBuildCompressionInputIncludesDetailEvidenceTraffic(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"summary":      "short summary",
		"detail":       "DETAIL-" + strings.Repeat("d", 2000),
		"evidence":     "EVIDENCE-marker-token",
		"traffic_refs": []string{"tx-proof-1", "tx-proof-2"},
		"confidence":   "observed",
	})
	n := &db.Node{ID: 7, Kind: db.KindFact, State: "confirmed", Payload: payload}
	g := newColdGraph([]cgNode{{ID: 7, Kind: db.KindFact, State: "confirmed"}}, nil)
	input := buildCompressionInput(g, block{Members: []int64{7}}, map[int64]*db.Node{7: n})
	for _, want := range []string{"short summary", "DETAIL-", "EVIDENCE-marker-token", "tx-proof-1", "tx-proof-2"} {
		if !strings.Contains(input, want) {
			t.Fatalf("compression input missing %q:\n%s", want, input)
		}
	}
	if utf8.RuneCountInString(input) > 6000 {
		t.Fatalf("detail must be clipped in compression input, input runes=%d", utf8.RuneCountInString(input))
	}
}

type recordingProvider struct {
	mu     sync.Mutex
	inputs []string
}

func (r *recordingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func (r *recordingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	r.mu.Lock()
	text := ""
	for _, m := range req.Messages {
		text += m.Text()
	}
	r.inputs = append(r.inputs, text)
	r.mu.Unlock()
	return llm.Message{Content: []llm.ContentBlock{llm.TextBlock("chunk-digest-body")}}, "end_turn", llm.Usage{}, nil
}

// A mega-block must be chunked so no single summarizer call receives the
// whole block (AG-10).
func TestCompressChunksMegaBlock(t *testing.T) {
	var members []int64
	nodeByID := map[int64]*db.Node{}
	var cgNodes []cgNode
	for i := 1; i <= 30; i++ {
		id := int64(i)
		members = append(members, id)
		payload, _ := json.Marshal(map[string]any{
			"summary": fmt.Sprintf("member-%d", i),
			"detail":  strings.Repeat("x", 1000),
		})
		nodeByID[id] = &db.Node{ID: id, Kind: db.KindFact, State: "confirmed", Payload: payload}
		cgNodes = append(cgNodes, cgNode{ID: id, Kind: db.KindFact, State: "confirmed"})
	}
	g := newColdGraph(cgNodes, nil)
	prov := &recordingProvider{}
	c := &Compactor{prov: prov, model: "m"}
	body, err := c.compress(context.Background(), g, block{Members: members}, nodeByID)
	if err != nil {
		t.Fatalf("compress: %v", err)
	}
	if len(prov.inputs) < 2 {
		t.Fatalf("mega-block must split into multiple summarizer calls, got %d", len(prov.inputs))
	}
	for i, in := range prov.inputs {
		if utf8.RuneCountInString(in) > compressionInputMaxRunes+8000 {
			t.Fatalf("chunk %d input too large: %d runes (cap %d)", i, utf8.RuneCountInString(in), compressionInputMaxRunes)
		}
	}
	if !strings.Contains(body, "chunk-digest-body") {
		t.Fatalf("combined body missing chunk digests: %q", body)
	}
}

// Stale digests are superseded only after their replacement folds succeed:
// members of a failed block keep their old covering digest (AG-10).
func TestStaleDigestsToSupersedeSkipsFailedMembers(t *testing.T) {
	mkDigest := func(id int64, members ...int64) *db.Node {
		payload, _ := json.Marshal(map[string]any{
			"signature": fmt.Sprintf("sig-%d", id),
			"member_ids": map[string]any{
				"facts":   members,
				"intents": []int64{},
			},
		})
		return &db.Node{ID: id, Kind: db.KindDigest, Payload: payload}
	}
	active := []*db.Node{mkDigest(11, 1, 2), mkDigest(12, 3, 4), mkDigest(13, 5, 6)}
	desired := map[string]bool{"sig-13": true} // 13 unchanged; 11, 12 stale
	got := staleDigestsToSupersede(active, desired, map[int64]bool{3: true})
	if len(got) != 1 || got[0] != 11 {
		t.Fatalf("supersede list = %v, want [11] only (12 covers failed member 3)", got)
	}
	got = staleDigestsToSupersede(active, desired, nil)
	if len(got) != 2 {
		t.Fatalf("with no failures both stale digests supersede, got %v", got)
	}
}

// Content versions are re-read at commit: a member edited since grouping
// must abort the fold instead of digesting stale text (AG-10).
func TestMemberVersionsChanged(t *testing.T) {
	before := map[int64]int{1: 3, 2: 1}
	if memberVersionsChanged([]int64{1, 2}, before, map[int64]int{1: 3, 2: 1}) {
		t.Fatal("identical versions must not count as changed")
	}
	if !memberVersionsChanged([]int64{1, 2}, before, map[int64]int{1: 4, 2: 1}) {
		t.Fatal("bumped version must count as changed")
	}
	if !memberVersionsChanged([]int64{1, 2}, before, map[int64]int{1: 3}) {
		t.Fatal("missing version after re-read must count as changed")
	}
}
