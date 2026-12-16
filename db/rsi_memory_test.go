package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestFactClaimNormalizationDedupeSupersessionAndHistory(t *testing.T) {
	d := openScratchDB(t, "_rsi_memory_facts_it")
	ctx := context.Background()
	task, err := d.CreateTask("memory facts test", "probe api.lab.local", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	expID := task.ExplorationID

	if got := NormalizeClaimKey("  API returns   HTTP 200 on /Users/{id}! "); got != "api returns http 200 on users id" {
		t.Fatalf("NormalizeClaimKey = %q", got)
	}
	if NormalizeClaimKey("   !!!   ") != "" {
		t.Fatal("punctuation-only claim must normalize empty")
	}
	if !ClaimKeysNearDuplicate("api returns 200 on users endpoint", "API returns 200 on users endpoint") {
		t.Fatal("case/punctuation drift should be near-duplicate")
	}

	// Observed record + exact duplicate dedupe (no new row).
	r1, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "API returns 200 on /users endpoint", Confidence: "observed", Source: "probe"})
	if err != nil || r1.ID == 0 || r1.ClaimKey == "" || r1.Duplicate {
		t.Fatalf("first fact = %+v err=%v", r1, err)
	}
	r1dup, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "api returns 200 on users endpoint!", Confidence: "observed", Source: "probe"})
	if err != nil || !r1dup.Duplicate || r1dup.ID != r1.ID {
		t.Fatalf("duplicate fact = %+v err=%v", r1dup, err)
	}
	facts, hasMore, err := d.ListFacts(ctx, FactListFilter{ExplorationID: expID})
	if err != nil || len(facts) != 1 || hasMore {
		t.Fatalf("facts after dedupe = %+v hasMore=%v err=%v", facts, hasMore, err)
	}

	// Inferred write against observed evidence must NOT supersede it; it records
	// a contradiction edge and both remain current/conflicting.
	r2, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "API returns 200 on users endpoint", Confidence: "inferred", Detail: "inferred differently", Source: "inference"})
	if err != nil || r2.ID == r1.ID || len(r2.SupersededFactIDs) != 0 || len(r2.ConflictFactIDs) != 1 || r2.ConflictFactIDs[0] != r1.ID {
		t.Fatalf("inferred-vs-observed conflict = %+v err=%v", r2, err)
	}
	old1, _ := getFactRowTx(ctx, d, expID, r1.ID)
	if factSupersededBy(old1.Payload) != 0 {
		t.Fatalf("observed fact was superseded by inferred write: %+v", old1.Payload)
	}
	var contra int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND rel='contradicts' AND src_id=$2 AND dst_id=$3`, expID, r2.ID, r1.ID).Scan(&contra); err != nil || contra != 1 {
		t.Fatalf("contradicts edge count=%d err=%v", contra, err)
	}

	// Verified/observed write supersedes both current weaker facts.
	r3, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "API returns 200 on /users endpoint", Confidence: "verified", EvidenceRefs: []string{"evidence:1"}, Source: "operator"})
	if err != nil || r3.Duplicate || len(r3.SupersededFactIDs) != 2 {
		t.Fatalf("verified supersede = %+v err=%v", r3, err)
	}
	cur, _, err := d.ListFacts(ctx, FactListFilter{ExplorationID: expID})
	if err != nil || len(cur) != 1 || cur[0].ID != r3.ID {
		t.Fatalf("current facts after supersession = %+v err=%v", cur, err)
	}
	all, _, err := d.ListFacts(ctx, FactListFilter{ExplorationID: expID, IncludeSuperseded: true})
	if err != nil || len(all) != 3 {
		t.Fatalf("include_superseded facts = %d err=%v", len(all), err)
	}
	// Superseded annotations remain on history; re-importing an old claim never
	// clears superseded_by (no resurrection).
	r4, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "API returns 200 on /users endpoint", Confidence: "verified", EvidenceRefs: []string{"evidence:2"}, Detail: "re-import", Source: "replay"})
	if err != nil || r4.Duplicate || len(r4.SupersededFactIDs) != 1 || r4.SupersededFactIDs[0] != r3.ID {
		t.Fatalf("re-import result = %+v err=%v", r4, err)
	}
	old1, _ = getFactRowTx(ctx, d, expID, r1.ID)
	if factSupersededBy(old1.Payload) != r3.ID {
		t.Fatalf("re-import resurrected/changed old fact: %+v", old1.Payload)
	}
	cur, _, _ = d.ListFacts(ctx, FactListFilter{ExplorationID: expID})
	if len(cur) != 1 || cur[0].ID != r4.ID {
		t.Fatalf("current after re-import = %+v", cur)
	}

	// Depth-3 chain via explicit claim_key, history retrieval.
	chainIDs := []int64{}
	for i, sum := range []string{"chain step one", "chain step two", "chain step three", "chain step four"} {
		res, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: sum, ClaimKey: "chain-claim", Confidence: "observed", Source: "probe"})
		if err != nil {
			t.Fatalf("chain fact %d: %v", i, err)
		}
		chainIDs = append(chainIDs, res.ID)
		if i > 0 && (len(res.SupersededFactIDs) != 1 || res.SupersededFactIDs[0] != chainIDs[i-1]) {
			t.Fatalf("chain supersede at %d = %+v", i, res.SupersededFactIDs)
		}
	}
	hist, err := d.FactHistory(ctx, expID, chainIDs[0])
	if err != nil || len(hist) != 4 || hist[0].ID != chainIDs[3] || hist[3].ID != chainIDs[0] {
		t.Fatalf("history = %d err=%v", len(hist), err)
	}
	// Inferred write against verified fact still refuses override.
	ver, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "verified endpoint claim", ClaimKey: "verified-claim", Confidence: "verified"})
	if err != nil {
		t.Fatal(err)
	}
	conf, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "inferred endpoint claim", ClaimKey: "verified-claim", Confidence: "inferred"})
	if err != nil || len(conf.SupersededFactIDs) != 0 || len(conf.BlockedVerifiedIDs) != 1 || conf.BlockedVerifiedIDs[0] != ver.ID {
		t.Fatalf("inferred vs verified = %+v err=%v", conf, err)
	}
	// Origin fact can never be superseded.
	origin, _ := d.Exploration(expID).OriginFactID()
	if origin > 0 {
		if _, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "origin rewrite", SupersedesFactID: origin, Confidence: "verified"}); !errors.Is(err, ErrFactMemoryInvalid) {
			t.Fatalf("supersede origin err = %v", err)
		}
	}
	// Invalid inputs.
	if _, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "  ", Confidence: "observed"}); !errors.Is(err, ErrFactMemoryInvalid) {
		t.Fatal("empty summary must fail")
	}
	if _, err := d.RecordFactMemory(ctx, FactMemoryInput{ExplorationID: expID, Summary: "x", Confidence: "certain"}); !errors.Is(err, ErrFactMemoryInvalid) {
		t.Fatal("bad confidence must fail")
	}

	h, err := d.MemoryHealthForTask(ctx, task.ID, expID)
	if err != nil || h.FactsTotal == 0 || h.FactsCurrent == 0 || h.FactsSuperseded == 0 || h.Conflicts == 0 {
		t.Fatalf("memory health = %+v err=%v", h, err)
	}
}

func TestBlindspotUpsertDedupeTransitionAndAudit(t *testing.T) {
	d := openScratchDB(t, "_rsi_memory_blindspots_it")
	ctx := context.Background()
	task, err := d.CreateTask("blindspot test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	key := BlindspotDedupeKey("task:"+jsonNum(task.ID), "gap", "missing auth replay")
	first, created, err := d.UpsertBlindspot(ctx, BlindspotInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Source: "dreamer", Category: "gap", Summary: "missing auth replay", Detail: "first detail", DedupeKey: key, Actor: "dreamer"})
	if err != nil || !created || first.Occurrences != 1 || first.Status != "open" || first.TaskID != task.ID {
		t.Fatalf("first blindspot = %+v created=%v err=%v", first, created, err)
	}
	second, created, err := d.UpsertBlindspot(ctx, BlindspotInput{TaskID: task.ID, Source: "reviewer", Category: "gap", Summary: "missing auth replay", Detail: "second detail", Evidence: json.RawMessage(`[{"kind":"fact","id":1}]`), DedupeKey: key, Actor: "reviewer"})
	if err != nil || created || second.ID != first.ID || second.Occurrences != 2 || second.Status != "open" || second.Summary != "missing auth replay" {
		t.Fatalf("dedupe upsert = %+v created=%v err=%v", second, created, err)
	}
	if second.Detail != "first detail" && second.Detail != "second detail" {
		t.Fatalf("detail = %q", second.Detail)
	}
	if !second.LastSeenAt.After(first.LastSeenAt) && !second.LastSeenAt.Equal(first.LastSeenAt) {
		t.Fatalf("last_seen not advanced: first=%v second=%v", first.LastSeenAt, second.LastSeenAt)
	}
	// Transition reviewed -> resolved; subsequent upsert keeps status reviewed/resolved
	// and increments occurrences.
	rev, err := d.TransitionBlindspot(ctx, first.ID, "resolved", "operator", "replayed with second account")
	if err != nil || rev.Status != "resolved" || rev.ResolvedBy != "operator" || rev.ResolvedAt == nil || rev.ResolutionNote == "" {
		t.Fatalf("resolve blindspot = %+v err=%v", rev, err)
	}
	third, created, err := d.UpsertBlindspot(ctx, BlindspotInput{TaskID: task.ID, Source: "dreamer", Category: "gap", Summary: "missing auth replay", DedupeKey: key})
	if err != nil || created || third.Occurrences != 3 || third.Status != "resolved" {
		t.Fatalf("upsert after resolve = %+v created=%v err=%v", third, created, err)
	}
	// Auto dedupe key: identical source/category/summary yields same key.
	k1 := BlindspotDedupeKey("task:1", "gap", "same summary text")
	k2 := BlindspotDedupeKey("task:1", "gap", "SAME   summary text!")
	if k1 != k2 {
		t.Fatalf("dedupe key normalization mismatch: %q vs %q", k1, k2)
	}
	if _, _, err := d.UpsertBlindspot(ctx, BlindspotInput{Source: "bogus", Category: "gap", Summary: "x"}); !errors.Is(err, ErrBlindspotInvalid) {
		t.Fatalf("bogus source err = %v", err)
	}
	if _, _, err := d.UpsertBlindspot(ctx, BlindspotInput{Source: "operator", Category: "gap", Summary: "x", Evidence: json.RawMessage(`not-json`)}); !errors.Is(err, ErrBlindspotInvalid) {
		t.Fatalf("bad evidence err = %v", err)
	}
	list, hasMore, err := d.ListBlindspots(ctx, BlindspotFilter{TaskID: task.ID}, 10, 0)
	if err != nil || len(list) != 1 || hasMore || list[0].ID != first.ID {
		t.Fatalf("list blindspots = %+v hasMore=%v err=%v", list, hasMore, err)
	}
	if _, err := d.TransitionBlindspot(ctx, 99999999, "reviewed", "operator", ""); !errors.Is(err, ErrBlindspotNotFound) {
		t.Fatalf("missing blindspot transition err = %v", err)
	}
	rows, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "blindspot"})
	if err != nil || len(rows) < 2 {
		t.Fatalf("blindspot audit rows = %+v err=%v", rows, err)
	}
	_ = strings.TrimSpace
}
