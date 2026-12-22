package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

func TestFlagGapEntryValidateRequiresHypothesisNextTestAndKillCriterion(t *testing.T) {
	valid := FlagGapEntry{
		Gap:           "flag 2",
		Hypothesis:    "estate control host accepts a peer enrolment record derived from the installed fronted certificate",
		Evidence:      "fact 27620 handshake string; fact 27834 edge-delivery-contract",
		NextTest:      "replay X-Estate-Peer with the installed certificate fingerprint after replacement-pass",
		KillCriterion: "403 peer_not_enrolled for every candidate derivation after a fresh replacement-pass",
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid entry rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		e    FlagGapEntry
		want string
	}{
		{"missing gap", FlagGapEntry{Hypothesis: "h", NextTest: "n", KillCriterion: "k"}, "gap is required"},
		{"missing hypothesis", FlagGapEntry{Gap: "flag 2", NextTest: "n", KillCriterion: "k"}, "hypothesis is required"},
		{"missing next_test", FlagGapEntry{Gap: "flag 2", Hypothesis: "h", KillCriterion: "k"}, "next_test is required"},
		{"missing kill_criterion", FlagGapEntry{Gap: "flag 2", Hypothesis: "h", NextTest: "n"}, "kill_criterion is required"},
		{"bad status", FlagGapEntry{Gap: "flag 2", Hypothesis: "h", NextTest: "n", KillCriterion: "k", Status: "maybe"}, "status must be"},
	} {
		err := tc.e.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got err=%v, want %q", tc.name, err, tc.want)
		}
	}
	// Closing an entry only needs the gap key and the outcome.
	if err := (FlagGapEntry{Gap: "flag 2", Status: "killed"}).Validate(); err != nil {
		t.Errorf("killed entry without hypothesis rejected: %v", err)
	}
	if err := (FlagGapEntry{Gap: "flag 2", Status: "confirmed"}).Validate(); err != nil {
		t.Errorf("confirmed entry without hypothesis rejected: %v", err)
	}
}

func TestFlagGapEntryNormalizesAndRoundTripsThroughFactNode(t *testing.T) {
	e := FlagGapEntry{
		Gap:           "  estate peer gate ",
		Hypothesis:    "peer enrolment record is issued by the certificate request flow",
		Evidence:      "docs: estate client enrolment record in X-Estate-Peer",
		NextTest:      "POST /api/v1/certificates/request with a fronted endpoint then read the installation",
		KillCriterion: "request flow returns no enrolment value and 403 persists for 50 candidates",
		Status:        "in_progress",
	}.normalized()
	if e.Status != "testing" || e.Gap != "estate peer gate" {
		t.Fatalf("normalize wrong: %+v", e)
	}
	payload := map[string]any{
		"subtype":        FactSubtypeFlagGap,
		"gap":            e.Gap,
		"hypothesis":     e.Hypothesis,
		"evidence":       e.Evidence,
		"next_test":      e.NextTest,
		"kill_criterion": e.KillCriterion,
		"status":         e.Status,
		"summary":        e.CompactSummary(),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := ParseFlagGapNode(&db.Node{ID: 5, Kind: db.KindFact, Payload: raw})
	if !ok {
		t.Fatal("ParseFlagGapNode did not recognise a flag_gap fact")
	}
	if got != e {
		t.Fatalf("round-trip mismatch: got %+v want %+v", got, e)
	}
	// A non-ledger fact is not parsed as an entry.
	if _, ok := ParseFlagGapNode(&db.Node{ID: 6, Kind: db.KindFact, Payload: json.RawMessage(`{"subtype":"chain_checkpoint","summary":"x"}`)}); ok {
		t.Fatal("non flag_gap fact must not parse as a ledger entry")
	}
}

func TestFlagGapLedgerToolsRegisteredForPlannerAndWorker(t *testing.T) {
	// Workers see the flag-gap ledger in graph_overview, so they must be able to
	// read it and update the entry their intent proved or killed (task 106: workers
	// burned 9 SearchExtraTools calls looking for a planner-only record_flag_gap).
	planner := NewToolSet(nil, "planner")
	worker := NewToolSet(nil, "worker")
	for _, name := range []string{"flag_gap_ledger", "record_flag_gap"} {
		for _, ts := range []*ToolSet{planner, worker} {
			tool := findTool(ts.PlannerTools(), name)
			if ts != planner {
				tool = findTool(ts.WorkerTools(), name)
			}
			if tool == nil {
				t.Fatalf("agent %q missing %q", ts.worker, name)
			}
			if !ts.RequiresExploration(name) {
				t.Fatalf("RequiresExploration(%q) = false, want true", name)
			}
			res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
			if err != nil {
				t.Fatalf("%s transport error: %v", name, err)
			}
			if !res.IsError || !strings.Contains(res.Flatten(), "needs task context") {
				t.Fatalf("%s should refuse without task context, got IsError=%v %q", name, res.IsError, res.Flatten())
			}
		}
	}
}

func TestPromptsCarryLeadToFindingCredentialPlayAndFlagGapLedger(t *testing.T) {
	worker := workerSystem("127.0.0.1:8788", "", "/data", "/data/tasks/1/i2")
	for _, want := range []string{
		"Lead-to-finding rule (code-owned): a demonstrated effect is a finding",
		"\"Negative for a new flag\" is never a reason to drop a demonstrated effect",
		"Credential acquisition (when a gate wants a value you cannot enumerate)",
		"mTLS / client certificates",
		"timing comparison side-channels",
	} {
		if !strings.Contains(worker, want) {
			t.Errorf("worker prompt missing %q", want)
		}
	}
	planner := plannerSystem("goal", "/data", "/data")
	for _, want := range []string{
		"Credential-acquisition play",
		"Flag-gap ledger",
		"record_flag_gap",
		"flag_gap_ledger",
		"kill criterion",
		"Do not recount running intents by hand",
	} {
		if !strings.Contains(planner, want) {
			t.Errorf("planner prompt missing %q", want)
		}
	}
}
