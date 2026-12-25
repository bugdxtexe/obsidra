package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidra/db"
)

func TestChainCheckpointValidationAndContinuationRendering(t *testing.T) {
	bad := ChainCheckpoint{ProvenRungs: nil, NextHop: ""}
	if err := bad.Validate(); err == nil {
		t.Fatal("empty ChainCheckpoint must fail validation")
	}

	cp := ChainCheckpoint{
		IntentID:    42,
		ProvenRungs: []string{"Rung 1: open redirect on /auth/callback?next=", "Rung 2: OAuth state omitted on /oauth/authorize"},
		TrafficIDs:  []string{"ex-101", "ex-102"},
		LiveState:   "attacker_acct=a1, victim_acct=v1",
		NextHop:     "Chain /oauth/authorize -> /auth/callback?next=https://oob.host to capture authorization code",
		RuledOut:    []string{"CORS wildcard rejected on /oauth/token"},
	}
	if err := cp.Validate(); err != nil {
		t.Fatalf("valid checkpoint rejected: %v", err)
	}

	raw, _ := json.Marshal(map[string]any{
		"subtype":    FactSubtypeChainCheckpoint,
		"checkpoint": cp,
		"summary":    cp.CompactSummary(),
	})
	node := &db.Node{ID: 777, Kind: db.KindFact, Payload: raw}
	parsed, ok := ParseChainCheckpointNode(node)
	if !ok || parsed.IntentID != 42 || len(parsed.ProvenRungs) != 2 || len(parsed.TrafficIDs) != 2 {
		t.Fatalf("ParseChainCheckpointNode = (%+v, %v), want full roundtrip", parsed, ok)
	}

	block := RenderChainCheckpointBlock(node.ID, parsed)
	for _, want := range []string{
		"Chain continuation checkpoint #777",
		"Rung 1: open redirect",
		"ex-101",
		"attacker_acct=a1",
		"capture authorization code",
		"CORS wildcard rejected",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("continuation block missing %q:\n%s", want, block)
		}
	}
}

func TestChainCheckpointRejectsRungZeroHydratesSameTaskArtifactsAndQueuesUnresumed(t *testing.T) {
	zero := 0
	bad := ChainCheckpoint{CurrentRung: &zero, ProvenRungs: []string{"pagination frozen"}, NextHop: "none"}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "Rung 0") {
		t.Fatalf("expected Rung 0 checkpoint to be rejected, got %v", err)
	}

	workDir := t.TempDir()
	prevDir := filepath.Join(workDir, "tasks", "8", "i3555")
	newDir := filepath.Join(workDir, "tasks", "8", "i3673")
	otherTaskDir := filepath.Join(workDir, "tasks", "9", "i100")
	for _, d := range []string{prevDir, newDir, otherTaskDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sameTaskFile := filepath.Join(prevDir, "token.json")
	otherTaskFile := filepath.Join(otherTaskDir, "secret.json")
	if err := os.WriteFile(sameTaskFile, []byte(`{"token":"atkn_live"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherTaskFile, []byte(`{"token":"foreign"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	rung2 := 2
	cp := ChainCheckpoint{
		IntentID:      3555,
		CurrentRung:   &rung2,
		ProvenRungs:   []string{"Rung 1: unauth token mint", "Rung 2: tenant switch accepted"},
		LiveState:     "Fresh token saved in " + sameTaskFile,
		ArtifactPaths: []string{otherTaskFile}, // must be rejected (cross-task)
		NextHop:       "Call admin mutation with hydrated token",
	}
	hydrated := hydrateCheckpointArtifacts(cp, workDir, 8, newDir)
	if len(hydrated) != 1 {
		t.Fatalf("expected exactly 1 same-task hydrated artifact, got %+v", hydrated)
	}
	dst, ok := hydrated[sameTaskFile]
	if !ok || !strings.Contains(dst, filepath.Join("_handoff", "i3555_token.json")) {
		t.Fatalf("unexpected hydrated path: %+v", hydrated)
	}
	raw, err := os.ReadFile(dst)
	if err != nil || string(raw) != `{"token":"atkn_live"}` {
		t.Fatalf("hydrated file content = %q err=%v", string(raw), err)
	}

	// Unresumed queue ranks highest rung first and skips already-resumed checkpoints.
	rung1 := 1
	rung3 := 3
	mkCPNode := func(id int64, rung int) *db.Node {
		r := rung
		p, _ := json.Marshal(map[string]any{
			"subtype": FactSubtypeChainCheckpoint,
			"checkpoint": ChainCheckpoint{
				IntentID:    id - 1,
				CurrentRung: &r,
				ProvenRungs: []string{"proven"},
				NextHop:     "next",
			},
		})
		return &db.Node{ID: id, Kind: db.KindFact, Payload: p}
	}
	resumedIntentPayload, _ := json.Marshal(map[string]any{"continuation_checkpoint_id": 100})
	unresumed := collectUnresumedChainCheckpoints(
		[]*db.Node{mkCPNode(100, rung1), mkCPNode(101, rung1), mkCPNode(102, rung3)},
		[]*db.Node{{ID: 200, Kind: db.KindIntent, State: "done", Payload: resumedIntentPayload}},
		10,
	)
	if len(unresumed) != 2 || unresumed[0]["checkpoint_node_id"] != int64(102) || unresumed[1]["checkpoint_node_id"] != int64(101) {
		t.Fatalf("unexpected unresumed checkpoints ordering: %+v", unresumed)
	}
	// A failed continuation did not resume the checkpoint; it stays visible.
	failed := collectUnresumedChainCheckpoints(
		[]*db.Node{mkCPNode(100, rung1)},
		[]*db.Node{{ID: 201, Kind: db.KindIntent, State: "stopped", Payload: resumedIntentPayload}},
		10,
	)
	if len(failed) != 1 {
		t.Fatalf("stopped continuation hid checkpoint: %+v", failed)
	}
}
