package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// EVAL-06: strategy artifacts are stored as JSONB, which rewrites numeric
// literals (1e-1 -> 0.1, 1e2 -> 100, -0.0 -> 0.0, ...). The artifact digest
// must be computed over the same normalized numeric representation so a
// version created through CreateStrategyVersion stays digest-valid and
// resolvable after the JSONB round-trip.
func TestAuditEvalStrategyVersionNumericRoundTripIntegrity(t *testing.T) {
	d := openScratchDB(t, "_rsi_eval_numeric_digest_it")
	ctx := context.Background()
	cases := []struct {
		name     string
		artifact string
	}{
		{"exponent fraction", `{"kind":"prompt","text":"numeric digest audit","temperature":1e-1}`},
		{"integer exponent", `{"kind":"prompt","text":"integer exponent","budget":1e2}`},
		{"trailing zeros", `{"kind":"prompt","text":"trailing zeros","weight":0.10,"ratio":1.00}`},
		{"negative zero", `{"kind":"prompt","text":"negative zero","offset":-0.0}`},
		{"shifted fraction", `{"kind":"prompt","text":"shifted fraction","ratio":1.20e-2}`},
		{"shifted integer", `{"kind":"prompt","text":"shifted integer","ratio":123.45e1}`},
		{"large integer", `{"kind":"prompt","text":"large integer","big":123456789012345678901234567890}`},
		{"nested mixed", `{"kind":"prompt","text":"nested mixed","opts":{"steps":[0.1,1e2,1.50e1,{"value":-0.0}],"enabled":true}}`},
	}
	var first StrategyVersion
	for i, tc := range cases {
		v, err := d.CreateStrategyVersion(ctx, StrategyVersionInput{
			Target: "planner-prompt", VersionLabel: "numeric-" + strings.ReplaceAll(tc.name, " ", "-"),
			Artifact: json.RawMessage(tc.artifact), CreatedBy: "operator",
		})
		if err != nil {
			t.Fatalf("%s: CreateStrategyVersion: %v", tc.name, err)
		}
		if i == 0 {
			first = v
		}
		if len(v.ArtifactSHA256) != 64 {
			t.Fatalf("%s: artifact_sha256 = %q, want 64 hex chars", tc.name, v.ArtifactSHA256)
		}
		if err := verifyVersionIntegrity(v); err != nil {
			t.Fatalf("%s: stored version failed integrity after JSONB round-trip: %v (stored artifact=%s)", tc.name, err, string(v.Artifact))
		}
		// The SHA-256 column must equal the canonical digest of the artifact
		// actually stored/read back from JSONB.
		digest, derr := CanonicalJSONDigest(v.Artifact)
		if derr != nil {
			t.Fatalf("%s: stored artifact digest: %v", tc.name, derr)
		}
		if digest != v.ArtifactSHA256 {
			t.Fatalf("%s: stored artifact digest = %s, artifact_sha256 = %s (stored artifact=%s)", tc.name, digest, v.ArtifactSHA256, string(v.Artifact))
		}
	}
	// Activating the version and resolving the active strategy must also pass
	// the integrity gate (the failure mode reported in EVAL-06).
	if _, err := d.ExecContext(ctx, `INSERT INTO rsi_strategy_targets(target, active_version_id, updated_by)
VALUES('planner-prompt',$1,'operator')
ON CONFLICT (target) DO UPDATE SET active_version_id=EXCLUDED.active_version_id, updated_by='operator'`, first.ID); err != nil {
		t.Fatal(err)
	}
	active, err := d.ResolveActiveStrategy(ctx, "planner-prompt")
	if err != nil {
		t.Fatalf("ResolveActiveStrategy after numeric JSONB round-trip: %v", err)
	}
	if active == nil || active.ID != first.ID || active.ArtifactSHA256 != first.ArtifactSHA256 {
		t.Fatalf("active version = %+v, want id=%d sha=%s", active, first.ID, first.ArtifactSHA256)
	}
}

// The validator must produce the same digest for numeric literals that JSONB
// normalizes to the same value, and its returned normalized artifact must
// match the digest it returns.
func TestAuditEvalValidateStrategyArtifactNormalizesNumericLiterals(t *testing.T) {
	pairs := []struct {
		name     string
		raw      string
		equivRaw string
	}{
		{"exponent fraction", `{"kind":"prompt","text":"x","temperature":1e-1}`, `{"kind":"prompt","text":"x","temperature":0.1}`},
		{"integer exponent", `{"kind":"prompt","text":"x","budget":1e2}`, `{"kind":"prompt","text":"x","budget":100}`},
		{"shifted fraction", `{"kind":"prompt","text":"x","ratio":1.20e-2}`, `{"kind":"prompt","text":"x","ratio":0.0120}`},
		{"shifted integer", `{"kind":"prompt","text":"x","ratio":123.45e1}`, `{"kind":"prompt","text":"x","ratio":1234.5}`},
		{"negative zero", `{"kind":"prompt","text":"x","offset":-0.0}`, `{"kind":"prompt","text":"x","offset":0.0}`},
		{"large integer", `{"kind":"prompt","text":"x","big":123456789012345678901234567890}`, `{"kind":"prompt","text":"x","big":123456789012345678901234567890}`},
	}
	for _, tc := range pairs {
		gotRaw, digestRaw, err := ValidateStrategyArtifact("worker-prompt", json.RawMessage(tc.raw))
		if err != nil {
			t.Fatalf("%s: ValidateStrategyArtifact(%s): %v", tc.name, tc.raw, err)
		}
		gotEquiv, digestEquiv, err := ValidateStrategyArtifact("worker-prompt", json.RawMessage(tc.equivRaw))
		if err != nil {
			t.Fatalf("%s: ValidateStrategyArtifact(%s): %v", tc.name, tc.equivRaw, err)
		}
		if digestRaw != digestEquiv {
			t.Fatalf("%s: digest differs between JSONB-equivalent numeric spellings: %s != %s", tc.name, digestRaw, digestEquiv)
		}
		if string(gotRaw) != string(gotEquiv) {
			t.Fatalf("%s: normalized artifact differs: %s != %s", tc.name, string(gotRaw), string(gotEquiv))
		}
		storedDigest, derr := CanonicalJSONDigest(gotRaw)
		if derr != nil || storedDigest != digestRaw {
			t.Fatalf("%s: returned artifact does not match returned digest: digest=%s recomputed=%s err=%v", tc.name, digestRaw, storedDigest, derr)
		}
	}
	// Literals that JSONB would rewrite must not silently produce a version
	// whose digest cannot survive the round-trip; out-of-range exponents are
	// rejected by validation instead of expanding to a pathological value.
	if _, _, err := ValidateStrategyArtifact("worker-prompt", json.RawMessage(`{"kind":"prompt","text":"x","n":1e131072}`)); !errors.Is(err, ErrInvalidStrategyVersion) {
		t.Fatalf("out-of-range exponent error = %v, want ErrInvalidStrategyVersion", err)
	}
}
