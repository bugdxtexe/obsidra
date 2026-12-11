package honeydetect

import (
	"os"
	"path/filepath"
	"testing"
)

// GD-25: an empty override file falls back to the embedded library (and
// logs), instead of disabling detection.
func TestEmptyOverrideFallsBackToEmbedded(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sigs.json")
	if err := os.WriteFile(p, []byte(`{"signatures":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(p)
	// Embedded library must still score a known honeypot signature.
	score, _ := e.Evaluate(ServiceView{Banner: "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2"})
	if score == 0 {
		t.Fatal("embedded cowrie signature did not score after empty override")
	}
	// Directly: signatures() must be non-empty.
	if len(e.signatures()) == 0 {
		t.Fatal("empty override disabled the embedded signature library")
	}
}

// GD-25: confidence is clamped to <= 1.
func TestConfidenceClamped(t *testing.T) {
	sigs := parseSignatures([]byte(`{"signatures":[{"name":"x","product":"y","confidence":7.5,"source":"audit","match":{"banner_substr":"honey"}}]}`))
	if len(sigs) != 1 {
		t.Fatalf("parsed %d sigs", len(sigs))
	}
	if sigs[0].Confidence > 1 {
		t.Fatalf("confidence not clamped: %v", sigs[0].Confidence)
	}
	e := &Engine{sigs: sigs}
	score, _ := e.Evaluate(ServiceView{Banner: "a honey pot"})
	if score > 1 {
		t.Fatalf("score > 1: %v", score)
	}
	if score == 0 {
		t.Fatal("clamped signature should still score 1")
	}
}
