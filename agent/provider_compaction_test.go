package agent

import (
	"strconv"
	"strings"
	"testing"

	"obsidra-sdk/compaction"
	"obsidra-sdk/llm"
)

func TestCompactionWindowInfers1MForLongContextModelsWhenUnset(t *testing.T) {
	for _, model := range []string{
		"~deepseek/deepseek-flash-latest",
		"deepseek/deepseek-v4.1-flash-1017",
		"deepseek-v4-flash",
		"claude-opus-4-8",
		"claude-opus-5",
		"google/gemini-2.5-flash",
	} {
		cfg := Config{Model: model, ContextWindowK: 0}
		if got := cfg.CompactionWindow(); got != 1_000_000 {
			t.Fatalf("CompactionWindow(model=%q, ContextWindowK=0) = %d, want 1000000", model, got)
		}
	}
	// Unknown model with ContextWindowK=0 keeps the 200K fallback.
	if got := (Config{Model: "custom-small-model", ContextWindowK: 0}).CompactionWindow(); got != 200_000 {
		t.Fatalf("CompactionWindow(unknown, 0) = %d, want 200000", got)
	}
	// Explicit user ContextWindowK still wins.
	if got := (Config{Model: "~deepseek/deepseek-flash-latest", ContextWindowK: 256}).CompactionWindow(); got != 256_000 {
		t.Fatalf("CompactionWindow(explicit 256K) = %d, want 256000", got)
	}
}

func TestCompactionConfigPreserves30RungToolResultsBelow85PctWindow(t *testing.T) {
	cfg := compactionConfig(1_000_000)
	if cfg.MicroKeepRecent < 32 {
		t.Fatalf("MicroKeepRecent = %d, want >= 32 so multi-rung tool outputs survive", cfg.MicroKeepRecent)
	}
	if cfg.KeepRecent < 24 {
		t.Fatalf("KeepRecent = %d, want >= 24", cfg.KeepRecent)
	}
	if cfg.MicroThresholdPct != 85 {
		t.Fatalf("MicroThresholdPct = %d, want 85 (BB Arena 85%% compaction threshold)", cfg.MicroThresholdPct)
	}
	c := compaction.New(*cfg, nil)
	// At 250K tokens (above the old 108K threshold, well below 85% of 980K = 833K),
	// Pre must not clear any of 30 Bash tool results.
	var msgs []llm.Message
	for i := 0; i < 30; i++ {
		id := "call_" + strconv.Itoa(i)
		msgs = append(msgs,
			llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: id, Name: "Bash", Input: []byte(`{"command":"curl -i https://target/step"}`)}}},
			llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText(id, "HTTP/1.1 200 OK\nX-Rung-Token: tok_"+strconv.Itoa(i), false)}},
		)
	}
	out := c.Pre(t.Context(), msgs, 250_000)
	for i, m := range out {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolResult {
				for _, cb := range b.Content {
					if strings.Contains(cb.Text, "cleared") {
						t.Fatalf("tool result at msg %d was prematurely cleared at 250K tokens: %q", i, cb.Text)
					}
				}
			}
		}
	}
}

func TestCompactionConfigWithLimits(t *testing.T) {
	// Zero limits keep the exact historical configuration.
	base := compactionConfigWithLimits(200_000, CompactionLimits{})
	if base.ContextWindow != 200_000 || base.CompactionThresholdTokens != 0 || base.MaxOutputTokens != 0 {
		t.Fatalf("zero limits changed defaults: %+v", base)
	}
	if base.MicroThresholdPct != 85 || base.KeepRecent != 24 || base.MicroKeepRecent != 32 {
		t.Fatalf("zero limits changed retention defaults: %+v", base)
	}

	// Per-profile controls flow into the compactor config.
	cfg := compactionConfigWithLimits(1_000_000, CompactionLimits{
		ThresholdTokens: 600_000,
		MaxOutputTokens: 16_384,
	})
	if cfg.CompactionThresholdTokens != 600_000 {
		t.Fatalf("CompactionThresholdTokens = %d, want 600000", cfg.CompactionThresholdTokens)
	}
	if cfg.MaxOutputTokens != 16_384 {
		t.Fatalf("MaxOutputTokens = %d, want 16384", cfg.MaxOutputTokens)
	}
	if cfg.MicroThresholdPct != 85 || cfg.KeepRecent != 24 || cfg.MicroKeepRecent != 32 {
		t.Fatalf("limits altered retention defaults: %+v", cfg)
	}
	// A tiny per-reply cap must not shrink the summarizer reservation below the
	// historical default and delay compaction.
	low := compactionConfigWithLimits(200_000, CompactionLimits{MaxOutputTokens: 512})
	if low.MaxOutputTokens != 8000 {
		t.Fatalf("low output cap produced MaxOutputTokens=%d, want floor 8000", low.MaxOutputTokens)
	}
	// A large per-reply cap must not consume a scout tier's 32K window and
	// collapse the automatic compaction threshold to zero/negative.
	scout := compactionConfigWithLimits(32_000, CompactionLimits{MaxOutputTokens: 64_000})
	if scout.MaxOutputTokens != 8000 {
		t.Fatalf("scout window reservation = %d, want capped 8000", scout.MaxOutputTokens)
	}

	// An oversized threshold is clamped to the context window so compaction can
	// never be silently disabled by a stale profile.
	clamped := compactionConfigWithLimits(200_000, CompactionLimits{ThresholdTokens: 900_000})
	if clamped.CompactionThresholdTokens != 200_000 {
		t.Fatalf("clamped CompactionThresholdTokens = %d, want 200000", clamped.CompactionThresholdTokens)
	}
}

func TestConfigCompactionLimits(t *testing.T) {
	cfg := Config{ContextWindowK: 200, MaxTokens: 12_000, CompactionThresholdTokens: 150_000}
	got := cfg.CompactionLimits()
	if got.ThresholdTokens != 150_000 || got.MaxOutputTokens != 12_000 {
		t.Fatalf("CompactionLimits() = %+v, want threshold 150000 output 12000", got)
	}
	if (Config{}).CompactionLimits() != (CompactionLimits{}) {
		t.Fatalf("zero Config must yield zero CompactionLimits")
	}
}

func TestWorkerSystemEnforcesFourRungChainAndSurgicalProbing(t *testing.T) {
	sys := workerSystem("127.0.0.1:8788", "/ca.pem", "/data", "/data/tasks/1/i2")
	for _, want := range []string{
		"Rung 1 (First break)",
		"Rung 2 (Use what you got)",
		"Rung 3 (Go deeper)",
		"Rung 4 (Complete the chain)",
		"Do not stop at Rung 1",
		"1 request -> read -> reason -> decide",
		"decoy",
	} {
		if !strings.Contains(sys, want) {
			t.Fatalf("workerSystem missing 4-rung / surgical-probing guidance %q", want)
		}
	}
}
