package agent

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// Strategy overlay support for the evolution plane (001-rsi-remaining-backlog,
// US2). An overlay is the immutable artifact snapshot of an active strategy
// version for one target. It is captured into the planner/worker at bundle
// build time; in-flight bundles keep the overlay they captured, and rolling a
// target back affects subsequent bundle builds.

const strategyOverlayTextMax = 64 << 10

// StrategyOverlay is one active strategy artifact applied to an agent prompt or
// skill routing decision. Text is intentionally excluded from JSON provenance.
type StrategyOverlay struct {
	Target         string `json:"target"`
	VersionID      int64  `json:"version_id"`
	ArtifactSHA256 string `json:"artifact_sha256"`
	Text           string `json:"-"`
}

// RenderStrategyOverlayBlocks renders code-owned overlay blocks appended after
// the rendered prompt and lessons block. Empty/whitespace overlays are skipped;
// text is bounded to 64 KiB (rune-safe).
func RenderStrategyOverlayBlocks(overlays []StrategyOverlay) string {
	var b strings.Builder
	for _, ov := range overlays {
		text := strings.TrimSpace(ov.Text)
		if text == "" {
			continue
		}
		if utf8.RuneCountInString(text) > strategyOverlayTextMax {
			text = string([]rune(text)[:strategyOverlayTextMax])
		}
		b.WriteString("\n\n=== ACTIVE STRATEGY OVERLAY (")
		b.WriteString(ov.Target)
		b.WriteString(", version ")
		b.WriteString(strconv.FormatInt(ov.VersionID, 10))
		b.WriteString(", sha256 ")
		b.WriteString(ov.ArtifactSHA256)
		b.WriteString(") ===\n")
		b.WriteString("This overlay was promoted by an operator from verified benchmark evidence. Follow it where it applies; evidence, scope, authorization and tool rules still take precedence.\n\n")
		b.WriteString(text)
		b.WriteString("\n=== END ACTIVE STRATEGY OVERLAY ===")
	}
	return b.String()
}

// strategySkillDigestForRouting returns the overlay text for a routed skill
// when one exists; otherwise the on-disk digest. Visibility is enforced before
// this function is called, so an invisible skill can never be overlaid.
func strategySkillDigestForRouting(slug, fallback string, overlays map[string]string) string {
	if overlays != nil {
		if text := strings.TrimSpace(overlays[slug]); text != "" {
			if utf8.RuneCountInString(text) > workerSkillDigestChars {
				text = string([]rune(text)[:workerSkillDigestChars])
			}
			return text
		}
	}
	return fallback
}
