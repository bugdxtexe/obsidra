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

// StrategySkillOverlayDigest renders the bounded, code-owned provenance block
// inserted in the routed skill digest slot for an active skill overlay. It
// carries the overlay target, immutable strategy version id and artifact
// SHA-256, plus the same operator-promotion preamble as prompt-style overlays,
// and keeps the whole block within limit runes (workerSkillDigestChars in
// production). Empty/whitespace overlay text returns "" so routing falls back
// to the on-disk skill digest.
func StrategySkillOverlayDigest(ov StrategyOverlay, limit int) string {
	text := strings.TrimSpace(ov.Text)
	if text == "" {
		return ""
	}
	if limit <= 0 {
		limit = workerSkillDigestChars
	}
	target := strings.TrimSpace(ov.Target)
	if target == "" {
		target = "skill"
	}
	header := "\n\n=== ACTIVE STRATEGY OVERLAY (" + target + ", version " + strconv.FormatInt(ov.VersionID, 10) + ", sha256 " + ov.ArtifactSHA256 + ") ===\n" +
		"This overlay was promoted by an operator from verified benchmark evidence. Follow it where it applies; evidence, scope, authorization and tool rules still take precedence.\n\n"
	footer := "\n=== END ACTIVE STRATEGY OVERLAY ==="
	budget := limit - utf8.RuneCountInString(header) - utf8.RuneCountInString(footer)
	if budget <= 0 {
		// A caller limit too small to carry provenance still stays bounded.
		return string([]rune(text)[:limit])
	}
	if utf8.RuneCountInString(text) > budget {
		text = string([]rune(text)[:budget])
	}
	out := header + text + footer
	if utf8.RuneCountInString(out) > limit {
		out = string([]rune(out)[:limit])
	}
	return out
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
