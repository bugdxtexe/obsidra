// Package skillcheck validates the skills library the way the agent sees it.
//
// The library is not documentation: it is a retrieval surface. Every skill reaches the model
// through one rendered block inside the Skill tool, and that block has a hard character cap.
// Past the cap a skill still loads by name, but its description disappears, which is the only
// signal that tells the model what the skill is for. That degradation is silent, so these
// tests exist to make it visible and to stop it getting worse as skills are added.
package skillcheck

// Floors and ceilings. These are ratchets, not targets: raise or tighten them when the library
// improves, so any change that makes discovery worse fails the test instead of passing quietly.
// They are recorded from measured baselines rather than picked as aspirations.
const (
	// MinSkills guards against a loader change that silently stops finding skills.
	// The retained post-prune corpus (e7599cd removed 253 per-class playbooks) is 166;
	// keep the floor at the exact retained count so dropping even one skill fails.
	MinSkills = 166
	// MaxIndexChars bounds the category index that rides in the Skill tool prompt on every
	// request. The old flat listing was 14,620 characters, about 3,655 tokens, and still left
	// 88 percent of the library name-only. The index lists categories; skill_search finds the
	// skill.
	MaxIndexChars = 4000
	// MinSearchRecall is the share of realistic task probes whose expected skill must appear in
	// the top 3 results of skill_search. Discovery is only fixed if search actually finds them.
	MinSearchRecall = 0.85
	// MaxDashedFiles is the count of skills containing typographic dashes at the recorded
	// baseline. The project style forbids them in new content; this ratchet stops the count
	// growing while leaving the existing backlog alone. It moves down when the backlog does.
	MaxDashedFiles = 255
	// MaxDescriptionChars is the SDK's clip length for a description shown by skill_search. A
	// longer description is silently cut, so part of it is wasted budget.
	MaxDescriptionChars = 500
)
