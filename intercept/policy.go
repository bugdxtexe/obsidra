package intercept

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A PolicySnapshot is the sealed, per-task view of the tool-call intercept
// policy: the effective enabled rules, the effective intercepted-tool set, the
// LLM fallback judge configuration and the effective asset-gate rules. It
// mirrors Biaz's task policy snapshot: Seal canonicalizes and SHA-256-pins the
// snapshot, Validate validates ownership, schema, field invariants and the
// digest, and Prompt/ShortPrompt render the revision and digest into the
// agent's instructions.
//
// The DB layer builds this struct from the effective rows (enabled rules
// only; GetEnabledTools() for tools; the resolved judge config; enabled asset
// rules), calls Seal, and stores it under (task_id, revision). Enforcement
// should evaluate the sealed snapshot rather than re-reading mutable rows.
const (
	PolicyRuleset       = "obsidra-intercept-v1"
	PolicySchemaVersion = 1
)

// Allowed PolicySnapshot.Source values. system_default is a brand-new task;
// legacy_default is a pre-existing task sealed lazily; live_update is an
// automatic reseal after an official operator edit bumped the global revision;
// user is an explicit operator reseal/pin.
const (
	PolicySourceSystemDefault = "system_default"
	PolicySourceLegacyDefault = "legacy_default"
	PolicySourceLiveUpdate    = "live_update"
	PolicySourceUser          = "user"
)

const (
	maxPolicyTaskIDBytes       = 128
	maxPolicyNameBytes         = 256
	maxPolicyPatternBytes      = 64 << 10
	maxPolicyMessageBytes      = 8 << 10
	maxPolicyPromptBytes       = 64 << 10
	maxPolicyToolNameBytes     = 128
	maxPolicyAssetPatternBytes = 4 << 10
	maxPolicyNoteBytes         = 4 << 10

	policyPromptRulesShown   = 12
	policyPromptToolsShown   = 24
	policyPromptAssetsShown  = 6
	policyPromptNameRunes    = 80
	policyPromptPatternRunes = 80
)

// PolicyRule is one effective (enabled) intercept_rules row. Timestamps and
// the enabled flag are deliberately absent: only effective, behaviour-bearing
// fields enter the digest. Rules are evaluated in canonical order: priority
// descending, then id ascending (the DB's ORDER BY priority DESC, id), then
// deterministic tie-breakers for unsaved/id-less snapshots.
type PolicyRule struct {
	ID             int64  `json:"id"`
	Name           string `json:"name"`
	Priority       int    `json:"priority"`
	MatchTarget    string `json:"match_target"` // tool_name | tool_input
	MatchType      string `json:"match_type"`   // string | regex
	Pattern        string `json:"pattern"`
	Action         string `json:"action"` // allow | ask | deny
	Message        string `json:"message"`
	TimeoutEnabled bool   `json:"timeout_enabled"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	TimeoutAction  string `json:"timeout_action"` // deny | allow
}

// PolicyJudge is the effective LLM fallback judge configuration. Prompt is the
// complete effective prompt (default prompt plus the shared input boundary and
// output contract), so a prompt edit changes the snapshot digest and a deploy
// that changes the built-in prompt cannot silently invalidate old snapshots.
type PolicyJudge struct {
	Enabled           bool   `json:"enabled"`
	ProfileID         int64  `json:"profile_id"`
	FailAction        string `json:"fail_action"` // allow | ask | deny
	TimeoutSeconds    int    `json:"timeout_seconds"`
	AskTimeoutSeconds int    `json:"ask_timeout_seconds"`
	AskTimeoutAction  string `json:"ask_timeout_action"` // allow | deny
	Prompt            string `json:"prompt"`
}

// PolicyAssetRule is one effective (enabled) asset-gate rule: a global
// asset_intercept_rules row (Scope "global") or a task_intercept_rules row
// (Scope "task"). These rules gate asset/URL targets, not tool-call text; they
// are carried in the snapshot so the descriptor covers both pillars, while
// enforcement remains with the asset gate.
type PolicyAssetRule struct {
	ID      int64  `json:"id"`
	Scope   string `json:"scope"`  // global | task
	Action  string `json:"action"` // block | allow
	Kind    string `json:"kind"`   // exact_domain | exact_ip | exact_url | fuzzy_domain | fuzzy_ip | fuzzy_url | cidr
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
}

// PolicySnapshot is the sealed per-task guard policy.
type PolicySnapshot struct {
	Ruleset        string            `json:"ruleset"`
	SchemaVersion  int               `json:"schema_version"`
	TaskID         string            `json:"task_id"`
	Revision       int64             `json:"revision"`
	GlobalRevision int64             `json:"global_revision"`
	Source         string            `json:"source"`
	Rules          []PolicyRule      `json:"rules"`
	EnabledTools   []string          `json:"enabled_tools"`
	Judge          PolicyJudge       `json:"judge"`
	AssetRules     []PolicyAssetRule `json:"asset_rules"`
	Digest         string            `json:"digest"`
}

// Seal normalizes a snapshot into canonical form and computes its SHA-256
// digest over the canonical JSON (with Digest cleared). It copies every slice,
// so the caller's backing arrays are never mutated.
//
// Normalization rules:
//   - Rules: Name trimmed; MatchTarget, MatchType, Action and TimeoutAction
//     lowercased/trimmed; Pattern and Message kept verbatim (matching depends
//     on the exact pattern/bytes); sorted by priority DESC then id ASC.
//   - EnabledTools: trimmed, empties dropped, deduped, sorted.
//   - AssetRules: Scope, Action, Kind lowercased/trimmed; Note trimmed; Pattern
//     kept verbatim (asset matching depends on it); sorted block before allow,
//     then scope, kind, pattern, id, note.
//   - Judge: FailAction and AskTimeoutAction lowercased/trimmed; Prompt kept
//     verbatim.
//   - Nil slices become non-nil empty slices so the JSON form is stable.
func (p *PolicySnapshot) Seal() {
	if p == nil {
		return
	}
	rules := make([]PolicyRule, 0, len(p.Rules))
	for _, r := range p.Rules {
		r.Name = strings.TrimSpace(r.Name)
		r.MatchTarget = strings.ToLower(strings.TrimSpace(r.MatchTarget))
		r.MatchType = strings.ToLower(strings.TrimSpace(r.MatchType))
		r.Action = strings.ToLower(strings.TrimSpace(r.Action))
		r.TimeoutAction = strings.ToLower(strings.TrimSpace(r.TimeoutAction))
		rules = append(rules, r)
	}
	sort.SliceStable(rules, func(i, j int) bool { return policyRuleLess(rules[i], rules[j]) })
	p.Rules = rules

	p.EnabledTools = canonicalPolicyTools(p.EnabledTools)

	assets := make([]PolicyAssetRule, 0, len(p.AssetRules))
	for _, r := range p.AssetRules {
		r.Scope = strings.ToLower(strings.TrimSpace(r.Scope))
		r.Action = strings.ToLower(strings.TrimSpace(r.Action))
		r.Kind = strings.ToLower(strings.TrimSpace(r.Kind))
		r.Note = strings.TrimSpace(r.Note)
		assets = append(assets, r)
	}
	sort.SliceStable(assets, func(i, j int) bool { return policyAssetRuleLess(assets[i], assets[j]) })
	p.AssetRules = assets

	p.Judge.FailAction = strings.ToLower(strings.TrimSpace(p.Judge.FailAction))
	p.Judge.AskTimeoutAction = strings.ToLower(strings.TrimSpace(p.Judge.AskTimeoutAction))

	p.Digest = ""
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	p.Digest = hex.EncodeToString(sum[:])
}

// Validate checks ownership, schema, field invariants, the mandatory tool
// floor and the digest. It is intentionally strict: a snapshot must be in
// canonical form (call Seal after editing), and a digest mismatch or any
// non-canonical mutation fails closed.
func (p PolicySnapshot) Validate(taskID string) error {
	if p.Ruleset != PolicyRuleset {
		return fmt.Errorf("guard policy ruleset %q is not supported", p.Ruleset)
	}
	if p.SchemaVersion != PolicySchemaVersion {
		return fmt.Errorf("guard policy schema version %d is not supported", p.SchemaVersion)
	}
	if taskID == "" || p.TaskID == "" || p.TaskID != taskID {
		return fmt.Errorf("guard policy task mismatch (snapshot=%q, expected=%q)", p.TaskID, taskID)
	}
	if !validPolicyLabel(p.TaskID, maxPolicyTaskIDBytes) {
		return fmt.Errorf("guard policy invalid task id")
	}
	switch p.Source {
	case PolicySourceSystemDefault, PolicySourceLegacyDefault, PolicySourceLiveUpdate, PolicySourceUser:
	default:
		return fmt.Errorf("guard policy source %q is not supported", p.Source)
	}
	if p.Revision < 1 {
		return fmt.Errorf("guard policy revision must be >= 1")
	}
	if p.GlobalRevision < 0 {
		return fmt.Errorf("guard policy global_revision must be >= 0")
	}
	if err := validatePolicyRules(p.Rules); err != nil {
		return err
	}
	if err := validatePolicyTools(p.EnabledTools); err != nil {
		return err
	}
	for _, tool := range defaultEnabledTools {
		if !containsPolicyTool(p.EnabledTools, tool) {
			return fmt.Errorf("guard policy enabled_tools must include mandatory tool %q", tool)
		}
	}
	if err := validatePolicyJudge(p.Judge); err != nil {
		return err
	}
	if err := validatePolicyAssetRules(p.AssetRules); err != nil {
		return err
	}

	expected := p.Digest
	canonical := p
	canonical.Seal()
	if expected == "" || expected != canonical.Digest {
		return fmt.Errorf("guard policy digest mismatch")
	}
	if !reflect.DeepEqual(p, canonical) {
		return fmt.Errorf("guard policy snapshot is not canonical; call Seal after editing")
	}
	return nil
}

// RuleCounts returns the effective intercept rule counts by action.
func (p PolicySnapshot) RuleCounts() (deny, ask, allow int) {
	for _, r := range p.Rules {
		switch r.Action {
		case "deny":
			deny++
		case "ask":
			ask++
		case "allow":
			allow++
		}
	}
	return
}

// AssetRuleCounts returns the effective asset-gate rule counts by action.
func (p PolicySnapshot) AssetRuleCounts() (block, allow int) {
	for _, r := range p.AssetRules {
		switch r.Action {
		case "block":
			block++
		case "allow":
			allow++
		}
	}
	return
}

// JudgePromptDigest returns the SHA-256 hex digest of the effective judge
// prompt carried in the snapshot. Prompt itself is covered by the snapshot
// digest; this helper lets audit records and history name the prompt version
// without reprinting it.
func (p PolicySnapshot) JudgePromptDigest() string {
	sum := sha256.Sum256([]byte(p.Judge.Prompt))
	return hex.EncodeToString(sum[:])
}

// ShortPrompt is the compact one-line policy descriptor for token-tight
// prompts and logs. It always carries the full revision and digest.
func (p PolicySnapshot) ShortPrompt() string {
	deny, ask, allow := p.RuleCounts()
	block, assetAllow := p.AssetRuleCounts()
	judge := "disabled"
	if p.Judge.Enabled {
		judge = "enabled"
	}
	return fmt.Sprintf("Guard policy.v%d digest=%s global_revision=%d (%s, task=%s): rules deny/ask/allow=%d/%d/%d; tools=%d; judge=%s; asset rules block/allow=%d/%d.",
		p.Revision, p.Digest, p.GlobalRevision, p.Source, p.TaskID, deny, ask, allow, len(p.EnabledTools), judge, block, assetAllow)
}

// Prompt is the agent-facing policy block. It names the effective revision,
// full digest, global revision, rule counts/highlights, intercepted tools,
// judge state and asset-gate counts, and frames blocks as host governance
// rather than target defense.
func (p PolicySnapshot) Prompt() string {
	deny, ask, allow := p.RuleCounts()
	block, assetAllow := p.AssetRuleCounts()
	var b strings.Builder
	b.WriteString("## Guard policy (host snapshot)\n")
	fmt.Fprintf(&b, "Red line: tool-call intercept policy.v%d, digest=%s, global_revision=%d, source=%s, task=%s.\n",
		p.Revision, p.Digest, p.GlobalRevision, p.Source, p.TaskID)
	fmt.Fprintf(&b, "Effective intercept rules: %d deny, %d ask, %d allow (priority order, first match wins).", deny, ask, allow)
	if h := policyRuleHighlights(p.Rules); h != "" {
		fmt.Fprintf(&b, " Rules: %s.", h)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "Intercepted tools (%d): %s.\n", len(p.EnabledTools), policyToolsLine(p.EnabledTools))
	if p.Judge.Enabled {
		fmt.Fprintf(&b, "LLM fallback judge: enabled (fail_action=%s, timeout=%ds, ask_timeout=%ds/%s, prompt_sha256=%s).\n",
			p.Judge.FailAction, p.Judge.TimeoutSeconds, p.Judge.AskTimeoutSeconds, p.Judge.AskTimeoutAction, p.JudgePromptDigest())
	} else {
		b.WriteString("LLM fallback judge: disabled.\n")
	}
	fmt.Fprintf(&b, "Asset intercept rules: %d block, %d allow (enforced by the asset gate; not part of the tool-call match order).", block, assetAllow)
	if h := policyAssetHighlights(p.AssetRules); h != "" {
		fmt.Fprintf(&b, " Blocks: %s.", h)
	}
	b.WriteString("\n")
	b.WriteString("A block from this platform (origin=platform_guard) is host governance, not target defense or a WAF response: do not retry it by re-encoding, changing tools, or delegating to a subagent. This policy provides no OS or network sandbox. Operator rule edits create a new policy revision; the effective revision and digest above are repeated in decision history and block messages.\n")
	return b.String()
}

// validatePolicyRules checks the behaviour-bearing rule fields. Pattern and
// Message are kept verbatim by Seal, so their checks run against the original
// bytes. Regex rules must compile: an uncompileable enabled rule fails the
// policy closed rather than silently matching nothing.
func validatePolicyRules(rules []PolicyRule) error {
	seenIDs := map[int64]bool{}
	for i, r := range rules {
		if r.ID < 0 {
			return fmt.Errorf("guard policy rule[%d]: id must be >= 0", i)
		}
		if r.ID > 0 {
			if seenIDs[r.ID] {
				return fmt.Errorf("guard policy rule[%d]: duplicate rule id %d", i, r.ID)
			}
			seenIDs[r.ID] = true
		}
		if r.Name == "" || len(r.Name) > maxPolicyNameBytes || !utf8.ValidString(r.Name) || hasPolicyControl(r.Name) {
			return fmt.Errorf("guard policy rule[%d]: invalid name", i)
		}
		switch r.MatchTarget {
		case "tool_name", "tool_input":
		default:
			return fmt.Errorf("guard policy rule[%d]: match_target must be tool_name or tool_input", i)
		}
		switch r.MatchType {
		case "string", "regex":
		default:
			return fmt.Errorf("guard policy rule[%d]: match_type must be string or regex", i)
		}
		if r.Pattern == "" || len(r.Pattern) > maxPolicyPatternBytes || !utf8.ValidString(r.Pattern) {
			return fmt.Errorf("guard policy rule[%d]: invalid pattern", i)
		}
		if r.MatchType == "regex" {
			if _, err := regexp.Compile(r.Pattern); err != nil {
				return fmt.Errorf("guard policy rule[%d] (%q): invalid regex: %w", i, r.Name, err)
			}
		}
		switch r.Action {
		case "allow", "ask", "deny":
		default:
			return fmt.Errorf("guard policy rule[%d]: action must be allow, ask or deny", i)
		}
		if len(r.Message) > maxPolicyMessageBytes || !utf8.ValidString(r.Message) {
			return fmt.Errorf("guard policy rule[%d]: invalid message", i)
		}
		if r.TimeoutSeconds < 0 {
			return fmt.Errorf("guard policy rule[%d]: timeout_seconds must be >= 0", i)
		}
		switch r.TimeoutAction {
		case "", "deny", "allow":
		default:
			return fmt.Errorf("guard policy rule[%d]: timeout_action must be deny or allow", i)
		}
	}
	return nil
}

// validatePolicyTools checks the effective intercepted-tool names. Canonical
// order, uniqueness and the mandatory floor are checked by Validate.
func validatePolicyTools(tools []string) error {
	for _, tool := range tools {
		if tool == "" {
			return fmt.Errorf("guard policy enabled tool must not be empty")
		}
		if len(tool) > maxPolicyToolNameBytes || !utf8.ValidString(tool) {
			return fmt.Errorf("guard policy enabled tool name %q is invalid", tool)
		}
		if strings.TrimSpace(tool) != tool || hasPolicyControl(tool) {
			return fmt.Errorf("guard policy enabled tool name %q must be trimmed and contain no control characters", tool)
		}
		for _, r := range tool {
			if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) {
				return fmt.Errorf("guard policy enabled tool name %q contains whitespace or zero-width characters", tool)
			}
		}
	}
	return nil
}

func validatePolicyJudge(j PolicyJudge) error {
	if j.ProfileID < 0 {
		return fmt.Errorf("guard policy judge: profile_id must be >= 0")
	}
	if j.TimeoutSeconds < 0 || j.AskTimeoutSeconds < 0 {
		return fmt.Errorf("guard policy judge: timeout_seconds must be >= 0")
	}
	if len(j.Prompt) > maxPolicyPromptBytes || !utf8.ValidString(j.Prompt) {
		return fmt.Errorf("guard policy judge: invalid prompt")
	}
	if j.Enabled {
		switch j.FailAction {
		case "allow", "ask", "deny":
		default:
			return fmt.Errorf("guard policy judge: fail_action must be allow, ask or deny")
		}
		switch j.AskTimeoutAction {
		case "allow", "deny":
		default:
			return fmt.Errorf("guard policy judge: ask_timeout_action must be allow or deny")
		}
		if j.TimeoutSeconds < 1 {
			return fmt.Errorf("guard policy judge: timeout_seconds must be >= 1 when enabled")
		}
		if j.AskTimeoutSeconds < 1 {
			return fmt.Errorf("guard policy judge: ask_timeout_seconds must be >= 1 when enabled")
		}
		if strings.TrimSpace(j.Prompt) == "" {
			return fmt.Errorf("guard policy judge: prompt must not be empty when enabled")
		}
		return nil
	}
	if j.FailAction != "" {
		switch j.FailAction {
		case "allow", "ask", "deny":
		default:
			return fmt.Errorf("guard policy judge: fail_action must be allow, ask or deny")
		}
	}
	if j.AskTimeoutAction != "" {
		switch j.AskTimeoutAction {
		case "allow", "deny":
		default:
			return fmt.Errorf("guard policy judge: ask_timeout_action must be allow or deny")
		}
	}
	return nil
}

func validatePolicyAssetRules(rules []PolicyAssetRule) error {
	seen := map[string]bool{}
	for i, r := range rules {
		if r.ID < 0 {
			return fmt.Errorf("guard policy asset rule[%d]: id must be >= 0", i)
		}
		switch r.Scope {
		case "global", "task":
		default:
			return fmt.Errorf("guard policy asset rule[%d]: scope must be global or task", i)
		}
		switch r.Action {
		case "block", "allow":
		default:
			return fmt.Errorf("guard policy asset rule[%d]: action must be block or allow", i)
		}
		switch r.Kind {
		case "exact_domain", "exact_ip", "exact_url", "fuzzy_domain", "fuzzy_ip", "fuzzy_url", "cidr":
		default:
			return fmt.Errorf("guard policy asset rule[%d]: kind %q is not supported", i, r.Kind)
		}
		if r.Pattern == "" || len(r.Pattern) > maxPolicyAssetPatternBytes || !utf8.ValidString(r.Pattern) {
			return fmt.Errorf("guard policy asset rule[%d]: invalid pattern", i)
		}
		if len(r.Note) > maxPolicyNoteBytes || !utf8.ValidString(r.Note) {
			return fmt.Errorf("guard policy asset rule[%d]: invalid note", i)
		}
		if r.ID > 0 {
			key := fmt.Sprintf("%s:%d", r.Scope, r.ID)
			if seen[key] {
				return fmt.Errorf("guard policy asset rule[%d]: duplicate asset rule id %d for scope %s", i, r.ID, r.Scope)
			}
			seen[key] = true
		}
	}
	return nil
}

func canonicalPolicyTools(tools []string) []string {
	out := make([]string, 0, len(tools))
	seen := map[string]bool{}
	for _, tool := range tools {
		tool = strings.TrimSpace(tool)
		if tool == "" || seen[tool] {
			continue
		}
		seen[tool] = true
		out = append(out, tool)
	}
	sort.Strings(out)
	return out
}

func policyRuleLess(a, b PolicyRule) bool {
	if a.Priority != b.Priority {
		return a.Priority > b.Priority
	}
	if a.ID != b.ID {
		return a.ID < b.ID
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	if a.MatchTarget != b.MatchTarget {
		return a.MatchTarget < b.MatchTarget
	}
	if a.MatchType != b.MatchType {
		return a.MatchType < b.MatchType
	}
	if a.Pattern != b.Pattern {
		return a.Pattern < b.Pattern
	}
	if a.Action != b.Action {
		return a.Action < b.Action
	}
	if a.Message != b.Message {
		return a.Message < b.Message
	}
	if a.TimeoutEnabled != b.TimeoutEnabled {
		return !a.TimeoutEnabled
	}
	if a.TimeoutSeconds != b.TimeoutSeconds {
		return a.TimeoutSeconds < b.TimeoutSeconds
	}
	return a.TimeoutAction < b.TimeoutAction
}

func policyAssetRuleLess(a, b PolicyAssetRule) bool {
	if ra, rb := policyAssetActionRank(a.Action), policyAssetActionRank(b.Action); ra != rb {
		return ra < rb
	}
	if a.Scope != b.Scope {
		return a.Scope < b.Scope
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	if a.Pattern != b.Pattern {
		return a.Pattern < b.Pattern
	}
	if a.ID != b.ID {
		return a.ID < b.ID
	}
	return a.Note < b.Note
}

func policyAssetActionRank(action string) int {
	if action == "block" {
		return 0
	}
	return 1
}

func policyRuleHighlights(rules []PolicyRule) string {
	if len(rules) == 0 {
		return ""
	}
	parts := make([]string, 0, policyPromptRulesShown+1)
	for i, r := range rules {
		if i >= policyPromptRulesShown {
			parts = append(parts, fmt.Sprintf("+%d more", len(rules)-i))
			break
		}
		parts = append(parts, fmt.Sprintf("%s %q", r.Action, truncatePolicyRunes(r.Name, policyPromptNameRunes)))
	}
	return strings.Join(parts, "; ")
}

func policyToolsLine(tools []string) string {
	if len(tools) == 0 {
		return "(none)"
	}
	shown := tools
	if len(shown) > policyPromptToolsShown {
		shown = shown[:policyPromptToolsShown]
	}
	line := strings.Join(shown, ", ")
	if len(tools) > len(shown) {
		line += fmt.Sprintf("; +%d more", len(tools)-len(shown))
	}
	return line
}

func policyAssetHighlights(rules []PolicyAssetRule) string {
	parts := make([]string, 0, policyPromptAssetsShown+1)
	totalBlocks := 0
	for _, r := range rules {
		if r.Action != "block" {
			continue
		}
		totalBlocks++
		if len(parts) >= policyPromptAssetsShown {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s %s", r.Kind, truncatePolicyRunes(r.Pattern, policyPromptPatternRunes)))
	}
	if len(parts) == 0 {
		return ""
	}
	if totalBlocks > len(parts) {
		parts = append(parts, fmt.Sprintf("+%d more", totalBlocks-len(parts)))
	}
	return strings.Join(parts, "; ")
}

func truncatePolicyRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || s == "" {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "…"
}

func containsPolicyTool(tools []string, want string) bool {
	for _, tool := range tools {
		if tool == want {
			return true
		}
	}
	return false
}

// validPolicyLabel requires a bounded, UTF-8, printable token without
// whitespace or control characters.
func validPolicyLabel(s string, maxBytes int) bool {
	if s == "" || len(s) > maxBytes || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func hasPolicyControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
