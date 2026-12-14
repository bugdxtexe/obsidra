// Package skill implements the skill system: named, reusable instruction packages
// the agent can invoke on demand. The format follows the agentskills.io open
// standard — a SKILL.md with YAML frontmatter (name, description, and optional
// license/compatibility fields) followed by Markdown instructions.
package skill

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
	"obsidra-sdk/llm"
	"obsidra-sdk/permission"
	"obsidra-sdk/tool"
)

// Skill is one invokable instruction package.
// Fields align with the agentskills.io specification:
//   - Name and Description are required
//   - License, Compatibility are optional standard fields
//   - WhenToUse is kept for backwards compatibility (pre-spec skills used it;
//     new skills should fold this into Description instead)
type Skill struct {
	Name          string
	Description   string
	License       string
	Compatibility string
	WhenToUse     string // legacy; new skills use Description for when-to-use
	Instructions  string
	// Category groups a skill for the index (frontmatter `category:`). It is how the model
	// narrows a 400-skill library without reading 400 descriptions.
	Category string
	// Aliases are other names this skill answers to (frontmatter `aliases:`). They are
	// written for discovery: a hunter searches "port scanning", not the tool's name.
	Aliases []string
	// DependsOn names skills this one builds on (frontmatter `depends_on:`). Loading a
	// skill without its prerequisites is the common way a procedure gets half-applied, so
	// the invocation tells the agent what else to load.
	DependsOn []string
	// MCPs names MCP servers this skill unlocks when invoked (frontmatter `mcps:`).
	// Hosts use this to reveal + unlock those servers' deferred tools on load — see
	// Registry.OnInvoke.
	MCPs []string
	// Dir is the directory that contains this skill's SKILL.md file.
	// Empty for skills loaded from sources other than the filesystem.
	Dir string
}

// Registry is a name-indexed set of skills.
type Registry struct {
	order  []string
	byName map[string]Skill
	// OnInvoke, if set, is called when a skill is invoked (before its instructions
	// are returned). Its return string is appended to the tool output — hosts use it
	// to reveal + unlock the skill's MCPs (e.g. append a deferred-tools name block
	// and add those tools to the session unlock set). Side effects (unlocking) run
	// here too.
	OnInvoke func(Skill) string
}

// NewRegistry builds a registry from skills.
func NewRegistry(skills ...Skill) *Registry {
	r := &Registry{byName: map[string]Skill{}}
	for _, s := range skills {
		r.Add(s)
	}
	return r
}

// Add registers (or replaces) a skill.
func (r *Registry) Add(s Skill) {
	if _, ok := r.byName[s.Name]; !ok {
		r.order = append(r.order, s.Name)
	}
	r.byName[s.Name] = s
}

// Get returns a skill by name, then by any declared alias. Aliases are written
// for discovery; resolving them here also lets an agent invoke the alias the
// search surfaced instead of failing with "unknown skill".
func (r *Registry) Get(name string) (Skill, bool) {
	if s, ok := r.byName[name]; ok {
		return s, true
	}
	for _, n := range r.order {
		s := r.byName[n]
		for _, alias := range s.Aliases {
			if strings.EqualFold(alias, name) {
				return s, true
			}
		}
	}
	return Skill{}, false
}

// List returns skills in registration order.
func (r *Registry) List() []Skill {
	out := make([]Skill, 0, len(r.order))
	for _, n := range r.order {
		out = append(out, r.byName[n])
	}
	return out
}

// Tool returns the Skill tool bound to this registry. Invoking it with a skill
// Listing budget: the available-skills block is regenerated every turn inside
// the Skill tool's prompt, so a large registry would inflate context on every
// request. Cap the total and clip over-long descriptions; once the budget is hit
// the remaining skills degrade to name-only (never dropped — the model must
// still be able to invoke them).
const (
	maxSkillListingChars = 20000
	maxSkillDescChars    = 500
)

// name returns that skill's instructions for the agent to follow.
func (r *Registry) Tool() tool.CoreTool {
	avail := r.index()
	return tool.Build(tool.Spec{
		Name:        "Skill",
		Description: "Invokes a named skill, a reusable procedure, and returns its step-by-step instructions for you to follow. The host class guide names the skill to load; call Skill with that exact name.",
		Prompt:      "Available skills:" + avail,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name": map[string]any{"type": "string", "description": "The skill to invoke."},
				"args": map[string]any{"type": "string", "description": "Optional additional context for the skill."},
			},
			"required": []any{"name"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				Name string `json:"name"`
				Args string `json:"args"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return tool.Result{}, err
			}
			s, ok := r.Get(in.Name)
			if !ok {
				return tool.Errorf(fmt.Sprintf("Error: unknown skill %q. Available: %s", in.Name, strings.Join(r.names(), ", "))), nil
			}
			instructions := s.Instructions
			if s.Dir != "" {
				instructions = strings.ReplaceAll(instructions, "${SKILL_DIR}", s.Dir)
			}
			// The skill's body — instructions plus any caller-supplied context. This
			// travels in an independent user message (Result.Extra) rather than the
			// tool_result, so it reads as standing guidance and so compaction can
			// re-inject it verbatim after a summary boundary (see llm.SkillInvocationMessage
			// + compaction re-injection).
			body := instructions
			if strings.TrimSpace(in.Args) != "" {
				body += "\n\n## Additional context from the caller\n\n" + in.Args
			}
			invocation := llm.SkillInvocationMessage(s.Name, s.Dir, body)

			// The tool_result itself is a short acknowledgement pointing at the
			// injected guidance message.
			ack := fmt.Sprintf("Skill %q loaded. Its instructions were added to the conversation as a separate guidance message — follow them.", s.Name)
			if prereq := r.prerequisiteLine(s); prereq != "" {
				ack += "\n" + prereq
			}
			// Host hook: reveal + unlock this skill's MCPs (and any other on-load side
			// effects). Its return text is transient disclosure (deferred-tool names are
			// re-rendered in the system prompt each turn), so it rides on the tool_result.
			if r.OnInvoke != nil {
				if extra := r.OnInvoke(s); extra != "" {
					ack += "\n\n" + extra
				}
			}
			return tool.Result{
				Content: []llm.ContentBlock{llm.TextBlock(ack)},
				Extra:   []llm.Message{invocation},
			}, nil
		},
	})
}

// canonicalSkillRef normalizes a skill reference for comparison: case-insensitive, with
// underscores treated as hyphens. The imported skills address each other in both spellings
// ("race_conditions" for `race-conditions`), and a reference that fails to resolve is worse than
// one that resolves to the wrong skill only in the sense that someone will notice later.
func canonicalSkillRef(s string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "_", "-")
}

// ResolveDependency returns the skill a dependency reference names.
func (r *Registry) ResolveDependency(name string) (Skill, bool) {
	if s, ok := r.Get(name); ok {
		return s, true
	}
	want := canonicalSkillRef(name)
	for _, s := range r.List() {
		if canonicalSkillRef(s.Name) == want {
			return s, true
		}
		if s.Dir != "" && canonicalSkillRef(filepath.Base(s.Dir)) == want {
			return s, true
		}
	}
	return Skill{}, false
}

// Dependencies splits a skill's declared dependencies into the ones this registry can load and
// the ones it cannot. The unresolved list exists so a host can report bad data instead of the
// agent silently missing a prerequisite.
func (r *Registry) Dependencies(s Skill) (resolved []Skill, unresolved []string) {
	seen := map[string]bool{}
	for _, name := range s.DependsOn {
		key := canonicalSkillRef(name)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		dep, ok := r.ResolveDependency(name)
		switch {
		case !ok:
			unresolved = append(unresolved, name)
		case canonicalSkillRef(dep.Name) == canonicalSkillRef(s.Name):
			// A skill that lists itself teaches nothing; drop it rather than telling the
			// agent to load what it just loaded.
		default:
			resolved = append(resolved, dep)
		}
	}
	return resolved, unresolved
}

func (r *Registry) prerequisiteLine(s Skill) string {
	resolved, _ := r.Dependencies(s)
	if len(resolved) == 0 {
		return ""
	}
	names := make([]string, 0, len(resolved))
	for _, dep := range resolved {
		names = append(names, dep.Name)
	}
	sort.Strings(names)
	return "Prerequisites this skill builds on, load them as well: " + strings.Join(names, ", ") + "."
}

func (r *Registry) names() []string {
	out := append([]string(nil), r.order...)
	sort.Strings(out)
	return out
}

// maxSkillIndexChars bounds the category index that rides in the Skill tool prompt on every
// request. The index lists categories and a few example skills, not every skill: 394
// descriptions do not fit in a prompt, and the flat listing that tried left 88 percent of the
// library name-only.
const maxSkillIndexChars = 4000

// maxCategoryExamples is how many skill names one category line carries.
const maxCategoryExamples = 6

// uncategorized is the bucket for a skill without a category frontmatter field.
const uncategorized = "uncategorized"

// index renders the compact category index used by the Skill tool prompt. Each line gives the
// category, how many skills it holds and a few examples, which is enough for the model to
// decide where to look instead of guessing at a bare name.
func (r *Registry) index() string {
	type bucket struct {
		names []string
		count int
	}
	byCategory := map[string]*bucket{}
	for _, s := range r.List() {
		cat := strings.TrimSpace(s.Category)
		if cat == "" {
			cat = uncategorized
		}
		b := byCategory[cat]
		if b == nil {
			b = &bucket{}
			byCategory[cat] = b
		}
		b.count++
		if len(b.names) < maxCategoryExamples {
			b.names = append(b.names, s.Name)
		}
	}
	categories := make([]string, 0, len(byCategory))
	for cat := range byCategory {
		categories = append(categories, cat)
	}
	sort.Strings(categories)

	var b strings.Builder
	b.WriteString("\nCategories (load one with Skill using its exact name):")
	for _, cat := range categories {
		bk := byCategory[cat]
		line := "\n- " + cat + " (" + strconv.Itoa(bk.count) + "): " + strings.Join(bk.names, ", ")
		if bk.count > len(bk.names) {
			line += ", ..."
		}
		if b.Len()+len(line) > maxSkillIndexChars {
			break
		}
		b.WriteString(line)
	}
	return b.String()
}

// SearchTool returns the skill_search tool: keyword lookup over names, categories and
// descriptions. It exists because the index cannot carry every description, and because a bare
// name is a poor trigger for a model that has never seen the skill.
func (r *Registry) SearchTool() tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "skill_search",
		Description: "Search the skills library by keyword and return the matching skills with their descriptions. Use it before Skill when you are not certain which skill covers a task, or when the task spans a topic the category index only hints at.",
		Prompt:      "Available skills:" + r.index(),
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query":    map[string]any{"type": "string", "description": "What you need the skill for, for example \"race condition in a coupon redemption\" or \"vhost fuzzing\"."},
				"category": map[string]any{"type": "string", "description": "Optional: restrict the search to one category from the index."},
				"limit":    map[string]any{"type": "integer", "description": "How many matches to return, default 5, maximum 15."},
			},
			"required": []any{"query"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				Query    string `json:"query"`
				Category string `json:"category"`
				Limit    int    `json:"limit"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return tool.Result{}, err
			}
			limit := in.Limit
			if limit <= 0 {
				limit = 5
			}
			if limit > 15 {
				limit = 15
			}
			matches := r.Search(in.Query, in.Category, limit)
			if len(matches) == 0 {
				return tool.Text("No skill matched " + strconv.Quote(strings.TrimSpace(in.Query)) +
					". Try a broader query, a category name, or a tool name." + r.index()), nil
			}
			var b strings.Builder
			for _, m := range matches {
				desc := m.Description
				if desc == "" {
					desc = m.WhenToUse
				}
				if len(desc) > maxSkillDescChars {
					desc = desc[:maxSkillDescChars] + "..."
				}
				cat := m.Category
				if cat == "" {
					cat = uncategorized
				}
				b.WriteString("\n- " + m.Name + " (" + cat + "): " + desc)
			}
			return tool.Text("Matching skills, load one with Skill:" + b.String()), nil
		},
	})
}

// Search ranks skills against a free-text query. Matching is on stemmed words so "inbox" finds
// "inboxes" and "create" finds "creating", and each matched word is weighted by how rare it is
// in the library: a word every skill mentions ("target") must not outrank a word only one skill
// mentions ("naabu"). Name hits still dominate, because the model often knows the name.
func (r *Registry) Search(query, category string, limit int) []Skill {
	terms := searchTerms(query)
	if len(terms) == 0 {
		return nil
	}
	// Cap here as well as in the tool: a caller that passes a huge limit must not be able to
	// pull the whole library into one result.
	if limit <= 0 || limit > 15 {
		limit = 15
	}
	cat := strings.ToLower(strings.TrimSpace(category))
	all := r.List()

	// Document frequency per stemmed term, over the fields the model can see.
	docs := make([]map[string]bool, len(all))
	df := map[string]int{}
	for i, sk := range all {
		words := map[string]bool{}
		for _, w := range searchTerms(sk.Name + " " + strings.Join(sk.Aliases, " ") + " " + sk.Description + " " + sk.WhenToUse + " " + sk.Category) {
			words[w] = true
		}
		docs[i] = words
		for w := range words {
			df[w]++
		}
	}
	idf := func(term string) float64 {
		d := df[term]
		if d == 0 {
			return 0
		}
		return 1 + math.Log(float64(len(all))/float64(d))
	}

	type scored struct {
		skill Skill
		score float64
	}
	var out []scored
	for i, sk := range all {
		if cat != "" {
			sc := strings.ToLower(strings.TrimSpace(sk.Category))
			if sc == "" {
				sc = uncategorized
			}
			if sc != cat {
				continue
			}
		}
		name := strings.ToLower(sk.Name)
		score := 0.0
		for _, t := range terms {
			switch {
			case name == t:
				score += 100
			case strings.Contains(name, t):
				score += 40
			}
			// Aliases are declared for discovery, so a hit on one is nearly as strong as a
			// name hit. Without this, the synonyms authors wrote never reach the model.
			for _, alias := range sk.Aliases {
				a := strings.ToLower(strings.TrimSpace(alias))
				switch {
				case a == t:
					score += 90
				case strings.Contains(a, t):
					score += 30
				}
			}
			if docs[i][t] {
				score += 10 * idf(t)
			}
		}
		if score > 0 {
			out = append(out, scored{skill: sk, score: score})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].score != out[j].score {
			return out[i].score > out[j].score
		}
		if len(out[i].skill.Description) != len(out[j].skill.Description) {
			return len(out[i].skill.Description) < len(out[j].skill.Description)
		}
		return out[i].skill.Name < out[j].skill.Name
	})
	if limit > len(out) {
		limit = len(out)
	}
	matches := make([]Skill, 0, limit)
	for _, sc := range out[:limit] {
		matches = append(matches, sc.skill)
	}
	return matches
}

// searchTerms splits text into lowercase stemmed terms, dropping stop words and single letters.
// Stemming is deliberately crude: a possessive, then a gerund or past tense, then a plural, which
// is enough to match "inboxes" with "inbox" and "creating" with "create" without a dependency.
func searchTerms(text string) []string {
	stop := map[string]bool{"a": true, "an": true, "the": true, "how": true, "do": true, "i": true,
		"to": true, "for": true, "in": true, "on": true, "of": true, "and": true, "or": true,
		"is": true, "it": true, "this": true, "that": true, "with": true, "my": true, "we": true,
		"can": true, "should": true, "test": true, "testing": true, "check": true, "find": true,
		"use": true, "using": true, "need": true, "want": true, "get": true, "into": true}
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	}) {
		w := stemWord(f)
		if len(w) < 2 || stop[w] || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// stemWord reduces a word to a comparable stem. Order matters: the gerund suffix has to go
// before the plural, otherwise "creating" would only lose its "s".
func stemWord(w string) string {
	w = strings.TrimSuffix(w, "'s")
	if len(w) > 5 {
		for _, suf := range []string{"ing", "ed"} {
			if strings.HasSuffix(w, suf) {
				w = strings.TrimSuffix(w, suf)
				break
			}
		}
	}
	if len(w) > 3 {
		switch {
		case strings.HasSuffix(w, "ies"):
			w = strings.TrimSuffix(w, "ies") + "y"
		case strings.HasSuffix(w, "es"):
			w = strings.TrimSuffix(w, "es")
		case strings.HasSuffix(w, "s"):
			w = strings.TrimSuffix(w, "s")
		}
	}
	return w
}

// LoadDir loads skills from a directory. Each skill is a subdirectory containing
// SKILL.md (or a bare .md file) with YAML frontmatter following the agentskills.io
// specification (name, description, and optional license/compatibility fields).
func LoadDir(dir string) (*Registry, error) {
	r := NewRegistry()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		var path string
		switch {
		case e.IsDir():
			p := filepath.Join(dir, e.Name(), "SKILL.md")
			if _, statErr := os.Stat(p); statErr == nil {
				path = p
			}
		case strings.HasSuffix(e.Name(), ".md"):
			path = filepath.Join(dir, e.Name())
		}
		if path == "" {
			continue
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			continue
		}
		s := parse(string(data))
		if s.Name == "" {
			s.Name = strings.TrimSuffix(e.Name(), ".md")
		}
		if e.IsDir() {
			s.Dir = filepath.Join(dir, e.Name())
		} else {
			s.Dir = dir
		}
		r.Add(s)
	}
	return r, nil
}

// frontmatter is the YAML head of a SKILL.md. Recognised keys follow the
// agentskills.io specification (name, description, license, compatibility);
// whenToUse / when_to_use and mcps / mcp are accepted for compatibility.
type frontmatter struct {
	Name          string       `yaml:"name"`
	Category      string       `yaml:"category"`
	Description   string       `yaml:"description"`
	License       string       `yaml:"license"`
	Compatibility string       `yaml:"compatibility"`
	WhenToUse     string       `yaml:"whenToUse"`
	WhenToUseUS   string       `yaml:"when_to_use"`
	Aliases       stringOrList `yaml:"aliases"`
	DependsOn     stringOrList `yaml:"depends_on"`
	MCPs          stringOrList `yaml:"mcps"`
	MCP           stringOrList `yaml:"mcp"`
}

// parse extracts YAML frontmatter and body from a SKILL.md file using a real
// YAML parser (multi-line values, quoted colons, block/flow lists all work).
// Malformed frontmatter degrades gracefully: the fields stay empty and the body
// still loads, so a bad header never drops the whole skill.
func parse(s string) Skill {
	var sk Skill
	body := s
	if strings.HasPrefix(s, "---") {
		rest := strings.TrimLeft(strings.TrimPrefix(s, "---"), "\r\n")
		if i := strings.Index(rest, "\n---"); i >= 0 {
			head := rest[:i]
			body = strings.TrimLeft(rest[i+len("\n---"):], "-\r\n")
			var fm frontmatter
			if err := yaml.Unmarshal([]byte(head), &fm); err == nil {
				sk.Name = fm.Name
				sk.Category = strings.TrimSpace(fm.Category)
				sk.Description = fm.Description
				sk.License = fm.License
				sk.Compatibility = fm.Compatibility
				sk.WhenToUse = fm.WhenToUse
				if sk.WhenToUse == "" {
					sk.WhenToUse = fm.WhenToUseUS
				}
				sk.Aliases = fm.Aliases
				sk.DependsOn = fm.DependsOn
				sk.MCPs = fm.MCPs
				if sk.MCPs == nil {
					sk.MCPs = fm.MCP
				}
			}
		}
	}
	sk.Instructions = strings.TrimSpace(body)
	return sk
}

// stringOrList accepts a frontmatter value written either as a scalar
// ("a" or "a, b") or as a YAML list ([a, b] / block form) and normalises it to a
// trimmed, non-empty []string.
type stringOrList []string

func (s *stringOrList) UnmarshalYAML(value *yaml.Node) error {
	var str string
	if err := value.Decode(&str); err == nil {
		*s = parseList(str)
		return nil
	}
	var list []string
	if err := value.Decode(&list); err == nil {
		out := make([]string, 0, len(list))
		for _, p := range list {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			*s = out
		}
		return nil
	}
	return nil // unparseable → leave nil rather than fail the whole skill
}

// parseList splits a scalar list value ("a, b" or "[a, b]", quotes optional).
func parseList(v string) []string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "[")
	v = strings.TrimSuffix(v, "]")
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(strings.Trim(p, `"' `)); p != "" {
			out = append(out, p)
		}
	}
	return out
}
