package intercept

import (
	"net/url"
	"os"
	"strings"
	"testing"

	"obsidra/db"
)

// testDB opens a dedicated database for the intercept hardening tests. The
// settings these tests write (intercept_enabled_tools) are global, and the db,
// agent and server suites share the ordinary test database, so writing them
// there would leak into unrelated tests. A derived database name keeps this
// suite self-contained.
//
// Skips when OBSIDRA_PG_DSN is unset, the same convention as the db, agent and
// server packages.
func testDB(t *testing.T) *db.DB {
	t.Helper()
	dsn := os.Getenv("OBSIDRA_PG_DSN")
	if dsn == "" {
		t.Skip("OBSIDRA_PG_DSN is required for intercept database tests")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse OBSIDRA_PG_DSN: %v", err)
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "_intercept_it"
	pg, err := db.Open(u.String())
	if err != nil {
		t.Fatalf("open intercept test database: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	rememberScratchDSN(u.String())
	return pg
}

// mandatoryToolNames is the risk-bearing set from the requirement, not read
// from the implementation: the tools that must enter rule evaluation whatever
// the setting says.
var mandatoryToolNames = []string{
	"Bash", "WebFetch", "web_search",
	"shell_open", "shell_send",
	"Write", "Edit", "MultiEdit",
	// GD-8 (pass 2): host read tools joined the mandatory floor so operator
	// deny rules targeting them are never silently inert.
	"Read", "Grep", "LS", "Glob",
}

func saveEnabledTools(t *testing.T, pg *db.DB, raw string) {
	t.Helper()
	if err := pg.SetSetting("intercept_enabled_tools", raw); err != nil {
		t.Fatalf("save intercept_enabled_tools: %v", err)
	}
}

// TestMandatoryToolsStayInterceptedWhenTheSettingNarrowsTheList pins the floor:
// saving a shorter intercept_enabled_tools list must not silently remove Bash,
// Write, Edit and the rest from rule evaluation.
func TestMandatoryToolsStayInterceptedWhenTheSettingNarrowsTheList(t *testing.T) {
	pg := testDB(t)
	saveEnabledTools(t, pg, `["WebFetch"]`)
	i := New(pg)
	for _, tool := range mandatoryToolNames {
		if !i.IsToolEnabled(tool) {
			t.Errorf("IsToolEnabled(%q) = false after narrowing the setting; the mandatory floor must hold", tool)
		}
	}
	// A tool nobody made mandatory still follows the setting.
	if i.IsToolEnabled("traffic_search") {
		t.Error("IsToolEnabled(\"traffic_search\") = true, want false: only the saved list governs other tools")
	}
}

// TestMandatoryToolsSurviveAnEmptyOrCorruptSetting covers the two ways the
// setting can be emptied: a saved empty array and a value that is not JSON.
func TestMandatoryToolsSurviveAnEmptyOrCorruptSetting(t *testing.T) {
	pg := testDB(t)
	for _, raw := range []string{`[]`, `not-json`} {
		t.Run(raw, func(t *testing.T) {
			saveEnabledTools(t, pg, raw)
			i := New(pg)
			for _, tool := range mandatoryToolNames {
				if !i.IsToolEnabled(tool) {
					t.Errorf("IsToolEnabled(%q) = false with setting %q", tool, raw)
				}
			}
		})
	}
}

// TestGetEnabledToolsNeverOmitsAMandatoryTool pins the UI-facing list: it must
// show every tool that is actually still protected, plus whatever else the
// operator selected.
func TestGetEnabledToolsNeverOmitsAMandatoryTool(t *testing.T) {
	pg := testDB(t)
	saveEnabledTools(t, pg, `["WebFetch","Read"]`)
	i := New(pg)
	got, err := i.GetEnabledTools()
	if err != nil {
		t.Fatalf("GetEnabledTools: %v", err)
	}
	seen := map[string]bool{}
	for _, name := range got {
		seen[name] = true
	}
	for _, tool := range mandatoryToolNames {
		if !seen[tool] {
			t.Errorf("GetEnabledTools() = %v, missing mandatory tool %q", got, tool)
		}
	}
	if !seen["Read"] {
		t.Errorf("GetEnabledTools() = %v, missing the operator-selected tool Read", got)
	}
	// No duplicates while merging the floor with the saved list.
	counts := map[string]int{}
	for _, name := range got {
		counts[name]++
	}
	for name, n := range counts {
		if n > 1 {
			t.Errorf("GetEnabledTools() returned %q %d times", name, n)
		}
	}
}

// TestParseVerdictSurvivesAnEscapedToolInput is a smaller regression guard:
// rule matching runs on the raw JSON bytes, and a JSON string escape must not
// hide a pattern from a rule.
func TestRuleMatchingSeesThroughJSONStringEscapes(t *testing.T) {
	rule := compiledRule{InterceptRule: db.InterceptRule{
		MatchTarget: "tool_input",
		MatchType:   "contains",
		Pattern:     "read",
	}}
	if !ruleMatches(rule, "Bash", []byte(`{"command":"r\u0065ad /etc/shadow"}`), "") {
		t.Error("rule for \"read\" did not match a JSON-escaped \"r\\u0065ad\" input")
	}
	slash := compiledRule{InterceptRule: db.InterceptRule{
		MatchTarget: "tool_input",
		MatchType:   "contains",
		Pattern:     "/etc/shadow",
	}}
	if !ruleMatches(slash, "Read", []byte(`{"path":"\/etc\/shadow"}`), "") {
		t.Error("rule for \"/etc/shadow\" did not match a JSON-escaped path input")
	}
}

func TestRuleMatchingKeepsRawTextAndNonJSONBehavior(t *testing.T) {
	rule := compiledRule{InterceptRule: db.InterceptRule{
		MatchTarget: "tool_input",
		MatchType:   "contains",
		Pattern:     "read",
	}}
	if !ruleMatches(rule, "Bash", []byte(`{"command":"read a file"}`), "") {
		t.Error("plain text match regressed")
	}
	if ruleMatches(rule, "Bash", []byte(`{"command":"write a file"}`), "") {
		t.Error("rule matched an input that does not contain the pattern")
	}
	if !ruleMatches(rule, "Bash", []byte(`not json, read this`), "") {
		t.Error("non-JSON input must still match on its raw bytes")
	}
}
