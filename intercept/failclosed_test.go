package intercept

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"obsidra/db"
)

// closedDB returns a *db.DB whose underlying connection is already closed, so
// every query fails fast with "sql: database is closed" — no Postgres needed
// to exercise the DB-error paths (GD-7).
func closedDB(t *testing.T) *db.DB {
	t.Helper()
	sqlDB, err := sql.Open("pgx", "postgres://invalid:invalid@127.0.0.1:1/obsidra_test")
	if err != nil {
		t.Fatalf("open sql DB: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := sqlDB.Close(); err != nil {
		t.Fatalf("close sql DB: %v", err)
	}
	return &db.DB{DB: sqlDB}
}

// TestJudgeConfigDefaultsToDenyOnFailure (GD-7): when no fail_action setting is
// stored, a judge that errors or answers unparseably must deny, not allow. The
// old default ("allow") turned every judge outage into an ungated call.
func TestJudgeConfigDefaultsToDenyOnFailure(t *testing.T) {
	ic := New(closedDB(t)) // every settings read errors -> all defaults apply
	cfg := ic.judgeConfig()
	if cfg.FailAction != "deny" {
		t.Fatalf("default judge FailAction = %q, want deny", cfg.FailAction)
	}
}

// TestMatchDeniesWhenRuleLoadFails (GD-7): a database error while loading the
// rules used to degrade to "no rule matched", which the guard then allowed.
// It must surface as a deny decision the guard blocks on.
func TestMatchDeniesWhenRuleLoadFails(t *testing.T) {
	ic := New(closedDB(t))
	dec, matched := ic.Match("Bash", []byte(`{"command":"echo gd7-probe"}`))
	if !matched {
		t.Fatal("rule-load failure returned no-match; the caller would allow the call")
	}
	if dec.Action != "deny" {
		t.Fatalf("rule-load failure action = %q, want deny (decision %+v)", dec.Action, dec)
	}
	if !strings.Contains(dec.Message, "failed to load") {
		t.Fatalf("deny message does not explain the load failure: %q", dec.Message)
	}
}

// TestValidateInterceptRulePattern pins save/load regex validation: regex
// patterns must compile, non-regex patterns are not regexes and pass through.
func TestValidateInterceptRulePattern(t *testing.T) {
	if err := ValidateInterceptRulePattern("regex", "[invalid(("); err == nil {
		t.Error("invalid regex pattern was accepted")
	}
	if err := ValidateInterceptRulePattern("regex", "curl\\s+https://"); err != nil {
		t.Errorf("valid regex pattern rejected: %v", err)
	}
	if err := ValidateInterceptRulePattern("contains", "[not a regex"); err != nil {
		t.Errorf("non-regex pattern must not be regex-validated: %v", err)
	}
}

// TestJudgeFailureDefaultsToDeny is the end-to-end form of the default change:
// judge enabled, no fail_action stored, reviewer fails -> deny. An operator
// who explicitly stores fail_action=allow keeps that policy.
func TestJudgeFailureDefaultsToDeny(t *testing.T) {
	pg := testDB(t)
	ic := New(pg)
	if err := pg.SetBool(settingJudgeEnabled, true); err != nil {
		t.Fatalf("enable judge: %v", err)
	}
	if err := pg.SetSetting(settingJudgeFailAction, ""); err != nil {
		t.Fatalf("clear fail_action: %v", err)
	}
	t.Cleanup(func() {
		_ = pg.SetBool(settingJudgeEnabled, false)
		_ = pg.SetSetting(settingJudgeFailAction, "")
	})
	ctx := context.Background()
	input := []byte(`{"command":"echo gd7-judge-probe"}`)

	ic.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		return Decision{}, errors.New("model unavailable")
	})
	dec, judged := ic.Judge(ctx, "Bash", input)
	if !judged || dec.Action != "deny" {
		t.Fatalf("judge error with default fail action = (%+v, %v), want deny", dec, judged)
	}

	ic.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		return Decision{}, nil // unparseable reply
	})
	dec, judged = ic.Judge(ctx, "Bash", input)
	if !judged || dec.Action != "deny" {
		t.Fatalf("unparseable judge reply with default fail action = (%+v, %v), want deny", dec, judged)
	}

	if err := pg.SetSetting(settingJudgeFailAction, "allow"); err != nil {
		t.Fatalf("store explicit fail_action=allow: %v", err)
	}
	ic.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		return Decision{}, errors.New("model unavailable")
	})
	dec, judged = ic.Judge(ctx, "Bash", input)
	if !judged || dec.Action != "allow" {
		t.Fatalf("explicit fail_action=allow = (%+v, %v), want allow (operator choice preserved)", dec, judged)
	}
}

// TestMatchDeniesOnInvalidRegexRule (GD-7): a stored rule whose regex does not
// compile used to be silently skipped at load, leaving the call it was meant
// to judge ungated. Load must fail loudly and the match must deny.
func TestMatchDeniesOnInvalidRegexRule(t *testing.T) {
	pg := testDB(t)
	rule, err := pg.CreateInterceptRule("gd7 broken regex fixture", "tool_input", "regex", "[invalid((",
		"deny", "never fires", 950, true, false, 0, "deny")
	if err != nil {
		t.Fatalf("create broken-regex rule: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteInterceptRule(rule.ID) })

	ic := New(pg)
	dec, matched := ic.Match("Bash", []byte(`{"command":"echo gd7-regex-probe"}`))
	if !matched || dec.Action != "deny" {
		t.Fatalf("invalid stored regex = (%+v, %v), want a deny decision", dec, matched)
	}
	if !strings.Contains(dec.Message, "failed to load") {
		t.Fatalf("deny message does not explain the load failure: %q", dec.Message)
	}
}
