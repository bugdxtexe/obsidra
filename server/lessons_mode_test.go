package server

import (
	"testing"

	"obsidra/db"
)

// Lesson mode precedence: env OBSIDRA_RSI_LESSONS (when non-empty) wins, then
// the persisted rsi_lessons_mode setting, then off. Environment pinning lets a
// deploy override the DB setting; the DB setting allows an operator to enable
// shadow/inject without recreating the container.
func TestRSILessonsModePrecedence(t *testing.T) {
	// No DB: env only.
	t.Setenv("OBSIDRA_RSI_LESSONS", "inject")
	if got := (&Server{}).rsiLessonsMode(); got != "inject" {
		t.Fatalf("env inject = %q", got)
	}
	t.Setenv("OBSIDRA_RSI_LESSONS", " shadow ")
	if got := (&Server{}).rsiLessonsMode(); got != "shadow" {
		t.Fatalf("env shadow = %q", got)
	}
	t.Setenv("OBSIDRA_RSI_LESSONS", "bogus")
	if got := (&Server{}).rsiLessonsMode(); got != "off" {
		t.Fatalf("invalid env = %q, want off", got)
	}
	t.Setenv("OBSIDRA_RSI_LESSONS", "")
	if got := (&Server{}).rsiLessonsMode(); got != "off" {
		t.Fatalf("empty env without DB = %q, want off", got)
	}

	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingRSILessonsMode) })
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingRSILessonsMode)

	s := &Server{m: &Manager{pg: pg}}
	if err := pg.SetSetting(settingRSILessonsMode, "shadow"); err != nil {
		t.Fatal(err)
	}
	if got := s.rsiLessonsMode(); got != "shadow" {
		t.Fatalf("DB setting shadow = %q", got)
	}
	// Env overrides the DB setting while set.
	t.Setenv("OBSIDRA_RSI_LESSONS", "inject")
	if got := s.rsiLessonsMode(); got != "inject" {
		t.Fatalf("env must override DB setting, got %q", got)
	}
	t.Setenv("OBSIDRA_RSI_LESSONS", "")
	if err := pg.SetSetting(settingRSILessonsMode, "bogus"); err != nil {
		t.Fatal(err)
	}
	if got := s.rsiLessonsMode(); got != "off" {
		t.Fatalf("invalid DB setting = %q, want off", got)
	}
}
