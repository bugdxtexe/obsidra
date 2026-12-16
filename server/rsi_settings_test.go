package server

import (
	"context"
	"testing"

	"obsidra/db"
)

// Mode precedence: non-empty env var wins, then persisted DB setting, then the
// safe default (dreamer off; critic shadow; automation not paused).
func TestRSIDreamerModePrecedence(t *testing.T) {
	t.Setenv("OBSIDRA_DREAMER", "")
	empty := &Server{}
	if res := empty.rsiDreamerMode(context.Background()); res.Mode != "off" || res.Source != "default" || res.EnvOverride {
		t.Fatalf("no env/DB dreamer = %+v, want off/default", res)
	}
	t.Setenv("OBSIDRA_DREAMER", " shadow ")
	if res := empty.rsiDreamerMode(context.Background()); res.Mode != "shadow" || res.Source != "env" || !res.EnvOverride {
		t.Fatalf("env shadow = %+v", res)
	}
	t.Setenv("OBSIDRA_DREAMER", "bogus")
	if res := empty.rsiDreamerMode(context.Background()); res.Mode != "off" || res.Source != "env" {
		t.Fatalf("invalid env dreamer = %+v, want off/env", res)
	}
	t.Setenv("OBSIDRA_DREAMER", "")
	if res := empty.rsiDreamerMode(context.Background()); res.Mode != "off" || res.Source != "default" {
		t.Fatalf("empty env without DB = %+v, want off/default", res)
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
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SettingRSIDreamerMode) })
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SettingRSIDreamerMode)
	s := &Server{m: &Manager{pg: pg}}
	if err := pg.SetSetting(db.SettingRSIDreamerMode, "shadow"); err != nil {
		t.Fatal(err)
	}
	if res := s.rsiDreamerMode(context.Background()); res.Mode != "shadow" || res.Source != "setting" || res.EnvOverride {
		t.Fatalf("DB shadow = %+v", res)
	}
	t.Setenv("OBSIDRA_DREAMER", "on")
	if res := s.rsiDreamerMode(context.Background()); res.Mode != "on" || res.Source != "env" || !res.EnvOverride {
		t.Fatalf("env must override DB setting, got %+v", res)
	}
	t.Setenv("OBSIDRA_DREAMER", "")
	if err := pg.SetSetting(db.SettingRSIDreamerMode, "bogus"); err != nil {
		t.Fatal(err)
	}
	if res := s.rsiDreamerMode(context.Background()); res.Mode != "off" || res.Source != "setting" {
		t.Fatalf("invalid DB dreamer = %+v, want off/setting", res)
	}
}

func TestRSICriticModePrecedence(t *testing.T) {
	t.Setenv("OBSIDRA_CRITIC", "")
	empty := &Server{}
	if res := empty.rsiCriticMode(context.Background()); res.Mode != "shadow" || res.Source != "default" || res.EnvOverride {
		t.Fatalf("default critic = %+v, want shadow/default", res)
	}
	t.Setenv("OBSIDRA_CRITIC", "on")
	if res := empty.rsiCriticMode(context.Background()); res.Mode != "on" || res.Source != "env" || !res.EnvOverride {
		t.Fatalf("env critic = %+v", res)
	}
	t.Setenv("OBSIDRA_CRITIC", "bogus")
	if res := empty.rsiCriticMode(context.Background()); res.Mode != "shadow" || res.Source != "env" {
		t.Fatalf("invalid env critic = %+v, want shadow/env", res)
	}
	t.Setenv("OBSIDRA_CRITIC", "")

	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SettingRSICriticMode) })
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SettingRSICriticMode)
	s := &Server{m: &Manager{pg: pg}}
	if err := pg.SetSetting(db.SettingRSICriticMode, "off"); err != nil {
		t.Fatal(err)
	}
	if res := s.rsiCriticMode(context.Background()); res.Mode != "off" || res.Source != "setting" {
		t.Fatalf("DB critic off = %+v", res)
	}
	t.Setenv("OBSIDRA_CRITIC", "on")
	if res := s.rsiCriticMode(context.Background()); res.Mode != "on" || res.Source != "env" || !res.EnvOverride {
		t.Fatalf("env must override DB critic, got %+v", res)
	}
	t.Setenv("OBSIDRA_CRITIC", "")
	if err := pg.SetSetting(db.SettingRSICriticMode, "bogus"); err != nil {
		t.Fatal(err)
	}
	if res := s.rsiCriticMode(context.Background()); res.Mode != "shadow" || res.Source != "setting" {
		t.Fatalf("invalid DB critic = %+v, want shadow/setting", res)
	}
}

func TestRSIAutomationPaused(t *testing.T) {
	empty := &Server{}
	if paused, err := empty.rsiAutomationPaused(context.Background()); err != nil || paused {
		t.Fatalf("no DB pause = %v err=%v, want false", paused, err)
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
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SettingRSIAutomationPaused) })
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SettingRSIAutomationPaused)
	s := &Server{m: &Manager{pg: pg}}
	if err := pg.SetSetting(db.SettingRSIAutomationPaused, "true"); err != nil {
		t.Fatal(err)
	}
	if paused, err := s.rsiAutomationPaused(context.Background()); err != nil || !paused {
		t.Fatalf("DB pause true = %v err=%v, want true", paused, err)
	}
	if err := pg.SetSetting(db.SettingRSIAutomationPaused, "1"); err != nil {
		t.Fatal(err)
	}
	if paused, err := s.rsiAutomationPaused(context.Background()); err != nil || !paused {
		t.Fatalf("DB pause 1 = %v err=%v, want true", paused, err)
	}
	if err := pg.SetSetting(db.SettingRSIAutomationPaused, "false"); err != nil {
		t.Fatal(err)
	}
	if paused, err := s.rsiAutomationPaused(context.Background()); err != nil || paused {
		t.Fatalf("DB pause false = %v err=%v, want false", paused, err)
	}
}
