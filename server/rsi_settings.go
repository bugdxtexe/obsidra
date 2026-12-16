package server

import (
	"context"
	"os"
	"strings"

	"obsidra/db"
)

// Operator-facing RSI mode resolution (foundation v62).
//
// Precedence mirrors the existing lesson-mode control:
//  1. a non-empty deployment env var overrides everything (deployment pinning),
//  2. otherwise the persisted settings row (operator toggle, no restart),
//  3. otherwise the safe default.
//
// Dreamer defaults to off; the critic defaults to shadow (records verdicts
// without changing finding status); automation pause defaults to false.

type rsiModeResolution struct {
	Mode        string `json:"mode"`
	Source      string `json:"source"` // env | setting | default
	EnvOverride bool   `json:"env_override"`
}

// rsiDreamerMode resolves off|shadow|on. OBSIDRA_DREAMER (non-empty) wins, then
// setting rsi_dreamer_mode, then off. Unknown values normalize to off.
func (s *Server) rsiDreamerMode(ctx context.Context) rsiModeResolution {
	_ = ctx
	if raw := strings.TrimSpace(os.Getenv("OBSIDRA_DREAMER")); raw != "" {
		return rsiModeResolution{Mode: db.NormalizeRSIDreamerMode(raw), Source: "env", EnvOverride: true}
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if raw, ok, err := s.m.pg.GetSetting(db.SettingRSIDreamerMode); err == nil && ok {
			return rsiModeResolution{Mode: db.NormalizeRSIDreamerMode(raw), Source: "setting"}
		}
	}
	return rsiModeResolution{Mode: db.RSIDreamerModeOff, Source: "default"}
}

// rsiCriticMode resolves off|shadow|on. OBSIDRA_CRITIC (non-empty) wins, then
// setting rsi_critic_mode, then shadow. Unknown values normalize to shadow.
func (s *Server) rsiCriticMode(ctx context.Context) rsiModeResolution {
	_ = ctx
	if raw := strings.TrimSpace(os.Getenv("OBSIDRA_CRITIC")); raw != "" {
		return rsiModeResolution{Mode: db.NormalizeRSICriticMode(raw), Source: "env", EnvOverride: true}
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if raw, ok, err := s.m.pg.GetSetting(db.SettingRSICriticMode); err != nil {
			// F8: unreadable mode setting fails closed (off) rather than silently shadow.
			return rsiModeResolution{Mode: db.RSICriticModeOff, Source: "setting_read_error"}
		} else if ok {
			return rsiModeResolution{Mode: db.NormalizeRSICriticMode(raw), Source: "setting"}
		}
	}
	return rsiModeResolution{Mode: db.RSICriticModeShadow, Source: "default"}
}

// rsiAutomationPaused reads the persisted global pause switch. A DB read error
// is returned so automation loops can fail safe (skip tick) rather than run
// while the pause state is unknown.
func (s *Server) rsiAutomationPaused(ctx context.Context) (bool, error) {
	_ = ctx
	if s == nil || s.m == nil || s.m.pg == nil {
		return false, nil
	}
	raw, ok, err := s.m.pg.GetSetting(db.SettingRSIAutomationPaused)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	return db.ParseRSIAutomationPaused(raw), nil
}
