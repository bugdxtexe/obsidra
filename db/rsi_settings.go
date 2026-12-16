package db

import (
	"context"
	"fmt"
)

// Database keys for the RSI operator-controlled modes and pause switch.
// These live in the existing settings table so an operator can change them
// without a container restart; deployment env vars (where documented) win.
const (
	SettingRSIDreamerMode      = "rsi_dreamer_mode"
	SettingRSICriticMode       = "rsi_critic_mode"
	SettingRSIAutomationPaused = "rsi_automation_paused"
)

const (
	RSIDreamerModeOff    = "off"
	RSIDreamerModeShadow = "shadow"
	RSIDreamerModeOn     = "on"
)

const (
	RSICriticModeOff    = "off"
	RSICriticModeShadow = "shadow"
	RSICriticModeOn     = "on"
)

// NormalizeRSIDreamerMode maps an env/setting value to off|shadow|on. Unknown
// or empty values are always off: Dreamer must never be enabled by a typo.
func NormalizeRSIDreamerMode(raw string) string {
	switch lowerTrim(raw) {
	case RSIDreamerModeShadow:
		return RSIDreamerModeShadow
	case RSIDreamerModeOn:
		return RSIDreamerModeOn
	default:
		return RSIDreamerModeOff
	}
}

// NormalizeRSICriticMode maps an env/setting value to off|shadow|on. Unknown
// or empty values fall back to shadow, which records verdicts without mutating
// finding state.
func NormalizeRSICriticMode(raw string) string {
	switch lowerTrim(raw) {
	case RSICriticModeOff:
		return RSICriticModeOff
	case RSICriticModeOn:
		return RSICriticModeOn
	default:
		return RSICriticModeShadow
	}
}

// ParseRSIAutomationPaused parses the persisted pause switch. Only explicit
// truthy values pause automation; everything else (including invalid input)
// keeps the default false.
func ParseRSIAutomationPaused(raw string) bool {
	switch lowerTrim(raw) {
	case "true", "1", "yes", "on":
		return true
	default:
		return false
	}
}

func lowerTrim(raw string) string {
	// Kept local to avoid importing strings in multiple small settings files;
	// equivalent to strings.ToLower(strings.TrimSpace(raw)).
	trimmed := make([]byte, 0, len(raw))
	start, end := 0, len(raw)
	for start < end && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\n' || raw[start] == '\r') {
		start++
	}
	for end > start && (raw[end-1] == ' ' || raw[end-1] == '\t' || raw[end-1] == '\n' || raw[end-1] == '\r') {
		end--
	}
	for i := start; i < end; i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		trimmed = append(trimmed, c)
	}
	return string(trimmed)
}

// SetRSIModeSettingAudited updates a mode setting and appends its audit row in
// one transaction so a failed audit never leaves an unaudited mode change.
func (d *DB) SetRSIModeSettingAudited(ctx context.Context, key, mode, actor, reason, action string) (old string, err error) {
	if d == nil {
		return "", fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback() //nolint:errcheck
	_ = tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, key).Scan(&old)
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES($1,$2)
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, key, mode); err != nil {
		return "", err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: action, ObjectKind: "setting", ObjectID: key, Reason: reason,
		Before: map[string]any{"mode": old}, After: map[string]any{"mode": mode},
	}); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return old, nil
}
