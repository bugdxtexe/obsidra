// Package notify implements the IM / email delivery adapter layer for findings and bounty
// program alerts.
//
// Layering: this is a **leaf package** and depends only on the standard library. It
// knows nothing about the database and nothing about server. Channel configuration is
// passed in as map[string]any (the notification_channels.config JSONB column) and the
// content to deliver as a Message. The benefit of that split: signature computation,
// UTF-8 truncation and filter matching -- the places that really do go wrong -- can be
// unit-tested without PostgreSQL, and the host only has to orchestrate on the server
// side.
//
// Concurrency contract: Channel implementations must be **stateless**. One Channel
// instance is reused concurrently by several channel configurations (even by several
// bot instances of the same kind), so every credential is passed in through the cfg
// argument; implementations must not cache things like the webhook URL in their own
// fields.
package notify

import (
	"fmt"
	"strings"
)

// Channel kind identifiers. These values are also the legal set for
// notification_channels.kind, validated against an allowlist on the server side (same
// reasoning as findings.status: no DB CHECK, so adding a channel later stays cheap).
const (
	KindDingTalk = "dingtalk" // DingTalk custom robot
	KindFeishu   = "feishu"   // Feishu (including Lark) custom robot
	KindWeCom    = "wecom"    // WeCom group robot
	KindWebhook  = "webhook"  // Generic webhook: custom method / headers / JSON template
	KindTelegram = "telegram" // Telegram Bot API
	KindEmail    = "email"    // SMTP email
)

// Event kinds, matching notification_events.kind.
const (
	EventFindingCreated       = "finding_created"
	EventFindingStatusChanged = "finding_status_changed"
	// A bounty program gained real new in-scope assets: one event per program per poll,
	// never one per asset.
	EventProgramAssetsAdded = "program_assets_added"
	// A program newly announced on a platform.
	EventProgramNew = "program_new"
	// A paused or closed program accepts submissions again.
	EventProgramReopened = "program_reopened"
	// EventRSIAlert is an advisory RSI operating-cadence alert (alert rule fired).
	EventRSIAlert = "rsi_alert"
)

// IsProgramEvent reports whether kind is a bounty program event. Those carry no finding, so
// the finding-scoped filters and the finding detail link do not apply to them.
func IsProgramEvent(kind string) bool {
	switch kind {
	case EventProgramAssetsAdded, EventProgramNew, EventProgramReopened:
		return true
	}
	return false
}

// InitKind is the fallback for an empty kind in config.
const InitKind = KindDingTalk

// severityRank maps a finding severity to a comparable ordinal. An unknown severity
// returns 0, so any min_severity setting filters it out -- when in doubt, do not push;
// that keeps false positives from flooding the channel.
var severityRank = map[string]int{
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

// SeverityRank returns the ordinal for a severity; 0 for an unknown one.
func SeverityRank(severity string) int { return severityRank[severity] }

// normalizeSeverity maps a severity to one of the four known ratings, or "" when it is not
// one of them. Program alerts take their severity from platform data, where a value such as
// "none" is the platform's way of saying it has no rating: that is unknown, not low.
func normalizeSeverity(severity string) string {
	severity = strings.ToLower(strings.TrimSpace(severity))
	if SeverityRank(severity) == 0 {
		return ""
	}
	return severity
}

// SeverityLabel returns the emoji-tagged severity name used in message titles and card
// colours. An unknown severity is echoed back verbatim rather than invented.
func SeverityLabel(severity string) string {
	switch severity {
	case "critical":
		return "🔴 Critical"
	case "high":
		return "🟠 High"
	case "medium":
		return "🟡 Medium"
	case "low":
		return "🔵 Low"
	default:
		return severity
	}
}

// withBadge puts the severity label in front of title using format, which takes the label
// first and the title second. An item with no severity gets the bare title: formatting
// around an empty label would leave an empty "[]" or a dangling separator.
func withBadge(severity, title, format string) string {
	label := SeverityLabel(severity)
	if label == "" {
		return title
	}
	return fmt.Sprintf(format, label, title)
}

// StatusLabel renders a triage status for status-change messages.
func StatusLabel(status string) string {
	switch status {
	case "pending":
		return "Pending"
	case "in_progress":
		return "In progress"
	case "confirmed":
		return "Confirmed"
	case "resolved":
		return "Resolved"
	case "fixed":
		return "Fixed"
	case "false_positive":
		return "False positive"
	case "ignored":
		return "Ignored"
	case "duplicate":
		return "Duplicate"
	case "risk_accepted":
		return "Risk accepted"
	default:
		return status
	}
}

// AtLeast reports whether severity meets the min threshold. An empty min means no
// threshold at all, so everything passes. Note that an unknown severity has ordinal 0
// and is therefore rejected by any non-empty min (see the severityRank comment).
func AtLeast(severity, min string) bool {
	if min == "" {
		return true
	}
	return SeverityRank(severity) >= SeverityRank(min)
}
