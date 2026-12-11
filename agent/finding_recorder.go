package agent

import (
	"context"

	"obsidra/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
// TriageAgentEnabled switches report_finding from the legacy keyword gate to the
// LLM triager: every finding is written as pending, and the triager owns the
// status. Default false keeps existing tests/callers on the legacy behavior.
var TriageAgentEnabled bool

type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// Tool-use guidance is appended without replacing the user's editable prompt.
// It does not require capture or claim that unavailable traffic tools exist.
const findingTrafficGuidance = "\n\n**Vulnerability traffic evidence (optional)**: when calling report_finding to report a vulnerability, if you have already inspected HTTP requests/responses that you confirmed support the vulnerability conclusion, you may bind their real IDs as traffic_refs in reproduction order; host name and timestamp only narrow the candidates, they do not imply a link. For non-HTTP vulnerabilities such as TCP, or when nothing was captured or there is no exact match, omit the field or pass [], keep the other verifiable evidence (command output, logs) in evidence, and preferably say why nothing was bound. Do not guess IDs, and do not re-probe merely to fill in traffic."

func (t *ToolSet) SetFindingRecorder(r FindingRecorder) { t.findingRecorder = r }
func (w *Worker) SetCaptureEnabled(fn func() bool)      { w.captureEnabledFn = fn }
func (p *Planner) SetCaptureEnabled(fn func() bool)     { p.captureEnabledFn = fn }
func (m *MainAgent) SetCaptureEnabled(fn func() bool)   { m.captureEnabledFn = fn }
func (t *ToolSet) SetCaptureEnabled(fn func() bool)     { t.captureEnabledFn = fn }

// captureEnabled reports the injected capture state; nil resolver = allow
// (unknown capture state must not downgrade back-compat callers, AG-15).
func (t *ToolSet) captureEnabled() bool { return t.captureEnabledFn == nil || t.captureEnabledFn() }

// nonHTTPFindingClass reports classes whose proof is not HTTP traffic, so
// capture-off alone never downgrades them.
func nonHTTPFindingClass(class string) bool {
	switch db.NormalizeIntentClass(class) {
	case "tcp", "udp", "dns", "network", "port", "port-scan":
		return true
	}
	return false
}
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }
