package agent

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"obsidra/db"
	"obsidra/traffic"
)

// passiveSignalSeenState records what a completed planning round showed for one
// lead: its severity rank and whether it was an unconsumed causal lead.
type passiveSignalSeenState struct {
	rank      int
	escalated bool
}

// PassiveSignalSummary is one compact, zero-LLM vulnerability lead derived
// deterministically from recorded traffic for a declared scope host.
type PassiveSignalSummary struct {
	Key      string
	Host     string
	Severity string // high | medium | low | info
	Kind     string
	Method   string
	Template string
	Param    string
	Context  string
	Detail   string
	Count    int
	SampleID string
	// Consumed marks a high-priority causal lead already exercised by a
	// recorded wire call. Zero value = unconsumed, so a caller that does not
	// supply coverage still surfaces the lead for verification.
	Consumed bool
	// CoverageUnknown is set when the wire-call history could not be read in
	// full. Unknown coverage must not reactivate an already-exercised lead as
	// unconsumed.
	CoverageUnknown bool
}

// passiveSignalsField is the untrusted envelope field for passive traffic leads:
// route templates, parameter names, and error excerpts come from target traffic.
const passiveSignalsField = "passive_traffic_signals"

const (
	plannerMaxPassiveSignals    = 10
	unconsumedCausalDirtyStatus = "status=UNCONSUMED_CAUSAL_LEAD"
)

func passiveIsUnconsumedCausalDirty(s PassiveSignalSummary) bool {
	if !strings.EqualFold(strings.TrimSpace(s.Severity), "high") || s.Consumed || s.CoverageUnknown {
		return false
	}
	kind := strings.TrimSpace(s.Kind)
	return strings.EqualFold(kind, "DIRTY_STATE_MUTATION") ||
		strings.EqualFold(kind, "OOB_INTERACTION_CONFIRMED")
}

// prioritizePassiveSignals moves unconsumed high-priority causal leads ahead of
// generic reconnaissance leads while preserving the incoming order otherwise.
func prioritizePassiveSignals(signals []PassiveSignalSummary) []PassiveSignalSummary {
	cp := append([]PassiveSignalSummary(nil), signals...)
	sort.SliceStable(cp, func(i, j int) bool {
		return passiveIsUnconsumedCausalDirty(cp[i]) && !passiveIsUnconsumedCausalDirty(cp[j])
	})
	return cp
}

func passiveSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "high":
		return 0
	case "medium":
		return 1
	case "low":
		return 2
	default:
		return 3
	}
}

func passiveSignalKey(s PassiveSignalSummary) string {
	if k := strings.TrimSpace(s.Key); k != "" {
		return k
	}
	return s.Kind + "|" + s.Host + "|" + s.Method + "|" + s.Template + "|" + s.Param + "|" + s.Context
}

// PassiveSignalFeed holds the per-task delta state for passive traffic leads.
// A completed planning round marks the leads it rendered as seen; the next round
// shows only new or severity-escalated high/medium leads, so the planner is not
// fed the same lines every wake-up.
type PassiveSignalFeed struct {
	mu     sync.Mutex
	source func(taskID int64) []PassiveSignalSummary
	seen   map[int64]map[string]passiveSignalSeenState
}

// NewPassiveSignalFeed wraps a per-task lead source. A nil source yields a feed
// that never shows anything.
func NewPassiveSignalFeed(source func(taskID int64) []PassiveSignalSummary) *PassiveSignalFeed {
	return &PassiveSignalFeed{source: source}
}

// Block returns only NEW or severity-escalated high/medium leads for taskID
// since previous completed rounds, wrapped in a fresh untrusted data envelope.
// It also returns the leads the block actually rendered (up to
// plannerMaxPassiveSignals); pass them to MarkSeen once the round completed, so
// a failed or retried round shows them again.
func (f *PassiveSignalFeed) Block(taskID int64) (string, []PassiveSignalSummary) {
	if f == nil || f.source == nil || taskID <= 0 {
		return "", nil
	}
	all := f.source(taskID)
	if len(all) == 0 {
		return "", nil
	}
	f.mu.Lock()
	seen := f.seen[taskID]
	novel := make([]PassiveSignalSummary, 0, len(all))
	for _, s := range all {
		r := passiveSeverityRank(s.Severity)
		if r > 1 {
			continue
		}
		k := passiveSignalKey(s)
		escalated := passiveIsUnconsumedCausalDirty(s)
		if prev, ok := seen[k]; ok && prev.rank <= r && (prev.escalated || !escalated) {
			continue
		}
		novel = append(novel, s)
	}
	f.mu.Unlock()
	ordered := prioritizePassiveSignals(novel)
	// Only the leads actually rendered count as shown, so omitted leads remain
	// eligible on a subsequent round.
	shown := ordered[:min(len(ordered), plannerMaxPassiveSignals)]
	return renderPassiveSignals(ordered, newDataEnvelope()), shown
}

// MarkSeen records the leads a completed planning round showed.
func (f *PassiveSignalFeed) MarkSeen(taskID int64, shown []PassiveSignalSummary) {
	if f == nil || taskID <= 0 || len(shown) == 0 {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen == nil {
		f.seen = map[int64]map[string]passiveSignalSeenState{}
	}
	seen := f.seen[taskID]
	if seen == nil {
		seen = map[string]passiveSignalSeenState{}
		f.seen[taskID] = seen
	}
	for _, s := range shown {
		seen[passiveSignalKey(s)] = passiveSignalSeenState{
			rank:      passiveSeverityRank(s.Severity),
			escalated: passiveIsUnconsumedCausalDirty(s),
		}
	}
}

// Reset forgets what was shown for taskID (e.g. when the task restarts).
func (f *PassiveSignalFeed) Reset(taskID int64) {
	if f == nil {
		return
	}
	f.mu.Lock()
	delete(f.seen, taskID)
	f.mu.Unlock()
}

// plannerPassiveFeeds keeps per-Planner feed state without editing Planner's
// struct definition (which is outside this file's write scope). The map holds
// one entry per live planner; planners are process-lifetime objects.
var plannerPassiveFeeds sync.Map // *Planner -> *PassiveSignalFeed

// SetPassiveSignals wires the source of deterministic passive traffic signals
// shown to the planner each round. nil removes the feed (the default shows
// nothing). The source receives the PG task id.
func (p *Planner) SetPassiveSignals(fn func(taskID int64) []PassiveSignalSummary) {
	if p == nil {
		return
	}
	if fn == nil {
		plannerPassiveFeeds.Delete(p)
		return
	}
	plannerPassiveFeeds.Store(p, NewPassiveSignalFeed(fn))
}

// SetPassiveSignalFeed attaches a pre-built feed (shared state or custom source).
func (p *Planner) SetPassiveSignalFeed(feed *PassiveSignalFeed) {
	if p == nil {
		return
	}
	if feed == nil {
		plannerPassiveFeeds.Delete(p)
		return
	}
	plannerPassiveFeeds.Store(p, feed)
}

// PassiveSignalsBlock returns the new/escalated passive traffic leads for the
// planner round (empty when no feed is wired or nothing new). Call it while
// assembling the round's situational input and append the block to it.
func (p *Planner) PassiveSignalsBlock(taskID int64) (string, []PassiveSignalSummary) {
	if p == nil {
		return "", nil
	}
	v, ok := plannerPassiveFeeds.Load(p)
	if !ok {
		return "", nil
	}
	return v.(*PassiveSignalFeed).Block(taskID)
}

// MarkPassiveSignalsSeen records the leads a completed planning round showed.
// Call it only after the round finished (not when it failed or was retried).
func (p *Planner) MarkPassiveSignalsSeen(taskID int64, shown []PassiveSignalSummary) {
	if p == nil || len(shown) == 0 {
		return
	}
	if v, ok := plannerPassiveFeeds.Load(p); ok {
		v.(*PassiveSignalFeed).MarkSeen(taskID, shown)
	}
}

// passiveSignalsBlock is the ARTEX-named hook a planner.go call site can use
// directly: p.passiveSignalsBlock(taskID, env). env is accepted for source
// compatibility; a fresh envelope is used per block.
func (p *Planner) passiveSignalsBlock(taskID int64, _ dataEnvelope) (string, []PassiveSignalSummary) {
	return p.PassiveSignalsBlock(taskID)
}

// markPassiveSignalsSeen is the ARTEX-named hook a planner.go call site can use.
func (p *Planner) markPassiveSignalsSeen(taskID int64, shown []PassiveSignalSummary) {
	p.MarkPassiveSignalsSeen(taskID, shown)
}

// SummarizePassiveSignal converts one traffic lead to the planner summary.
func SummarizePassiveSignal(s traffic.PassiveSignal) PassiveSignalSummary {
	return PassiveSignalSummary{
		Key: s.Key, Host: s.Host, Severity: s.Severity, Kind: s.Kind,
		Method: s.Method, Template: s.Template, Param: s.Param, Context: s.Context,
		Detail: s.Detail, Count: s.Count, SampleID: s.SampleID,
	}
}

// SummarizePassiveSignals converts a full signal report slice.
func SummarizePassiveSignals(ss []traffic.PassiveSignal) []PassiveSignalSummary {
	if len(ss) == 0 {
		return nil
	}
	out := make([]PassiveSignalSummary, 0, len(ss))
	for _, s := range ss {
		out = append(out, SummarizePassiveSignal(s))
	}
	return out
}

// SummarizeObjectFlowReport converts producer->consumer candidates into planner
// leads. cross_actor_2xx_overlap is high (one actor got 2xx for another actor's
// object), cross_actor_untested medium; same-actor candidates stay low and are
// not rendered in the planner block. Actor labels are opaque hashes from the
// traffic report; no credentials are included.
func SummarizeObjectFlowReport(rep traffic.ObjectFlowReport) []PassiveSignalSummary {
	if len(rep.Candidates) == 0 {
		return nil
	}
	out := make([]PassiveSignalSummary, 0, len(rep.Candidates))
	for _, c := range rep.Candidates {
		sev := "low"
		switch c.Kind {
		case "cross_actor_2xx_overlap":
			sev = "high"
		case "cross_actor_untested":
			sev = "medium"
		}
		method, tmpl, _ := strings.Cut(c.ConsumerRoute, " ")
		host := c.Host
		if host == "" {
			host = rep.Host
		}
		sample := c.ConsumerSampleID
		if sample == "" {
			sample = c.ProducerSampleID
		}
		detail := fmt.Sprintf("%s -> %s consumes %s (%s); producer actor %s; consumers %s; untested %s; %s",
			c.ProducerRoute, c.ConsumerRoute, c.IDField, c.ConsumerLocation, c.ProducerActor,
			joinOrNone(c.ConsumerActors), joinOrNone(c.UntestedActors), c.NextStep)
		key := "OBJECT_FLOW|" + c.Kind + "|" + host + "|" + c.ProducerRoute + "|" + c.ConsumerRoute + "|" + c.IDField + "|" + c.ConsumerLocation + "|" + c.ProducerActor
		out = append(out, PassiveSignalSummary{
			Key: key, Host: host, Severity: sev, Kind: "object_flow",
			Method: method, Template: tmpl, Param: c.IDField, Context: c.Kind,
			Detail: detail, Count: 1, SampleID: sample,
		})
	}
	return out
}

func joinOrNone(v []string) string {
	if len(v) == 0 {
		return "none"
	}
	return strings.Join(v, ",")
}

// ScopeHostsFromTaskScopes maps a task's declared scope rows to the explicit
// host allowlist traffic.SignalOptions.Hosts expects. root_domain rows yield
// both the apex and "*.domain" (the declared scope covers its subdomains);
// subdomain/ip rows yield the host; cidr rows yield the network. company and
// keyword rows carry no host and are skipped (resolve company domains in the
// caller when needed).
func ScopeHostsFromTaskScopes(scopes []db.TaskScope) []string {
	var out []string
	for _, sc := range scopes {
		kind := strings.ToLower(strings.TrimSpace(sc.Kind))
		dom := strings.TrimSpace(sc.Domain)
		val := strings.TrimSpace(sc.Value)
		netw := strings.TrimSpace(sc.Net)
		switch kind {
		case "root_domain", "domain":
			h := dom
			if h == "" {
				h = val
			}
			if h != "" {
				out = append(out, h, "*."+h)
			}
		case "subdomain", "host", "url":
			h := val
			if h == "" {
				h = dom
			}
			if strings.Contains(h, "://") {
				if u, err := url.Parse(h); err == nil {
					h = u.Hostname()
				}
			}
			if h != "" {
				out = append(out, h)
			}
		case "ip":
			h := val
			if h == "" {
				h = netw
			}
			if h != "" {
				out = append(out, h)
			}
		case "cidr":
			if netw != "" {
				out = append(out, netw)
			} else if val != "" {
				out = append(out, val)
			}
		}
	}
	return cleanScopeHosts(out)
}

func cleanScopeHosts(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, h := range in {
		h = strings.TrimSpace(h)
		if h == "" || seen[strings.ToLower(h)] {
			continue
		}
		seen[strings.ToLower(h)] = true
		out = append(out, h)
	}
	return out
}

// NewTrafficSignalFeedSource builds the planner feed source from the traffic
// store and a per-task declared-scope host resolver (for example
// func(id int64) []string { scopes, _ := as.ListTaskScope(id); return
// ScopeHostsFromTaskScopes(scopes) }). It scans ONLY the returned hosts:
// the exchange store is host-global, so an empty host list yields no leads.
// It combines passive signal leads (including access gaps and cross-account
// object-flow leads) with producer->consumer object-flow candidates.
func NewTrafficSignalFeedSource(tr *traffic.Traffic, scopeHosts func(taskID int64) []string) func(taskID int64) []PassiveSignalSummary {
	if tr == nil || scopeHosts == nil {
		return func(int64) []PassiveSignalSummary { return nil }
	}
	return func(taskID int64) []PassiveSignalSummary {
		hosts := cleanScopeHosts(scopeHosts(taskID))
		if len(hosts) == 0 {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var out []PassiveSignalSummary
		rep, err := tr.SignalsWithOptions(ctx, traffic.SignalOptions{Hosts: hosts, Limit: 100})
		if err == nil || len(rep.Signals) > 0 {
			out = append(out, SummarizePassiveSignals(rep.Signals)...)
		}
		if ofr, oerr := tr.ObjectFlowWithOptions(ctx, traffic.ObjectFlowOptions{Hosts: hosts, Limit: 100}); oerr == nil {
			out = append(out, SummarizeObjectFlowReport(ofr)...)
		}
		return out
	}
}

func cleanPassiveLine(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if maxLen <= 0 {
		if !strings.ContainsAny(s, "\r\n") {
			return s
		}
		return strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	}
	i := 0
	runes := 0
	hasCRNL := false
	for i < len(s) && runes < maxLen {
		b := s[i]
		if b < utf8.RuneSelf {
			if b == '\r' || b == '\n' {
				hasCRNL = true
			}
			i++
		} else {
			_, size := utf8.DecodeRuneInString(s[i:])
			i += size
		}
		runes++
	}
	prefix := s[:i]
	if !hasCRNL {
		return prefix
	}
	var out strings.Builder
	out.Grow(len(prefix))
	for j := 0; j < len(prefix); j++ {
		if prefix[j] == '\r' || prefix[j] == '\n' {
			out.WriteByte(' ')
		} else {
			out.WriteByte(prefix[j])
		}
	}
	return out.String()
}

var (
	passiveRedactTokenRes = []*regexp.Regexp{
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`),
		regexp.MustCompile(`\b(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z_-]{12,}\b|\bsk-[A-Za-z0-9_-]{16,}\b`),
		regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
		regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`),
		regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{12,}\b`),
		regexp.MustCompile(`\bya29\.[A-Za-z0-9._-]{12,}\b`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\b`),
		regexp.MustCompile(`(?i)\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
		regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`),
	}
	passiveRedactKVRe     = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|api_?key|access_?key|auth_?token|refresh_?token|access_?token|session(?:_?id)?|token|credential|cookie|jwt|csrf(?:_?token)?|xsrf(?:_?token)?)=([^\s&;|,"')]+)`)
	passiveRedactQuotedRe = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|api_?key|access_?key|auth_?token|refresh_?token|access_?token|session(?:_?id)?|token|credential|cookie|jwt|csrf(?:_?token)?|xsrf(?:_?token)?)\s*[:=]\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')`)
	passiveRedactJSONRe   = regexp.MustCompile(`(?i)"([a-z0-9_-]*(?:password|passwd|pwd|secret|api_?key|access_?key|auth_?token|refresh_?token|access_?token|session(?:_?id)?|token|credential|authorization|cookie|jwt|csrf|xsrf)[a-z0-9_-]*)"\s*:\s*"(?:[^"\\]|\\.)*"`)
)

// redactPassiveText is the agent-side second line of defence: leads are already
// redacted by the traffic detectors, but anything rendered into the planner
// prompt is re-redacted before truncation.
func redactPassiveText(s string) string {
	if s == "" {
		return ""
	}
	for _, re := range passiveRedactTokenRes {
		s = re.ReplaceAllString(s, "[REDACTED]")
	}
	s = passiveRedactJSONRe.ReplaceAllString(s, `"$1":"[REDACTED]"`)
	s = passiveRedactQuotedRe.ReplaceAllString(s, "$1=[REDACTED]")
	s = passiveRedactKVRe.ReplaceAllString(s, "$1=[REDACTED]")
	return s
}

// RenderPassiveSignals formats high- and medium-severity passive traffic leads
// inside a fresh untrusted data envelope, matching the planner prompt block.
func RenderPassiveSignals(signals []PassiveSignalSummary) string {
	return renderPassiveSignals(signals, newDataEnvelope())
}

// renderPassiveSignals formats high- and medium-severity passive traffic leads
// inside the untrusted data envelope so the planner can dispatch targeted
// verification intents without burning turns scanning raw traffic.
func renderPassiveSignals(signals []PassiveSignalSummary, env dataEnvelope) string {
	if len(signals) == 0 {
		return ""
	}
	var lines []string
	omitted := 0
	anyUnconsumedCausal := false
	for _, s := range prioritizePassiveSignals(signals) {
		sev := strings.ToLower(strings.TrimSpace(s.Severity))
		if sev != "high" && sev != "medium" {
			continue
		}
		if len(lines) >= plannerMaxPassiveSignals {
			omitted++
			continue
		}
		host := cleanPassiveLine(redactPassiveText(s.Host), 128)
		method := cleanPassiveLine(redactPassiveText(s.Method), 16)
		tmpl := cleanPassiveLine(redactPassiveText(s.Template), 128)
		kind := cleanPassiveLine(redactPassiveText(s.Kind), 48)
		param := cleanPassiveLine(redactPassiveText(s.Param), 64)
		ctx := cleanPassiveLine(redactPassiveText(s.Context), 48)
		detailLimit := 160
		if passiveIsUnconsumedCausalDirty(s) {
			detailLimit = 240
		}
		detail := cleanPassiveLine(redactPassiveText(s.Detail), detailLimit)
		sample := cleanPassiveLine(redactPassiveText(s.SampleID), 64)

		var parts []string
		parts = append(parts, fmt.Sprintf("[%s] %s", sev, kind))
		if passiveIsUnconsumedCausalDirty(s) {
			anyUnconsumedCausal = true
			parts = append(parts, unconsumedCausalDirtyStatus)
			parts = append(parts, "require=verify the lead with a recorded wire call before generic reconnaissance")
		}
		if host != "" || tmpl != "" {
			parts = append(parts, strings.TrimSpace(method+" "+host+tmpl))
		}
		if param != "" {
			parts = append(parts, "param="+param)
		}
		if ctx != "" {
			parts = append(parts, "ctx="+ctx)
		}
		if detail != "" {
			parts = append(parts, detail)
		}
		if s.Count > 1 {
			parts = append(parts, fmt.Sprintf("x%d", s.Count))
		}
		if sample != "" {
			parts = append(parts, "exchange="+sample)
		}
		lines = append(lines, redactPassiveText("- "+strings.Join(parts, " | ")))
	}
	if len(lines) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Passive traffic signals on declared scope hosts (new zero-token leads from recorded traffic; verify before reporting, inspect via traffic_get or traffic_signals)]:\n")
	if anyUnconsumedCausal {
		b.WriteString("[Unconsumed high-priority causal leads (" + unconsumedCausalDirtyStatus + "): verify each with a recorded wire call or bound finding before generic reconnaissance.]\n")
	}
	b.WriteString(env.wrap(passiveSignalsField, strings.Join(lines, "\n")))
	if omitted > 0 {
		fmt.Fprintf(&b, "\n(%d more high/medium passive signal(s) omitted; call traffic_signals on a host for the full list.)", omitted)
	}
	return b.String()
}
