package agent

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"obsidra/db"
)

const (
	// maxActiveEscalationIntents caps how many escalation intents may be open or
	// running at once, so one finding's follow-ups cannot take the whole pool.
	maxActiveEscalationIntents = 2
	// maxActiveIntentsPerClass caps concurrent intents on one vulnerability class
	// while the canonical coverage matrix still has pending classes.
	maxActiveIntentsPerClass = 2
	// maxEscalationAttemptsPerFinding allows sequential depth attempts after a
	// negative result, each with a materially new hypothesis.
	maxEscalationAttemptsPerFinding = 3
	// maxActiveLowYieldIntents keeps cheap-but-low-payout classes from taking
	// over the active worker pool.
	maxActiveLowYieldIntents = 1
	// maxLowYieldAttemptsPerClass caps non-chain attempts per low-yield class
	// per task; escalation/follow-up/exploit intents are exempt because they
	// are depth work on a concrete lead.
	maxLowYieldAttemptsPerClass = 4
)

// activeIntentSnapshot is the minimal view of the open/running intents used by
// the dispatch_balance overview block and the planner dispatch guard.
type activeIntentSnapshot struct {
	total          int
	byClass        map[string]int
	byCanon        map[string][]int64
	escByFinding   map[int64]int64
	escTotal       int
	lowYieldActive int
	lowYieldTotal  map[string]int
}

// allIntentNodes pages through every intent instead of relying on a fixed
// newest-N window. Guards and checkpoint boards must not silently lose active
// work once a task has produced more intents than the page size.
func (t *ToolSet) allIntentNodes() []*db.Node {
	return t.allNodesOfKind(db.KindIntent)
}

func (t *ToolSet) allNodesOfKind(kind string) []*db.Node {
	if t == nil || t.ts == nil {
		return nil
	}
	var out []*db.Node
	var before int64
	for {
		page, more, err := t.ts.ListByKindPage(kind, before, 500)
		if err != nil || len(page) == 0 {
			break
		}
		out = append(out, page...)
		if !more {
			break
		}
		before = page[len(page)-1].ID
	}
	return out
}

func (t *ToolSet) activeIntentSnapshot() *activeIntentSnapshot {
	if t == nil || t.ts == nil {
		return nil
	}
	nodes := t.allIntentNodes()
	s := &activeIntentSnapshot{
		byClass:       map[string]int{},
		byCanon:       map[string][]int64{},
		escByFinding:  map[int64]int64{},
		lowYieldTotal: map[string]int{},
	}
	for _, n := range nodes {
		if n == nil || n.Kind != db.KindIntent {
			continue
		}
		if n.State == "deleted" {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		summary, _ := p["summary"].(string)
		class, _ := db.IntentClassOf(p, summary)
		if class == "" {
			class = "unclassified"
		}
		kind, _ := p["kind"].(string)
		lowYieldExempt := payloadInt64(p["escalation_finding_id"]) > 0 || payloadInt64(p["follow_up_finding_id"]) > 0 ||
			payloadInt64(p["continuation_checkpoint_id"]) > 0 || kind == "exploit" || kind == "recon" || kind == "browser"
		if db.IsLowYieldIntentClass(class) && !lowYieldExempt {
			s.lowYieldTotal[class]++
		}
		if n.State != "open" && n.State != "running" {
			continue
		}
		s.total++
		s.byClass[class]++
		if db.IsLowYieldIntentClass(class) && !lowYieldExempt {
			s.lowYieldActive++
		}
		if key, ok := db.CanonicalCoverageClass(class); ok {
			s.byCanon[key] = append(s.byCanon[key], n.ID)
		}
		if esc, ok := p["escalation_finding_id"].(float64); ok && esc > 0 {
			s.escTotal++
			if _, seen := s.escByFinding[int64(esc)]; !seen {
				s.escByFinding[int64(esc)] = n.ID
			}
		}
	}
	return s
}

// dispatchBalance is the planner-visible portfolio check: where the open/running
// intents are pointed versus which canonical risk classes the coverage matrix
// still lists as pending. warning fires when one class holds at least half of
// the active pool while pending classes remain.
func (t *ToolSet) dispatchBalance() map[string]any {
	s := t.activeIntentSnapshot()
	if s == nil {
		return nil
	}
	out := map[string]any{
		"active_total":              s.total,
		"active_by_class":           s.byClass,
		"active_escalation_intents": s.escTotal,
		"max_escalation_intents":    maxActiveEscalationIntents,
		"max_intents_per_class":     maxActiveIntentsPerClass,
		"low_yield_active":          s.lowYieldActive,
		"max_active_low_yield":      maxActiveLowYieldIntents,
		"low_yield_attempt_cap":     maxLowYieldAttemptsPerClass,
	}
	if len(s.lowYieldTotal) > 0 {
		out["low_yield_total_by_class"] = s.lowYieldTotal
	}
	if len(s.escByFinding) > 0 {
		esc := map[string]int64{}
		for fid, iid := range s.escByFinding {
			esc[fmt.Sprintf("%d", fid)] = iid
		}
		out["escalation_intent_by_finding"] = esc
	}
	m := t.coverageMatrixForTask()
	if m == nil {
		return out
	}
	out["pending_classes"] = len(m.Pending)
	out["pending_sample"] = classSample(m.Pending, 12)
	topClass, topCount := "", 0
	for c, n := range s.byClass {
		if c == "unclassified" {
			continue
		}
		if n > topCount || (n == topCount && c < topClass) {
			topClass, topCount = c, n
		}
	}
	if topCount > 0 {
		out["top_class"] = topClass
		out["top_class_count"] = topCount
	}
	if len(m.Pending) > 0 && s.total >= 3 && topCount*2 >= s.total && topClass != "" {
		out["warning"] = fmt.Sprintf("CONVERGENCE: %d of %d open/running intents are on class %q while %d coverage classes are still pending (%s). The next add_intent must target a pending class, not another follow-up on this lead.",
			topCount, s.total, topClass, len(m.Pending), strings.Join(classSample(m.Pending, 10), ", "))
	}
	return out
}

func classSample(classes []string, n int) []string {
	if n <= 0 || len(classes) == 0 {
		return []string{}
	}
	if len(classes) < n {
		n = len(classes)
	}
	out := make([]string, n)
	copy(out, classes[:n])
	return out
}

// plannerDispatchGuard enforces the anti-tunnel caps for planner-issued intents.
// Only the planner path is gated: main-agent / legacy callers pass through.
//
//   - escalation intents: one open/running per finding and at most
//     maxActiveEscalationIntents in total;
//   - non-escalation intents: while the canonical coverage matrix still has
//     pending classes, an intent on an already-covered class is refused (work a
//     pending class instead), and at most maxActiveIntentsPerClass intents may
//     be open/running on one class. Recon intents are exempt: bootstrapping a
//     new surface is not a tunnel. An exploit intent is exempt only when it is
//     linked to a finding or depth mode is active (a confirmed/primitive
//     finding exists); a triage follow-up intent is exempt.
//
// The guard fails open when the store cannot be read: it is a scheduling aid,
// not a safety boundary.
func (t *ToolSet) plannerDispatchGuard(class string, escalationFindingID, followUpFindingID, continuationCheckpointID int64, kind string) error {
	if t == nil || t.ts == nil || t.worker != "planner" {
		return nil
	}
	s := t.activeIntentSnapshot()
	if s == nil {
		return nil
	}
	if escalationFindingID > 0 {
		if id, ok := s.escByFinding[escalationFindingID]; ok {
			return fmt.Errorf("finding #%d already has an active escalation intent #%d; wait for it to settle, then reopen with a new hypothesis for another attempt", escalationFindingID, id)
		}
		if s.escTotal >= maxActiveEscalationIntents {
			return fmt.Errorf("already %d escalation intents open/running (cap %d); wait for one to settle", s.escTotal, maxActiveEscalationIntents)
		}
		if nodes, err := t.ts.ListByKind(db.KindIntent, 500); err == nil {
			attempts := 0
			for _, n := range nodes {
				if n == nil || n.Kind != db.KindIntent {
					continue
				}
				var p map[string]any
				if json.Unmarshal(n.Payload, &p) == nil && payloadInt64(p["escalation_finding_id"]) == escalationFindingID {
					attempts++
				}
			}
			if attempts >= maxEscalationAttemptsPerFinding {
				return fmt.Errorf("finding #%d already has %d escalation attempts (cap %d); record the remaining depth gap as a fact and move to a different mechanism", escalationFindingID, attempts, maxEscalationAttemptsPerFinding)
			}
		}
		return nil
	}
	if kind == "recon" || kind == "browser" || followUpFindingID > 0 || continuationCheckpointID > 0 {
		return nil
	}
	key, ok := db.CanonicalCoverageClass(class)
	if db.IsLowYieldIntentClass(class) && escalationFindingID == 0 && followUpFindingID == 0 && continuationCheckpointID == 0 && kind != "exploit" {
		capClass := class
		if ok {
			capClass = key
		}
		if s.lowYieldActive >= maxActiveLowYieldIntents {
			return fmt.Errorf("low-yield breadth cap: %d low-yield intent(s) are already open/running (cap %d); wait for them to settle or dispatch an impact-bearing class or a chain_lead escalation instead of another %q sweep",
				s.lowYieldActive, maxActiveLowYieldIntents, capClass)
		}
		if s.lowYieldTotal[class] >= maxLowYieldAttemptsPerClass {
			return fmt.Errorf("low-yield attempt cap: class %q already has %d non-chain attempts on this task (cap %d); record the negative and move to an impact-bearing class or attach a concrete chain hypothesis",
				capClass, s.lowYieldTotal[class], maxLowYieldAttemptsPerClass)
		}
	}
	if kind == "exploit" {
		if fh, err := t.ts.FindingHealthDigest(); err == nil && fh.Counts["confirmed"]+fh.Counts[db.FindingPrimitive] > 0 {
			return nil
		}
	}
	m := t.coverageMatrixForTask()
	if m == nil || len(m.Pending) == 0 {
		return nil
	}
	if !ok {
		return nil
	}
	// Only a class that is covered with NO finding behind it is closed: pending
	// classes are the queue, follow_up classes are owed work, and a covered class
	// with a reported finding is a live lead. Those stay eligible, bounded by the
	// per-class cap below. (Blocking follow_up was the bug: xxe with a
	// needs_follow_up entry was refused as "already covered" on a live run.)
	st, reported := matrixStatusAndReported(m, key)
	if st == "covered" && reported == 0 {
		return fmt.Errorf("coverage-first guard: class %q is already covered with no finding (coverage_matrix status %q) and %d canonical classes are still pending (%s); dispatch a pending class instead — record not_applicable for classes that cannot apply to this target. Retrying this class as kind=matrix/recon will be refused again; if it is a genuinely new angle on a covered class, dispatch it as kind=exploit (exempt once a confirmed/primitive finding exists) or as a follow-up on a finding (follow_up_finding_id)",
			key, st, len(m.Pending), strings.Join(classSample(m.Pending, 12), ", "))
	}
	if ids := s.byCanon[key]; len(ids) >= maxActiveIntentsPerClass {
		parts := make([]string, 0, len(ids))
		for _, id := range ids {
			parts = append(parts, fmt.Sprintf("#%d", id))
		}
		sort.Strings(parts)
		return fmt.Errorf("concentration guard: %d intents are already open/running on class %q (cap %d: %s); dispatch a pending class instead (%s)",
			len(ids), key, maxActiveIntentsPerClass, strings.Join(parts, ", "), strings.Join(classSample(m.Pending, 10), ", "))
	}
	return nil
}

func matrixStatusAndReported(m *db.CoverageMatrix, key string) (status string, reported int) {
	for _, c := range m.Classes {
		if c.Key == key {
			return c.Status, c.Reported
		}
	}
	return "", 0
}
