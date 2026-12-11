package server

import (
	"encoding/json"
	"fmt"
	"log"
	"time"

	"obsidra/db"
)

// SV-4 (pass 3): scheduler fire paths go through a persistent outbox so a crash
// between "decide to fire" and "fire" cannot lose the event. The scan enqueues
// first (deduped by trigger+event key), advances its watermark only past events
// whose fires are all enqueued, and a replay pass fires pending rows and marks
// them fired. Crash windows:
//   - between enqueue and fire: replay fires it — NOT lost (this is the fix);
//   - between fire and mark: replay may fire it once more — documented
//     at-least-once residual (fires are idempotent-ish agent runs; duplicate
//     suppression lives in the trigger queue merge modes).
//
// The db lane owns the store (schema v49: EnqueueSchedulerEvent /
// PendingSchedulerEvents / MarkSchedulerEventFired / DeleteSchedulerEvent on
// *db.DB, type db.SchedulerEvent{Key,Kind,Payload,CreatedAt}; mark stamps
// fired_at in place). The scheduler consumes it through schedulerOutboxIface
// so tests run against a fake store without PG. A nil pg (or a Scheduler built
// without one, as in unit tests) falls back to the pass-2 inline path
// (fire-then-persist, advance-on-success) — never to silent loss.

type schedulerEventRow struct {
	Key     string
	Kind    string
	Payload string
}

type schedulerOutboxIface interface {
	EnqueueSchedulerEvent(key, kind, payload string) (bool, error)
	PendingSchedulerEvents(limit int) ([]schedulerEventRow, error)
	MarkSchedulerEventFired(key string) error
	DeleteSchedulerEvent(key string) error
}

// schedulerFirePayload is everything a replay needs to re-issue a fire without
// re-deriving it from the source event (which may be gone by then).
type schedulerFirePayload struct {
	TriggerID int64  `json:"trigger_id,omitempty"`
	Kind      string `json:"kind,omitempty"`
	AgentKey  string `json:"agent_key"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	TaskID    int64  `json:"task_id"`
	Mergeable bool   `json:"mergeable"`
	TaskDesc  string `json:"task_desc"`
	TaskGoal  string `json:"task_goal"`
}

// triggerFire is one deduped fire: key = "<triggerID>:<kind>:<event identity>".
type triggerFire struct {
	Key     string
	Payload schedulerFirePayload
}

const (
	// schedulerReplayLimit bounds rows fired per replay pass so a huge backlog
	// cannot starve the tick that enqueues more.
	schedulerReplayLimit = 200
	// schedulerReplayMaxFails deletes a pending event after this many failed
	// fire attempts (agent deleted, queue permanently refusing) so one poison
	// row cannot log-and-retry forever.
	schedulerReplayMaxFails = 12
)

func encodeSchedulerFirePayload(p schedulerFirePayload) (string, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// schedulerOutboxFor returns the persistent outbox over pg (db lane, schema
// v49). Mark-on-fire stamps fired_at in place (rows are not deleted), so an
// enqueue of an already-fired key dedups to (false, nil) — dispatch treats
// that as ensured, which is exactly the crash-retry semantics SV-4 needs.
func schedulerOutboxFor(pg *db.DB) schedulerOutboxIface {
	if pg == nil {
		return nil
	}
	return dbSchedulerOutbox{pg: pg}
}

type dbSchedulerOutbox struct{ pg *db.DB }

func (o dbSchedulerOutbox) EnqueueSchedulerEvent(key, kind, payload string) (bool, error) {
	return o.pg.EnqueueSchedulerEvent(key, kind, payload)
}

func (o dbSchedulerOutbox) PendingSchedulerEvents(limit int) ([]schedulerEventRow, error) {
	rows, err := o.pg.PendingSchedulerEvents(limit)
	if err != nil {
		return nil, err
	}
	out := make([]schedulerEventRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, schedulerEventRow{Key: r.Key, Kind: r.Kind, Payload: r.Payload})
	}
	return out, nil
}

func (o dbSchedulerOutbox) MarkSchedulerEventFired(key string) error {
	return o.pg.MarkSchedulerEventFired(key)
}

func (o dbSchedulerOutbox) DeleteSchedulerEvent(key string) error {
	return o.pg.DeleteSchedulerEvent(key)
}

// startTriggeredRun is the scheduler's fire seam (fakeable in tests).
func (sc *Scheduler) startTriggeredRun(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string) bool {
	if sc.startRunFn != nil {
		return sc.startRunFn(agentKey, title, message, taskID, mergeable, taskDesc, taskGoal)
	}
	if sc.s == nil {
		return false
	}
	return sc.s.StartTriggeredRun(agentKey, title, message, taskID, mergeable, taskDesc, taskGoal)
}

// dispatchFires ensures every fire in fires will happen exactly-once-ish:
// with an outbox it enqueues them (deduped by key; a key already fired by this
// tick's replay counts as ensured without re-enqueueing); without one it fires
// inline (pass-2 behaviour). Returns false at the first fire that could not be
// ensured — callers must not advance watermarks / count attempts past it.
func (sc *Scheduler) dispatchFires(fires []triggerFire) bool {
	for _, f := range fires {
		if sc.replayedKeys[f.Key] {
			continue
		}
		if sc.outbox != nil {
			payload, err := encodeSchedulerFirePayload(f.Payload)
			if err != nil {
				log.Printf("[scheduler] encode fire %s: %v", f.Key, err)
				return false
			}
			if _, err := sc.outbox.EnqueueSchedulerEvent(f.Key, f.Payload.Kind, payload); err != nil {
				log.Printf("[scheduler] enqueue fire %s: %v", f.Key, err)
				return false
			}
			continue
		}
		p := f.Payload
		if !sc.startTriggeredRun(p.AgentKey, p.Title, p.Message, p.TaskID, p.Mergeable, p.TaskDesc, p.TaskGoal) {
			return false
		}
	}
	return true
}

// scanAdvance walks events in order, dispatching each event's fires, and
// returns the watermark advanced to: it moves past an event only when that
// event's fires were all ensured, and stops at the first failure so the event
// retries next tick (SV-4 advance-on-success, now enqueue-gated).
func scanAdvance[T any](events []T, last int64, nodeID func(T) int64, firesFor func(T) []triggerFire, dispatch func([]triggerFire) bool) int64 {
	advanced := last
	for _, e := range events {
		if fires := firesFor(e); len(fires) > 0 && !dispatch(fires) {
			break
		}
		if id := nodeID(e); id > advanced {
			advanced = id
		}
	}
	return advanced
}

// replayPendingSchedulerEvents fires pending outbox rows and marks each fired.
// Interval fires also touch last_fire here (their scan-side touch would race
// the dedup slot). A row whose fire keeps failing is deleted after
// schedulerReplayMaxFails attempts. Runs at the start of every tick (crash
// recovery, before any watermark advances) and again after the scans so
// just-enqueued fires land in the same tick.
func (sc *Scheduler) replayPendingSchedulerEvents(limit int) int {
	if sc.outbox == nil {
		return 0
	}
	if sc.replayedKeys == nil {
		sc.replayedKeys = map[string]bool{}
	}
	if sc.replayFails == nil {
		sc.replayFails = map[string]int{}
	}
	pending, err := sc.outbox.PendingSchedulerEvents(limit)
	if err != nil {
		log.Printf("[scheduler] pending outbox events: %v", err)
		return 0
	}
	fired := 0
	for _, ev := range pending {
		var p schedulerFirePayload
		if err := json.Unmarshal([]byte(ev.Payload), &p); err != nil {
			log.Printf("[scheduler] discard undecodable outbox event %s (kind %s): %v", ev.Key, ev.Kind, err)
			_ = sc.outbox.DeleteSchedulerEvent(ev.Key)
			continue
		}
		if p.Kind == "" {
			p.Kind = ev.Kind
		}
		if !sc.startTriggeredRun(p.AgentKey, p.Title, p.Message, p.TaskID, p.Mergeable, p.TaskDesc, p.TaskGoal) {
			sc.replayFails[ev.Key]++
			if sc.replayFails[ev.Key] >= schedulerReplayMaxFails {
				log.Printf("[scheduler] deleting poison outbox event %s (kind %s) after %d failed fires", ev.Key, p.Kind, sc.replayFails[ev.Key])
				_ = sc.outbox.DeleteSchedulerEvent(ev.Key)
				delete(sc.replayFails, ev.Key)
			} else {
				log.Printf("[scheduler] outbox event %s (kind %s) fire not enqueued; stays pending (attempt %d)", ev.Key, p.Kind, sc.replayFails[ev.Key])
			}
			continue
		}
		if p.Kind == "interval" && p.TriggerID > 0 && sc.pg != nil {
			if err := sc.pg.TouchTriggerFire(p.TriggerID); err != nil {
				// At-least-once residual: the row is still marked below, so the
				// interval may fire once more next slot; log loudly.
				log.Printf("[scheduler] touch trigger %d after replayed interval fire: %v", p.TriggerID, err)
			}
		}
		if err := sc.outbox.MarkSchedulerEventFired(ev.Key); err != nil {
			// Crash-window residual: fired but unmarked → replay fires once more.
			log.Printf("[scheduler] mark outbox event %s fired: %v (may re-fire once)", ev.Key, err)
			continue
		}
		sc.replayedKeys[ev.Key] = true
		delete(sc.replayFails, ev.Key)
		fired++
	}
	return fired
}

// enqueueWait is a tiny helper for tests/clock-free callers: the dedup key for
// an interval trigger's current due slot. Stable across rescans until the slot
// fires and last_fire moves.
func intervalSlotKey(triggerID int64, lastFire *time.Time) string {
	var slot int64
	if lastFire != nil {
		slot = lastFire.Unix()
	}
	return fmt.Sprintf("%d:interval:%d", triggerID, slot)
}
