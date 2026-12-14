package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra-sdk/llm"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/llmpool"
)

const seatLockTestMessage = `openai: status 409: {"error":{"code":"machine_locked","message":"seat is in use"}}`

func seatLockTestErr() error { return errors.New(seatLockTestMessage) }

func messageText(m llm.Message) string {
	var sb strings.Builder
	for _, b := range m.Content {
		sb.WriteString(b.Text)
	}
	return sb.String()
}

func TestIsSeatLockedError(t *testing.T) {
	t.Parallel()
	positive := []string{
		seatLockTestMessage,
		`openai: status 409: seat is in use`,
		`gateway: machine_locked`,
		`openai: status 409: SEAT IS IN USE (Machine_Locked)`,
	}
	for _, message := range positive {
		if !isSeatLockedError(errors.New(message)) {
			t.Errorf("expected seat-lock classification for %q", message)
		}
	}
	negative := []string{
		`openai: status 409: conflict`,
		`openai: status 400: invalid request`,
		`openai: status 402: insufficient_quota`,
		`openai: status 429: rate limit exceeded`,
		`dial tcp: connection reset by peer`,
	}
	for _, message := range negative {
		if isSeatLockedError(errors.New(message)) {
			t.Errorf("unexpected seat-lock classification for %q", message)
		}
	}
	if isSeatLockedError(nil) {
		t.Error("nil error must not be classified as a seat lock")
	}
}

func TestIsRetryableStreamErrorSeatLockAndSDKRetriedStatuses(t *testing.T) {
	t.Parallel()
	// Generic classifier (also used by program insights' single retry against a
	// raw provider call): 429/5xx stay retryable there; seat-lock, quota,
	// exhausted pool, deterministic 4xx and context errors do not.
	// Task layer (isRetryableTaskStreamError): additionally excludes statuses
	// the SDK already retried at request establishment.
	cases := []struct {
		name        string
		err         error
		wantGeneric bool
		wantTask    bool
	}{
		{name: "seat lock 409", err: seatLockTestErr(), wantGeneric: false, wantTask: false},
		{name: "seat in use 409", err: errors.New(`openai: status 409: seat is in use`), wantGeneric: false, wantTask: false},
		{name: "generic 409 unchanged", err: errors.New(`openai: status 409: conflict`), wantGeneric: true, wantTask: true},
		{name: "429 sdk-retried", err: errors.New(`openai: status 429: rate limit exceeded`), wantGeneric: true, wantTask: false},
		{name: "408 sdk-retried", err: errors.New(`openai: status 408: request timeout`), wantGeneric: true, wantTask: false},
		{name: "500 sdk-retried", err: errors.New(`openai: status 500: internal server error`), wantGeneric: true, wantTask: false},
		{name: "502 sdk-retried", err: errors.New(`openai: status 502: bad gateway`), wantGeneric: true, wantTask: false},
		{name: "503 sdk-retried", err: errors.New(`openai: status 503: service unavailable`), wantGeneric: true, wantTask: false},
		{name: "504 sdk-retried", err: errors.New(`openai: status 504: gateway timeout`), wantGeneric: true, wantTask: false},
		{name: "in-stream overloaded", err: errors.New(`anthropic: overloaded_error`), wantGeneric: true, wantTask: true},
		{name: "post-200 transport reset", err: errors.New(`dial tcp: connection reset by peer`), wantGeneric: true, wantTask: true},
		{name: "pool chain exhausted", err: fmt.Errorf(`%w: openai: status 429: rate limit exceeded`, llmpool.ErrExhausted), wantGeneric: false, wantTask: false},
		{name: "deterministic 400", err: errors.New(`openai: status 400: invalid request`), wantGeneric: false, wantTask: false},
		{name: "nil", err: nil, wantGeneric: false, wantTask: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRetryableStreamError(tc.err); got != tc.wantGeneric {
				t.Fatalf("isRetryableStreamError(%v)=%v, want %v", tc.err, got, tc.wantGeneric)
			}
			if got := isRetryableTaskStreamError(tc.err); got != tc.wantTask {
				t.Fatalf("isRetryableTaskStreamError(%v)=%v, want %v", tc.err, got, tc.wantTask)
			}
		})
	}
}

func TestTaskLLMStreamSeatLockFailsOverAndAdvancesActiveProfile(t *testing.T) {
	t.Parallel()
	first := &scriptedLLMProvider{err: seatLockTestErr()}
	second := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "fallback"}}}
	active := int64(11)
	var (
		failovers   int
		exhausted   int
		transitions []db.TaskLLMTransition
	)
	hooks := taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) {
			if active == 11 {
				return taskLLMSelection{profileID: 11, revision: 1, provider: first}, nil
			}
			return taskLLMSelection{profileID: 22, revision: 2, provider: second}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			exhausted++
			return db.TaskLLMTransition{}, nil
		},
		failover: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			failovers++
			if selection.profileID != 11 {
				t.Fatalf("unexpected seat-lock failover for profile %d", selection.profileID)
			}
			if !isSeatLockedError(cause) || isQuotaExhaustedError(cause) {
				t.Fatalf("seat-lock failover received wrong cause: %v", cause)
			}
			active = 22
			next := active
			return db.TaskLLMTransition{PreviousProfileID: 11, NextProfileID: &next, Advanced: true}, nil
		},
		transition: func(_ taskLLMSelection, transition db.TaskLLMTransition, _ error) {
			transitions = append(transitions, transition)
		},
	}

	events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
	if err != nil {
		t.Fatalf("seat lock should have failed over to the next profile, got %v", err)
	}
	if len(events) != 1 || events[0].Text != "fallback" {
		t.Fatalf("unexpected fallback events: %+v", events)
	}
	if first.calls != 1 || second.calls != 1 {
		t.Fatalf("calls first=%d second=%d, want 1/1 (no same-provider retry, no replay after fallback)", first.calls, second.calls)
	}
	if failovers != 1 || exhausted != 0 {
		t.Fatalf("failovers=%d exhausted=%d, want 1/0 (seat lock must not mark quota exhausted)", failovers, exhausted)
	}
	if active != 22 {
		t.Fatalf("active profile=%d, want 22", active)
	}
	if len(transitions) != 1 || !transitions[0].Advanced || transitions[0].NextProfileID == nil || *transitions[0].NextProfileID != 22 {
		t.Fatalf("unexpected transition events: %+v", transitions)
	}
}

func TestTaskLLMCompleteSeatLockFailsOverAndAdvancesActiveProfile(t *testing.T) {
	t.Parallel()
	first := &scriptedLLMProvider{err: seatLockTestErr()}
	second := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "fallback"}}}
	active := int64(11)
	var (
		failovers   int
		exhausted   int
		transitions []db.TaskLLMTransition
	)
	hooks := taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) {
			if active == 11 {
				return taskLLMSelection{profileID: 11, revision: 1, provider: first}, nil
			}
			return taskLLMSelection{profileID: 22, revision: 2, provider: second}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			exhausted++
			return db.TaskLLMTransition{}, nil
		},
		failover: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			failovers++
			if selection.profileID != 11 || !isSeatLockedError(cause) {
				t.Fatalf("unexpected failover: selection=%+v cause=%v", selection, cause)
			}
			active = 22
			next := active
			return db.TaskLLMTransition{PreviousProfileID: 11, NextProfileID: &next, Advanced: true}, nil
		},
		transition: func(_ taskLLMSelection, transition db.TaskLLMTransition, _ error) {
			transitions = append(transitions, transition)
		},
	}

	msg, _, _, err := completeTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks)
	if err != nil {
		t.Fatalf("complete seat lock should have failed over to the next profile, got %v", err)
	}
	if got := messageText(msg); got != "fallback" {
		t.Fatalf("message text=%q, want fallback", got)
	}
	if first.calls != 1 || second.calls != 1 {
		t.Fatalf("calls first=%d second=%d, want 1/1", first.calls, second.calls)
	}
	if failovers != 1 || exhausted != 0 {
		t.Fatalf("failovers=%d exhausted=%d, want 1/0", failovers, exhausted)
	}
	if active != 22 {
		t.Fatalf("active profile=%d, want 22", active)
	}
	if len(transitions) != 1 || !transitions[0].Advanced {
		t.Fatalf("unexpected transitions: %+v", transitions)
	}
}

// Once output has reached the caller, a mid-stream seat lock cannot be replayed
// on the next profile: the cursor advances for subsequent calls and the error
// is router-classified so the worker does not duplicate the intent.
func TestTaskLLMStreamSeatLockAfterCommittedOutputAdvancesWithoutReplay(t *testing.T) {
	t.Parallel()
	first := &scriptedLLMProvider{
		events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "partial"}},
		err:    seatLockTestErr(),
	}
	second := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "next-call"}}}
	active := int64(11)
	hooks := taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) {
			if active == 11 {
				return taskLLMSelection{profileID: 11, provider: first}, nil
			}
			return taskLLMSelection{profileID: 22, provider: second}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			t.Fatal("seat-lock failover must never call the quota-exhaust hook")
			return db.TaskLLMTransition{}, nil
		},
		failover: func(selection taskLLMSelection, _ error) (db.TaskLLMTransition, error) {
			active = 22
			next := active
			return db.TaskLLMTransition{PreviousProfileID: selection.profileID, NextProfileID: &next, Advanced: true}, nil
		},
	}

	events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
	if len(events) != 1 || events[0].Text != "partial" || err == nil {
		t.Fatalf("mid-stream seat lock events=%+v err=%v", events, err)
	}
	if !isTaskLLMRuntimeError(err) || isTaskLLMChainExhausted(err) {
		t.Fatalf("committed seat-lock error must be router-classified but not chain-exhausted: %T %v", err, err)
	}
	if first.calls != 1 || second.calls != 0 {
		t.Fatalf("mid-stream call was replayed: first=%d second=%d", first.calls, second.calls)
	}
	if active != 22 {
		t.Fatalf("cursor=%d, want 22 for the next call", active)
	}

	nextEvents, nextErr := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
	if nextErr != nil || len(nextEvents) != 1 || nextEvents[0].Text != "next-call" || second.calls != 1 {
		t.Fatalf("next call did not use the advanced profile: events=%+v err=%v calls=%d", nextEvents, nextErr, second.calls)
	}
}

// A seat-locked 409 is guaranteed to fail again on the same profile: the task
// layer must not burn the same-provider retry ladder on it, even without a
// chain-advance hook (legacy/bound-style hooks get the raw error on attempt 1).
func TestTaskLLMStreamSeatLockNotRetriedOnSameProvider(t *testing.T) {
	defer withZeroRetryBackoff()()
	first := &flakyThenOKProvider{failCount: 99, failErr: seatLockTestErr()}
	exhausted := 0
	hooks := taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) {
			return taskLLMSelection{profileID: 11, provider: first}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			exhausted++
			return db.TaskLLMTransition{}, nil
		},
	}
	_, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
	if err == nil || !isSeatLockedError(err) {
		t.Fatalf("error=%v, want the seat-locked error surfaced once", err)
	}
	if first.calls != 1 {
		t.Fatalf("provider calls=%d, want 1 (seat lock must not be same-provider retried)", first.calls)
	}
	if exhausted != 0 {
		t.Fatalf("seat lock changed quota failover state %d times", exhausted)
	}
}

// The SDK already retried 408/429/500/502/503/504 at request establishment, so
// the task layer does not replay them again. This bounds a logical call to one
// provider invocation (the SDK's 4-attempt ladder) instead of 3 (12 attempts).
func TestTaskLLMStreamDoesNotReRetrySDKRetriedStatuses(t *testing.T) {
	defer withZeroRetryBackoff()()
	for _, code := range []string{"408", "429", "500", "502", "503", "504"} {
		t.Run("status "+code, func(t *testing.T) {
			provider := &flakyThenOKProvider{failCount: 99, failErr: fmt.Errorf("openai: status %s: upstream unavailable", code)}
			hooks := taskLLMStreamHooks{
				current: func() (taskLLMSelection, error) {
					return taskLLMSelection{profileID: 11, provider: provider}, nil
				},
				exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
					return db.TaskLLMTransition{}, nil
				},
			}
			_, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
			if err == nil {
				t.Fatal("expected the upstream error to surface")
			}
			if provider.calls != 1 {
				t.Fatalf("provider calls=%d, want 1: the SDK already exhausted the retry ladder for status %s", provider.calls, code)
			}
		})
	}
}

func TestTaskLLMStreamAllProfilesSeatLockedBoundedError(t *testing.T) {
	t.Parallel()
	first := &scriptedLLMProvider{err: seatLockTestErr()}
	second := &scriptedLLMProvider{err: errors.New(`openai: status 409: seat is in use`)}
	active := int64(11)
	var (
		failovers   int
		exhausted   int
		transitions []db.TaskLLMTransition
	)
	hooks := taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) {
			if active == 11 {
				return taskLLMSelection{profileID: 11, provider: first}, nil
			}
			return taskLLMSelection{profileID: 22, provider: second}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			exhausted++
			return db.TaskLLMTransition{}, nil
		},
		failover: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			failovers++
			if !isSeatLockedError(cause) {
				t.Fatalf("failover called without a seat-lock cause: %v", cause)
			}
			if selection.profileID == 11 {
				active = 22
				next := active
				return db.TaskLLMTransition{PreviousProfileID: 11, NextProfileID: &next, Advanced: true}, nil
			}
			// 22 is the last ready profile: leave the cursor there and report
			// chain exhaustion for this call.
			return db.TaskLLMTransition{PreviousProfileID: 22, ChainExhausted: true}, nil
		},
		transition: func(_ taskLLMSelection, transition db.TaskLLMTransition, _ error) {
			transitions = append(transitions, transition)
		},
	}

	_, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
	if err == nil {
		t.Fatal("all profiles seat-locked must surface an error")
	}
	if !isTaskLLMChainExhausted(err) || !isTaskLLMRuntimeError(err) {
		t.Fatalf("error must be a router-classified chain-exhausted taskLLMError, got %T %v", err, err)
	}
	if got := err.Error(); !strings.Contains(got, "chain exhausted") || !strings.Contains(got, "seat is in use") {
		t.Fatalf("error %q must be diagnosable (chain exhausted + seat lock)", got)
	}
	if first.calls != 1 || second.calls != 1 {
		t.Fatalf("calls first=%d second=%d, want 1/1 (bounded, one per ready profile)", first.calls, second.calls)
	}
	if failovers != 2 || exhausted != 0 {
		t.Fatalf("failovers=%d exhausted=%d, want 2/0 (seat lock must not mark quota exhausted)", failovers, exhausted)
	}
	if active != 22 {
		t.Fatalf("cursor=%d, want it left at the last ready profile 22", active)
	}
	if len(transitions) != 2 {
		t.Fatalf("transitions=%+v, want a switch and a chain-exhausted event", transitions)
	}
	if !transitions[0].Advanced || transitions[1].Advanced || !transitions[1].ChainExhausted {
		t.Fatalf("unexpected transition sequence: %+v", transitions)
	}
}

func TestTaskLLMCompleteAllProfilesSeatLockedBoundedError(t *testing.T) {
	t.Parallel()
	first := &scriptedLLMProvider{err: seatLockTestErr()}
	second := &scriptedLLMProvider{err: errors.New(`openai: status 409: seat is in use`)}
	active := int64(11)
	var (
		failovers   int
		exhausted   int
		transitions []db.TaskLLMTransition
	)
	hooks := taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) {
			if active == 11 {
				return taskLLMSelection{profileID: 11, provider: first}, nil
			}
			return taskLLMSelection{profileID: 22, provider: second}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			exhausted++
			return db.TaskLLMTransition{}, nil
		},
		failover: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			failovers++
			if !isSeatLockedError(cause) {
				t.Fatalf("failover called without a seat-lock cause: %v", cause)
			}
			if selection.profileID == 11 {
				active = 22
				next := active
				return db.TaskLLMTransition{PreviousProfileID: 11, NextProfileID: &next, Advanced: true}, nil
			}
			return db.TaskLLMTransition{PreviousProfileID: 22, ChainExhausted: true}, nil
		},
		transition: func(_ taskLLMSelection, transition db.TaskLLMTransition, _ error) {
			transitions = append(transitions, transition)
		},
	}

	_, _, _, err := completeTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks)
	if err == nil || !isTaskLLMChainExhausted(err) {
		t.Fatalf("error=%v, want chain-exhausted taskLLMError", err)
	}
	if !strings.Contains(err.Error(), "seat is in use") {
		t.Fatalf("error %q lost the seat-lock cause", err.Error())
	}
	if first.calls != 1 || second.calls != 1 {
		t.Fatalf("calls first=%d second=%d, want 1/1", first.calls, second.calls)
	}
	if failovers != 2 || exhausted != 0 {
		t.Fatalf("failovers=%d exhausted=%d, want 2/0", failovers, exhausted)
	}
	if active != 22 || len(transitions) != 2 {
		t.Fatalf("active=%d transitions=%+v, want cursor left at 22 with two transition events", active, transitions)
	}
}

// A broken chain-advance hook could report "advanced" forever; the defensive
// cap bounds one logical call even then and surfaces a clear error.
func TestTaskLLMStreamSeatLockFailoverCap(t *testing.T) {
	t.Parallel()
	provider := &scriptedLLMProvider{err: seatLockTestErr()}
	failovers := 0
	hooks := taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) {
			return taskLLMSelection{profileID: int64(11 + failovers), provider: provider}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			t.Fatal("seat-lock failover must never call the quota-exhaust hook")
			return db.TaskLLMTransition{}, nil
		},
		failover: func(selection taskLLMSelection, _ error) (db.TaskLLMTransition, error) {
			failovers++
			next := selection.profileID + 1
			return db.TaskLLMTransition{PreviousProfileID: selection.profileID, NextProfileID: &next, Advanced: true}, nil
		},
	}

	_, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
	if err == nil || !isTaskLLMChainExhausted(err) {
		t.Fatalf("error=%v, want a chain-exhausted taskLLMError after the cap", err)
	}
	if !strings.Contains(err.Error(), "seat-lock failover limit") {
		t.Fatalf("error %q must identify the failover cap", err.Error())
	}
	if failovers != maxSeatLockFailovers {
		t.Fatalf("failovers=%d, want the cap %d", failovers, maxSeatLockFailovers)
	}
	if provider.calls != maxSeatLockFailovers+1 {
		t.Fatalf("provider calls=%d, want %d (32 advances + final failure)", provider.calls, maxSeatLockFailovers+1)
	}
}

func TestTaskLLMCompleteQuotaFailoverStillWorks(t *testing.T) {
	t.Parallel()
	quota := errors.New(`openai: status 402: insufficient_quota`)
	first := &scriptedLLMProvider{err: quota}
	second := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "fallback"}}}
	active := int64(11)
	var (
		failovers   int
		exhausted   int
		transitions []db.TaskLLMTransition
	)
	hooks := taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) {
			if active == 11 {
				return taskLLMSelection{profileID: 11, provider: first}, nil
			}
			return taskLLMSelection{profileID: 22, provider: second}, nil
		},
		exhaust: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			exhausted++
			if selection.profileID != 11 || !isQuotaExhaustedError(cause) {
				t.Fatalf("unexpected quota exhaust: selection=%+v cause=%v", selection, cause)
			}
			active = 22
			next := active
			return db.TaskLLMTransition{PreviousProfileID: 11, NextProfileID: &next, Advanced: true}, nil
		},
		failover: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			failovers++
			return db.TaskLLMTransition{}, nil
		},
		transition: func(_ taskLLMSelection, transition db.TaskLLMTransition, _ error) {
			transitions = append(transitions, transition)
		},
	}

	msg, _, _, err := completeTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks)
	if err != nil {
		t.Fatalf("quota failover should still succeed on the next profile, got %v", err)
	}
	if got := messageText(msg); got != "fallback" {
		t.Fatalf("message text=%q, want fallback", got)
	}
	if exhausted != 1 || failovers != 0 {
		t.Fatalf("exhausted=%d failovers=%d, want 1/0 (quota uses the quota mechanism)", exhausted, failovers)
	}
	if first.calls != 1 || second.calls != 1 {
		t.Fatalf("calls first=%d second=%d, want 1/1", first.calls, second.calls)
	}
	if active != 22 || len(transitions) != 1 || !transitions[0].Advanced {
		t.Fatalf("active=%d transitions=%+v", active, transitions)
	}
}

// A seat lock and a quota exhaustion in the same chain each advance through
// their own mechanism: only the quota profile is marked exhausted; the
// seat-locked profile stays eligible.
func TestTaskLLMStreamSeatLockThenQuotaKeepsBothMechanisms(t *testing.T) {
	t.Parallel()
	locked := &scriptedLLMProvider{err: seatLockTestErr()}
	quota := &scriptedLLMProvider{err: errors.New(`openai: status 402: insufficient_quota`)}
	backup := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "backup"}}}
	active := int64(11)
	exhaustedProfiles := []int64{}
	failoverProfiles := []int64{}
	hooks := taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) {
			providers := map[int64]llm.Provider{11: locked, 22: quota, 33: backup}
			provider, ok := providers[active]
			if !ok {
				t.Fatalf("unexpected active profile %d", active)
			}
			return taskLLMSelection{profileID: active, provider: provider}, nil
		},
		exhaust: func(selection taskLLMSelection, _ error) (db.TaskLLMTransition, error) {
			exhaustedProfiles = append(exhaustedProfiles, selection.profileID)
			active = 33
			next := active
			return db.TaskLLMTransition{PreviousProfileID: 22, NextProfileID: &next, Advanced: true}, nil
		},
		failover: func(selection taskLLMSelection, _ error) (db.TaskLLMTransition, error) {
			failoverProfiles = append(failoverProfiles, selection.profileID)
			active = 22
			next := active
			return db.TaskLLMTransition{PreviousProfileID: 11, NextProfileID: &next, Advanced: true}, nil
		},
	}

	events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
	if err != nil {
		t.Fatalf("seat-lock then quota failover should reach the backup profile, got %v", err)
	}
	if len(events) != 1 || events[0].Text != "backup" {
		t.Fatalf("unexpected events: %+v", events)
	}
	if locked.calls != 1 || quota.calls != 1 || backup.calls != 1 {
		t.Fatalf("calls locked=%d quota=%d backup=%d, want 1/1/1", locked.calls, quota.calls, backup.calls)
	}
	if len(failoverProfiles) != 1 || failoverProfiles[0] != 11 {
		t.Fatalf("seat-lock failovers=%v, want only profile 11", failoverProfiles)
	}
	if len(exhaustedProfiles) != 1 || exhaustedProfiles[0] != 22 {
		t.Fatalf("quota-exhausted profiles=%v, want only profile 22 (seat-locked 11 stays eligible)", exhaustedProfiles)
	}
}

// --- Postgres-backed cursor + activity integration tests ---

type seatLockTestProfile struct {
	name  string
	model string
	prov  llm.Provider
}

func newSeatLockPGServer(t *testing.T, specs []seatLockTestProfile) (*Manager, *Server, []int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	stamp := time.Now().UnixNano()
	ids := make([]int64, len(specs))
	provByProfile := make(map[int64]*provEntry, len(specs))
	for i, spec := range specs {
		id, err := m.pg.SaveProfile(&db.LLMProfile{
			Name:   fmt.Sprintf("seatlock-%s-%d", spec.name, stamp),
			Format: "openai",
			Model:  spec.model,
			APIKey: "test-key",
		})
		if err != nil {
			t.Fatalf("create profile %s: %v", spec.name, err)
		}
		ids[i] = id
		provByProfile[id] = &provEntry{prov: spec.prov, cfg: agent.Config{Model: spec.model}}
	}
	t.Cleanup(func() {
		for _, id := range ids {
			_ = m.pg.DeleteProfile(id)
		}
	})
	s := &Server{
		m:             m,
		engine:        NewEngine(m),
		provByProfile: provByProfile,
	}
	return m, s, ids
}

func newSeatLockPGTask(t *testing.T, m *Manager, chain []int64) *Task {
	t.Helper()
	task, err := m.CreateTaskWithOptions("seatlock chain", "verify seat-lock failover", db.TaskCreateOptions{LLMProfileIDs: chain})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	return task
}

type seatLockActivityRow struct {
	kind    string
	summary string
	isError bool
	meta    llmActivityMetadata
}

func seatLockActivities(t *testing.T, m *Manager, task *Task) []seatLockActivityRow {
	t.Helper()
	rows, err := m.pg.Query(`SELECT kind, COALESCE(summary,''), is_error, metadata
FROM activity WHERE exploration_id=$1 AND kind IN ('llm_switch','llm_failover') ORDER BY id`, task.ExpID)
	if err != nil {
		t.Fatalf("query llm activities: %v", err)
	}
	defer rows.Close()
	var out []seatLockActivityRow
	for rows.Next() {
		var row seatLockActivityRow
		var raw []byte
		if err := rows.Scan(&row.kind, &row.summary, &row.isError, &raw); err != nil {
			t.Fatalf("scan llm activity: %v", err)
		}
		if err := json.Unmarshal(raw, &row.meta); err != nil {
			t.Fatalf("decode llm activity metadata %s: %v", raw, err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate llm activities: %v", err)
	}
	return out
}

func assertSeatLockChainReady(t *testing.T, chain []db.TaskLLMProfile) {
	t.Helper()
	for _, entry := range chain {
		if entry.Status != "ready" {
			t.Fatalf("chain entry profile %d status=%q, want ready (seat lock must not mark quota exhausted)", entry.ProfileID, entry.Status)
		}
		if entry.ExhaustedAt != nil {
			t.Fatalf("chain entry profile %d has exhausted_at set: %v", entry.ProfileID, entry.ExhaustedAt)
		}
	}
}

func TestTaskLLMSeatLockPersistsCursorAndEmitsSwitch(t *testing.T) {
	first := &scriptedLLMProvider{err: seatLockTestErr()}
	second := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "fallback"}}}
	m, s, ids := newSeatLockPGServer(t, []seatLockTestProfile{
		{name: "first", model: "model-a", prov: first},
		{name: "second", model: "model-b", prov: second},
	})
	task := newSeatLockPGTask(t, m, ids)
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	before, err := m.pg.GetTask(taskID)
	if err != nil || before == nil {
		t.Fatalf("get task before: %v", err)
	}

	rt := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "seatlock-test"}
	events, err := collectTaskLLMStream(rt.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil {
		t.Fatalf("seat-lock failover should succeed on the second profile, got %v", err)
	}
	if len(events) != 1 || events[0].Text != "fallback" {
		t.Fatalf("unexpected events: %+v", events)
	}
	if first.calls != 1 || second.calls != 1 {
		t.Fatalf("calls first=%d second=%d, want 1/1", first.calls, second.calls)
	}

	after, err := m.pg.GetTask(taskID)
	if err != nil || after == nil {
		t.Fatalf("get task after: %v", err)
	}
	if after.ActiveLLMProfileID == nil || *after.ActiveLLMProfileID != ids[1] {
		t.Fatalf("active profile after failover=%v, want %d", after.ActiveLLMProfileID, ids[1])
	}
	if after.LLMChainRevision != before.LLMChainRevision+1 {
		t.Fatalf("chain revision=%d, want %d (one cursor advance)", after.LLMChainRevision, before.LLMChainRevision+1)
	}
	if after.LLMFailoverState != "ready" {
		t.Fatalf("failover state=%q, want ready", after.LLMFailoverState)
	}
	chain, err := m.pg.TaskLLMProfiles(taskID)
	if err != nil {
		t.Fatal(err)
	}
	assertSeatLockChainReady(t, chain)

	activities := seatLockActivities(t, m, task)
	if len(activities) != 1 {
		t.Fatalf("llm activities=%+v, want one llm_switch", activities)
	}
	act := activities[0]
	if act.kind != "llm_switch" || act.isError {
		t.Fatalf("activity kind=%q isError=%v, want llm_switch success", act.kind, act.isError)
	}
	if !strings.Contains(act.summary, "seat locked") || !strings.Contains(act.summary, "subsequent calls switched to") {
		t.Fatalf("activity summary=%q, want seat-locked switch wording", act.summary)
	}
	tr := act.meta.LLMTransition
	if tr.Mode != "automatic" || tr.Previous == nil || tr.Previous.ID != ids[0] || tr.Next == nil || tr.Next.ID != ids[1] {
		t.Fatalf("unexpected transition metadata: %+v", tr)
	}
	if !strings.Contains(tr.Reason, "machine_locked") {
		t.Fatalf("transition reason=%q, want the seat-lock cause preserved", tr.Reason)
	}
}

func TestTaskLLMSeatLockAllLockedKeepsCursorAtLastReadyProfile(t *testing.T) {
	first := &scriptedLLMProvider{err: seatLockTestErr()}
	second := &scriptedLLMProvider{err: errors.New(`openai: status 409: seat is in use`)}
	m, s, ids := newSeatLockPGServer(t, []seatLockTestProfile{
		{name: "first", model: "model-a", prov: first},
		{name: "second", model: "model-b", prov: second},
	})
	task := newSeatLockPGTask(t, m, ids)
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	before, err := m.pg.GetTask(taskID)
	if err != nil || before == nil {
		t.Fatalf("get task before: %v", err)
	}

	rt := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "seatlock-test"}
	_, err = collectTaskLLMStream(rt.Stream(context.Background(), llm.CompletionRequest{}))
	if err == nil || !isTaskLLMChainExhausted(err) {
		t.Fatalf("error=%v, want chain-exhausted taskLLMError", err)
	}
	if !strings.Contains(err.Error(), "chain exhausted") || !strings.Contains(err.Error(), "seat is in use") {
		t.Fatalf("error %q must be diagnosable", err.Error())
	}
	if first.calls != 1 || second.calls != 1 {
		t.Fatalf("calls first=%d second=%d, want 1/1 (one per ready profile)", first.calls, second.calls)
	}

	after, err := m.pg.GetTask(taskID)
	if err != nil || after == nil {
		t.Fatalf("get task after: %v", err)
	}
	if after.ActiveLLMProfileID == nil || *after.ActiveLLMProfileID != ids[1] {
		t.Fatalf("active profile=%v, want cursor left at the last ready profile %d", after.ActiveLLMProfileID, ids[1])
	}
	if after.LLMChainRevision != before.LLMChainRevision+1 {
		t.Fatalf("chain revision=%d, want %d (advance to second profile only)", after.LLMChainRevision, before.LLMChainRevision+1)
	}
	chain, err := m.pg.TaskLLMProfiles(taskID)
	if err != nil {
		t.Fatal(err)
	}
	assertSeatLockChainReady(t, chain)

	activities := seatLockActivities(t, m, task)
	if len(activities) != 2 {
		t.Fatalf("llm activities=%+v, want switch then failover-exhausted", activities)
	}
	if activities[0].kind != "llm_switch" || !strings.Contains(activities[0].summary, "seat locked") {
		t.Fatalf("first activity=%+v, want seat-locked llm_switch", activities[0])
	}
	last := activities[1]
	if last.kind != "llm_failover" || !last.isError || !strings.Contains(last.summary, "seat locked") || !strings.Contains(last.summary, "chain is exhausted") {
		t.Fatalf("last activity=%+v, want error llm_failover with seat-locked wording", last)
	}
	if last.meta.LLMTransition.Mode != "exhausted" || last.meta.LLMTransition.Next != nil {
		t.Fatalf("unexpected exhausted transition metadata: %+v", last.meta.LLMTransition)
	}
}

// Preference routing (scout/alt-vendor) may pick a later fast profile instead
// of the active cursor. A seat lock on that preferred profile must not bounce
// the call back to it: the per-call exclusion set falls through to the next
// eligible profile, and only a seat lock on the cursor owner advances the
// persisted cursor.
func TestTaskLLMSeatLockPreferenceSkipsLockedProfiles(t *testing.T) {
	slow := &scriptedLLMProvider{err: errors.New(`openai: status 409: machine_locked`)}
	fast := &scriptedLLMProvider{err: errors.New(`openai: status 409: seat is in use`)}
	backup := &scriptedLLMProvider{err: errors.New(`openai: status 409: machine_locked`)}
	m, s, ids := newSeatLockPGServer(t, []seatLockTestProfile{
		{name: "slow", model: "model-pro", prov: slow},
		{name: "fast", model: "model-flash", prov: fast},
		{name: "backup", model: "model-backup", prov: backup},
	})
	task := newSeatLockPGTask(t, m, ids)
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}

	rt := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "seatlock-test"}
	ctx := llmpool.WithPreference(context.Background(), llmpool.PreferenceFast)
	_, err = collectTaskLLMStream(rt.Stream(ctx, llm.CompletionRequest{}))
	if err == nil || !isTaskLLMChainExhausted(err) {
		t.Fatalf("error=%v, want chain-exhausted taskLLMError", err)
	}
	if slow.calls != 1 || fast.calls != 1 || backup.calls != 1 {
		t.Fatalf("calls slow=%d fast=%d backup=%d, want 1/1/1 (each profile tried once, preferred profile not retried)", slow.calls, fast.calls, backup.calls)
	}

	after, err := m.pg.GetTask(taskID)
	if err != nil || after == nil {
		t.Fatalf("get task after: %v", err)
	}
	if after.ActiveLLMProfileID == nil || *after.ActiveLLMProfileID != ids[2] {
		t.Fatalf("active profile=%v, want backup %d (last ready profile tried by the cursor)", after.ActiveLLMProfileID, ids[2])
	}
	chain, err := m.pg.TaskLLMProfiles(taskID)
	if err != nil {
		t.Fatal(err)
	}
	assertSeatLockChainReady(t, chain)

	activities := seatLockActivities(t, m, task)
	if len(activities) != 2 {
		t.Fatalf("llm activities=%+v, want one cursor advance and one exhausted event (the preferred-profile fallback does not move the cursor)", activities)
	}
	first := activities[0]
	if first.kind != "llm_switch" || first.meta.LLMTransition.Previous == nil || first.meta.LLMTransition.Previous.ID != ids[0] || first.meta.LLMTransition.Next == nil || first.meta.LLMTransition.Next.ID != ids[2] {
		t.Fatalf("first transition=%+v, want active profile %d switched to backup %d", first.meta.LLMTransition, ids[0], ids[2])
	}
}

// The cursor advance skips quota_exhausted entries, never rewrites their status
// (or the seat-locked profile's), is revision-guarded, and leaves the cursor at
// the last valid ready entry when no later ready entry exists.
func TestAdvanceTaskLLMProfileForSeatLockSkipsQuotaExhaustedAndRespectsStaleGuard(t *testing.T) {
	prov := &scriptedLLMProvider{}
	m, s, ids := newSeatLockPGServer(t, []seatLockTestProfile{
		{name: "a", model: "model-a", prov: prov},
		{name: "b", model: "model-b", prov: prov},
		{name: "c", model: "model-c", prov: prov},
	})
	task := newSeatLockPGTask(t, m, ids)
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Mark the middle profile quota-exhausted while profile A is active: B is
	// written off, the cursor stays on A.
	if _, err := m.pg.MarkTaskLLMProfileQuotaExhausted(taskID, ids[1], "insufficient_quota"); err != nil {
		t.Fatalf("mark middle profile quota exhausted: %v", err)
	}
	before, err := m.pg.GetTask(taskID)
	if err != nil || before == nil {
		t.Fatalf("get task before: %v", err)
	}
	if before.ActiveLLMProfileID == nil || *before.ActiveLLMProfileID != ids[0] {
		t.Fatalf("active before seat-lock advance=%v, want %d", before.ActiveLLMProfileID, ids[0])
	}

	transition, err := s.advanceTaskLLMProfileForSeatLock(taskID, ids[0], before.LLMChainRevision, map[int64]bool{ids[0]: true})
	if err != nil {
		t.Fatalf("advance: %v", err)
	}
	if !transition.Advanced || transition.Stale || transition.ChainExhausted || transition.NextProfileID == nil || *transition.NextProfileID != ids[2] {
		t.Fatalf("transition=%+v, want advance from %d to %d skipping quota-exhausted %d", transition, ids[0], ids[2], ids[1])
	}

	after, err := m.pg.GetTask(taskID)
	if err != nil || after == nil {
		t.Fatalf("get task after: %v", err)
	}
	if after.ActiveLLMProfileID == nil || *after.ActiveLLMProfileID != ids[2] {
		t.Fatalf("active after advance=%v, want %d", after.ActiveLLMProfileID, ids[2])
	}
	if after.LLMChainRevision != before.LLMChainRevision+1 {
		t.Fatalf("revision=%d, want %d", after.LLMChainRevision, before.LLMChainRevision+1)
	}
	chain, err := m.pg.TaskLLMProfiles(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 3 {
		t.Fatalf("chain length=%d, want 3", len(chain))
	}
	if chain[0].Status != "ready" || chain[0].ExhaustedAt != nil {
		t.Fatalf("seat-locked profile A was written off: %+v", chain[0])
	}
	if chain[1].Status != "quota_exhausted" || chain[1].ExhaustedAt == nil || chain[1].LastError != "insufficient_quota" {
		t.Fatalf("quota-exhausted profile B was rewritten: %+v", chain[1])
	}
	if chain[2].Status != "ready" || chain[2].ExhaustedAt != nil {
		t.Fatalf("profile C status=%+v, want ready", chain[2])
	}

	// Stale guard: the old revision must not move the cursor again.
	stale, err := s.advanceTaskLLMProfileForSeatLock(taskID, ids[2], before.LLMChainRevision, map[int64]bool{ids[0]: true, ids[2]: true})
	if err != nil {
		t.Fatalf("stale advance: %v", err)
	}
	if !stale.Stale || stale.Advanced || stale.NextProfileID != nil {
		t.Fatalf("stale transition=%+v, want Stale with no advance", stale)
	}
	afterStale, err := m.pg.GetTask(taskID)
	if err != nil || afterStale == nil {
		t.Fatalf("get task after stale: %v", err)
	}
	if afterStale.ActiveLLMProfileID == nil || *afterStale.ActiveLLMProfileID != ids[2] || afterStale.LLMChainRevision != after.LLMChainRevision {
		t.Fatalf("stale call mutated task state: active=%v revision=%d", afterStale.ActiveLLMProfileID, afterStale.LLMChainRevision)
	}

	// Last ready profile seat-locked: no later ready entry, cursor stays on C and
	// nothing is marked.
	exhausted, err := s.advanceTaskLLMProfileForSeatLock(taskID, ids[2], after.LLMChainRevision, map[int64]bool{ids[0]: true, ids[2]: true})
	if err != nil {
		t.Fatalf("exhausted advance: %v", err)
	}
	if exhausted.ChainExhausted != true || exhausted.Advanced || exhausted.NextProfileID != nil {
		t.Fatalf("exhausted transition=%+v, want ChainExhausted with no advance", exhausted)
	}
	final, err := m.pg.GetTask(taskID)
	if err != nil || final == nil {
		t.Fatalf("get task final: %v", err)
	}
	if final.ActiveLLMProfileID == nil || *final.ActiveLLMProfileID != ids[2] || final.LLMChainRevision != after.LLMChainRevision {
		t.Fatalf("exhausted call moved the cursor: active=%v revision=%d", final.ActiveLLMProfileID, final.LLMChainRevision)
	}
	chain, err = m.pg.TaskLLMProfiles(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if chain[2].Status != "ready" || chain[2].ExhaustedAt != nil {
		t.Fatalf("last ready profile was marked on exhaustion: %+v", chain[2])
	}
	if chain[0].Status != "ready" || chain[1].Status != "quota_exhausted" {
		t.Fatalf("chain statuses changed unexpectedly: %+v", chain)
	}

	// A task whose only later profile is quota-exhausted: seat-locking the active
	// profile leaves the cursor on it and reports chain exhaustion (no quota mark).
	soloTask := newSeatLockPGTask(t, m, ids[:2])
	soloID, err := parseTaskID(soloTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.MarkTaskLLMProfileQuotaExhausted(soloID, ids[1], "insufficient_quota"); err != nil {
		t.Fatalf("mark solo later profile quota exhausted: %v", err)
	}
	soloBefore, err := m.pg.GetTask(soloID)
	if err != nil || soloBefore == nil {
		t.Fatalf("get solo task: %v", err)
	}
	soloTransition, err := s.advanceTaskLLMProfileForSeatLock(soloID, ids[0], soloBefore.LLMChainRevision, map[int64]bool{ids[0]: true})
	if err != nil {
		t.Fatalf("solo advance: %v", err)
	}
	if !soloTransition.ChainExhausted || soloTransition.Advanced || soloTransition.NextProfileID != nil {
		t.Fatalf("solo transition=%+v, want ChainExhausted", soloTransition)
	}
	soloAfter, err := m.pg.GetTask(soloID)
	if err != nil || soloAfter == nil {
		t.Fatalf("get solo task after: %v", err)
	}
	if soloAfter.ActiveLLMProfileID == nil || *soloAfter.ActiveLLMProfileID != ids[0] || soloAfter.LLMChainRevision != soloBefore.LLMChainRevision {
		t.Fatalf("solo task moved cursor on exhaustion: active=%v revision=%d", soloAfter.ActiveLLMProfileID, soloAfter.LLMChainRevision)
	}
	soloChain, err := m.pg.TaskLLMProfiles(soloID)
	if err != nil {
		t.Fatal(err)
	}
	if soloChain[0].Status != "ready" || soloChain[0].ExhaustedAt != nil {
		t.Fatalf("solo active profile was written off: %+v", soloChain[0])
	}
	if soloChain[1].Status != "quota_exhausted" {
		t.Fatalf("solo quota-exhausted profile changed: %+v", soloChain[1])
	}
}
