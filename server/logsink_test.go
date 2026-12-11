package server

import (
	"io"
	"sync"
	"testing"
	"time"
)

// TestLogSinkChurnSubscribeUnsubscribeRace reproduces SV-1: add() used to
// snapshot subscribers under the lock, unlock, and then send — racing an
// unsubscribe that deletes the channel and closes it. Sending on the closed
// channel panics and takes the whole process down (any log line racing a
// /api/logs/stream disconnect). Mirrors the Broadcaster invariant: sends and
// the delete+close must be serialized by the same lock.
func TestLogSinkChurnSubscribeUnsubscribeRace(t *testing.T) {
	sink := &logSinkT{cap: 4096, subs: map[chan LogLine]struct{}{}, out: io.Discard}

	// Behavior preservation: a live subscriber still receives lines.
	ch, unsub := sink.subscribe()
	sink.add(LogLine{Text: "hello"})
	select {
	case got := <-ch:
		if got.Text != "hello" {
			t.Fatalf("subscriber got %q, want hello", got.Text)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("subscriber did not receive line")
	}
	unsub()

	var wg sync.WaitGroup
	// Flooders: continuous add() calls.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 3000; j++ {
				sink.add(LogLine{Text: "flood"})
			}
		}()
	}
	// Churners: subscribe/unsubscribe (which closes the channel) in a tight loop.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 300; j++ {
				_, u := sink.subscribe()
				u()
			}
		}()
	}
	wg.Wait()
}
