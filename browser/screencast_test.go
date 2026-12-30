package browser

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestObscuraCDPStreamFramesUsesScreencastAndAcks(t *testing.T) {
	fake := newFakeCDPServer(t, "cdp-bearer-value", false)
	backend, err := NewObscuraCDP(fake.srv.URL)
	if err != nil {
		t.Fatalf("NewObscuraCDP: %v", err)
	}
	lease := newBrowserTestLease(t)
	session, err := backend.Start(context.Background(), SessionConfig{Lease: lease, BearerCDP: "cdp-bearer-value"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer session.Close(context.Background())
	streamer, ok := session.(LiveFrameStreamer)
	if !ok {
		t.Fatal("CDP session does not implement LiveFrameStreamer")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	frames := make(chan Frame, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- streamer.StreamFrames(ctx, func(frame Frame) error {
			select {
			case frames <- frame:
			default:
			}
			return nil
		})
	}()
	select {
	case frame := <-frames:
		if frame.MIME != "image/jpeg" || frame.Width != 8 || frame.Height != 6 || len(frame.Data) == 0 {
			t.Fatalf("screencast frame = %+v", frame)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for a Page.screencastFrame frame")
	}
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("StreamFrames error = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("StreamFrames did not stop after context cancellation")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		fake.mu.Lock()
		started, stopped, acks := fake.screencastStarted, fake.screencastStopped, append([]int(nil), fake.screencastAcks...)
		fake.mu.Unlock()
		if started && stopped && len(acks) >= 1 && acks[0] == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("screencast lifecycle did not start, ack and stop")
}

func TestObscuraCDPStreamFramesReportsUnsupported(t *testing.T) {
	fake := newFakeCDPServer(t, "cdp-bearer-value", false)
	fake.screencastUnsupported = true
	backend, err := NewObscuraCDP(fake.srv.URL)
	if err != nil {
		t.Fatalf("NewObscuraCDP: %v", err)
	}
	lease := newBrowserTestLease(t)
	session, err := backend.Start(context.Background(), SessionConfig{Lease: lease, BearerCDP: "cdp-bearer-value"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer session.Close(context.Background())
	streamer := session.(LiveFrameStreamer)
	err = streamer.StreamFrames(context.Background(), func(Frame) error { return nil })
	if !errors.Is(err, ErrLiveFrameUnavailable) {
		t.Fatalf("StreamFrames unsupported error = %v, want ErrLiveFrameUnavailable", err)
	}
}
