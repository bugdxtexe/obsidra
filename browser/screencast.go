package browser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// screencastHub owns one Page.startScreencast stream per CDP session and fans
// frames out to every live-view subscriber. A single reader acknowledges each
// screencastFrame before decoding, so a slow operator stream can never stall
// Chrome's frame pipeline.
type screencastHub struct {
	mu      sync.Mutex
	subs    map[chan Frame]struct{}
	cancel  context.CancelFunc
	done    chan struct{}
	closing bool
	err     error
}

func (s *cdpSession) currentScreencastHub() *screencastHub {
	s.screencastMu.Lock()
	defer s.screencastMu.Unlock()
	if s.screencast != nil {
		select {
		case <-s.screencast.done:
			s.screencast = nil
		default:
			return s.screencast
		}
	}
	hub := &screencastHub{subs: map[chan Frame]struct{}{}, done: make(chan struct{})}
	s.screencast = hub
	return hub
}

// StreamFrames subscribes to event-driven CDP screencast frames. It returns
// when ctx ends, emit fails, or the screencast stream terminates. The server
// treats a returned error as a signal to fall back to CaptureFrame polling.
func (s *cdpSession) StreamFrames(ctx context.Context, emit func(Frame) error) error {
	if emit == nil {
		return ErrLiveControlInvalid
	}
	for {
		hub := s.currentScreencastHub()
		hub.mu.Lock()
		if hub.closing {
			done := hub.done
			hub.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if hub.err != nil {
			err := hub.err
			hub.mu.Unlock()
			return err
		}
		ch := make(chan Frame, 2)
		hub.subs[ch] = struct{}{}
		if hub.cancel == nil {
			hubCtx, cancel := context.WithCancel(context.Background())
			hub.cancel = cancel
			go hub.run(hubCtx, s)
		}
		hub.mu.Unlock()

		err := readScreencastFrames(ctx, hub, ch, emit)

		hub.mu.Lock()
		delete(hub.subs, ch)
		if len(hub.subs) == 0 && !hub.closing {
			hub.closing = true
			if hub.cancel != nil {
				hub.cancel()
			}
		}
		hub.mu.Unlock()
		return err
	}
}

func readScreencastFrames(ctx context.Context, hub *screencastHub, ch <-chan Frame, emit func(Frame) error) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case frame, ok := <-ch:
			if !ok {
				hub.mu.Lock()
				err := hub.err
				hub.mu.Unlock()
				if err != nil {
					return err
				}
				return ErrLiveFrameUnavailable
			}
			if err := emit(frame); err != nil {
				return err
			}
		}
	}
}

func (h *screencastHub) broadcast(frame Frame) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closing {
		return
	}
	for ch := range h.subs {
		select {
		case ch <- frame:
		default:
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- frame:
			default:
			}
		}
	}
}

func (h *screencastHub) run(ctx context.Context, s *cdpSession) {
	err := s.runScreencast(ctx, h.broadcast)
	h.mu.Lock()
	if err != nil && !errors.Is(err, context.Canceled) && h.err == nil {
		h.err = err
	}
	for ch := range h.subs {
		close(ch)
	}
	h.subs = map[chan Frame]struct{}{}
	h.closing = true
	if h.cancel != nil {
		h.cancel()
		h.cancel = nil
	}
	close(h.done)
	h.mu.Unlock()
}

func (s *cdpSession) runScreencast(ctx context.Context, emit func(Frame)) error {
	events, unsubscribe := s.conn.subscribe(s.sessionID, "Page.screencastFrame", 2)
	defer unsubscribe()
	if err := s.conn.call(ctx, s.sessionID, "Page.startScreencast", map[string]any{
		"format": "jpeg", "quality": 65, "everyNthFrame": 1,
	}, nil); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: %v", ErrLiveFrameUnavailable, err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.conn.call(stopCtx, s.sessionID, "Page.stopScreencast", map[string]any{}, nil)
	}()

	info, _ := s.PageInfo(ctx)
	infoTicker := time.NewTicker(time.Second)
	defer infoTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-infoTicker.C:
			if next, err := s.PageInfo(ctx); err == nil {
				info = next
			}
		case ev, ok := <-events:
			if !ok {
				return ErrCDPDisconnected
			}
			var params struct {
				Data      string `json:"data"`
				SessionID int    `json:"sessionId"`
			}
			if err := decodeCDPEventParams(ev.Params, &params); err != nil {
				continue
			}
			if params.SessionID != 0 {
				if err := s.conn.call(ctx, s.sessionID, "Page.screencastFrameAck", map[string]any{"sessionId": params.SessionID}, nil); err != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					return fmt.Errorf("%w: %v", ErrLiveFrameUnavailable, err)
				}
			}
			data, err := base64.StdEncoding.DecodeString(params.Data)
			if err != nil || len(data) > MaxLiveFrameBytes {
				continue
			}
			width, height, err := jpegDimensions(data)
			if err != nil {
				continue
			}
			emit(Frame{
				Data: data, MIME: "image/jpeg", Width: int(width), Height: int(height),
				PageURL: info.URL, PageTitle: info.Title, CapturedAt: time.Now().UTC(),
			})
		}
	}
}

func decodeCDPEventParams(raw any, out any) error {
	encoded, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(encoded, out)
}
