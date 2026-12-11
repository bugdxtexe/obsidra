package llmrec

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
)

type captureContextKey struct{}

// Capture collects the untouched wire bodies of one logical LLM call. The
// Recorder creates it and puts it on the context; the HTTP transport that the SDK
// dials through (agent.quotaAwareTransport) finds it there and fills it in.
//
// This exists because everything the Recorder itself sees is already normalized:
// llm.CompletionRequest is re-serialized rather than the body buildBody() sent,
// and the response arrives as decoded StreamEvents, not the SSE frames. For
// debugging a live provider, the bytes on the wire are the only ground truth.
//
// the SDK's doStream retries the request-establishment phase, so one Stream can
// issue several HTTP attempts. Each attempt is kept: the discarded ones (see
// obsidra-sdk/llm/retry.go, which closes non-final bodies unread) are exactly what
// makes rate-limit and gateway failures diagnosable.
//
// The transport writes from the SDK's stream-reading goroutine while the Recorder
// snapshots at stream end, so all state is mutex-guarded.
// Capture caps (IN-12): a runaway provider body must not become a runaway
// memory allocation or a giant TEXT row. Bytes past the per-attempt cap are
// discarded (the caller still receives them) and the truncation is flagged
// in the stored text and in Attempts(). Vars, not consts, so tests can
// shrink them.
var (
	maxCaptureAttemptBytes int64 = 4 << 20
	maxCaptureAttempts           = 8
)

// captureTruncatedMarker trails any capture that hit its cap.
const captureTruncatedMarker = "…[capture truncated]"

type Capture struct {
	mu               sync.Mutex
	request          string
	requestTruncated bool
	attempts         []*attempt
}

type attempt struct {
	status    int
	body      strings.Builder
	truncated bool
}

// NewCapture returns a context carrying a fresh Capture, plus the Capture itself.
func NewCapture(ctx context.Context) (context.Context, *Capture) {
	c := &Capture{}
	return context.WithValue(ctx, captureContextKey{}, c), c
}

// CaptureFrom returns the Capture attached to ctx, or nil when raw capture is
// off. Callers must tolerate nil — recording is a toggle, and non-recorded
// providers dial through the same transport.
func CaptureFrom(ctx context.Context) *Capture {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(captureContextKey{}).(*Capture)
	return c
}

// SetRequest stores the outgoing request body. Retries re-send identical bytes,
// so only the first attempt's body is kept.
func (c *Capture) SetRequest(body string) {
	if c == nil || body == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.request == "" {
		if maxCaptureAttemptBytes > 0 && int64(len(body)) > maxCaptureAttemptBytes {
			c.request = body[:maxCaptureAttemptBytes]
			c.requestTruncated = true
		} else {
			c.request = body
		}
	}
}

// TeeResponse opens a new attempt and wraps rc so everything read from it is
// mirrored into that attempt. It tees rather than reads because a successful
// response is an SSE stream that must keep streaming to the caller.
func (c *Capture) TeeResponse(status int, rc io.ReadCloser) io.ReadCloser {
	if c == nil || rc == nil {
		return rc
	}
	a := &attempt{status: status}
	c.mu.Lock()
	if maxCaptureAttempts > 0 && len(c.attempts) >= maxCaptureAttempts {
		// Cap reached (IN-12): pass the body through uncaptured rather than
		// growing the capture without bound across a retry storm.
		c.mu.Unlock()
		return rc
	}
	c.attempts = append(c.attempts, a)
	c.mu.Unlock()
	return &teeBody{rc: rc, c: c, a: a}
}

// RawRequest returns the request body as sent, or "" if nothing was captured.
func (c *Capture) RawRequest() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.requestTruncated {
		return c.request + "\n" + captureTruncatedMarker
	}
	return c.request
}

// RawResponse returns the response bytes as received. A single attempt yields
// the untouched original (copy-pasteable straight into a replay); multiple
// attempts are concatenated behind per-attempt header lines so a retry sequence
// stays readable.
func (c *Capture) RawResponse() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch len(c.attempts) {
	case 0:
		return ""
	case 1:
		body := c.attempts[0].body.String()
		if c.attempts[0].truncated {
			body += "\n" + captureTruncatedMarker
		}
		return body
	}
	var b strings.Builder
	for i, a := range c.attempts {
		fmt.Fprintf(&b, "===== attempt %d/%d — HTTP %d =====\n", i+1, len(c.attempts), a.status)
		body := a.body.String()
		b.WriteString(body)
		if !strings.HasSuffix(body, "\n") {
			b.WriteByte('\n')
		}
		if a.truncated {
			b.WriteString(captureTruncatedMarker + "\n")
		}
	}
	return b.String()
}

// Attempt is one HTTP round trip's status code and response bytes.
type Attempt struct {
	Status    int
	Body      string
	Truncated bool // body hit the per-attempt capture cap and was cut (IN-12)
}

// Attempts returns every round trip in order. Unlike RawResponse — which drops
// the header line for a lone attempt so the bytes stay replayable — this always
// carries the status code, for callers that must report "HTTP 401 + body".
func (c *Capture) Attempts() []Attempt {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Attempt, 0, len(c.attempts))
	for _, a := range c.attempts {
		body := a.body.String()
		if a.truncated {
			body += "\n" + captureTruncatedMarker
		}
		out = append(out, Attempt{Status: a.status, Body: body, Truncated: a.truncated})
	}
	return out
}

// teeBody mirrors reads into a Capture attempt, guarded by the Capture's mutex
// so a snapshot taken mid-stream never races the writer.
type teeBody struct {
	rc io.ReadCloser
	c  *Capture
	a  *attempt
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 {
		t.c.mu.Lock()
		if maxCaptureAttemptBytes > 0 {
			remaining := maxCaptureAttemptBytes - int64(t.a.body.Len())
			switch {
			case remaining <= 0:
				t.a.truncated = true
			case int64(n) > remaining:
				t.a.body.Write(p[:remaining])
				t.a.truncated = true
			default:
				t.a.body.Write(p[:n])
			}
		} else {
			t.a.body.Write(p[:n])
		}
		t.c.mu.Unlock()
	}
	return n, err
}

func (t *teeBody) Close() error { return t.rc.Close() }
