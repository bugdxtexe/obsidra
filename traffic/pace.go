package traffic

import (
	"context"
	"log"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"obsidra/egress"
)

// paceWaitMax bounds the pacing wait of one request. Past it the request is
// sent unpaced: pacing never blocks a command indefinitely.
const paceWaitMax = 30 * time.Second

// ClientDisconnected forgets a closed connection's pace mark and task
// attribution. Flow attribution is deliberately left to the terminal hooks
// (Response/RequestError/stream end) because the async recorder may still be
// writing an exchange after the client disconnected.
func (s *sink) ClientDisconnected(c *mproxy.ClientConn) {
	if c != nil {
		s.paced.Delete(c.Id)
		if s.t != nil {
			s.t.connTasks.Delete(c)
		}
	}
}

// pace waits for the request's host under the current noise profile, bounded
// by paceWaitMax and by the request's own context. Off returns at once. This
// is in addition to waitHost's static host-rate bucket above (off by default):
// with both enabled, marked Bash traffic is paced by both buckets.
func pace(f *mproxy.Flow) {
	ctx := context.Background()
	if raw := f.Request.Raw(); raw != nil {
		ctx = raw.Context()
	}
	ctx, cancel := context.WithTimeout(ctx, paceWaitMax)
	defer cancel()
	host := egress.HostKey(f.Request.URL)
	if err := egress.Wait(ctx, host); err != nil {
		log.Printf("[traffic] pacing request stopped waiting, sending unpaced host=%s err=%v", host, err)
	}
}
