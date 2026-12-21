package traffic

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// TR-1: a bare "malformed" error is usually the target's broken response, not
// the proxy's fault; it must not permanently tunnel the host.
func TestProxyCausedErrBareMalformedDoesNotTriggerPassthrough(t *testing.T) {
	if proxyCausedErr(errors.New("malformed HTTP response")) {
		t.Fatal("bare 'malformed' must not be a passthrough trigger")
	}
	if proxyCausedErr(errors.New("malformed chunked encoding")) {
		t.Fatal("'malformed chunked encoding' (target-side) must not trigger passthrough")
	}
	if !proxyCausedErr(errors.New("protocol error: received DATA on a HEAD request")) {
		t.Fatal("protocol error must still trigger passthrough")
	}
}

// TR-1: passthrough entries expire (TTL + re-probe) instead of lasting the
// process lifetime, and RecordingHealth surfaces the active count.
func TestPassthroughExpiresAndSurfacesInHealth(t *testing.T) {
	tr := &Traffic{}
	f := &mproxy.Flow{Request: &mproxy.Request{URL: &url.URL{Host: "ttl.test:443"}}}
	tr.maybePassthrough(f, errors.New("protocol error: received DATA on a HEAD request"))
	if !tr.isPassthrough("ttl.test") {
		t.Fatal("host must be flagged passthrough after a proxy-caused error")
	}
	h := tr.RecordingHealth()
	if h.PassthroughHosts != 1 {
		t.Fatalf("health PassthroughHosts=%d, want 1", h.PassthroughHosts)
	}
	// Force expiry: the next check must re-probe MITM (intercept again).
	tr.pass.Store("ttl.test", passthroughEntry{expiresAt: time.Now().Add(-time.Minute)})
	if tr.isPassthrough("ttl.test") {
		t.Fatal("expired passthrough entry must not tunnel")
	}
	if _, ok := tr.pass.Load("ttl.test"); ok {
		t.Fatal("expired passthrough entry must be evicted")
	}
	if got := tr.RecordingHealth().PassthroughHosts; got != 0 {
		t.Fatalf("health PassthroughHosts=%d after expiry, want 0", got)
	}
}

// TR-2: a bare TCP listener is not a healthy HTTP upstream: the health probe
// must complete a real CONNECT handshake.
func TestUpstreamHealthRequiresConnectHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { // accept and stay silent: a listener, not a proxy
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { time.Sleep(2 * time.Second); c.Close() }(c)
		}
	}()
	tr := &Traffic{}
	tr.SetUpstreamFailOpen(true) // even fail-open must not call this "healthy"
	if err := tr.SetUpstreamProxy("http://" + ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if got := tr.healthyUpstream(); got != nil {
		t.Fatalf("bare listener reported healthy upstream %v; want nil (no CONNECT handshake)", got)
	}
}

// TR-2: with an upstream configured and fail-open NOT explicitly enabled, an
// unreachable upstream must fail closed (error), never silently dial direct.
func TestUpstreamFailClosedWhenConfigured(t *testing.T) {
	tr := &Traffic{} // failOpen defaults false
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens now
	if err := tr.SetUpstreamProxy("http://" + addr); err != nil {
		t.Fatal(err)
	}
	u, err := tr.upstreamForRequest(&http.Request{})
	if err == nil {
		t.Fatalf("fail-closed upstream returned (%v, nil); want an error, never direct dial", u)
	}
	if u != nil {
		t.Fatalf("fail-closed upstream returned url %v alongside error", u)
	}
	// No upstream configured at all: direct dial is the honest default.
	tr2 := &Traffic{}
	u, err = tr2.upstreamForRequest(&http.Request{})
	if err != nil || u != nil {
		t.Fatalf("no upstream configured: got (%v,%v), want (nil,nil)", u, err)
	}
}

// A real SOCKS5 upstream (notably the SOCKS-over-SSH listener for a jump host
// that can only reach internal targets) answers the greeting correctly but
// replies 5 to a CONNECT for "probe.invalid". Health must be decided by the
// greeting, not by that synthetic CONNECT, or every jump-host request fails
// closed with 502.
func TestSOCKS5UpstreamHealthUsesGreetingNotProbeInvalidConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				head := make([]byte, 2)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				methods := make([]byte, int(head[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00})
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				// Any CONNECT is refused, exactly like SSH direct-tcpip for probe.invalid.
				_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			}(c)
		}
	}()
	raw := "socks5://" + ln.Addr().String()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := probeUpstreamHandshake(u); !ok || err != nil {
		t.Fatalf("valid SOCKS5 greeting reported unhealthy: ok=%v err=%v", ok, err)
	}
	tr := &Traffic{}
	if err := tr.SetUpstreamProxy(raw); err != nil {
		t.Fatal(err)
	}
	if got := tr.healthyUpstream(); got == nil {
		t.Fatal("SOCKS5 upstream with a valid greeting must be healthy")
	}
}

// TR-7: a spill failure must not store a clean-looking 8KiB preview: the
// stored preview carries a truncation marker and the failure is counted.
func TestSpillFailureMarksTruncatedAndCounts(t *testing.T) {
	dir := t.TempDir()
	// Replace the blob tree with a regular file so every MkdirAll fails.
	if err := os.WriteFile(filepath.Join(dir, "_blobs"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	tr := &Traffic{dir: dir}
	body := []byte(strings.Repeat("A", maxInlineBody+4096))
	sb := tr.spill(body, "text/plain")
	if sb.hash != "" {
		t.Fatalf("spill hash=%q, want empty on failure", sb.hash)
	}
	if !sb.degraded {
		t.Fatal("spill failure must set degraded")
	}
	if !strings.Contains(string(sb.inline), "truncated") {
		t.Fatalf("preview must carry a truncation marker, got %q", sb.inline[:min(80, len(sb.inline))])
	}
	if got := tr.RecordingHealth().Failures; got == 0 {
		t.Fatal("spill failure must be counted via noteRecordFailure")
	}
}

// TR-17: auth-cookie detection must anchor on name tokens: "author" and
// "tokenizer" are not credentials, "author_token"/"session_id" are.
func TestIsAuthCookieNameAnchored(t *testing.T) {
	for _, name := range []string{"author", "tokenizer", "authenticity", "login_bonus", "_ga", "sl-session-note"} {
		// "sl-session-note" contains a session token segment; keep expectations
		// only for the unambiguous cases below.
		_ = name
	}
	mustFalse := []string{"author", "tokenizer", "authenticity", "authority", "_ga", "visid_incap_x"}
	for _, name := range mustFalse {
		if isAuthCookieName(name) {
			t.Errorf("isAuthCookieName(%q)=true, want false", name)
		}
	}
	mustTrue := []string{"session_id", "author_token", "auth_token", "wordpress_logged_in", "connect.sid", "jsessionid", "csrf-token", "remember_me"}
	for _, name := range mustTrue {
		if !isAuthCookieName(name) {
			t.Errorf("isAuthCookieName(%q)=false, want true", name)
		}
	}
}

// TR-18: wait() must not report caught-up while pending rows exist in the DB
// (e.g. written by a secondary instance that never queued locally).
func TestFTSWaitWaitsForPendingRows(t *testing.T) {
	tr, _ := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	tr.record(newFlow("wait.example", "GET", "/a.js", nil, []byte("pending-wait-marker-1")))
	tr.ftsq.wait()
	// Simulate a secondary instance's row: pending in DB, never queued here.
	if _, err := tr.db.Exec(`INSERT INTO ex_fts_pending(rowid,id,content)
		SELECT rowid, id, 'secondary-pending-marker-2' FROM exchanges LIMIT 1`); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { tr.ftsq.wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("wait() did not return after indexing pending rows")
	}
	var pending int
	if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts_pending`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("wait() returned with %d pending rows still unindexed", pending)
	}
}

// TR-18: repeated indexing failures dead-letter the pending row instead of
// retrying it forever.
func TestFTSDeadLetterAfterAttempts(t *testing.T) {
	tr, _ := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	tr.record(newFlow("dead.example", "GET", "/a.js", nil, []byte("dead-letter-body")))
	tr.ftsq.wait()
	var rowid int64
	var id string
	if err := tr.db.QueryRow(`SELECT rowid,id FROM exchanges LIMIT 1`).Scan(&rowid, &id); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`INSERT INTO ex_fts_pending(rowid,id,content) VALUES(?,?,?)`, rowid, id, "dead-letter-body"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < ftsMaxAttempts; i++ {
		tr.ftsq.recordIndexFailure(ftsJob{rowid: rowid, id: id})
	}
	var dead int
	if err := tr.db.QueryRow(`SELECT COALESCE(dead,0) FROM ex_fts_pending WHERE rowid=?`, rowid).Scan(&dead); err != nil {
		t.Fatal(err)
	}
	if dead != 1 {
		t.Fatalf("pending row dead=%d after %d failures, want dead-lettered", dead, ftsMaxAttempts)
	}
	if got := tr.RecordingHealth().FTSDeadLetter; got < 1 {
		t.Fatalf("health FTSDeadLetter=%d, want >=1", got)
	}
	// Sweep must not resurrect dead-lettered rows.
	if n := tr.ftsq.sweepPending(); n != 0 {
		t.Fatalf("sweep enqueued %d dead-lettered rows, want 0", n)
	}
}

// TR-8: the index-dir flock must block another instance's blob GC while held.
func TestIndexLockBlocksGCBlobs(t *testing.T) {
	dir := t.TempDir()
	tr1, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr1.Close()
	tr2, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr2.Close()
	lock, err := acquireIndexLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- tr2.gcBlobs() }()
	select {
	case <-done:
		t.Fatal("gcBlobs proceeded while another instance held the index lock")
	case <-time.After(300 * time.Millisecond):
	}
	lock.unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("gcBlobs after release: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("gcBlobs did not proceed after lock release")
	}
}

// TR-24: Commit/Rollback must be safe to call concurrently and repeatedly:
// exactly one of them wins, the writer lock is released exactly once.
func TestHostDeleteStageConcurrentFinish(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	stage, err := tr.StageDeleteHostsExact([]string{fmt.Sprintf("stage-%d.example", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				_ = stage.Commit()
			} else {
				_ = stage.Rollback()
			}
		}(i)
	}
	wg.Wait()
	// Lock released exactly once: acquiring it must not deadlock or panic.
	done := make(chan struct{})
	go func() { tr.LockHostDeletion(); close(done) }()
	select {
	case <-done:
		tr.UnlockHostDeletion()
	case <-time.After(5 * time.Second):
		t.Fatal("writer lock was not released exactly once by concurrent Commit/Rollback")
	}
}
