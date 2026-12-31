// Package traffic implements the request-recording subsystem (docs §10): an
// embedded go-mitmproxy proxy whose addon writes every target HTTP exchange into
// a human-browsable file tree, with a sidecar SQLite index for paged queries.
// Full capture, plaintext (no redaction), target HTTP only.
package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	_ "modernc.org/sqlite"
	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/db"
	"obsidra/egress"
	"obsidra/requestpolicy"
)

const indexSchema = `
CREATE TABLE IF NOT EXISTS exchanges (
  id           TEXT PRIMARY KEY,
  ts           INTEGER,
  host         TEXT,
  method       TEXT,
  url_template TEXT,
  url          TEXT,
  status       INTEGER,
  content_type TEXT,
  req_len      INTEGER,
  resp_len     INTEGER,
  path         TEXT,
  req_ua       TEXT,
  task_id      INTEGER NOT NULL DEFAULT 0,
  duration_ms  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ex_host ON exchanges(host);
CREATE INDEX IF NOT EXISTS idx_ex_host_ts ON exchanges(host, ts);
CREATE INDEX IF NOT EXISTS idx_ex_tmpl ON exchanges(host, url_template);
CREATE INDEX IF NOT EXISTS idx_ex_ts   ON exchanges(ts);
CREATE INDEX IF NOT EXISTS idx_ex_status ON exchanges(status);
CREATE INDEX IF NOT EXISTS idx_ex_resp   ON exchanges(resp_len);

CREATE TABLE IF NOT EXISTS exchange_bodies (
  id        TEXT PRIMARY KEY,
  req_head  TEXT NOT NULL DEFAULT '',
  req_body  BLOB,
  req_blob  TEXT,
  resp_head TEXT NOT NULL DEFAULT '',
  resp_body BLOB,
  resp_blob TEXT
);

CREATE TABLE IF NOT EXISTS blob_refs (
  hash        TEXT NOT NULL,
  exchange_id TEXT NOT NULL,
  PRIMARY KEY (hash, exchange_id)
);
CREATE INDEX IF NOT EXISTS idx_blob_refs_ex ON blob_refs(exchange_id);

CREATE TABLE IF NOT EXISTS stream_messages (
  exchange_id  TEXT NOT NULL,
  seq          INTEGER NOT NULL,
  ts           INTEGER NOT NULL DEFAULT 0,
  direction    TEXT NOT NULL,
  kind         INTEGER NOT NULL DEFAULT 0,
  event        TEXT NOT NULL DEFAULT '',
  event_id     TEXT NOT NULL DEFAULT '',
  retry        INTEGER NOT NULL DEFAULT 0,
  size         INTEGER NOT NULL DEFAULT 0,
  payload      BLOB,
  payload_blob TEXT,
  truncated    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (exchange_id, seq)
);
`

// ftsSchema is applied separately from indexSchema: a driver build without FTS5
// must degrade to "no full-text search" rather than take the whole recorder down.
// trigram (not the default unicode61) is required for two reasons this subsystem
// depends on: it matches arbitrary substrings — "ssw0r" finds "P@ssw0rd" — and it
// handles CJK, which unicode61 does not tokenize. A contentless table keeps
// only the index, since the text itself lives in exchange_bodies; contentless_delete
// lets rows be deleted without replaying the original text back in.
const ftsSchema = `CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts USING fts5(
  content, tokenize='trigram', content='', contentless_delete=1
);`

const (
	// maxInlineBody is the cutoff between a body stored inline (SQLite column) and
	// one spilled to the content-addressed blob store.
	maxInlineBody = 256 * 1024
	// blobPreview is how much of a spilled body stays inline so readers can tell
	// what it is (JSON shape, SQL dump header, ZIP magic) without fetching it.
	blobPreview = 8 * 1024
	// maxIndexBody caps a single body's contribution to the full-text index. Text
	// is indexed in full below this; binary never reaches the index at all.
	maxIndexBody = 4 * 1024 * 1024
	// minTrigram is the shortest term the trigram tokenizer can match; shorter
	// queries fall back to metadata LIKE.
	minTrigram = 3
	// maxBlobRead caps one traffic_blob read so paging through a large body never
	// floods the agent's context.
	maxBlobRead = 8 * 1024
	// autoVacuumIncremental is SQLite's numeric value for auto_vacuum=incremental.
	autoVacuumIncremental = 2
	// reclaimChunkPages bounds how much index space one locked step returns to the
	// filesystem (pages are 4KiB, so ~32MB). Reclamation holds the write lock, and
	// record() runs before go-mitmproxy replies to the client, so an unbounded
	// pass would stall the very requests being recorded.
	reclaimChunkPages = 8192
	// reclaimMergePages bounds the full-text merge done alongside each chunk.
	// Deleting from a contentless_delete index only writes tombstones; merging is
	// what discards them, and left undone the index grows on every deletion.
	reclaimMergePages = 256
	// reclaimMergeSteps bounds how many merges one reclamation performs. fts5
	// offers no way to ask whether an index has settled — its special INSERT
	// registers a row change of its own, so change counting cannot tell a real
	// merge from a no-op — so the budget is simply spent down, and whatever is
	// left over falls to the next deletion.
	reclaimMergeSteps = 16
	// reclaimMaxSteps backstops the loop. Both merging and incremental_vacuum are
	// documented to stop making progress eventually, but a reclamation that cannot
	// converge must give up rather than spin holding the write lock.
	reclaimMaxSteps = 512
	// reclaimBudget caps one background reclamation. Deleting a busy host can free
	// gigabytes, and the next deletion resumes wherever this one stopped.
	reclaimBudget = 5 * time.Minute
	// ftsIntegrityTimeout bounds the boot-time FTS integrity scan, a write
	// statement that holds SQLite's RESERVED lock for the whole scan.
	ftsIntegrityTimeout = 20 * time.Second
	// ftsIntegrityMaxBytes skips the integrity scan on large indexes, where its
	// runtime and lock hold are unbounded.
	ftsIntegrityMaxBytes = 2 << 30
)

// TrafficSearchDescription is persisted into the tool catalog for new and
// upgraded installations. Keep it in the traffic package so the runtime tool
// and the catalog migration cannot drift apart.
const TrafficSearchDescription = "Query the target traffic the recording proxy has already captured (host is required; a bare host, host:port, or full URL is accepted, and you can narrow further by URL substring or body keyword). When a port is given, only traffic for that service is returned, so different ports on the same IP are not mixed together. body_contains runs a full-text search over the captured request/response headers and bodies, supports any substring including non-ASCII text (at least 3 characters). Returns only a very lightweight index (id/method/url/status/resp_len) with no response content; once the results are non-empty you must verify each request/response with traffic_get, then hand the IDs that genuinely support the current vulnerability to bind_finding_traffic. By default only 3 rows are returned, at most 10 per page; page through with page when there are many results."

// Traffic runs the recording proxy and owns the file tree + index.
type Traffic struct {
	// cleanShutdown reports that the previous process closed the index cleanly,
	// which is what allows the whole-index FTS integrity scan to be skipped.
	cleanShutdown bool
	// skipFTSIntegrity marks a secondary instance sharing the main index file.
	skipFTSIntegrity bool
	// ftsPendingOnly is set on secondary shared-index instances: record()
	// persists pending FTS text but enqueues no local index job (there is
	// no local worker); the owning instance's sweep indexes the rows.
	ftsPendingOnly bool
	dir            string
	addr           string
	db             *sql.DB
	wmu            sync.Mutex // serializes record() vs DeleteHost (incl. blob GC)
	proxy          *mproxy.Proxy
	// Capture integrity observability. Recording must never fail silently: the
	// health endpoint surfaces these and agents can warn before trusting empty
	// traffic, instead of only finding a log line after the evidence is gone.
	recordFailures    atomic.Int64
	lastRecordError   atomic.Value // string
	lastRecordErrorAt atomic.Int64
	lastRecordAt      atomic.Int64
	spillDegraded     atomic.Int64
	// Queue-full drops were logged per exchange (54,646 lines in one long run);
	// aggregate them into at most one line per recordDropLogInterval.
	dropLogMu      sync.Mutex
	dropLogLast    time.Time
	dropLogPending int64
	// countCache avoids a full COUNT(*) scan of the (multi-GB) exchange table on
	// every stats/dashboard poll. The index is append-heavy and a stale-by-seconds
	// count is fine for the UI; a slow cold scan was blocking task-detail rendering.
	countMu    sync.Mutex
	countValue int
	countAt    time.Time
	// fts reports whether the full-text index is available. False on a driver
	// build without FTS5: recording and metadata search still work, body search
	// degrades to unsupported rather than erroring.
	fts  bool
	ftsq *ftsQueue
	// recordQueue/recorderDone: the async recorder goroutine's input and exit.
	recordQueue  chan *mproxy.Flow
	recorderDone chan struct{}
	// reaping tracks background reclamation of legacy trees and index space, so
	// shutdown and tests can wait for it instead of racing it.
	reaping sync.WaitGroup
	// incrementalVacuum reports whether the index can return freed pages to the
	// filesystem on its own. False on a database created before this was the
	// default: PRAGMA incremental_vacuum is a silent no-op there, so deletions
	// reclaim nothing until an explicit full compaction converts the file.
	incrementalVacuum bool
	// reclaiming keeps a single background reclamation in flight. Concurrent ones
	// would only contend for wmu, never finish sooner.
	reclaiming atomic.Bool
	// closed is shut by Close so a reclamation abandons its remaining budget
	// instead of holding shutdown open for minutes. Nil on the zero value, which
	// stopping() treats as "not closing".
	closed    chan struct{}
	closeOnce sync.Once
	// checkpointWG joins the WAL checkpoint loop on Close after its context is
	// cancelled, so no long checkpoint outlives the database or races the clean
	// shutdown marker.
	checkpointWG sync.WaitGroup
	// lastWalDeferLog rate-limits the free-space deferral warning below.
	lastWalDeferLog time.Time
	// pass is the set of hosts whose MITM interception failed for a proxy/protocol
	// reason; connections to them are tunneled transparently (fail-open) so the
	// request still reaches the target — unrecorded — instead of being killed.
	// Entries carry a TTL (TR-1): a host that once broke MITM is re-probed after
	// passthroughTTL instead of staying unrecorded for the process lifetime.
	pass sync.Map // hostname(string) -> passthroughEntry
	// jsRejected negative-caches JS export candidates that were rejected
	// (HTML error body, undecodable, empty) by exchange ID with expiry, so
	// repeated export cycles do not re-stream known-dead candidates (TR-9).
	jsRejectMu sync.Mutex
	jsRejected map[string]time.Time
	// upstream is the global egress proxy every captured request is forwarded
	// through (nil = dial targets directly). Both the intercepted and the
	// transparent-passthrough paths honor it (go-mitmproxy's getUpstreamConn),
	// so no host escapes it. Hot-swappable at runtime via SetUpstreamProxy.
	upstream atomic.Pointer[url.URL]
	// upstreamFailOpen controls whether an unreachable upstream proxy falls back to
	// direct dialing (true for the instance-wide recording proxy :8788 so a dead or
	// restarting egress gateway never blackholes hunting/browsing with 502) or fails
	// closed (false, the default for per-task jump hosts tested by TestTaskJumpFailsClosed).
	upstreamFailOpen        atomic.Bool
	upstreamHealthMu        sync.Mutex
	upstreamHealthHost      string
	upstreamHealthReachable bool
	upstreamHealthCheckedAt time.Time
	upstreamHealthLogged    bool
	// upstreamProbeInFlight is the singleflight latch for health probes: while
	// one goroutine handshakes with the upstream, others wait on this channel
	// instead of each dialing (TR-2).
	upstreamProbeInFlight chan struct{}
	// passthroughFlags counts cumulative hosts ever flagged for passthrough.
	passthroughFlags atomic.Int64
	// picker, when set, chooses the upstream per request (a task's rotating proxy
	// pool). It takes precedence over the static upstream.
	picker     atomic.Pointer[func(*http.Request) (*url.URL, error)]
	hostRateMu sync.Mutex
	hostRate   map[string]*hostRateState
	hostRPS    float64
	hostBurst  float64
	// hostPolicies enforces per-program/per-host mandatory headers (e.g. X-HackerOne,
	// custom User-Agent) and per-host RPS rate limits parsed from task_constraints /
	// program policies. Keyed by lower-case domain suffix (exact or *.domain), with
	// one entry per registering task (TR-13) merged on read in hostPolicyFor, so
	// ClearHostPoliciesForTask can drop a single task's registration.
	hostPolicyMu sync.RWMutex
	hostPolicies map[string][]sharedPolicyEntry
	// policyTaskID associates this instance with one task's shared policies
	// (TR-13; 0 = process-wide main instance). Set via SetPolicyTaskID before
	// Start; jump/pool secondary instances set it to their task.
	policyTaskID atomic.Int64
	// taskAuthKey signs per-task proxy credentials (TaskProxyURL) and verifies
	// the attribution on incoming connections. Persisted under dir so the main
	// recorder and per-task secondary instances sharing the index agree on it
	// across restarts. Nil disables signed attribution (unattributed capture
	// keeps working).
	taskAuthKey []byte
	// connTasks remembers the verified task of a client connection, keyed by
	// *mproxy.ClientConn (the same pointer is shared by every flow of a
	// connection, including the separate WebSocket flow). flowTasks carries
	// that attribution onto one request flow so it survives the client
	// disconnecting before the async recorder writes the exchange.
	connTasks sync.Map // *mproxy.ClientConn -> int64
	flowTasks sync.Map // *mproxy.Flow -> int64
	// flowStarts holds when a request was about to leave for the target (after
	// the pacing wait in Requestheaders), so duration_ms measures target time
	// and not time the recorder held the request.
	flowStarts sync.Map // *mproxy.Flow -> time.Time
	// flowDurations holds the wall-clock duration measured in the Response hook
	// (before the flow is queued), consumed by recordLocked.
	flowDurations sync.Map // *mproxy.Flow -> int64
	wafBreaker    *WAFBreaker
	wafRotateHost sync.Map
}

// HostTrafficPolicy holds deterministic wire-level policy rules for a target host or
// domain suffix: mandatory researcher headers and a per-host request-rate cap.
type HostTrafficPolicy struct {
	MaxRPS                       float64
	Burst                        float64
	RequiredHeaders              map[string]string
	ForceOverrideIdentityHeaders bool // true ONLY when task explicitly opted into researcher_alias
}

// OpenOptions tunes Traffic construction.
type OpenOptions struct {
	// SkipFTSIntegrityCheck skips the boot-time FTS integrity scan on secondary
	// instances sharing the main index; the owning instance runs it.
	SkipFTSIntegrityCheck bool
	// SecondaryInstance marks a Traffic instance sharing the owning instance's
	// index file (jump / egress-pool proxies): no FTS worker, no checkpoint loop,
	// pending rows only.
	SecondaryInstance bool
}

// Open initializes the traffic tree, blob store and SQLite index under dir.
func Open(dir, addr string) (*Traffic, error) {
	return OpenWithOptions(dir, addr, OpenOptions{})
}

// OpenWithOptions is Open with construction options.
func OpenWithOptions(dir, addr string, opts OpenOptions) (*Traffic, error) {
	// The tree holds full plaintext capture (Authorization/Cookie headers and
	// bodies), so it is owner-only from creation: 0700 directories, unlike the
	// 0755 the recorder originally used. Existing subdirectories are tightened
	// too — MkdirAll alone leaves a previously-created 0755 tree world-readable.
	for _, d := range []string{dir, filepath.Join(dir, "_index"), filepath.Join(dir, "_blobs"), filepath.Join(dir, "_ca")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	for _, d := range []string{filepath.Join(dir, "_index"), filepath.Join(dir, "_blobs")} {
		if err := os.Chmod(d, 0o700); err != nil {
			return nil, err
		}
	}
	// busy_timeout is a per-connection setting, so it belongs in the DSN rather
	// than in a one-off Exec: the pool opens connections on demand, and an Exec
	// only configures whichever one happened to serve it — leaving every other
	// connection to fail instantly the moment a writer holds the database.
	// The driver splits the DSN at the first '?', so a data directory containing
	// one would silently name a different file; that path falls back to a bare
	// DSN, where initIndex still applies the pragmas to its own connection.
	index := filepath.Join(dir, "_index", "index.sqlite")
	dsn := index
	if !strings.ContainsRune(index, '?') {
		dsn = "file:" + index + "?_pragma=busy_timeout(30000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-65536)&_pragma=wal_autocheckpoint(0)"
	}
	// Crash forensics: if a WAL was left behind by a previous process, record its
	// size before SQLite recovers it. This is the first question after any crash.
	if fi, err := os.Stat(index + "-wal"); err == nil && fi.Size() > 0 {
		log.Printf("[traffic] previous WAL present at startup: %d bytes (recovering)", fi.Size())
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// The task-attribution HMAC key is shared by every Traffic instance over
	// this directory (main + per-task secondary proxies) and survives restarts,
	// so a proxy URL minted by one instance verifies on whichever instance the
	// task's client reaches. A key failure disables signed attribution only.
	taskKey, keyErr := loadOrCreateTaskAuthKey(dir)
	if keyErr != nil {
		log.Printf("[traffic] signed task attribution disabled: %v", keyErr)
		taskKey = nil
	}
	t := &Traffic{dir: dir, addr: addr, db: db, closed: make(chan struct{}), wafBreaker: newWAFBreaker(), skipFTSIntegrity: opts.SkipFTSIntegrityCheck || opts.SecondaryInstance, ftsPendingOnly: opts.SecondaryInstance, recordQueue: make(chan *mproxy.Flow, recordQueueCap), recorderDone: make(chan struct{}), taskAuthKey: taskKey}
	t.hostRPS = envFloat("OBSIDRA_HOST_RATE_RPS", 0)
	t.hostBurst = envFloat("OBSIDRA_HOST_RATE_BURST", 10)
	if t.hostBurst < 1 {
		t.hostBurst = 1
	}
	// A clean shutdown marker is written by Close and removed here: while the
	// process runs the marker is absent, so a crash or SIGKILL leaves it missing
	// and the next start still performs the FTS integrity check. Routine
	// restarts and deploys (the common case) skip a scan that reads the whole
	// multi-GB index and delayed startup by ~20 minutes on a 12 GB install.
	t.cleanShutdown = takeCleanShutdownMarker(t.dir)
	if err := t.initIndex(); err != nil {
		db.Close()
		return nil, err
	}
	// Limitation: the SQLite driver creates index.sqlite/-wal/-shm with
	// umask-derived modes (typically 0644) and offers no DSN knob for the
	// file mode. Tighten what initIndex created to 0600 here; a sidecar
	// recreated later by the driver (e.g. a fresh -wal after a checkpoint
	// cycle that unlinks it) reverts to the umask mode until the next Open.
	// The 0700 _index directory above is the barrier that keeps other
	// users out regardless.
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Chmod(index+suffix, 0o600); err != nil && !os.IsNotExist(err) {
			log.Printf("[traffic] tighten index file mode %s: %v", index+suffix, err)
		}
	}
	if t.fts && !t.ftsPendingOnly {
		t.ftsq = newFTSQueue(t)
		t.ftsq.resume()
	}

	p, err := mproxy.NewProxy(&mproxy.Options{
		Addr:        addr,
		SslInsecure: true,
		CaRootPath:  filepath.Join(dir, "_ca"),
	})
	if err != nil {
		if t.ftsq != nil {
			t.ftsq.close()
		}
		db.Close()
		return nil, err
	}
	relaxCAPerms(dir)
	// Upstream selection. By default (no global egress proxy set) targets are
	// dialed DIRECTLY: go-mitmproxy's own default upstream uses
	// http.ProxyFromEnvironment, so an HTTP_PROXY/HTTPS_PROXY in the environment
	// (a VPN/system proxy) would make it forward target requests through that
	// external proxy — which can't reach the target → 502. Returning nil forces
	// a direct dial. When a global egress proxy IS configured (SetUpstreamProxy),
	// every captured request — intercepted AND transparently tunneled — is
	// forwarded through it instead, so no host leaks the real source IP.
	p.SetUpstreamProxy(func(r *http.Request) (*url.URL, error) {
		return t.upstreamForRequest(r)
	})
	// Fail-open: MITM every host by default, EXCEPT ones a prior request proved we
	// can't intercept without breaking (see maybePassthrough). Those are tunneled
	// transparently so the request still reaches the target instead of being killed.
	p.SetShouldInterceptRule(func(req *http.Request) bool {
		return !t.isPassthrough(req.Host)
	})
	p.AddAddon(&sink{t: t})
	t.proxy = p
	t.logIndexHealth("startup")
	go t.healthLoop()
	if !t.ftsPendingOnly {
		t.checkpointWG.Add(1)
		go t.walCheckpointLoop()
	}
	go t.recorderLoop()
	return t, nil
}

// walCheckpointLoop passively checkpoints the WAL every 30s from a
// background goroutine. Autocheckpoint is disabled (see the DSN/initIndex
// pragmas): a commit crossing the threshold paid the whole checkpoint
// inside the writer transaction — measured 1.4–22.7s commits holding wmu
// on the production index — starving recordBounded into drops. A passive
// checkpoint copies WAL frames without blocking writers; a long-lived
// reader only delays truncation past its read mark, which the periodic
// logIndexHealth WAL size makes visible.
func (t *Traffic) walCheckpointLoop() {
	defer t.checkpointWG.Done()
	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	stopCancel := make(chan struct{})
	go func() {
		select {
		case <-t.closed:
			lifeCancel()
		case <-stopCancel:
		}
	}()
	defer func() {
		close(stopCancel)
		lifeCancel()
	}()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.closed:
			return
		case <-ticker.C:
			// Space guard: defer only while free space is below the small floor
			// (walMinFreeForCheckpoint). The old rule deferred whenever free < WAL
			// size, which deadlocked the WAL: once the WAL outgrew free space no
			// checkpoint ever ran again and it grew until ENOSPC (2026-12-27).
			// A PASSIVE checkpoint writes frames back into existing pages; measured
			// DB growth was ~0.6% of the WAL, not "up to the WAL size".
			var walBytes int64
			if sz, serr := sqliteFileSize(filepath.Join(t.dir, "_index", "index.sqlite-wal")); serr == nil && sz > 0 {
				walBytes = sz
				if free, ferr := diskFreeBytes(filepath.Join(t.dir, "_index")); ferr == nil {
					if deferCheckpoint, critical := walCheckpointDeferral(free, walBytes); deferCheckpoint {
						if time.Since(t.lastWalDeferLog) > 5*time.Minute {
							t.lastWalDeferLog = time.Now()
							if critical {
								log.Printf("[traffic] WAL CRITICAL: checkpoint deferred, free=%d MiB < floor=%d MiB (wal=%d MiB >= 8 GiB); free disk space now", free>>20, walMinFreeForCheckpoint>>20, walBytes>>20)
							} else {
								log.Printf("[traffic] wal checkpoint deferred: free=%d MiB < floor=%d MiB (wal=%d MiB)", free>>20, walMinFreeForCheckpoint>>20, walBytes>>20)
							}
						}
						continue
					}
				}
			}
			// A PASSIVE checkpoint on a multi-GB index can run for minutes. The old
			// fixed 2m deadline cancelled every attempt on the live 28GB index / 59GB
			// WAL, so no progress was ever committed and the error repeated every 2m
			// forever. Give it a real window; the loop is serialized, so a long run
			// does not overlap the next tick.
			ctx, cancel := context.WithTimeout(lifeCtx, 30*time.Minute)
			if conn, err := t.db.Conn(ctx); err == nil {
				var busy, logFrames, checkpointed int
				start := time.Now()
				err = conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`).Scan(&busy, &logFrames, &checkpointed)
				_ = conn.Close()
				if err != nil {
					log.Printf("[traffic] wal checkpoint failed after %s: %v", time.Since(start).Round(time.Second), err)
				} else if d := time.Since(start); d > 2*time.Second {
					log.Printf("[traffic] slow wal checkpoint (%s): busy=%d log=%d checkpointed=%d", d, busy, logFrames, checkpointed)
				}
				// PASSIVE leaves the WAL file at its high-water mark (frames are
				// reused from the start). For a large WAL, give the space back with
				// a TRUNCATE checkpoint on a bounded deadline; a busy result just
				// means a reader is still holding a snapshot and the next tick retries.
				if err == nil && walBytes >= walTruncateThresholdBytes {
					tctx, tcancel := context.WithTimeout(lifeCtx, 2*time.Minute)
					var tbusy, tlog, tckpt int
					terr := conn.QueryRowContext(tctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&tbusy, &tlog, &tckpt)
					tcancel()
					if terr != nil {
						log.Printf("[traffic] wal truncate checkpoint failed: %v", terr)
					} else if tbusy != 0 {
						log.Printf("[traffic] wal truncate checkpoint busy (readers hold a snapshot): log=%d checkpointed=%d", tlog, tckpt)
					} else {
						log.Printf("[traffic] wal truncated after checkpoint: log=%d checkpointed=%d frames", tlog, tckpt)
					}
				}
			}
			cancel()
		}
	}
}

// cleanShutdownMarkerName lives in _index beside the database. It is written by
// Close and consumed by the next Open, so its presence means "the previous run
// shut down cleanly" and its absence means "assume a crash and verify the FTS
// index". Using a file keeps the state correct even when Postgres is elsewhere.
const cleanShutdownMarkerName = "clean-shutdown"

func takeCleanShutdownMarker(dir string) bool {
	path := filepath.Join(dir, "_index", cleanShutdownMarkerName)
	if _, err := os.Stat(path); err != nil {
		return false
	}
	// Consumed immediately: while this process runs the marker is absent, so a
	// crash during the run still triggers the integrity check on the next start.
	if err := os.Remove(path); err != nil {
		return false
	}
	return true
}

func writeCleanShutdownMarker(dir string) {
	if err := os.MkdirAll(filepath.Join(dir, "_index"), 0o700); err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(dir, "_index", cleanShutdownMarkerName), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
}

// logIndexHealth records the storage state that matters for the SQLite SIGBUS class:
// database size, journal side files, free space on the data filesystem and open DB
// connections. Cheap; runs at startup and periodically.
func (t *Traffic) logIndexHealth(when string) {
	dir := filepath.Join(t.dir, "_index")
	dbSize, walSize, shmSize := int64(-1), int64(-1), int64(-1)
	if fi, err := os.Stat(filepath.Join(dir, "index.sqlite")); err == nil {
		dbSize = fi.Size()
	}
	if fi, err := os.Stat(filepath.Join(dir, "index.sqlite-wal")); err == nil {
		walSize = fi.Size()
	}
	if fi, err := os.Stat(filepath.Join(dir, "index.sqlite-shm")); err == nil {
		shmSize = fi.Size()
	}
	freeGB := diskFreeGB(t.dir)
	stats := t.db.Stats()
	log.Printf("[traffic-health] %s db=%dB wal=%dB shm=%dB free=%dGB conns=%d inUse=%d",
		when, dbSize, walSize, shmSize, freeGB, stats.OpenConnections, stats.InUse)
}

func (t *Traffic) healthLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-t.closed:
			return
		case <-ticker.C:
			t.logIndexHealth("periodic")
		}
	}
}

// initIndex applies the schema on a single pinned connection. Pinning is what
// makes auto_vacuum reliable: it can only be set while the database still holds
// no tables, and only the VACUUM that follows writes it into the file header —
// two steps a pooled *sql.DB is free to route to different connections, which
// would silently drop the setting.
//
// auto_vacuum=incremental is what lets a deletion hand freed pages back to the
// filesystem. Without it SQLite merely chains them onto its freelist, so the
// index file never shrinks no matter how much traffic is deleted — and since
// every body below maxInlineBody lives in that file, plus a trigram index
// roughly twice the size of the text it covers, a capture-heavy install ends up
// holding gigabytes for traffic it no longer has. On a database that already has
// tables the pragma is a documented no-op, so installs created before this keep
// auto_vacuum=0 until a full compaction converts the file; incrementalVacuum
// records that so reclaim can say so instead of pretending to reclaim.
func (t *Traffic) initIndex() error {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Re-applied rather than left to the DSN so the bare-DSN fallback in Open is
	// still correct: journal_mode persists in the file header, which is what every
	// WAL + synchronous=NORMAL: commits append to the WAL without fsyncing the
	// main file, and readers never block the writer's commit.
	for _, p := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=30000`, `PRAGMA synchronous=NORMAL`, `PRAGMA cache_size=-65536`, `PRAGMA wal_autocheckpoint=0`} {
		if _, err := conn.ExecContext(ctx, p); err != nil {
			return err
		}
	}
	var tables int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table'`).Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		for _, p := range []string{`PRAGMA auto_vacuum=incremental`, `VACUUM`} {
			if _, err := conn.ExecContext(ctx, p); err != nil {
				return err
			}
		}
	}
	var mode int
	if err := conn.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	t.incrementalVacuum = mode == autoVacuumIncremental
	if !t.incrementalVacuum {
		log.Printf("[traffic] index database has incremental reclaim disabled (auto_vacuum=%d): deleting traffic will not shrink index.sqlite, so one storage compaction is required to convert it", mode)
	}
	if _, err := conn.ExecContext(ctx, indexSchema); err != nil {
		return err
	}
	// Columns added after the index shipped: fresh databases get them from the
	// CREATE above, existing ones need them before record() can insert them.
	haveColumns := map[string]bool{}
	if rows, err := conn.QueryContext(ctx, `PRAGMA table_info(exchanges)`); err == nil {
		for rows.Next() {
			var cid int
			var name, typ string
			var notnull, pk int
			var dflt any
			if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
				log.Printf("[traffic] schema probe scan of exchanges failed: %v", err)
			} else {
				haveColumns[name] = true
			}
		}
		rows.Close()
	}
	for _, col := range []struct{ name, ddl string }{
		{"req_ua", `ALTER TABLE exchanges ADD COLUMN req_ua TEXT`},
		{"task_id", `ALTER TABLE exchanges ADD COLUMN task_id INTEGER NOT NULL DEFAULT 0`},
		{"duration_ms", `ALTER TABLE exchanges ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0`},
	} {
		if haveColumns[col.name] {
			continue
		}
		if _, err := conn.ExecContext(ctx, col.ddl); err != nil {
			return err
		}
	}
	// Created after the column migration so an index from before task attribution
	// exists (where exchanges has no task_id yet) does not fail the whole schema.
	if _, err := conn.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_ex_task ON exchanges(task_id, ts)`); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, ftsSchema); err != nil {
		log.Printf("[traffic] full-text index unavailable, body search will be disabled (metadata search is unaffected): %v", err)
		return nil
	}
	if _, err := conn.ExecContext(ctx, ftsPendingSchema); err != nil {
		log.Printf("[traffic] full-text pending queue table unavailable: %v", err)
		return nil
	}
	if _, err := conn.ExecContext(ctx, ftsOutboxSchema); err != nil {
		log.Printf("[traffic] full-text outbox table unavailable: %v", err)
		return nil
	}
	// TR-18: pre-existing pending tables lack attempts/dead; add them in place.
	if err := ensureFTSPendingColumns(ctx, conn); err != nil {
		log.Printf("[traffic] full-text pending columns unavailable: %v", err)
		return nil
	}
	t.fts = t.ensureFTSHealthy(ctx, conn, t.cleanShutdown)
	if !t.fts {
		log.Printf("[traffic] full-text search disabled; metadata search remains available")
	}
	return nil
}

// ensureFTSPendingColumns adds the TR-18 attempts/dead columns to a pending
// table created before they existed (CREATE TABLE IF NOT EXISTS never does).
func ensureFTSPendingColumns(ctx context.Context, conn *sql.Conn) error {
	have := map[string]bool{}
	rows, err := conn.QueryContext(ctx, `PRAGMA table_info(ex_fts_pending)`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var cid int
			var name, typ string
			var notnull, pk int
			var dflt any
			if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
				log.Printf("[traffic] schema probe scan of ex_fts_pending failed: %v", err)
			} else {
				have[name] = true
			}
		}
	}
	for _, col := range []struct{ name, ddl string }{
		{"attempts", `ALTER TABLE ex_fts_pending ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0`},
		{"dead", `ALTER TABLE ex_fts_pending ADD COLUMN dead INTEGER NOT NULL DEFAULT 0`},
	} {
		if !have[col.name] {
			if _, err := conn.ExecContext(ctx, col.ddl); err != nil {
				return err
			}
		}
	}
	return nil
}

// ensureFTSHealthy verifies the FTS5 b-tree before the recorder starts serving
// searches. An unclean shutdown during an FTS merge can leave corrupted shadow
// pages ("fts5: corruption ..."/"database disk image is malformed"); the index is
// derived data, so the safe recovery is to rebuild it from exchange_bodies.
func (t *Traffic) ensureFTSHealthy(ctx context.Context, conn *sql.Conn, cleanShutdown bool) bool {
	if t.skipFTSIntegrity {
		log.Printf("[traffic] skipping full-text integrity check (shared-index instance; owning instance checks)")
		return true
	}
	// The check is a full b-tree scan of the FTS index: on a multi-GB capture it
	// dominates startup I/O, and it exists for the unclean-shutdown case only.
	// A clean previous shutdown therefore skips it. OBSIDRA_FTS_INTEGRITY_CHECK=always
	// restores the unconditional behavior for operators who want it.
	if cleanShutdown && !strings.EqualFold(strings.TrimSpace(os.Getenv("OBSIDRA_FTS_INTEGRITY_CHECK")), "always") {
		log.Printf("[traffic] skipping full-text integrity check: previous shutdown was clean")
		return true
	}
	// Size guard: skip the scan on multi-GB indexes, where it holds the write
	// lock for an unbounded time.
	if fi, err := os.Stat(filepath.Join(t.dir, "_index", "index.sqlite")); err == nil && fi.Size() > ftsIntegrityMaxBytes {
		log.Printf("[traffic] skipping full-text integrity check: index is %d bytes (scan too costly at this size)", fi.Size())
		return true
	}
	started := time.Now()
	defer func() {
		log.Printf("[traffic] full-text integrity check finished in %s", time.Since(started).Round(time.Millisecond))
	}()
	// Fast-fail when another connection holds the write lock: the default
	// busy_timeout would park this INSERT in SQLite's busy handler for 30s.
	if _, err := conn.ExecContext(ctx, `PRAGMA busy_timeout=0`); err == nil {
		defer func() {
			if _, err := conn.ExecContext(context.Background(), `PRAGMA busy_timeout=30000`); err != nil {
				log.Printf("[traffic] failed to restore busy_timeout after fts integrity check: %v", err)
			}
		}()
	}
	ictx, cancel := context.WithTimeout(ctx, ftsIntegrityTimeout)
	defer cancel()
	if _, err := conn.ExecContext(ictx, `INSERT INTO ex_fts(ex_fts) VALUES('integrity-check')`); err == nil {
		return true
	} else if !strings.Contains(strings.ToLower(err.Error()), "corrupt") &&
		!strings.Contains(strings.ToLower(err.Error()), "malformed") {
		log.Printf("[traffic] fts integrity check skipped: %v", err)
		return true
	}
	log.Printf("[traffic] full-text index is corrupted; rebuilding it from stored exchange bodies")
	if err := rebuildFTS(ctx, conn); err != nil {
		log.Printf("[traffic] full-text rebuild failed (body search disabled, metadata search unaffected): %v", err)
		return false
	}
	log.Printf("[traffic] full-text index rebuilt")
	return true
}

// rebuildFTS recreates the contentless FTS5 table and repopulates it from the
// URL, request/response heads and inline bodies already stored in the index.
func rebuildFTS(ctx context.Context, conn *sql.Conn) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS ex_fts`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, ftsSchema); err != nil {
		return err
	}
	// The inline body is capped at maxInlineBody; spilled bodies keep an 8 KiB preview.
	// Rebuilding from what is stored is the deliberate trade-off: search stays useful
	// without reading the blob store on the startup path.
	if _, err := tx.ExecContext(ctx, `
INSERT INTO ex_fts(rowid, content)
SELECT e.rowid,
       substr(coalesce(e.url,'') || char(10) ||
              coalesce(CAST(b.req_head AS TEXT),'') || char(10) ||
              coalesce(CAST(b.req_body AS TEXT),'') || char(10) ||
              coalesce(CAST(b.resp_head AS TEXT),'') || char(10) ||
              coalesce(CAST(b.resp_body AS TEXT),''), 1, ?)
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id`, maxIndexBody*2); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts) VALUES('optimize')`); err != nil {
		return err
	}
	return tx.Commit()
}

// canonicalRateHost is the single key form for every per-host limiter
// (rate bucket, penalize cooldown, WAF breaker, rotate flag): port
// stripped, lowercased, trailing dot removed. Keying any of those by the
// raw hostname while policies canonicalize let EXAMPLE.com. and
// example.com each draw a full bucket/cooldown of their own.
func canonicalRateHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostOnly(host))), ".")
}

// hostOnly strips an optional :port, so passthrough keys match whether the host
// arrives as "example.com:443" (CONNECT) or "example.com" (request URL).
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// SetUpstreamPicker installs a per-request upstream chooser (a rotating pool). A nil
// picker restores static upstream selection via SetUpstreamProxy.
func (t *Traffic) SetUpstreamPicker(fn func(*http.Request) (*url.URL, error)) {
	if fn == nil {
		t.picker.Store(nil)
		return
	}
	t.picker.Store(&fn)
}

// ProxyAddr returns the address workers should set as HTTP(S)_PROXY. A bare
// ":port" means "bind all interfaces" (legacy default), so map it to loopback.
func (t *Traffic) ProxyAddr() string {
	if strings.HasPrefix(t.addr, ":") {
		return "http://127.0.0.1" + t.addr
	}
	return "http://" + t.addr
}

// SetUpstreamFailOpen enables or disables automatic failover to direct dialing
// when the configured upstream proxy's TCP listener is unreachable.
func (t *Traffic) SetUpstreamFailOpen(v bool) {
	t.upstreamFailOpen.Store(v)
	t.invalidateUpstreamHealth()
}

// SetUpstreamProxy points every captured request at a global egress proxy
// (http/https/socks5, optional user:pass in the URL). An empty raw string clears
// it, restoring direct dialing. The change is atomic and takes effect on the next
// connection — no restart, no proxy rebuild. go-mitmproxy dials all three schemes
// itself, so socks5 works uniformly here regardless of the target tool.
func (t *Traffic) SetUpstreamProxy(raw string) error {
	if strings.TrimSpace(raw) == "" {
		t.upstream.Store(nil)
		t.invalidateUpstreamHealth()
		return nil
	}
	u, err := ValidateProxyURL(raw)
	if err != nil {
		return err
	}
	t.upstream.Store(u)
	t.invalidateUpstreamHealth()
	return nil
}

func (t *Traffic) invalidateUpstreamHealth() {
	t.upstreamHealthMu.Lock()
	t.upstreamHealthCheckedAt = time.Time{}
	t.upstreamHealthMu.Unlock()
}

func upstreamDialAddr(u *url.URL) string {
	if u == nil {
		return ""
	}
	if u.Port() != "" {
		return u.Host
	}
	switch u.Scheme {
	case "https":
		return net.JoinHostPort(u.Hostname(), "443")
	case "socks5":
		return net.JoinHostPort(u.Hostname(), "1080")
	default:
		return net.JoinHostPort(u.Hostname(), "80")
	}
}

// upstreamForRequest picks the upstream for one proxied request: the
// per-request picker when installed, otherwise the configured global upstream
// gated on its (cached, singleflight) handshake health. When an upstream IS
// configured but unreachable, the default is FAIL CLOSED — an error, never a
// silent direct dial from the real IP (TR-2). Direct fallback happens only
// when no upstream is configured, or when the operator explicitly opted in
// via SetUpstreamFailOpen(true) for this instance.
func (t *Traffic) upstreamForRequest(r *http.Request) (*url.URL, error) {
	if fn := t.picker.Load(); fn != nil {
		return (*fn)(r)
	}
	return t.healthyUpstreamChecked()
}

// healthyUpstreamChecked returns the configured upstream when a real
// CONNECT/SOCKS5 handshake recently succeeded. Unreachable + fail-open →
// (nil, nil) direct-dial fallback; unreachable + fail-closed → (nil, error).
func (t *Traffic) healthyUpstreamChecked() (*url.URL, error) {
	u := t.upstream.Load()
	if u == nil {
		return nil, nil
	}
	if t.upstreamReachable(u) {
		return u, nil
	}
	if t.upstreamFailOpen.Load() {
		return nil, nil
	}
	return nil, fmt.Errorf("upstream proxy %s unreachable; failing closed (refusing direct egress)", upstreamDialAddr(u))
}

// healthyUpstream is healthyUpstreamChecked without the error: the URL when
// reachable, nil when unconfigured, down+failing-open, or down+fail-closed.
func (t *Traffic) healthyUpstream() *url.URL {
	u, err := t.healthyUpstreamChecked()
	if err != nil {
		return nil
	}
	return u
}

// upstreamReachable reports cached handshake health, probing singleflight
// when the cache is stale: concurrent callers share one probe instead of
// stampeding the upstream (TR-2). Reachability is cached 5s when healthy and
// re-probed every 2s when down (or immediately after invalidate).
func (t *Traffic) upstreamReachable(u *url.URL) bool {
	addr := upstreamDialAddr(u)
	if addr == "" {
		return false
	}
	for {
		now := time.Now()
		t.upstreamHealthMu.Lock()
		ttl := 5 * time.Second
		if !t.upstreamHealthReachable {
			ttl = 2 * time.Second
		}
		if t.upstreamHealthHost == addr && !t.upstreamHealthCheckedAt.IsZero() && now.Sub(t.upstreamHealthCheckedAt) < ttl {
			ok := t.upstreamHealthReachable
			t.upstreamHealthMu.Unlock()
			return ok
		}
		if t.upstreamHealthHost != addr {
			// Cache describes a different upstream; treat as stale and probe.
			t.upstreamHealthCheckedAt = time.Time{}
		}
		if t.upstreamProbeInFlight != nil {
			done := t.upstreamProbeInFlight
			t.upstreamHealthMu.Unlock()
			<-done // singleflight: another goroutine is probing this upstream
			continue
		}
		done := make(chan struct{})
		t.upstreamProbeInFlight = done
		t.upstreamHealthMu.Unlock()

		reachable, probeErr := probeUpstreamHandshake(u)

		t.upstreamHealthMu.Lock()
		if !reachable && (t.upstreamHealthHost != addr || t.upstreamHealthReachable || !t.upstreamHealthLogged) {
			log.Printf("[traffic] upstream proxy %s unreachable (%v); auto-recovery probing every 2s", addr, probeErr)
			t.upstreamHealthLogged = true
		} else if reachable && t.upstreamHealthHost == addr && !t.upstreamHealthReachable && t.upstreamHealthLogged {
			log.Printf("[traffic] upstream proxy %s recovered; resuming proxied egress", addr)
			t.upstreamHealthLogged = false
		}
		t.upstreamHealthHost = addr
		t.upstreamHealthReachable = reachable
		t.upstreamHealthCheckedAt = time.Now()
		t.upstreamProbeInFlight = nil
		close(done)
		t.upstreamHealthMu.Unlock()
		return reachable
	}
}

// probeUpstreamHandshake proves an upstream is actually a proxy, not merely a
// listening socket (TR-2): HTTP proxies must answer CONNECT, SOCKS5 servers
// must complete the version/method greeting (plus auth when configured). Any
// listener that cannot do either is reported unreachable.
func probeUpstreamHandshake(u *url.URL) (bool, error) {
	// The egress gateway can spend ~0.5–0.9s failing over refused SOCKS5 exits
	// before returning 200. A 900ms deadline caused false "unreachable" flapping;
	// 2s preserves fail-closed while allowing one bounded failover.
	const probeTimeout = 2 * time.Second
	addr := upstreamDialAddr(u)
	if addr == "" {
		return false, fmt.Errorf("no dial address")
	}
	conn, err := net.DialTimeout("tcp", addr, probeTimeout)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(probeTimeout))
	switch strings.ToLower(u.Scheme) {
	case "socks5":
		return probeSOCKS5Handshake(conn, u)
	case "https":
		tlsConn := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true}) // reachability only
		if err := tlsConn.Handshake(); err != nil {
			return false, err
		}
		return probeHTTPConnectHandshake(tlsConn, u)
	default: // http
		return probeHTTPConnectHandshake(conn, u)
	}
}

func probeHTTPConnectHandshake(conn net.Conn, u *url.URL) (bool, error) {
	var b strings.Builder
	b.WriteString("CONNECT probe.invalid:80 HTTP/1.1\r\nHost: probe.invalid:80\r\n")
	if u.User != nil {
		username := u.User.Username()
		password, _ := u.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		b.WriteString("Proxy-Authorization: Basic " + cred + "\r\n")
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return false, err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return false, err
	}
	if strings.Contains(line, " 200 ") {
		return true, nil
	}
	return false, fmt.Errorf("CONNECT answered %q", strings.TrimSpace(line))
}

func probeSOCKS5Handshake(conn net.Conn, u *url.URL) (bool, error) {
	methods := []byte{0x05, 0x01, 0x00}
	if u.User != nil {
		methods = []byte{0x05, 0x02, 0x00, 0x02} // no-auth and user/pass offered
	}
	if _, err := conn.Write(methods); err != nil {
		return false, err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return false, err
	}
	if resp[0] != 0x05 {
		return false, fmt.Errorf("socks5 greeting answered version %d", resp[0])
	}
	if resp[1] == 0x02 && u.User != nil {
		username := u.User.Username()
		password, _ := u.User.Password()
		if len(username) > 255 || len(password) > 255 {
			return false, fmt.Errorf("socks5 credentials too long")
		}
		auth := append([]byte{0x01, byte(len(username))}, username...)
		auth = append(auth, byte(len(password)))
		auth = append(auth, password...)
		if _, err := conn.Write(auth); err != nil {
			return false, err
		}
		status := make([]byte, 2)
		if _, err := io.ReadFull(conn, status); err != nil {
			return false, err
		}
		if status[1] != 0x00 {
			return false, fmt.Errorf("socks5 auth rejected")
		}
	} else if resp[1] != 0x00 {
		return false, fmt.Errorf("socks5 greeting rejected method %d", resp[1])
	}
	// A valid SOCKS5 greeting (and auth, when configured) is the protocol-level
	// proof that this listener is a SOCKS5 proxy. Do not send a CONNECT to a
	// synthetic "probe.invalid" host: a real SOCKS server resolves/connects that
	// name and replies with a failure (SOCKS reply 5), which would mark every
	// healthy SOCKS5 upstream unreachable and fail closed — notably an SSH jump
	// host whose only reachable hosts are internal targets. Real target
	// reachability is validated by the actual request.
	return true, nil
}

// HealthyUpstreamProxy returns the configured upstream proxy URL string when
// its TCP listener is reachable, or "" when unconfigured or currently down.
func (t *Traffic) HealthyUpstreamProxy() string {
	if u := t.healthyUpstream(); u != nil {
		return u.String()
	}
	return ""
}

// ValidateProxyURL parses and checks a proxy URL (http/https/socks5, optional
// user:pass), returning the parsed URL. Exposed so callers can validate a global
// proxy before persisting it even when the traffic proxy itself is disabled.
func ValidateProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse proxy address %q: %w", raw, err)
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	case "":
		return nil, fmt.Errorf("proxy %q is missing a scheme (use http://, https://, or socks5://)", raw)
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q (use http, https, or socks5)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("proxy %q is missing a host address", raw)
	}
	return u, nil
}

// CACertPath returns the PEM CA cert clients must trust to verify HTTPS through
// the MITM proxy (go-mitmproxy writes it here on first start).
func (t *Traffic) CACertPath() string {
	return filepath.Join(t.dir, "_ca", "mitmproxy-ca-cert.pem")
}

// relaxCAPerms makes the recording proxy's CA certificate readable by the
// per-task agent sandbox uids while keeping the private signing key owner-only.
// Agent Bash runs as uid 20000+taskID and needs SSL_CERT_FILE/CURL_CA_BUNDLE at
// data/traffic/_ca/mitmproxy-ca-cert.pem, so the traffic root and _ca must be
// traversable (0711) and the public cert world-readable (0644). Doing this in
// OpenWithOptions (including secondary jump-proxy opens) prevents a later open
// from re-tightening _ca to 0700 after HardenDataDirLayout has run.
func relaxCAPerms(dir string) {
	_ = os.Chmod(dir, 0o711)
	caDir := filepath.Join(dir, "_ca")
	if err := os.Chmod(caDir, 0o711); err != nil {
		return
	}
	entries, err := os.ReadDir(caDir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		p := filepath.Join(caDir, ent.Name())
		switch ent.Name() {
		case "mitmproxy-ca-cert.pem", "mitmproxy-ca-cert.cer":
			_ = os.Chmod(p, 0o644)
		case "mitmproxy-ca.pem":
			_ = os.Chmod(p, 0o600)
		}
	}
}

// Start runs the proxy (blocking); run in a goroutine.
func (t *Traffic) Start() error { return t.proxy.Start() }

// Close waits for background tree reclamation to finish before closing the
// index, so shutdown never leaves a goroutine unlinking files out from under a
// removed data directory. Index-space reclamation is signalled to stop first:
// it holds a whole minutes-long budget, and finishing it is never worth delaying
// shutdown for — the next deletion resumes it.
// Stop closes the proxy listener. Close only releases the index/DB, which is not
// enough for per-task listeners that must go away before shutdown.
func (t *Traffic) Stop() error {
	if t.proxy == nil {
		return nil
	}
	return t.proxy.Close()
}

func (t *Traffic) Close() error {
	if t.closed != nil {
		t.closeOnce.Do(func() {
			close(t.closed)
			if t.recordQueue != nil {
				close(t.recordQueue)
			}
		})
	}
	if t.recorderDone != nil {
		<-t.recorderDone
	}
	t.checkpointWG.Wait()
	if t.ftsq != nil {
		t.ftsq.close()
	}
	t.reaping.Wait()
	err := t.db.Close()
	if err == nil {
		writeCleanShutdownMarker(t.dir)
	}
	return err
}

// stopping reports whether Close has been called. A nil channel (the zero value)
// is never ready, so this reads as "not closing" without a separate guard.
func (t *Traffic) stopping() bool {
	select {
	case <-t.closed:
		return true
	default:
		return false
	}
}
func (t *Traffic) DB() *sql.DB { return t.db }

// sink is the go-mitmproxy addon that records completed exchanges.
// hostRateState is the shared per-target-host token bucket used by every worker, script
// and browser session: they all pass through this recorder, so pacing here is global.
type hostRateState struct {
	tokens float64
	last   time.Time
	until  time.Time // 403/429 cooldown
}

func envFloat(name string, def float64) float64 {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 {
			return f
		}
	}
	return def
}

// SetPolicyTaskID associates this instance with a task for shared host
// policies (TR-13). Must be called before Start: jump/pool secondaries call
// it right after Open so their sink reads the task's (and the main
// instance's) policies instead of none.
func (t *Traffic) SetPolicyTaskID(taskID int64) {
	if t != nil {
		t.policyTaskID.Store(taskID)
	}
}

// sharedPolicyEntry is one task's registration in the process-wide policy
// registry (TR-13).
type sharedPolicyEntry struct {
	taskID int64
	pol    HostTrafficPolicy
}

// sharedHostPolicies is the process-wide registry every Traffic instance
// reads in hostPolicyFor, keyed by host pattern (exact or "*.suffix") with
// per-task attribution. The main instance registers under task 0; jump/pool
// secondaries read their own task's entries plus task 0's, so main-proxy
// policies apply on per-task proxies too. Entries are removed by
// ClearSharedHostPolicies on task-proxy teardown — policies never outlive
// the task that registered them.
var sharedHostPolicies = struct {
	sync.RWMutex
	byHost map[string][]sharedPolicyEntry
}{byHost: map[string][]sharedPolicyEntry{}}

func normalizePolicyHostKey(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

func copyHostTrafficPolicy(pol HostTrafficPolicy) HostTrafficPolicy {
	out := HostTrafficPolicy{MaxRPS: pol.MaxRPS, Burst: pol.Burst, ForceOverrideIdentityHeaders: pol.ForceOverrideIdentityHeaders}
	if len(pol.RequiredHeaders) > 0 {
		out.RequiredHeaders = make(map[string]string, len(pol.RequiredHeaders))
		for k, v := range pol.RequiredHeaders {
			out.RequiredHeaders[k] = v
		}
	}
	return out
}

// SetSharedHostPolicy registers (or replaces) one task's policy for a host
// pattern in the shared registry (TR-13).
func SetSharedHostPolicy(taskID int64, host string, pol HostTrafficPolicy) {
	key := normalizePolicyHostKey(host)
	if key == "" || (pol.MaxRPS <= 0 && len(pol.RequiredHeaders) == 0) {
		return
	}
	copied := copyHostTrafficPolicy(pol)
	sharedHostPolicies.Lock()
	defer sharedHostPolicies.Unlock()
	entries := sharedHostPolicies.byHost[key]
	for i := range entries {
		if entries[i].taskID == taskID {
			entries[i].pol = copied
			sharedHostPolicies.byHost[key] = entries
			return
		}
	}
	sharedHostPolicies.byHost[key] = append(entries, sharedPolicyEntry{taskID: taskID, pol: copied})
}

// ClearSharedHostPolicies removes every shared registration for one task
// (TR-13 teardown; the main instance's task-0 registrations are unaffected).
func ClearSharedHostPolicies(taskID int64) {
	sharedHostPolicies.Lock()
	defer sharedHostPolicies.Unlock()
	for key, entries := range sharedHostPolicies.byHost {
		kept := entries[:0]
		for _, e := range entries {
			if e.taskID != taskID {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			delete(sharedHostPolicies.byHost, key)
		} else {
			sharedHostPolicies.byHost[key] = kept
		}
	}
}

// mergeHostTrafficPolicyOwner merges next into prev for a single registering
// owner: stricter (lower positive) RPS wins, headers union with next winning
// key conflicts, ForceOverrideIdentityHeaders ORs. Cross-owner merging happens
// on read in hostPolicyFor (TR-13).
func mergeHostTrafficPolicyOwner(prev, next HostTrafficPolicy) HostTrafficPolicy {
	out := next
	if prev.MaxRPS > 0 && (out.MaxRPS <= 0 || prev.MaxRPS < out.MaxRPS) {
		out.MaxRPS = prev.MaxRPS
		if prev.Burst > 0 {
			out.Burst = prev.Burst
		}
	}
	if len(prev.RequiredHeaders) > 0 {
		if out.RequiredHeaders == nil {
			out.RequiredHeaders = map[string]string{}
		}
		for k, v := range prev.RequiredHeaders {
			if _, exists := out.RequiredHeaders[k]; !exists {
				out.RequiredHeaders[k] = v
			}
		}
	}
	if prev.ForceOverrideIdentityHeaders {
		out.ForceOverrideIdentityHeaders = true
	}
	return out
}

// SetHostPolicy registers a deterministic wire-level policy (required headers and/or
// per-host RPS cap) for host (exact host or domain suffix when prefixed with "*.").
// The registration is attributed to this instance's policy task (see
// SetPolicyTaskID; 0 for the main recorder). Prefer SetHostPolicyForTask when
// registering on behalf of a specific task so teardown can remove exactly
// that task's entries.
func (t *Traffic) SetHostPolicy(host string, pol HostTrafficPolicy) {
	if t == nil {
		return
	}
	t.SetHostPolicyForTask(t.policyTaskID.Load(), host, pol)
}

// SetHostPolicyForTask registers a host policy under an explicit taskID
// (TR-13 provenance): the entry is stored per-task locally and mirrored into
// the shared registry under taskID, so ClearHostPoliciesForTask(taskID, ...)
// removes exactly this registration without touching other tasks' policies
// for the same host. Re-registering for the same task merges into that
// task's existing entry (strictest RPS, header union) as before.
func (t *Traffic) SetHostPolicyForTask(taskID int64, host string, pol HostTrafficPolicy) {
	if t == nil {
		return
	}
	key := normalizePolicyHostKey(host)
	if key == "" {
		return
	}
	copied := HostTrafficPolicy{
		MaxRPS:                       pol.MaxRPS,
		Burst:                        pol.Burst,
		ForceOverrideIdentityHeaders: pol.ForceOverrideIdentityHeaders,
	}
	if len(pol.RequiredHeaders) > 0 {
		copied.RequiredHeaders = make(map[string]string, len(pol.RequiredHeaders))
		for k, v := range pol.RequiredHeaders {
			if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
				copied.RequiredHeaders[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	if copied.MaxRPS <= 0 && len(copied.RequiredHeaders) == 0 {
		return
	}
	t.hostPolicyMu.Lock()
	if t.hostPolicies == nil {
		t.hostPolicies = map[string][]sharedPolicyEntry{}
	}
	var ownerMerged HostTrafficPolicy
	found := false
	for i := range t.hostPolicies[key] {
		if t.hostPolicies[key][i].taskID == taskID {
			ownerMerged = mergeHostTrafficPolicyOwner(t.hostPolicies[key][i].pol, copied)
			t.hostPolicies[key][i].pol = ownerMerged
			found = true
			break
		}
	}
	if !found {
		ownerMerged = copied
		t.hostPolicies[key] = append(t.hostPolicies[key], sharedPolicyEntry{taskID: taskID, pol: copied})
	}
	t.hostPolicyMu.Unlock()
	// TR-13: mirror this task's entry into the shared registry so per-task
	// jump/pool proxies (which never see this call) apply the same policies
	// as the main proxy. Only this owner's merged policy is mirrored, never
	// a cross-task merge.
	SetSharedHostPolicy(taskID, key, ownerMerged)
}

// ClearHostPoliciesForTask removes host-policy registrations made for taskID
// (TR-13 teardown on the main recorder): per-task entries in this instance's
// local map and in the shared registry, for the given hosts. Other tasks'
// entries for the same hosts (including task-0 main registrations, removed
// only when taskID == 0) are untouched; reads re-merge the survivors, so
// strictest-RPS and header unions recompute after a clear. Each host may be
// an exact host, a "*.suffix" pattern, or a bare domain (which clears both
// that task's exact and "*.domain" registrations — task_policy registers
// root domains as "*.domain"). An empty hosts list clears every host
// registered for taskID.
func (t *Traffic) ClearHostPoliciesForTask(taskID int64, hosts []string) {
	if t == nil {
		return
	}
	keys, all := policyClearKeys(hosts)
	t.hostPolicyMu.Lock()
	for key, entries := range t.hostPolicies {
		if !all && !keys[key] {
			continue
		}
		kept := make([]sharedPolicyEntry, 0, len(entries))
		for _, e := range entries {
			if e.taskID != taskID {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			delete(t.hostPolicies, key)
		} else {
			t.hostPolicies[key] = kept
		}
	}
	t.hostPolicyMu.Unlock()

	sharedHostPolicies.Lock()
	for key, entries := range sharedHostPolicies.byHost {
		if !all && !keys[key] {
			continue
		}
		kept := make([]sharedPolicyEntry, 0, len(entries))
		for _, e := range entries {
			if e.taskID != taskID {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			delete(sharedHostPolicies.byHost, key)
		} else {
			sharedHostPolicies.byHost[key] = kept
		}
	}
	sharedHostPolicies.Unlock()
}

func policyClearKeys(hosts []string) (map[string]bool, bool) {
	if len(hosts) == 0 {
		return nil, true
	}
	keys := map[string]bool{}
	for _, h := range hosts {
		key := normalizePolicyHostKey(h)
		if key == "" {
			continue
		}
		keys[key] = true
		if !strings.HasPrefix(key, "*.") {
			keys["*."+key] = true
		}
	}
	return keys, false
}

// hostPolicyFor returns the merged HostTrafficPolicy matching host (exact host first,
// then any matching "*.suffix" domain policy). Across registrations for the same host
// pattern, the first-registered value for a given header key wins.
func (t *Traffic) hostPolicyFor(host string) (HostTrafficPolicy, bool) {
	if t == nil {
		return HostTrafficPolicy{}, false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return HostTrafficPolicy{}, false
	}
	// Gather matching policies from the local map and the shared registry
	// (TR-13), then merge: strictest RPS wins, headers union. Visibility
	// mirrors the shared registry below: an entry is visible to its owning
	// task and to task 0, and the main instance (task 0) reads every task's
	// entries as it serves all tasks through one proxy.
	mine := t.policyTaskID.Load()
	var candidates []HostTrafficPolicy
	t.hostPolicyMu.RLock()
	if entries, ok := t.hostPolicies[h]; ok {
		for _, e := range entries {
			if mine == 0 || e.taskID == 0 || e.taskID == mine {
				candidates = append(candidates, e.pol)
			}
		}
	}
	for k, entries := range t.hostPolicies {
		if strings.HasPrefix(k, "*.") {
			suffix := strings.TrimPrefix(k, "*.")
			if h == suffix || strings.HasSuffix(h, "."+suffix) {
				for _, e := range entries {
					if mine == 0 || e.taskID == 0 || e.taskID == mine {
						candidates = append(candidates, e.pol)
					}
				}
			}
		}
	}
	t.hostPolicyMu.RUnlock()

	// Shared registry: same visibility rule as the local map above.
	sharedHostPolicies.RLock()
	if p, ok := sharedHostPolicies.byHost[h]; ok {
		for _, e := range p {
			if mine == 0 || e.taskID == 0 || e.taskID == mine {
				candidates = append(candidates, e.pol)
			}
		}
	}
	for k, entries := range sharedHostPolicies.byHost {
		if !strings.HasPrefix(k, "*.") {
			continue
		}
		suffix := strings.TrimPrefix(k, "*.")
		if h == suffix || strings.HasSuffix(h, "."+suffix) {
			for _, e := range entries {
				if mine == 0 || e.taskID == 0 || e.taskID == mine {
					candidates = append(candidates, e.pol)
				}
			}
		}
	}
	sharedHostPolicies.RUnlock()

	var merged HostTrafficPolicy
	matched := false
	for _, p := range candidates {
		matched = true
		if p.MaxRPS > 0 && (merged.MaxRPS <= 0 || p.MaxRPS < merged.MaxRPS) {
			merged.MaxRPS = p.MaxRPS
			merged.Burst = p.Burst
		}
		if p.ForceOverrideIdentityHeaders {
			merged.ForceOverrideIdentityHeaders = true
		}
		for k, v := range p.RequiredHeaders {
			if merged.RequiredHeaders == nil {
				merged.RequiredHeaders = map[string]string{}
			}
			if _, exists := merged.RequiredHeaders[k]; !exists {
				merged.RequiredHeaders[k] = v
			}
		}
	}
	return merged, matched
}

func isPlaceholderIdentityHeaderValue(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return true
	}
	switch s {
	case "researcher", "handle", "username", "h1username", "your-username", "your_username",
		"yourh1username", "<handle>", "<username>", "<your-handle>", "<your-username>",
		"<yourh1username>", "your-handle", "your_handle",
		// Placeholders agents invent when a task description says
		// "HackerOne: <your_handle>" but the resolved handle was not exposed
		// to the prompt. These are not real researcher identities.
		"h1_researcher", "h1-researcher", "h1researcher",
		"researcher_alias", "researcher-alias", "researcheralias",
		"h1_user", "h1-user", "h1user",
		"hackerone_researcher", "hackerone-researcher", "hackeroneresearcher":
		return true
	}
	return strings.HasPrefix(s, "<") && strings.HasSuffix(s, ">")
}

// applyHostPolicyHeaders injects any missing mandatory program policy headers onto req.
// When ForceOverrideIdentityHeaders is enabled (task opted into researcher_alias at creation),
// it also replaces placeholder identity header values like "researcher" or "<handle>".
func (t *Traffic) applyHostPolicyHeaders(host string, req *http.Request) {
	if req == nil {
		return
	}
	pol, ok := t.hostPolicyFor(host)
	if !ok || len(pol.RequiredHeaders) == 0 {
		return
	}
	if req.Header == nil {
		req.Header = http.Header{}
	}
	for k, v := range pol.RequiredHeaders {
		if strings.EqualFold(k, "User-Agent") {
			// Replace generic/missing UA when program policy requires a specific researcher UA,
			// while preserving a UA that already carries the required prefix/token.
			cur := req.Header.Get("User-Agent")
			if cur == "" || !strings.Contains(strings.ToLower(cur), strings.ToLower(v)) {
				req.Header.Set("User-Agent", v)
			}
			continue
		}
		cur := req.Header.Get(k)
		if cur == "" || (pol.ForceOverrideIdentityHeaders && isPlaceholderIdentityHeaderValue(cur)) {
			req.Header.Set(k, v)
		}
	}
}

// waitHost blocks until any adaptive WAF circuit-breaker cooldown clears AND
// this target host has a rate-limit token.
func (t *Traffic) waitHost(host string) {
	key := canonicalRateHost(host)
	if key == "" {
		return
	}
	// Always honor adaptive WAF backoff even when static RPS pacing is disabled.
	if t.wafBreaker != nil {
		for {
			rem := t.wafBreaker.CooldownRemaining(key)
			if rem <= 0 {
				break
			}
			if rem > 2*time.Second {
				rem = 2 * time.Second
			}
			time.Sleep(rem)
		}
	}
	rps := t.hostRPS
	burst := t.hostBurst
	if pol, ok := t.hostPolicyFor(key); ok && pol.MaxRPS > 0 && (rps <= 0 || pol.MaxRPS < rps) {
		rps = pol.MaxRPS
		if pol.Burst > 0 {
			burst = pol.Burst
		} else if burst <= 0 || burst > rps*2 {
			burst = rps * 2
			if burst < 1 {
				burst = 1
			}
		}
	}
	// Honor a penalizeHost cooldown even when static pacing is disabled
	// (hostRPS==0, the default): previously waitHost returned above this
	// check, so penalizeHost's cooldown could never be observed unpaced.
	for {
		t.hostRateMu.Lock()
		st := t.hostRate[key]
		if st == nil || !time.Now().Before(st.until) {
			t.hostRateMu.Unlock()
			break
		}
		wait := time.Until(st.until)
		t.hostRateMu.Unlock()
		if wait > 2*time.Second {
			wait = 2 * time.Second
		}
		time.Sleep(wait)
	}
	if rps <= 0 {
		return
	}
	if burst < 1 {
		burst = 1
	}
	for {
		t.hostRateMu.Lock()
		if t.hostRate == nil {
			t.hostRate = map[string]*hostRateState{}
		}
		st := t.hostRate[key]
		if st == nil {
			st = &hostRateState{tokens: burst, last: time.Now()}
			t.hostRate[key] = st
		}
		now := time.Now()
		if now.Before(st.until) {
			wait := st.until.Sub(now)
			t.hostRateMu.Unlock()
			if wait > 2*time.Second {
				wait = 2 * time.Second
			}
			time.Sleep(wait)
			continue
		}
		st.tokens += now.Sub(st.last).Seconds() * rps
		if st.tokens > burst {
			st.tokens = burst
		}
		st.last = now
		if st.tokens >= 1 {
			st.tokens--
			t.hostRateMu.Unlock()
			return
		}
		wait := time.Duration((1 - st.tokens) / rps * float64(time.Second))
		t.hostRateMu.Unlock()
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		time.Sleep(wait)
	}
}

// penalizeHost applies a short cooldown after a WAF block (403/429) so the other workers
// do not keep hammering the same host. It is deliberately not gated on
// hostRPS: the default configuration has static pacing off (hostRPS==0),
// which previously made this cooldown a no-op in exactly that default.
func (t *Traffic) penalizeHost(host string) {
	key := canonicalRateHost(host)
	if key == "" {
		return
	}
	t.hostRateMu.Lock()
	defer t.hostRateMu.Unlock()
	if t.hostRate == nil {
		t.hostRate = map[string]*hostRateState{}
	}
	st := t.hostRate[key]
	if st == nil {
		tokens := t.hostBurst
		if tokens < 1 {
			tokens = 1
		}
		st = &hostRateState{tokens: tokens, last: time.Now()}
		t.hostRate[key] = st
	}
	st.until = time.Now().Add(5 * time.Second)
}

type sink struct {
	mproxy.BaseAddon
	t *Traffic
	// paced holds client-connection ids whose proxy URL carried the egress
	// pace marker (see pace.go): their requests are paced by the noise profile.
	paced sync.Map
	// streams tracks live WebSocket/SSE flows by *mproxy.Flow so each message
	// hook can append to the exchange started by WebSocketStart/SSEStart.
	streams sync.Map // *mproxy.Flow -> *streamState
}

func (s *sink) Requestheaders(f *mproxy.Flow) {
	if f == nil || f.Request == nil {
		return
	}
	// Pace marker: a Bash env proxy URL marked by egress.MarkProxyURL makes
	// clients send Proxy-Authorization for it. Mark this client connection so
	// every request on it (including inside its TLS tunnel) is paced below,
	// and drop the header before anything is forwarded or recorded: the
	// recording proxy takes no credentials. Unmarked connections (WebFetch,
	// http custom tools, enrich — governed at their own client) are not paced
	// here, so no request is paced twice by the governor.
	var connID any
	if f.ConnContext != nil && f.ConnContext.ClientConn != nil {
		connID = f.ConnContext.ClientConn.Id
	}
	upgrade := isWebSocketUpgrade(f.Request.Header)
	auth := f.Request.Header.Get("Proxy-Authorization")
	if auth != "" {
		if connID != nil && egress.IsPaceMarker(auth) {
			s.paced.Store(connID, struct{}{})
		}
		// Signed per-task credentials: remember the verified task on the
		// connection so every flow of it (including the separate WebSocket
		// flow and requests inside the TLS tunnel) is attributed.
		if conn := clientConnOf(f); conn != nil {
			if taskID, ok := s.t.verifyTaskAttribution(auth); ok {
				s.t.connTasks.Store(conn, taskID)
			}
		}
		f.Request.Header.Del("Proxy-Authorization")
	}
	// A per-task dedicated proxy (jump host / egress pool, SetPolicyTaskID) is
	// itself the task credential: attribute connections that have no signed
	// credential of their own to the instance's task.
	if conn := clientConnOf(f); conn != nil {
		if inst := s.t.policyTaskID.Load(); inst > 0 {
			if _, exists := s.t.connTasks.Load(conn); !exists {
				s.t.connTasks.Store(conn, inst)
			}
		}
	}
	// Carry the connection's task onto this request flow so it survives the
	// client disconnecting before the async recorder writes the exchange.
	// CONNECT flows and WebSocket upgrade handshakes are not themselves
	// recorded (their WebSocketStart flow reads the connection attribution),
	// so they get no flow entry that nothing would ever consume.
	if !strings.EqualFold(f.Request.Method, http.MethodConnect) && !upgrade {
		if taskID := s.t.taskForConn(clientConnOf(f)); taskID > 0 {
			s.t.flowTasks.Store(f, taskID)
		}
	}
	host := ""
	if f.Request.URL != nil {
		host = f.Request.URL.Hostname()
		s.t.waitHost(host)
	}
	req := &http.Request{Header: f.Request.Header}
	// Strip automation/scanner tells (HeadlessChrome, obsidra-*, curl/, Via, Proxy-Connection, X-Obsidra-*)
	// and align Sec-Ch-Ua client hints before leaving the recording proxy.
	requestpolicy.SanitizeOutboundHeaders(req, "")
	if host != "" {
		// If this host just tripped a WAF 403/429, break keep-alive so the upstream
		// rotating egress gateway (:18080) dials a fresh exit IP instead of pinning.
		if _, rotate := s.t.wafRotateHost.LoadAndDelete(canonicalRateHost(host)); rotate {
			req.Header.Set("Connection", "close")
		}
		s.t.applyHostPolicyHeaders(host, req)
	}
	f.Request.Header = req.Header
	if connID != nil && f.Request.Method != http.MethodConnect {
		if _, marked := s.paced.Load(connID); marked {
			pace(f)
		}
	}
	// Start the duration clock once the request is about to leave for the
	// target: pacing/rate-limit waits above must not read as target latency.
	// CONNECT and WebSocket upgrade flows never reach the Response hook.
	if !strings.EqualFold(f.Request.Method, http.MethodConnect) && !upgrade {
		s.t.flowStarts.Store(f, time.Now())
	}
}

func (s *sink) Response(f *mproxy.Flow) {
	if f.Request == nil || f.Response == nil {
		return
	}
	// Measure before the flow is queued: the recorder runs asynchronously and
	// queue wait must not read as target latency. Prefer the post-pacing clock
	// from Requestheaders, falling back to the library's flow start.
	start := f.StartTime
	if v, ok := s.t.flowStarts.LoadAndDelete(f); ok {
		if t0, ok := v.(time.Time); ok {
			start = t0
		}
	}
	if !start.IsZero() {
		if ms := time.Since(start).Milliseconds(); ms > 0 {
			s.t.flowDurations.Store(f, ms)
		}
	}
	if f.Request.URL != nil {
		host := f.Request.URL.Hostname()
		if s.t.wafBreaker != nil {
			if delay := s.t.wafBreaker.ObserveResponse(host, f.Response.StatusCode, f.Response.Header); delay > 0 {
				log.Printf("[waf-breaker] %s HTTP %d -> adaptive cooldown %s", host, f.Response.StatusCode, delay.Round(time.Millisecond))
				if host != "" {
					s.t.wafRotateHost.Store(canonicalRateHost(host), struct{}{})
				}
			}
		}
		if f.Response.StatusCode == 403 || f.Response.StatusCode == 429 {
			s.t.penalizeHost(host)
			if host != "" {
				s.t.wafRotateHost.Store(canonicalRateHost(host), struct{}{})
			}
		}
	}
	// Queued: the sink must never wait on the writer, so enqueue and return.
	s.t.enqueueRecord(f)
}

// RequestError fires when a request through an established MITM tunnel fails. If
// the failure looks proxy/protocol-caused (h2 quirks, HEAD-with-body, protocol
// errors) — not a plain target-unreachable error — we flag the host for
// transparent passthrough so future requests to it succeed instead of dying.
func (s *sink) RequestError(f *mproxy.Flow, err error) {
	s.t.forgetFlow(f)
	s.t.invalidateUpstreamHealth()
	s.t.maybePassthrough(f, err)
}

// isWebSocketUpgrade reports whether a request header set asks for a
// WebSocket upgrade. The library hands such a request to the WebSocket hooks
// (which start a new flow) instead of the Response hook.
func isWebSocketUpgrade(h http.Header) bool {
	return strings.EqualFold(strings.TrimSpace(h.Get("Upgrade")), "websocket")
}

// passthroughTTL bounds how long a host stays transparently tunneled after a
// proxy-caused MITM failure (TR-1). When it lapses the host is re-probed with
// real MITM; a fresh failure re-flags it for another TTL.
const passthroughTTL = 10 * time.Minute

type passthroughEntry struct {
	expiresAt time.Time
}

// isPassthrough reports whether host (with or without port) is currently
// tunneled, evicting expired entries so the host is MITM'd again (TR-1).
func (t *Traffic) isPassthrough(hostport string) bool {
	host := hostOnly(hostport)
	v, ok := t.pass.Load(host)
	if !ok {
		return false
	}
	entry, ok := v.(passthroughEntry)
	if !ok || !entry.expiresAt.After(time.Now()) {
		t.pass.Delete(host)
		return false
	}
	return true
}

// activePassthroughHosts counts unexpired passthrough entries (TR-1 health).
func (t *Traffic) activePassthroughHosts() int {
	n := 0
	now := time.Now()
	t.pass.Range(func(k, v any) bool {
		if entry, ok := v.(passthroughEntry); ok && entry.expiresAt.After(now) {
			n++
		} else {
			t.pass.Delete(k)
		}
		return true
	})
	return n
}

// maybePassthrough marks a host to be tunneled transparently on the next
// connection, but only for errors the proxy itself caused — a target that is
// simply down/filtered would fail without us too, and must stay MITM'd+recorded.
func (t *Traffic) maybePassthrough(f *mproxy.Flow, err error) {
	if err == nil || f == nil || f.Request == nil || f.Request.URL == nil || !proxyCausedErr(err) {
		return
	}
	host := f.Request.URL.Hostname()
	if host == "" {
		return
	}
	entry := passthroughEntry{expiresAt: time.Now().Add(passthroughTTL)}
	if _, loaded := t.pass.LoadOrStore(host, entry); loaded {
		// Already flagged: refresh only if the existing entry has expired
		// (a re-probe just failed again); otherwise keep the original TTL.
		if v, ok := t.pass.Load(host); ok {
			if prev, ok := v.(passthroughEntry); ok && !prev.expiresAt.After(time.Now()) {
				t.pass.Store(host, entry)
				t.passthroughFlags.Add(1)
				log.Printf("[traffic] MITM with %s failed again on re-probe, passthrough renewed for %s: %v", host, passthroughTTL, err)
			}
		}
		return
	}
	t.passthroughFlags.Add(1)
	log.Printf("[traffic] MITM with %s failed, falling back to passthrough for %s (this host will connect directly to the target and is no longer recorded until re-probe, but requests still go through): %v", host, passthroughTTL, err)
}

// proxyCausedErr reports whether err indicates the interception layer (not the
// target) is at fault — HTTP/2 handling, HEAD-with-body, or a protocol violation.
// A bare "malformed" is deliberately NOT a trigger (TR-1): malformed responses
// and chunked encodings are overwhelmingly the target's broken bytes, and
// tunneling the host forever for them silently dropped all recording.
func proxyCausedErr(err error) bool {
	s := strings.ToLower(err.Error())
	for _, p := range []string{"head request", "http2", "http/2", "protocol error", "protocol_error"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// exchangeIDSeq makes ids unique within a process even when many exchanges land
// in the same nanosecond tick. The old second+counter id wrapped at 10,000 writes
// per second and reset on restart, which could overwrite earlier evidence.
var exchangeIDSeq atomic.Uint64

func nextExchangeID(now time.Time) string {
	return strconv.FormatInt(now.UnixNano(), 10) + "-" + strconv.FormatUint(exchangeIDSeq.Add(1), 10)
}

// RecordingHealth is the recorder's observable state. Failures are counted, not
// just logged, so evidence health can tell an operator/agent that capture is
// degraded while it is happening.
type RecordingHealth struct {
	Failures     int64
	LastError    string
	LastErrorAt  int64
	LastRecordAt int64
	Degraded     bool
	// PassthroughHosts is the number of hosts currently tunneled transparently
	// (unrecorded) after a proxy-caused MITM failure, and PassthroughFlags the
	// cumulative count of hosts ever flagged (TR-1). Bytes tunneled through a
	// transparent passthrough are not observable from this layer.
	PassthroughHosts int
	PassthroughFlags int64
	// FTSPending is the number of full-text rows awaiting indexing (TR-18) and
	// FTSDeadLetter the number parked after repeated indexing failures.
	FTSPending    int64
	FTSDeadLetter int64
	// SpillDegraded counts stored bodies whose blob spill failed and which
	// were recorded as truncated previews instead (TR-7).
	SpillDegraded int64
}

func (t *Traffic) RecordingHealth() RecordingHealth {
	h := RecordingHealth{
		Failures:         t.recordFailures.Load(),
		LastErrorAt:      t.lastRecordErrorAt.Load(),
		LastRecordAt:     t.lastRecordAt.Load(),
		PassthroughHosts: t.activePassthroughHosts(),
		PassthroughFlags: t.passthroughFlags.Load(),
		SpillDegraded:    t.spillDegraded.Load(),
	}
	if t.db != nil && t.fts {
		var pending, dead int64
		if err := t.db.QueryRow(`SELECT count(*) FROM ex_fts_pending WHERE COALESCE(dead,0)=0`).Scan(&pending); err != nil {
			log.Printf("[traffic] failed to count pending full-text rows for recording health: %v", err)
		} else {
			h.FTSPending = pending
		}
		if err := t.db.QueryRow(`SELECT count(*) FROM ex_fts_pending WHERE COALESCE(dead,0)!=0`).Scan(&dead); err != nil {
			log.Printf("[traffic] failed to count dead-lettered full-text rows for recording health: %v", err)
		} else {
			h.FTSDeadLetter = dead
		}
	}
	if v := t.lastRecordError.Load(); v != nil {
		if s, ok := v.(string); ok {
			h.LastError = s
		}
	}
	h.Degraded = h.Failures > 0 && h.LastErrorAt >= h.LastRecordAt
	return h
}

func (t *Traffic) noteRecordFailure(err error) {
	if err == nil {
		return
	}
	t.recordFailures.Add(1)
	msg := err.Error()
	if len(msg) > 500 {
		msg = msg[:500]
	}
	t.lastRecordError.Store(msg)
	t.lastRecordErrorAt.Store(time.Now().Unix())
}

func (t *Traffic) noteRecordSuccess() {
	t.lastRecordAt.Store(time.Now().Unix())
}

// CapturedEndpoint is one deduplicated request surface mined from recorded
// traffic. Query values are deliberately not stored: the parameter name and
// location are the surface; values may be credentials or PII.
type CapturedEndpoint struct {
	URL        string           `json:"url"`
	Method     string           `json:"method"`
	Host       string           `json:"host"`
	Params     []map[string]any `json:"params,omitempty"`
	AuthScheme string           `json:"auth_scheme,omitempty"`
	LastSeen   time.Time        `json:"last_seen"`
}

// CapturedEndpoints returns deduplicated, parameterized HTTP endpoints observed
// in captured traffic. It is the bridge that turns the proxy's evidence into
// asset-graph surface; traffic alone was previously never promoted to assets.
func (t *Traffic) CapturedEndpoints(ctx context.Context, since time.Time, limit int) ([]CapturedEndpoint, error) {
	out, _, _, err := t.collectCapturedEndpoints(ctx, since.Unix(), limit, false)
	return out, err
}

// CapturedEndpointsPage returns the OLDEST captured endpoints at or after
// sinceTS (ascending), for cursor-based discovery paging (TR-16): the caller
// advances its cursor to nextSince (the max exchange ts scanned) instead of
// jumping a wall-clock cursor past a truncated DESC window. truncated means
// the page filled the limit and more rows may follow at or after nextSince
// (inclusive — boundary rows reappear idempotently; if nextSince equals the
// previous sinceTS the caller must bump it by one second to make progress).
func (t *Traffic) CapturedEndpointsPage(ctx context.Context, sinceTS int64, limit int) (out []CapturedEndpoint, nextSince int64, truncated bool, err error) {
	out, nextSince, rowsSeen, err := t.collectCapturedEndpoints(ctx, sinceTS, limit, true)
	if err != nil {
		return nil, 0, false, err
	}
	if limit <= 0 || limit > 50000 {
		limit = 5000
	}
	return out, nextSince, rowsSeen >= limit, nil
}

// maxParamMineBody bounds one decoded request body mined for parameter names
// (TR-16): inline bodies are at most maxInlineBody, spilled bodies decode
// from their blob up to this cap.
const maxParamMineBody = 2 << 20

func (t *Traffic) collectCapturedEndpoints(ctx context.Context, sinceTS int64, limit int, asc bool) ([]CapturedEndpoint, int64, int, error) {
	if t == nil || t.db == nil {
		return nil, 0, 0, errors.New("traffic store is not open")
	}
	if limit <= 0 || limit > 50000 {
		limit = 5000
	}
	// Exclude dead/error fuzzing probes (404, 410, 414, 429, 5xx, and status=0)
	// so directory brute-forcing (ffuf/curl 404 sweeps) does not pollute the endpoint
	// asset inventory with thousands of nonexistent paths. 400 is handled
	// per-row below (TR-16): a 400 with param evidence is real surface (the
	// server named the missing field), a bare 400 is noise.
	order := "e.ts DESC, e.id ASC"
	if asc {
		order = "e.ts ASC, e.id ASC"
	}
	rows, err := t.db.QueryContext(ctx, `SELECT e.url, e.method, e.ts, e.status, COALESCE(e.content_type,''), COALESCE(b.req_head,''), b.req_body, COALESCE(b.req_blob,'')
FROM exchanges e LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE e.ts >= ? AND e.status > 0 AND e.status NOT IN (404, 410, 414, 429) AND e.status < 500
ORDER BY `+order+` LIMIT ?`, sinceTS, limit)
	if err != nil {
		return nil, 0, 0, err
	}
	defer rows.Close()
	byKey := map[string]*CapturedEndpoint{}
	paramSeen := map[string]map[string]bool{}
	authOnlyPerHost := map[string]int{}
	const maxUnparameterizedAuthWallPerHost = 25
	var maxTS int64
	rowsSeen := 0
	for rows.Next() {
		var rawURL, method, contentType, reqHead, reqBlob string
		var reqBody []byte
		var ts int64
		var status int
		if err := rows.Scan(&rawURL, &method, &ts, &status, &contentType, &reqHead, &reqBody, &reqBlob); err != nil {
			return nil, 0, 0, err
		}
		rowsSeen++
		if ts > maxTS {
			maxTS = ts
		}
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			continue
		}
		u, err := url.Parse(rawURL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		if isStaticCapture(u.Path, contentType) || isChallengeCapture(u.Path) || isFuzzNoisePath(rawURL, u.Path) {
			continue
		}
		host := sanitizeCapturedText(strings.ToLower(u.Hostname()))
		keys := make([]string, 0, 16)
		for k := range u.Query() {
			if name := sanitizeCapturedText(strings.TrimSpace(k)); name != "" {
				keys = append(keys, name)
			}
		}
		// TR-16: mine spilled request bodies from their blob; the inline
		// column holds only an 8KiB preview for those.
		reqMine := reqBody
		if reqBlob != "" {
			reqMine = t.decodeStoredBody(reqHead, reqBody, reqBlob, maxParamMineBody)
		}
		bodyParams := extractRequestBodyParams(reqHead, reqMine)
		headerParams := extractSecurityRequestHeaders(reqHead)
		// TR-16: a 400 with param evidence (query/body/header) is a real
		// endpoint the server described; a bare 400 is fuzz noise.
		if status == 400 && len(keys) == 0 && len(bodyParams) == 0 && len(headerParams) == 0 {
			continue
		}
		if (status == 401 || status == 403) && len(keys) == 0 && len(bodyParams) == 0 && len(headerParams) == 0 {
			authOnlyPerHost[host]++
			if authOnlyPerHost[host] > maxUnparameterizedAuthWallPerHost {
				continue // blanket 401/403 catch-all middleware on unparameterized wordlist paths
			}
		}
		sort.Strings(keys)
		u.RawQuery = ""
		u.Fragment = ""
		// Use u.Path (not u.EscapedPath(), which percent-encodes '{' and '}' into %7B/%7D).
		base := u.Scheme + "://" + u.Host + sanitizeCapturedText(captureTemplatePath(u.Path))
		key := method + " " + base
		e := byKey[key]
		reqAuth := InferRequestAuthScheme(reqHead)
		if e == nil {
			e = &CapturedEndpoint{URL: base, Method: method, Host: host, AuthScheme: reqAuth, LastSeen: time.Unix(ts, 0)}
			byKey[key] = e
			paramSeen[key] = map[string]bool{}
		} else {
			if ts > e.LastSeen.Unix() {
				e.LastSeen = time.Unix(ts, 0)
			}
			e.AuthScheme = mergeAuthScheme(e.AuthScheme, reqAuth)
		}
		for _, name := range keys {
			pk := name + "|query"
			if paramSeen[key][pk] {
				continue
			}
			paramSeen[key][pk] = true
			e.Params = append(e.Params, map[string]any{"name": name, "location": "query"})
		}
		for _, bp := range append(bodyParams, headerParams...) {
			pk := bp.name + "|" + bp.location
			if paramSeen[key][pk] {
				continue
			}
			paramSeen[key][pk] = true
			e.Params = append(e.Params, map[string]any{"name": bp.name, "location": bp.location})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, 0, err
	}
	out := make([]CapturedEndpoint, 0, len(byKey))
	for _, e := range byKey {
		sort.Slice(e.Params, func(i, j int) bool {
			ni, nj := fmt.Sprint(e.Params[i]["name"]), fmt.Sprint(e.Params[j]["name"])
			if ni == nj {
				return fmt.Sprint(e.Params[i]["location"]) < fmt.Sprint(e.Params[j]["location"])
			}
			return ni < nj
		})
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].URL < out[j].URL
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out, maxTS, rowsSeen, nil
}

type capturedBodyParam struct {
	name     string
	location string
}

var (
	multipartFieldNameRe = regexp.MustCompile(`(?i)content-disposition\s*:[^\r\n]*\bname="([^"\r\n]{1,80})"`)
	securityHeaderNames  = map[string]bool{
		"x-tenant-id": true, "x-org-id": true, "x-organization-id": true,
		"x-account-id": true, "x-workspace-id": true, "x-project-id": true,
		"x-user-id": true, "x-role": true, "x-api-key": true, "x-api-token": true,
		"x-auth-token": true, "x-forwarded-host": true, "x-original-url": true,
		"x-rewrite-url": true, "x-csrf-token": true, "x-xsrf-token": true,
		"x-custom-ip-authorization": true, "x-forwarded-user": true,
	}
)

// extractSecurityRequestHeaders mines security-relevant custom header names
// (never values) such as tenant/org/account/API-key/routing headers so header-based
// BOLA, tenant confusion, and proxy-override surfaces enter canonical_inputs.
func extractSecurityRequestHeaders(reqHead string) []capturedBodyParam {
	if reqHead == "" {
		return nil
	}
	var out []capturedBodyParam
	seen := map[string]bool{}
	for _, line := range strings.Split(reqHead, "\n") {
		rawKey, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name := sanitizeCapturedText(strings.TrimSpace(rawKey))
		if name == "" {
			continue
		}
		low := strings.ToLower(name)
		isCustomTenantHeader := strings.HasPrefix(low, "x-") &&
			(strings.HasSuffix(low, "-id") || strings.Contains(low, "tenant") || strings.Contains(low, "org") || strings.Contains(low, "account"))
		if !securityHeaderNames[low] && !isCustomTenantHeader {
			continue
		}
		if seen[low] {
			continue
		}
		seen[low] = true
		out = append(out, capturedBodyParam{name: name, location: "header"})
	}
	return out
}

// authCookieHintSubstrings are COMPOUND names matched as substrings of the
// whole cookie name (TR-17): each is specific enough that containing it is
// itself the credential signal. Bare hints ("auth", "token", "sess") are NOT
// substrings — they match only as whole name segments split on [_.-], so
// "author" and "tokenizer" no longer classify as auth cookies.
var authCookieHintSubstrings = []string{
	"jsessionid", "phpsessid", "asp.net_sessionid", "aspsessionid",
	"connect.sid", "laravel_session", "rack.session", "sessionid",
	"logged_in", "wp-settings", "wordpress_logged_in",
	"access_token", "refresh_token", "id_token", "user_id",
}

// authCookieHintSegments are single tokens that must appear as a complete
// [_.-]-separated segment of the cookie name (TR-17 anchoring).
var authCookieHintSegments = map[string]bool{
	"sess": true, "session": true, "auth": true, "token": true, "jwt": true,
	"bearer": true, "login": true, "userid": true, "account": true,
	"okta": true, "oidc": true, "sso": true, "idp": true, "xsrf": true,
	"csrf": true, "sid": true, "remember": true,
}

var nonAuthCookiePrefixes = []string{
	"_ga", "_gid", "_gat", "_fbp", "_fbc", "_gcl_", "_hj", "_uetsid", "_uetvid",
	"visid_incap_", "incap_ses_", "nlbi_", "reese84", "__cf_bm", "cf_clearance",
	"_abck", "bm_sz", "bm_sv", "ak_bmsc", "akam_", "optanon", "onetrust",
	"utag_", "amcv_", "amcvs_", "s_cc", "s_sq", "s_vi", "mbox", "optimizely",
	"ajs_", "mp_", "intercom-", "hubspot", "__hs", "dtcookie", "rxvisitor",
}

func isAuthCookieName(rawName string) bool {
	low := strings.ToLower(strings.TrimSpace(rawName))
	if low == "" {
		return false
	}
	for _, p := range nonAuthCookiePrefixes {
		if strings.HasPrefix(low, p) {
			return false
		}
	}
	if strings.HasPrefix(low, "__host-") || strings.HasPrefix(low, "__secure-") {
		return true
	}
	for _, hint := range authCookieHintSubstrings {
		if strings.Contains(low, hint) {
			return true
		}
	}
	// Anchored segment match (TR-17): split on [_.-] and require a whole
	// segment to equal a credential token, so "author"/"tokenizer" miss
	// while "author_token"/"session_id" hit.
	for _, seg := range strings.FieldsFunc(low, func(r rune) bool {
		return r == '_' || r == '.' || r == '-'
	}) {
		if authCookieHintSegments[seg] {
			return true
		}
	}
	return false
}

// InferRequestAuthScheme derives the canonical_routes.auth_scheme classification
// (bearer | basic | api_key | cookie | custom | multi | none | unknown) from a
// captured HTTP request header block without storing any secret values.
func InferRequestAuthScheme(reqHead string) string {
	if strings.TrimSpace(reqHead) == "" {
		return "unknown"
	}
	found := map[string]bool{}
	for _, line := range strings.Split(reqHead, "\n") {
		rawKey, rawVal, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(rawKey))
		val := strings.TrimSpace(rawVal)
		if val == "" {
			continue
		}
		switch key {
		case "authorization":
			lowVal := strings.ToLower(val)
			switch {
			case strings.HasPrefix(lowVal, "bearer "):
				found["bearer"] = true
			case strings.HasPrefix(lowVal, "basic "):
				found["basic"] = true
			case strings.HasPrefix(lowVal, "apikey "), strings.HasPrefix(lowVal, "api-key "), strings.HasPrefix(lowVal, "token "):
				found["api_key"] = true
			default:
				found["custom"] = true
			}
		case "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token",
			"ocp-apim-subscription-key", "x-functions-key", "x-client-secret", "client_secret":
			found["api_key"] = true
		case "cookie":
			for _, part := range strings.Split(val, ";") {
				cname, cval, hasEq := strings.Cut(part, "=")
				if !hasEq || strings.TrimSpace(cval) == "" {
					continue
				}
				if isAuthCookieName(cname) {
					found["cookie"] = true
					break
				}
			}
		}
	}
	switch len(found) {
	case 0:
		return "none"
	case 1:
		for k := range found {
			return k
		}
	}
	return "multi"
}

func mergeAuthScheme(existing, incoming string) string {
	existing = strings.TrimSpace(existing)
	incoming = strings.TrimSpace(incoming)
	if incoming == "" || incoming == "unknown" {
		if existing == "" {
			return "unknown"
		}
		return existing
	}
	if existing == "" || existing == "unknown" {
		return incoming
	}
	if existing == incoming {
		return existing
	}
	if existing == "none" {
		return incoming
	}
	if incoming == "none" {
		return existing
	}
	return "multi"
}

// extractRequestBodyParams mines parameter names and locations (never values) from
// captured JSON, GraphQL, URL-encoded form, and multipart request bodies so
// POST/PUT/PATCH surface enters canonical_inputs alongside URL query parameters.
func extractRequestBodyParams(reqHead string, reqBody []byte) []capturedBodyParam {
	// TR-16: cap raised from 256KiB so spilled bodies (decoded from blobs,
	// always >maxInlineBody) can be mined too; 2MiB bounds the JSON parse.
	if len(reqBody) == 0 || len(reqBody) > maxParamMineBody {
		return nil
	}
	ct := ""
	for _, line := range strings.Split(reqHead, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), "Content-Type") {
			ct = strings.ToLower(strings.TrimSpace(strings.Split(v, ";")[0]))
			break
		}
	}
	var out []capturedBodyParam
	switch {
	case ct == "application/json" || strings.HasSuffix(ct, "+json"):
		var obj map[string]any
		if json.Unmarshal(reqBody, &obj) == nil && len(obj) > 0 {
			// Detect GraphQL payload ({query, operationName?, variables?}) and record
			// operation-scoped GraphQL argument names as graphql_arg inputs.
			if _, hasQ := obj["query"].(string); hasQ {
				opName, _ := obj["operationName"].(string)
				opName = sanitizeCapturedText(strings.TrimSpace(opName))
				if vars, ok := obj["variables"].(map[string]any); ok && len(vars) > 0 {
					for vk := range vars {
						vname := sanitizeCapturedText(strings.TrimSpace(vk))
						if vname == "" {
							continue
						}
						if opName != "" {
							vname = opName + "." + vname
						}
						out = append(out, capturedBodyParam{name: vname, location: "graphql_arg"})
					}
				} else if opName != "" {
					out = append(out, capturedBodyParam{name: opName, location: "graphql_arg"})
				}
			}
			flattenJSONParamKeys("", obj, 0, &out)
		}
	case ct == "application/x-www-form-urlencoded":
		if vals, err := url.ParseQuery(string(reqBody)); err == nil {
			for k := range vals {
				if name := sanitizeCapturedText(strings.TrimSpace(k)); name != "" {
					out = append(out, capturedBodyParam{name: name, location: "form"})
				}
			}
		}
	case ct == "multipart/form-data":
		seen := map[string]bool{}
		for _, m := range multipartFieldNameRe.FindAllSubmatch(reqBody, 40) {
			if len(m) == 2 {
				name := sanitizeCapturedText(strings.TrimSpace(string(m[1])))
				if name != "" && !seen[name] {
					seen[name] = true
					out = append(out, capturedBodyParam{name: name, location: "multipart"})
				}
			}
		}
	}
	return out
}

func flattenJSONParamKeys(prefix string, obj map[string]any, depth int, out *[]capturedBodyParam) {
	if depth > 3 || len(obj) == 0 {
		return
	}
	for k, v := range obj {
		name := sanitizeCapturedText(strings.TrimSpace(k))
		if name == "" {
			continue
		}
		full := name
		if prefix != "" {
			full = prefix + "." + name
		}
		if sub, ok := v.(map[string]any); ok && len(sub) > 0 && depth < 3 {
			flattenJSONParamKeys(full, sub, depth+1, out)
			continue
		}
		*out = append(*out, capturedBodyParam{name: full, location: "json"})
	}
}

var staticCaptureExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".svg": true, ".ico": true, ".css": true, ".js": true, ".woff": true,
	".woff2": true, ".ttf": true, ".map": true, ".mp4": true, ".webm": true,
}

func isStaticCapture(path, contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	switch ct {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "image/svg+xml",
		"text/css", "text/javascript", "application/javascript", "application/json+protobuf":
		// application/json is intentionally NOT here: JSON APIs are prime surface.
		return true
	}
	if ct == "application/json" || strings.HasSuffix(ct, "+json") {
		return false
	}
	return staticCaptureExt[strings.ToLower(pathExt(path))]
}

func isFuzzNoisePath(rawURL, decodedPath string) bool {
	lowerRaw := strings.ToLower(rawURL)
	lowerPath := strings.ToLower(decodedPath)
	for _, bad := range []string{"%00", "%c0", "%ff", "%7b", "%7d", "\x00", "..", "/.git/", "/.env"} {
		if strings.Contains(lowerRaw, bad) || strings.Contains(lowerPath, bad) {
			return true
		}
	}
	return false
}

// captureTemplatePath is the discovery-side normaliser. Unlike TemplatePath it does
// not replace long slug segments: a plugin file path is surface, not a token.
func captureTemplatePath(escapedPath string) string {
	segs := strings.Split(escapedPath, "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		dec, err := url.PathUnescape(seg)
		if err != nil {
			dec = seg
		}
		switch {
		case reNumericCapture.MatchString(dec):
			segs[i] = "{id}"
		case reUUIDCapture.MatchString(dec):
			segs[i] = "{uuid}"
		case len(dec) >= 16 && reHexCapture.MatchString(dec):
			segs[i] = "{hex}"
		case len(dec) >= 24 && isRandomToken(dec):
			segs[i] = "{token}"
		}
	}
	return strings.Join(segs, "/")
}

var (
	reNumericCapture = regexp.MustCompile(`^[0-9]+$`)
	reUUIDCapture    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reHexCapture     = regexp.MustCompile(`^[0-9a-fA-F]+$`)
)

func isRandomToken(s string) bool {
	if strings.ContainsAny(s, "-_./:") {
		return false
	}
	var upper, lower, digit bool
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= '0' && r <= '9':
			digit = true
		}
	}
	return upper && digit && (lower || upper)
}

func isChallengeCapture(path string) bool {
	p := strings.ToLower(path)
	return strings.Contains(p, "/cdn-cgi/") || strings.Contains(p, "challenge-platform")
}

// sanitizeCapturedText removes NUL and invalid UTF-8 before a value reaches
// jsonb/postgres (PostgreSQL rejects \u0000 in jsonb values).
func sanitizeCapturedText(s string) string {
	s = strings.ToValidUTF8(s, "")
	return strings.ReplaceAll(s, "\x00", "")
}

func pathExt(path string) string {
	i := strings.LastIndexByte(path, '.')
	if i < 0 {
		return ""
	}
	return path[i:]
}

// record persists one exchange under the writer lock; the proxy sink uses
// enqueueRecord instead.
func (t *Traffic) record(f *mproxy.Flow) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	t.recordLocked(f)
}

// errRecordQueueFull counts a recording dropped on a full recorder queue.
var errRecordQueueFull = errors.New("traffic recording dropped: recorder queue full")

// recordDropLogInterval bounds drop-log volume while preserving the drop count.
const recordDropLogInterval = 10 * time.Second

// recordQueueCap bounds queued exchanges per instance, about 40s of stall at
// burst rates.
const recordQueueCap = 2048

// enqueueRecord hands f to the recorder goroutine without blocking the
// proxied response; only a full queue drops.
func (t *Traffic) enqueueRecord(f *mproxy.Flow) {
	if t.recordQueue == nil {
		t.record(f)
		return
	}
	select {
	case t.recordQueue <- f:
	default:
		t.noteRecordFailure(errRecordQueueFull)
		t.noteQueueDropLog(f, time.Now())
	}
}

// noteQueueDropLog emits at most one queue-full log per interval, carrying the
// number of drops since the previous report and the latest method/host/path
// (query string omitted: it can carry session or flag tokens).
func (t *Traffic) noteQueueDropLog(f *mproxy.Flow, now time.Time) {
	t.dropLogMu.Lock()
	t.dropLogPending++
	if !t.dropLogLast.IsZero() && now.Sub(t.dropLogLast) < recordDropLogInterval {
		t.dropLogMu.Unlock()
		return
	}
	n := t.dropLogPending
	t.dropLogPending = 0
	t.dropLogLast = now
	t.dropLogMu.Unlock()
	if f != nil && f.Request != nil && f.Request.URL != nil {
		log.Printf("[traffic] recording dropped (queue full): %d exchange(s) since last report; latest: %s %s%s",
			n, f.Request.Method, f.Request.URL.Hostname(), f.Request.URL.EscapedPath())
		return
	}
	log.Printf("[traffic] recording dropped (queue full): %d exchange(s) since last report", n)
}

// recorderLoop is the single consumer of recordQueue.
func (t *Traffic) recorderLoop() {
	defer close(t.recorderDone)
	for f := range t.recordQueue {
		t.record(f)
	}
}

// recordLocked persists one exchange entirely in SQLite: metadata, bodies and the
// full-text index. Nothing is written to a per-request directory — only bodies
// above maxInlineBody spill to the content-addressed blob store.
// Callers must hold t.wmu.
func (t *Traffic) recordLocked(f *mproxy.Flow) {
	started := time.Now()
	var spillDur, commitDur time.Duration
	defer func() {
		if d := time.Since(started); d > time.Second {
			log.Printf("[traffic] slow record (%s) spill=%s commit=%s: %s %s", d, spillDur, commitDur, f.Request.Method, f.Request.URL)
		}
	}()
	reqIdx, reqDecoded := indexBody(f.Request.Header, f.Request.Body)
	respIdx, respDecoded := indexBody(f.Response.Header, f.Response.Body)
	var job *ftsJob
	defer func() {
		if job != nil && t.ftsq != nil {
			t.ftsq.add(*job)
		}
	}()
	// The write lock covers blob + index writes, so DeleteHost (and its blob GC)
	// can run under the same lock without racing a concurrent record. (Held by caller.)
	host := f.Request.URL.Hostname()
	method := f.Request.Method
	tmpl := db.TemplatePath(f.Request.URL.EscapedPath())
	now := time.Now()
	id := nextExchangeID(now)
	taskID := t.takeFlowTaskID(f)
	durationMs := t.takeFlowDurationMs(f)

	ct := f.Response.Header.Get("Content-Type")
	url := f.Request.URL.String()
	reqHead := fmt.Sprintf("%s %s %s\n%s", method, f.Request.URL.RequestURI(), f.Request.Proto, requestHeaderLines(f.Request))
	respHead := fmt.Sprintf("HTTP %d\n%s", f.Response.StatusCode, headerLines(f.Response.Header))
	// TR-8: hold the cross-instance index flock across spill + transaction so
	// a second Traffic instance sharing this index cannot GC a blob between
	// its spill and the blob_refs insert that makes it live. Lock order is
	// always wmu -> index flock (gcBlobs follows the same order).
	idxLock, _ := acquireIndexLock(t.dir)
	if idxLock != nil {
		defer idxLock.unlock()
	}
	// Bodies are spilled before the transaction opens: blob writes are filesystem
	// work and must not sit inside the SQLite write lock.
	spillStart := time.Now()
	reqB := t.spill(f.Request.Body, f.Request.Header.Get("Content-Type"))
	respB := t.spill(f.Response.Body, ct)
	spillDur = time.Since(spillStart)
	if reqDecoded {
		reqB.index = reqIdx
	}
	if respDecoded {
		respB.index = respIdx
	}

	tx, err := t.db.Begin()
	if err != nil {
		log.Printf("[traffic] failed to record %s (begin transaction): %v", url, err)
		t.noteRecordFailure(err)
		return
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed

	// path stays empty for db-resident exchanges; a non-empty path marks a legacy
	// row whose bodies still live in the old on-disk tree (see Get).
	res, err := tx.Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,req_ua,task_id,duration_ms)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?,?,?)`,
		id, now.Unix(), host, method, tmpl, url, f.Response.StatusCode, ct,
		len(f.Request.Body), len(f.Response.Body), f.Request.Header.Get("User-Agent"), taskID, durationMs)
	if err != nil {
		log.Printf("[traffic] failed to record %s (write index): %v", url, err)
		t.noteRecordFailure(err)
		return
	}
	rowid, err := res.LastInsertId()
	if err != nil {
		log.Printf("[traffic] failed to record %s (fetch rowid): %v", url, err)
		t.noteRecordFailure(err)
		return
	}

	if _, err := tx.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`,
		id, reqHead, reqB.inline, nullIfEmpty(reqB.hash), respHead, respB.inline, nullIfEmpty(respB.hash)); err != nil {
		log.Printf("[traffic] failed to record %s (write body): %v", url, err)
		t.noteRecordFailure(err)
		return
	}

	for _, h := range []string{reqB.hash, respB.hash} {
		if h == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, id); err != nil {
			log.Printf("[traffic] failed to record %s (register blob reference): %v", url, err)
			t.noteRecordFailure(err)
			return
		}
	}

	job = t.writeExchangeFTS(tx, rowid, id, strings.Join([]string{url, reqHead, reqB.index, respHead, respB.index}, "\n"))

	commitStart := time.Now()
	commitErr := tx.Commit()
	commitDur = time.Since(commitStart)
	if commitErr != nil {
		log.Printf("[traffic] failed to record %s (commit): %v", url, commitErr)
		t.noteRecordFailure(commitErr)
		return
	}
	t.noteRecordSuccess()
}

// writeExchangeFTS adds one exchange's searchable text to the full-text index
// inside tx and returns the async job to enqueue after commit (nil when there
// is none). TR-7: a failed pending insert must leave a retried outbox row in
// the same transaction, never a silently unindexed exchange. The counter is
// bumped either way so the loss window stays observable.
func (t *Traffic) writeExchangeFTS(tx *sql.Tx, rowid int64, id, idx string) *ftsJob {
	if !t.fts {
		return nil
	}
	writePending := func() error {
		_, err := tx.Exec(`INSERT OR REPLACE INTO ex_fts_pending(rowid,id,content) VALUES(?,?,?)`, rowid, id, idx)
		if err == nil {
			return nil
		}
		t.noteRecordFailure(err)
		if _, oerr := tx.Exec(`INSERT OR REPLACE INTO ex_fts_outbox(rowid,id,content) VALUES(?,?,?)`, rowid, id, idx); oerr != nil {
			log.Printf("[traffic] full-text pending AND outbox write failed; exchange recorded without index text: %v (outbox: %v)", err, oerr)
			t.noteRecordFailure(oerr)
		} else {
			log.Printf("[traffic] full-text pending write failed; parked in outbox for retry: %v", err)
		}
		return err
	}
	if t.ftsq != nil {
		if err := writePending(); err == nil {
			return &ftsJob{rowid: rowid, id: id}
		}
		return nil
	}
	if t.ftsPendingOnly {
		// Secondary shared-index instance: pending rows only, never ex_fts.
		_ = writePending()
		return nil
	}
	if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idx); err != nil {
		log.Printf("[traffic] full-text index write failed; recording the exchange without it: %v", err)
		t.noteRecordFailure(err)
	}
	return nil
}

// storedBody is one body after the inline/spill decision: inline is what goes in
// the SQLite column (the whole body, or a preview when spilled), hash names the
// blob when it spilled, and index is the text handed to FTS (empty for binary).
type storedBody struct {
	inline []byte
	hash   string
	index  string
	// degraded marks a body whose blob spill failed: only a preview was
	// stored, and the preview carries a visible truncation marker (TR-7).
	degraded bool
}

// spill decides where one body lives. Small bodies stay inline. Large ones are
// written to the content-addressed store and keep a readable preview inline so a
// reader can identify them without fetching the blob. Either way, text bodies
// are handed to the full-text index in full (up to maxIndexBody) — indexing is
// independent of where the bytes end up.
func (t *Traffic) spill(body []byte, contentType string) storedBody {
	return t.spillAt(body, contentType, maxInlineBody)
}

// spillAt is spill with an explicit inline threshold: a body longer than
// maxInline spills to the content-addressed blob store and keeps the same
// preview inline. Stream messages use a smaller threshold than exchanges.
func (t *Traffic) spillAt(body []byte, contentType string, maxInline int) storedBody {
	if len(body) == 0 {
		return storedBody{}
	}
	text := !isBinaryBody(contentType, body)
	indexText := func() string {
		if !text {
			return ""
		}
		return string(clipBytes(body, maxIndexBody))
	}
	if len(body) <= maxInline {
		return storedBody{inline: body, index: indexText()}
	}

	sum := sha256.Sum256(body)
	h := hex.EncodeToString(sum[:])
	// One bucket level (256 buckets) is enough to keep any single directory small;
	// the store only ever holds bodies above maxInlineBody, deduplicated by hash.
	blobDir := filepath.Join(t.dir, "_blobs", "sha256", h[:2])
	// TR-7: a spill failure must never look like a clean preview. The stored
	// preview is prefixed with a truncation marker naming the loss, the
	// failure is counted for RecordingHealth, and the body is flagged degraded.
	spillFailed := func(err error) storedBody {
		log.Printf("[traffic] failed to spill blob %s (body truncated to preview): %v", h, err)
		t.noteRecordFailure(err)
		t.spillDegraded.Add(1)
		marker := fmt.Sprintf("[truncated: blob spill failed sha256:%s (%v); only this preview was recorded, full %d-byte body lost]\n", h, err, len(body))
		return storedBody{inline: append([]byte(marker), clipBytes(body, blobPreview)...), index: indexText(), degraded: true}
	}
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		return spillFailed(err)
	}
	blobPath := filepath.Join(blobDir, h+".bin")
	if _, err := os.Stat(blobPath); os.IsNotExist(err) {
		if err := os.WriteFile(blobPath, body, 0o600); err != nil {
			return spillFailed(err)
		}
	}
	sb := storedBody{hash: h, index: indexText()}
	if text {
		sb.inline = []byte(truncateUTF8(body, blobPreview))
	} else {
		sb.inline = []byte(binaryTag(contentType, body))
	}
	return sb
}

// binaryTypes are content-type prefixes whose bodies are never worth indexing or
// previewing as text. Anything not listed is treated as text (with a NUL-byte
// check as backstop), so unusual-but-searchable types like application/sql or a
// bare text/* are not silently dropped from the index.
var binaryTypes = []string{
	"image/", "audio/", "video/", "font/",
	"application/octet-stream", "application/zip", "application/gzip",
	"application/x-gzip", "application/x-tar", "application/x-7z-compressed",
	"application/x-rar", "application/pdf", "application/x-msdownload",
	"application/vnd.android.package-archive", "application/java-archive",
	"application/wasm", "application/x-shockwave-flash",
}

func isBinaryBody(contentType string, body []byte) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	for _, p := range binaryTypes {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	// Backstop for mislabeled or absent content types: real text does not carry
	// NUL bytes, so a NUL in the head of the body means binary regardless.
	return bytes.IndexByte(clipBytes(body, 512), 0) >= 0
}

// binaryTag describes a spilled binary body in one line, including the leading
// magic bytes so a reader can recognize the format without downloading it.
func binaryTag(contentType string, body []byte) string {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	magic := hex.EncodeToString(clipBytes(body, 4))
	return fmt.Sprintf("[binary %s, %d bytes, magic=%s]", ct, len(body), magic)
}

func clipBytes(b []byte, n int) []byte {
	if len(b) <= n {
		return b
	}
	return b[:n]
}

// truncateUTF8 cuts b to at most n bytes without splitting a multi-byte rune,
// so a preview never ends in half a CJK character.
func truncateUTF8(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	b = b[:n]
	// A rune is at most 4 bytes, so backing off 3 bytes always finds the boundary
	// (unless the input was already invalid UTF-8, in which case we keep the cut).
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0; i++ {
		if r, size := utf8.DecodeLastRune(b); r != utf8.RuneError || size != 1 {
			break
		}
		b = b[:len(b)-1]
	}
	return string(b)
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func headerLines(h map[string][]string) string {
	var b strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// requestHeaderLines restores the HTTP Host header, which net/http stores on
// Request.Host rather than in Header. Keeping it in request.http makes the raw
// capture complete and directly replayable.
func requestHeaderLines(req *mproxy.Request) string {
	headers := req.Header.Clone()
	headers.Del("Host")
	host := req.URL.Host
	if raw := req.Raw(); raw != nil && strings.TrimSpace(raw.Host) != "" {
		host = raw.Host
	}
	var b strings.Builder
	if host = strings.TrimSpace(host); host != "" {
		b.WriteString("Host: ")
		b.WriteString(host)
		b.WriteByte('\n')
	}
	b.WriteString(headerLines(headers))
	return b.String()
}

func sanitize(s string) string {
	r := strings.NewReplacer("/", "_", "\\", "_", ":", "_", "?", "_", "*", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	out := r.Replace(s)
	if out == "" || out == "_" {
		return "root"
	}
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

var blobHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// blobPath locates a stored blob. Current writes use one bucket level; blobs
// written before that change used two, so both layouts are probed rather than
// migrated.
func (t *Traffic) blobPath(hash string) (string, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	// Validated as pure hex before touching the filesystem, so a crafted hash can
	// never traverse out of the blob directory.
	if !blobHashRe.MatchString(hash) {
		return "", fmt.Errorf("invalid blob hash")
	}
	for _, p := range []string{
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash+".bin"),
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash[2:4], hash+".bin"),
	} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("blob %s does not exist", hash)
}

// Blob opens a spilled body for streaming; the caller must close the file.
// Streaming matters here: the driver exposes no incremental BLOB API, so keeping
// large bodies on disk is what lets them be served without loading them whole.
func (t *Traffic) Blob(hash string) (*os.File, int64, error) {
	p, err := t.blobPath(hash)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// BlobRange reads at most length bytes of a blob from offset, and reports the
// blob's total size. Used by the agent tool to page through a large body without
// pulling all of it into the model's context.
func (t *Traffic) BlobRange(hash string, offset, length int64) (data []byte, total int64, err error) {
	f, size, err := t.Blob(hash)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	if offset < 0 {
		offset = 0
	}
	if offset >= size {
		return nil, size, nil
	}
	if length <= 0 || offset+length > size {
		length = size - offset
	}
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, size, err
	}
	return buf[:n], size, nil
}

// ExchangeMeta is one row of the index (returned by Search).
type ExchangeMeta struct {
	ID          string `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
	Path        string `json:"path"`
}

// Search returns paged exchange metadata (never bodies).
func (t *Traffic) Search(host string, page, size int) ([]ExchangeMeta, error) {
	if size <= 0 || size > 500 {
		size = 100
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges`
	args := []any{}
	if host != "" {
		q += ` WHERE host=?`
		args = append(args, host)
	}
	q += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, size, page*size)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ResponseContaining finds a recorded exchange in [fromTS, toTS] whose response
// side contains one of lines, including decoded compressed responses.
func (t *Traffic) ResponseContaining(lines []string, fromTS, toTS int64) (id string, ok bool, err error) {
	if t == nil || len(lines) == 0 {
		return "", false, nil
	}
	for _, line := range lines {
		cond, arg, hasFTS := t.ftsFilter(line)
		if !hasFTS {
			return "", false, nil
		}
		rows, qerr := t.db.Query(`SELECT id FROM exchanges
WHERE ts>=? AND ts<=? AND `+cond+`
ORDER BY ts DESC LIMIT 8`, fromTS, toTS, arg)
		if qerr != nil {
			return "", false, qerr
		}
		ids := make([]string, 0, 8)
		for rows.Next() {
			var cand string
			if serr := rows.Scan(&cand); serr != nil {
				rows.Close()
				return "", false, serr
			}
			ids = append(ids, cand)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return "", false, err
		}
		for _, cand := range ids {
			_, resp, gerr := t.Get(cand)
			if gerr != nil {
				continue
			}
			if strings.Contains(resp, line) || t.decodedResponseContains(cand, line) {
				return cand, true, nil
			}
		}
	}
	return "", false, nil
}

func (t *Traffic) decodedResponseContains(id, line string) bool {
	_, dec, ok := t.decodedResponse(id)
	return ok && strings.Contains(string(dec), line)
}

func (t *Traffic) decodedResponse(id string) (head string, body []byte, ok bool) {
	var respHead string
	var respBody []byte
	var respBlob sql.NullString
	if err := t.db.QueryRow(`SELECT resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&respHead, &respBody, &respBlob); err != nil {
		return "", nil, false
	}
	h := http.Header{}
	h.Set("Content-Encoding", headerValueFromStoredHead(respHead, "Content-Encoding"))
	ct := headerValueFromStoredHead(respHead, "Content-Type")
	if h.Get("Content-Encoding") == "" || isBinaryBody(ct, nil) {
		return "", nil, false
	}
	if respBlob.Valid && respBlob.String != "" {
		p, err := t.blobPath(respBlob.String)
		if err != nil {
			return "", nil, false
		}
		if respBody, err = os.ReadFile(p); err != nil {
			return "", nil, false
		}
	}
	dec, ok := decodeBody(h, respBody, maxIndexBody)
	if !ok || isBinaryBody(ct, dec) {
		return "", nil, false
	}
	return respHead, dec, true
}

// ftsFilter builds the SQL condition restricting rows to those whose indexed
// text matches term. ok is false when full-text search cannot serve the term —
// no FTS index on this build, or fewer than three characters, which the trigram
// tokenizer cannot match — leaving callers to fall back to metadata matching.
func (t *Traffic) ftsFilter(term string) (cond string, arg any, ok bool) {
	term = strings.TrimSpace(term)
	if !t.fts || utf8.RuneCountInString(term) < minTrigram {
		return "", nil, false
	}
	if t.ftsq != nil {
		t.ftsq.wait()
	}
	return `rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`, ftsQuote(term), true
}

// ftsQuote wraps a term as an FTS5 string literal so that punctuation and query
// operators inside it (quotes, AND/OR/NEAR, *, ^) are matched literally instead
// of being parsed as query syntax.
func ftsQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// PageQuery bundles the optional filters and sort order for Page. Every filter
// is combined with AND; an empty string skips that filter, and RespMin/RespMax
// of -1 skip the response-size bounds. An empty Sort/Order defaults to
// newest-first by timestamp.
type PageQuery struct {
	Host    string // host substring
	Method  string // exact method (case-insensitive)
	Query   string // broad search box: metadata columns OR captured text
	Body    string // content box: captured request/response text only (full-text)
	Path    string // url_template substring — the vulnerability's path
	Status  string // exact code ("404") or class bucket ("4xx")
	RespMin int64  // minimum resp_len, or -1 when unset
	RespMax int64  // maximum resp_len, or -1 when unset
	Sort    string // ts | status | resp_len (default ts)
	Order   string // asc | desc (default desc)
}

// sortColumns whitelists the columns Page may order by, so the caller-supplied
// Sort can never reach the SQL as anything but one of these fixed names.
var sortColumns = map[string]string{"ts": "ts", "status": "status", "resp_len": "resp_len"}

// statusFilter turns a status token into a SQL condition: an exact code ("404")
// matches that status, an "Nxx" class ("4xx") matches the whole hundreds band.
// ok is false for an empty or unrecognized token.
func statusFilter(s string) (cond string, args []any, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", nil, false
	}
	if len(s) == 3 && s[0] >= '1' && s[0] <= '5' && s[1] == 'x' && s[2] == 'x' {
		base := int(s[0]-'0') * 100
		return "status>=? AND status<?", []any{base, base + 100}, true
	}
	if n, err := strconv.Atoi(s); err == nil {
		return "status=?", []any{n}, true
	}
	return "", nil, false
}

// Page returns one page of exchange metadata for the traffic list, filtered by
// the criteria in f (all optional, combined with AND) and ordered by the
// requested column. Query is the broad search box (metadata columns OR, when the
// term is long enough for the trigram index, captured request/response text);
// Body narrows to exchanges whose captured text matches, via that same index.
// Also returns the total number of rows matching the filter (for the UI's
// pagination). Bodies are never included in the rows.
func (t *Traffic) Page(f PageQuery, page, size int) (rows []ExchangeMeta, total int, err error) {
	if size <= 0 || size > 500 {
		size = 100
	}
	if page < 0 {
		page = 0
	}
	where := ""
	var args []any
	add := func(cond string, vs ...any) {
		if where == "" {
			where = " WHERE "
		} else {
			where += " AND "
		}
		where += cond
		args = append(args, vs...)
	}
	if h := strings.TrimSpace(f.Host); h != "" {
		add("host LIKE ?", "%"+h+"%")
	}
	if m := strings.TrimSpace(f.Method); m != "" {
		add("method=?", strings.ToUpper(m))
	}
	if p := strings.TrimSpace(f.Path); p != "" {
		add("url_template LIKE ?", "%"+p+"%")
	}
	if cond, sargs, ok := statusFilter(f.Status); ok {
		add(cond, sargs...)
	}
	if f.RespMin >= 0 {
		add("resp_len>=?", f.RespMin)
	}
	if f.RespMax >= 0 {
		add("resp_len<=?", f.RespMax)
	}
	if s := strings.TrimSpace(f.Query); s != "" {
		like := "%" + s + "%"
		const meta = "host LIKE ? OR url LIKE ? OR url_template LIKE ? OR method LIKE ? OR content_type LIKE ? OR CAST(status AS TEXT) LIKE ?"
		// Metadata match OR full-text match: one search box, widest recall. Terms
		// too short for trigram silently fall back to metadata only.
		if cond, arg, ok := t.ftsFilter(s); ok {
			add("(("+meta+") OR "+cond+")", like, like, like, like, like, like, arg)
		} else {
			add("("+meta+")", like, like, like, like, like, like)
		}
	}
	// Body is the dedicated content box: it only searches captured request/response
	// text, so it goes straight to the full-text index with no metadata fallback. A
	// term too short for the trigram tokenizer cannot be served and is skipped
	// rather than guessed at — the UI hints at the three-character minimum.
	if b := strings.TrimSpace(f.Body); b != "" {
		if cond, arg, ok := t.ftsFilter(b); ok {
			add(cond, arg)
		}
	}
	if err = t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	col := sortColumns[strings.ToLower(strings.TrimSpace(f.Sort))]
	if col == "" {
		col = "ts"
	}
	dir := "DESC"
	if strings.EqualFold(strings.TrimSpace(f.Order), "asc") {
		dir = "ASC"
	}
	// id embeds capture timestamp + sequence, so a trailing id DESC makes the order
	// total and pagination stable even when the sort column has many ties.
	sel := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges` +
		where + ` ORDER BY ` + col + ` ` + dir + `, id DESC LIMIT ? OFFSET ?`
	qargs := append(append([]any{}, args...), size, page*size)
	rs, err := t.db.Query(sel, qargs...)
	if err != nil {
		return nil, 0, err
	}
	defer rs.Close()
	for rs.Next() {
		var m ExchangeMeta
		if err := rs.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, 0, err
		}
		rows = append(rows, m)
	}
	return rows, total, rs.Err()
}

// Get returns the full request/response text of one exchange. Bodies come from
// the database; rows recorded before bodies moved into SQLite carry a non-empty
// path and are read from the legacy on-disk tree instead, so history stays
// readable without being migrated.
func (t *Traffic) Get(id string) (req, resp string, err error) {
	var reqHead, respHead string
	var reqBody, respBody []byte
	var reqBlob, respBlob sql.NullString
	var reqLen, respLen int
	err = t.db.QueryRow(`SELECT b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob,e.req_len,e.resp_len
FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE b.id=?`, id).
		Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob, &reqLen, &respLen)
	if err == nil {
		return assembleRaw(reqHead, reqBody, reqBlob, reqLen), assembleRaw(respHead, respBody, respBlob, respLen), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}

	var rel string
	if err = t.db.QueryRow(`SELECT path FROM exchanges WHERE id=?`, id).Scan(&rel); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", fmt.Errorf("traffic: no captured row with id %q (it may have been pruned, or the id belongs to another task; re-run traffic_search and use its id)", id)
		}
		return "", "", err
	}
	if strings.TrimSpace(rel) == "" {
		return "", "", fmt.Errorf("exchange %s has no recorded body", id)
	}
	// TR-21: the legacy path comes from the index (historically unvalidated):
	// it must stay inside the traffic dir, and read failures must surface
	// instead of masquerading as empty bodies.
	if !filepath.IsLocal(rel) {
		return "", "", fmt.Errorf("traffic: invalid legacy path %q for exchange %s", rel, id)
	}
	rb, err := os.ReadFile(filepath.Join(t.dir, rel, "request.http"))
	if err != nil {
		return "", "", fmt.Errorf("traffic: read legacy request for %s: %w", id, err)
	}
	pb, err := os.ReadFile(filepath.Join(t.dir, rel, "response.http"))
	if err != nil {
		return "", "", fmt.Errorf("traffic: read legacy response for %s: %w", id, err)
	}
	return string(rb), string(pb), nil
}

// assembleRaw rebuilds one side's raw HTTP text: head, blank line, body. A body
// that spilled to the blob store shows its inline preview followed by the blob
// pointer, so the reader can see what it is and fetch the rest by hash.
func assembleRaw(head string, body []byte, blob sql.NullString, total int) string {
	var b strings.Builder
	b.WriteString(head)
	b.WriteByte('\n')
	b.Write(body)
	if blob.Valid && blob.String != "" {
		fmt.Fprintf(&b, "\n…[truncated] @blob sha256:%s (len=%d)", blob.String, total)
	}
	return b.String()
}

// HostCount is one distinct recorded host plus its exchange count.
type HostCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

// Hosts returns distinct recorded hosts with exchange counts, most recent
// activity first — powers the page's target picker.
func (t *Traffic) Hosts() ([]HostCount, error) {
	rows, err := t.db.Query(`SELECT host, COUNT(*) AS n, MAX(ts) AS last FROM exchanges GROUP BY host ORDER BY last DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostCount
	for rows.Next() {
		var h HostCount
		var last int64
		if err := rows.Scan(&h.Host, &h.Count, &last); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Count returns total recorded exchanges.
// invalidateCount drops the cached exchange count after a mutation that changes
// the row count (deletion/import). Recording is intentionally not invalidated on
// every write: the stats number is allowed to be seconds stale, but a deletion
// followed immediately by a Count must not report pre-deletion rows.
func (t *Traffic) invalidateCount() {
	t.countMu.Lock()
	t.countAt = time.Time{}
	t.countMu.Unlock()
}

func (t *Traffic) Count() (int, error) {
	t.countMu.Lock()
	if !t.countAt.IsZero() && time.Since(t.countAt) < 15*time.Second {
		n := t.countValue
		t.countMu.Unlock()
		return n, nil
	}
	t.countMu.Unlock()
	var n int
	err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n)
	if err != nil {
		return n, err
	}
	t.countMu.Lock()
	t.countValue = n
	t.countAt = time.Now()
	t.countMu.Unlock()
	return n, nil
}

// DeleteHost removes every recorded exchange whose host contains the given
// substring — mirroring the UI's host filter, so what you filtered is what gets
// deleted. Everything lives in SQLite, so the deletion is one transaction across
// the index, bodies, full-text index and blob references. Content-addressed
// blobs are shared across hosts and so are garbage-collected afterwards rather
// than deleted by host. Returns rows deleted.
func (t *Traffic) DeleteHost(host string) (int64, error) {
	like := "%" + host + "%"
	// TR-19: the writer lock covers only the index transaction + tree staging
	// snapshot. Stage reaping and blob GC (filesystem walks that can take
	// minutes on a large tree) run after it is released; gcBlobs re-acquires
	// the TR-8 index flock so it cannot race a concurrent recorder's spill.
	var stageDir string
	n, err := func() (int64, error) {
		t.wmu.Lock()
		defer t.wmu.Unlock()
		// Resolved before the rows go away: with a substring match, the index is the
		// only record of which host directories the filter actually hit.
		legacy, err := t.hostTrees(`host LIKE ?`, like)
		if err != nil {
			return 0, err
		}
		tx, err := t.db.Begin()
		if err != nil {
			return 0, err
		}
		defer tx.Rollback() //nolint:errcheck // no-op once committed
		n, err := t.deleteWhere(tx, `host LIKE ?`, like)
		if err != nil {
			return 0, err
		}
		// Staged before the commit so a filesystem failure can still abort the whole
		// deletion, and before gcBlobs so reference collection sees the correct live
		// set — a staged tree is invisible to it.
		var moves []stagedTrafficPath
		stageDir, moves, err = t.stageTrees(legacy)
		if err != nil {
			return 0, errors.Join(err, restoreTrees(stageDir, moves))
		}
		if err := tx.Commit(); err != nil {
			return 0, errors.Join(fmt.Errorf("commit traffic index deletion: %w", err), restoreTrees(stageDir, moves))
		}
		return n, nil
	}()
	if err != nil {
		return 0, err
	}
	t.reapStage(stageDir)
	if n > 0 {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			return n, err
		}
	}
	return n, nil
}

// DeleteAll removes every recorded exchange — the page's clear-everything
// action. It differs from the host-scoped deletions in two ways. It sweeps host
// directories without consulting the index, because "clear everything" should
// leave nothing behind and a directory whose rows are already gone would
// otherwise survive. And it ends with a full compaction: VACUUM costs what it
// keeps, so an emptied index is the one moment it is free, and it is also the
// only way to switch on auto_vacuum for a database created without it.
//
// Evidence already bound to a finding is untouched. Those bodies were copied
// into the evidence store when they were bound, precisely so that disposable
// traffic could be cleared without taking proof with it.
//
// Returns the number of exchanges deleted and how many bytes of index the
// compaction handed back.
func (t *Traffic) DeleteAll() (deleted int64, reclaimed int64, err error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	before := t.indexBytes()
	trees, err := t.allHostTrees()
	if err != nil {
		return 0, 0, err
	}
	tx, err := t.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	if deleted, err = t.deleteWhere(tx, `1=1`); err != nil {
		return 0, 0, err
	}
	// Staged before the commit so a filesystem failure can still abort the whole
	// deletion, exactly as in DeleteHost.
	stageDir, moves, err := t.stageTrees(trees)
	if err != nil {
		return 0, 0, errors.Join(err, restoreTrees(stageDir, moves))
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, errors.Join(fmt.Errorf("commit traffic index deletion: %w", err), restoreTrees(stageDir, moves))
	}
	t.reapStage(stageDir)
	if err := t.gcBlobs(); err != nil {
		return deleted, 0, err
	}
	if err := t.compactIndex(); err != nil {
		// The deletion is already durable; compaction is disk space, not
		// correctness, so it must not turn a completed purge into a failed one.
		log.Printf("[traffic] failed to compact index: %v", err)
		return deleted, 0, nil
	}
	return deleted, before - t.indexBytes(), nil
}

// allHostTrees lists every host directory left by the pre-SQLite layout. Unlike
// hostTrees it does not go through the index, so it also finds directories whose
// rows are already gone. Underscore-prefixed entries are the store's own
// (_index, _blobs, _ca, _delete_staging) and are never hosts.
func (t *Traffic) allHostTrees() ([]string, error) {
	entries, err := os.ReadDir(t.dir)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), "_") {
			dirs = append(dirs, filepath.Join(t.dir, e.Name()))
		}
	}
	return dirs, nil
}

// compactIndex rewrites the index into a fresh file, which is what actually
// returns its pages to the filesystem. VACUUM's runtime and temporary space
// scale with the content it keeps, so this is only reached right after DeleteAll
// has emptied the index — never as a routine step. It doubles as the conversion
// path for a database created before auto_vacuum=incremental: that pragma only
// takes effect through the VACUUM that follows it, and both must run on the same
// connection. Callers must hold wmu.
func (t *Traffic) compactIndex() error {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if t.fts {
		// A full merge, not the bounded one reclaim uses: with the index emptied
		// there is nothing left to merge, so this only discards the tombstones.
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts) VALUES('optimize')`); err != nil {
			return fmt.Errorf("merge full-text index: %w", err)
		}
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA auto_vacuum=incremental`); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("compact index: %w", err)
	}
	var mode int
	if err := conn.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	// A legacy database has just been converted, so later deletions can reclaim
	// space on their own instead of waiting for another purge.
	t.incrementalVacuum = mode == autoVacuumIncremental
	if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("truncate WAL: %w", err)
	}
	return nil
}

// deleteWhere removes every trace of the exchanges matching the condition:
// full-text index rows, bodies, blob references, and finally the index rows.
// Order matters — each sub-select reads exchanges, so that table is emptied last.
func (t *Traffic) deleteWhere(tx *sql.Tx, where string, args ...any) (int64, error) {
	if t.fts {
		// ex_fts is contentless and addressed by rowid, hence the rowid sub-select.
		if _, err := tx.Exec(`DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE `+where+`)`, args...); err != nil {
			return 0, fmt.Errorf("delete full-text index: %w", err)
		}
	}
	if _, err := tx.Exec(`DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("delete body: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM stream_messages WHERE exchange_id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("delete stream messages: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("delete blob reference: %w", err)
	}
	res, err := tx.Exec(`DELETE FROM exchanges WHERE `+where, args...)
	if err != nil {
		return 0, fmt.Errorf("delete index row: %w", err)
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		t.invalidateCount()
	}
	return n, nil
}

// hostTrees returns the on-disk directory of every host matching the condition.
// Exchanges recorded since bodies moved into SQLite have no directory at all, so
// most of these paths simply will not exist — staging skips those. The lookup is
// deliberately not restricted to rows with a path: a host whose index rows are
// already gone can still have an orphaned directory, and deleting the host should
// take that with it.
func (t *Traffic) hostTrees(where string, args ...any) ([]string, error) {
	rows, err := t.db.Query(`SELECT DISTINCT host FROM exchanges WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var dirs []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		dirs = append(dirs, filepath.Join(t.dir, sanitize(h)))
	}
	return dirs, rows.Err()
}

type stagedTrafficPath struct {
	source string
	staged string
}

type hostDeleteStageJournal struct {
	Version   int                   `json:"version"`
	ArchiveID int64                 `json:"archive_id,omitempty"`
	TaskID    int64                 `json:"task_id,omitempty"`
	Hosts     []string              `json:"hosts,omitempty"`
	Moves     []hostDeleteStageMove `json:"moves"`
}

type hostDeleteStageMove struct {
	Source string `json:"source"`
	Staged string `json:"staged"`
}

const hostDeleteStageJournalName = "journal.json"

// stageTrees moves host directories aside onto the same filesystem. The rename is
// atomic and instant, which buys two things the unlink cannot: the deletion stays
// reversible until the transaction commits, and the tree stops being visible to
// blob reference collection right away (legacyBlobRefs skips underscore-prefixed
// directories, so anything under _delete_staging is already out of the live set).
// An empty stageDir is returned when there was nothing to stage.
func (t *Traffic) stageTrees(dirs []string) (stageDir string, moves []stagedTrafficPath, err error) {
	return t.stageTreesForArchive(dirs, nil, 0, 0)
}

func (t *Traffic) stageTreesForArchive(dirs, hosts []string, archiveID, taskID int64) (stageDir string, moves []stagedTrafficPath, err error) {
	seen := make(map[string]struct{}, len(dirs))
	planned := make([]stagedTrafficPath, 0, len(dirs))
	for _, source := range dirs {
		if _, dup := seen[source]; dup {
			continue
		}
		seen[source] = struct{}{}
		if _, err := os.Lstat(source); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return stageDir, moves, fmt.Errorf("inspect historical traffic directory %s: %w", source, err)
		}
		planned = append(planned, stagedTrafficPath{source: source})
	}
	// Even when the archive path has no historical host directories at all (on a fresh
	// install traffic lands only in SQLite + _blobs), a journal must still be written:
	// if the crash point falls between the PostgreSQL commit and the SQLite commit, the
	// SQLite transaction is rolled back on restart, and only this journal lets recovery
	// finish deleting the host rows. Without it, exclusive traffic of a task already
	// moved to cold storage would stay in the hot store forever.
	uniqueHosts := uniqueArchiveHosts(hosts)
	if len(planned) == 0 && len(uniqueHosts) == 0 {
		return "", nil, nil
	}
	parent := filepath.Join(t.dir, "_delete_staging")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", nil, fmt.Errorf("create traffic staging directory: %w", err)
	}
	if stageDir, err = os.MkdirTemp(parent, "hosts-"); err != nil {
		return "", nil, fmt.Errorf("create traffic staging directory: %w", err)
	}
	journal := hostDeleteStageJournal{Version: 1, ArchiveID: archiveID, TaskID: taskID, Hosts: uniqueHosts}
	for i := range planned {
		planned[i].staged = filepath.Join(stageDir, fmt.Sprintf("%d-%s", i, filepath.Base(planned[i].source)))
		journal.Moves = append(journal.Moves, hostDeleteStageMove{Source: planned[i].source, Staged: planned[i].staged})
	}
	if err := writeHostDeleteStageJournal(filepath.Join(stageDir, hostDeleteStageJournalName), journal); err != nil {
		_ = os.RemoveAll(stageDir)
		return "", nil, err
	}
	for _, move := range planned {
		source, staged := move.source, move.staged
		if err := os.Rename(source, staged); err != nil {
			return stageDir, moves, fmt.Errorf("move out historical traffic directory %s: %w", source, err)
		}
		moves = append(moves, stagedTrafficPath{source: source, staged: staged})
	}
	return stageDir, moves, nil
}

func writeHostDeleteStageJournal(path string, journal hostDeleteStageJournal) error {
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// restoreTrees puts staged directories back where they came from, newest move
// first, and drops the staging directory once everything is home.
func restoreTrees(stageDir string, moves []stagedTrafficPath) error {
	var errs []error
	for i := len(moves) - 1; i >= 0; i-- {
		move := moves[i]
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 && stageDir != "" {
		if err := os.RemoveAll(stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove traffic stage: %w", err))
		}
	}
	return errors.Join(errs...)
}

// reapStage unlinks a committed staging directory in the background. This is the
// step that used to stall the recorder: a legacy tree mirrors the URL path per
// request and can hold hundreds of thousands of small files, and the whole unlink
// ran while the write lock was held. The rows are already gone by now, so losing
// this to a shutdown leaves garbage under _delete_staging, never inconsistent
// state.
func (t *Traffic) reapStage(stageDir string) {
	if stageDir == "" {
		return
	}
	t.reaping.Go(func() {
		if err := os.RemoveAll(stageDir); err != nil {
			log.Printf("[traffic] failed to clean up historical traffic directory %s: %v", stageDir, err)
		}
	})
}

// DeleteHostsExact removes recorded exchanges for a set of EXACT hosts (the
// batch path for the page's multi-select delete): index rows + each host's file
// tree, then one blob-GC pass. Exact match — unlike DeleteHost's substring —
// so picking "api.example.com" never sweeps "api.example.com.cn". Returns rows
// deleted. Duplicate hosts are harmless (idempotent deletes, single tree pass).
func (t *Traffic) DeleteHostsExact(hosts []string) (int64, error) {
	stage, err := t.StageDeleteHostsExact(hosts)
	if err != nil {
		return 0, err
	}
	deleted := stage.Deleted()
	if err := stage.Commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

// HostDeleteStage keeps the SQLite delete transaction open so a task deletion
// can be coordinated with PostgreSQL: the traffic side is staged here and only
// committed once the caller's own transaction has succeeded. The Traffic write
// lock is held until Commit or Rollback, so no recorder can add rows or a blob
// reference for a host that is mid-deletion. Rolling back is just a transaction
// rollback now that nothing is moved on disk.
type HostDeleteStage struct {
	traffic  *Traffic
	tx       *sql.Tx
	stageDir string
	moves    []stagedTrafficPath
	deleted  int64
	// mu serializes Commit/Rollback (TR-24): exactly one finish wins, so the
	// writer lock is released exactly once even under concurrent callers.
	mu   sync.Mutex
	done bool
}

// Deleted reports the number of exchange rows selected by this stage.
func (s *HostDeleteStage) Deleted() int64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deleted
}

// StageDeleteHostsExact prepares a reversible exact-host deletion. Callers must
// finish every successful stage with Commit or Rollback.
func (t *Traffic) StageDeleteHostsExact(hosts []string) (*HostDeleteStage, error) {
	return t.stageDeleteHostsExact(hosts, 0, 0)
}

// LockHostDeletion takes the traffic write lock for a task deletion that will
// stage hosts from inside a PostgreSQL transaction. Taking it BEFORE the DB
// transaction breaks the lock cycle: a capture writer holds wmu and waits for
// the DB asset lock, while the delete transaction would hold the DB lock and
// wait for wmu. The stage returned by StageDeleteHostsExactLocked keeps this
// lock until Commit/Rollback.
func (t *Traffic) LockHostDeletion() { t.wmu.Lock() }

// UnlockHostDeletion releases a lock taken by LockHostDeletion when no stage
// was created (empty host set, or the DB transaction failed before staging).
func (t *Traffic) UnlockHostDeletion() { t.wmu.Unlock() }

// StageDeleteHostsExactLocked stages an exact-host deletion while the caller
// holds the write lock from LockHostDeletion. It never blocks on wmu, so it is
// safe to call inside a transaction that holds the asset table locks.
func (t *Traffic) StageDeleteHostsExactLocked(hosts []string) (*HostDeleteStage, error) {
	return t.stageDeleteHostsExactLocked(hosts, 0, 0)
}

// StageDeleteHostsExactForArchive ties the reversible traffic deletion to a
// persistent task archive. Startup recovery uses archiveCommitted to decide
// whether an interrupted stage must be completed or rolled back.
func (t *Traffic) StageDeleteHostsExactForArchive(hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	t.wmu.Lock()
	return t.StageDeleteHostsExactForArchiveLocked(hosts, archiveID, taskID)
}

// StageDeleteHostsExactForArchiveLocked is the archive counterpart of
// StageDeleteHostsExactLocked. The caller must hold LockHostDeletion BEFORE
// opening the PostgreSQL transaction that calls this from prepare; it never
// blocks on wmu, and Commit/Rollback releases the lock. Taking wmu before the
// transaction avoids the archive-vs-delete cycle where a delete holds wmu and
// waits for the asset table lock held by the archive transaction. Like the
// other locked stage entry point, an error releases the caller-held lock.
func (t *Traffic) StageDeleteHostsExactForArchiveLocked(hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	if archiveID <= 0 || taskID <= 0 {
		t.wmu.Unlock()
		return nil, errors.New("archive and task ids must be positive")
	}
	return t.stageDeleteHostsExactLocked(hosts, archiveID, taskID)
}

func (t *Traffic) stageDeleteHostsExact(hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	t.wmu.Lock()
	return t.stageDeleteHostsExactLocked(hosts, archiveID, taskID)
}

func (t *Traffic) stageDeleteHostsExactLocked(hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	stage := &HostDeleteStage{traffic: t}
	fail := func(cause error) (*HostDeleteStage, error) {
		if rollbackErr := stage.rollbackLocked(); rollbackErr != nil {
			return nil, errors.Join(cause, fmt.Errorf("roll back traffic deletion: %w", rollbackErr))
		}
		return nil, cause
	}
	abort := func(cause error) (*HostDeleteStage, error) {
		t.wmu.Unlock()
		stage.done = true
		return nil, cause
	}

	unique := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		unique = append(unique, host)
	}

	// Exact hosts are known up front, so their directories are derived directly
	// rather than looked up: a host whose index rows are already gone can still
	// own an orphaned directory that this deletion should take with it.
	legacy := make([]string, 0, len(unique))
	for _, h := range unique {
		legacy = append(legacy, filepath.Join(t.dir, sanitize(h)))
	}

	tx, err := t.db.Begin()
	if err != nil {
		return abort(err)
	}
	stage.tx = tx
	for _, h := range unique {
		n, err := t.deleteWhere(tx, `host=?`, h)
		if err != nil {
			return fail(err)
		}
		stage.deleted += n
	}

	stage.stageDir, stage.moves, err = t.stageTreesForArchive(legacy, unique, archiveID, taskID)
	if err != nil {
		return fail(err)
	}
	return stage, nil
}

// RecoverHostDeleteStages resolves filesystem moves left by a process exit.
// SQLite rolls open transactions back on restart, while the supplied callback
// identifies task archives whose PostgreSQL compaction already committed.
func (t *Traffic) RecoverHostDeleteStages(archiveCommitted func(int64, int64) (bool, error)) error {
	if t == nil {
		return nil
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	parent := filepath.Join(t.dir, "_delete_staging")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	needsGC := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		stageDir := filepath.Join(parent, entry.Name())
		raw, err := os.ReadFile(filepath.Join(stageDir, hostDeleteStageJournalName))
		if os.IsNotExist(err) {
			// Older versions did not persist enough information for lossless
			// recovery. Keep the directory for manual inspection.
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var journal hostDeleteStageJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			errs = append(errs, fmt.Errorf("read traffic staging journal %s: %w", stageDir, err))
			continue
		}
		if journal.Version != 1 {
			errs = append(errs, fmt.Errorf("traffic staging journal %s has unsupported version %d", stageDir, journal.Version))
			continue
		}
		moves := make([]stagedTrafficPath, 0, len(journal.Moves))
		for _, move := range journal.Moves {
			if !pathWithin(t.dir, move.Source) || !pathWithin(stageDir, move.Staged) {
				errs = append(errs, fmt.Errorf("traffic staging journal contains an out-of-bounds path: %s", stageDir))
				moves = nil
				break
			}
			if _, err := os.Lstat(move.Staged); err == nil {
				moves = append(moves, stagedTrafficPath{source: move.Source, staged: move.Staged})
			} else if !os.IsNotExist(err) {
				errs = append(errs, err)
				moves = nil
				break
			}
		}
		if moves == nil {
			continue
		}
		committed := false
		if journal.ArchiveID > 0 {
			if archiveCommitted == nil {
				errs = append(errs, fmt.Errorf("traffic archive %d has no state parser", journal.ArchiveID))
				continue
			}
			committed, err = archiveCommitted(journal.ArchiveID, journal.TaskID)
			if err != nil {
				errs = append(errs, err)
				continue
			}
		} else if len(journal.Hosts) > 0 {
			committed, err = t.hostsHaveNoExchanges(journal.Hosts)
			if err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if !committed {
			if err := restoreTrees(stageDir, moves); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err := t.deleteArchivedHosts(journal.Hosts); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.RemoveAll(stageDir); err != nil {
			errs = append(errs, err)
			continue
		}
		needsGC = true
	}
	if needsGC {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (t *Traffic) hostsHaveNoExchanges(hosts []string) (bool, error) {
	for _, host := range hosts {
		var count int
		if err := t.db.QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil {
			return false, err
		}
		if count > 0 {
			return false, nil
		}
	}
	return true, nil
}

func (t *Traffic) deleteArchivedHosts(hosts []string) error {
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, host := range hosts {
		if _, err := t.deleteWhere(tx, `host=?`, host); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func pathWithin(root, candidate string) bool {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	candidateAbs, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	relative, err := filepath.Rel(rootAbs, candidateAbs)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// Rollback discards the staged deletion, leaving the traffic store untouched.
func (s *HostDeleteStage) Rollback() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return nil
	}
	return s.rollbackLocked()
}

func (s *HostDeleteStage) rollbackLocked() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	if s.tx != nil {
		if err := s.tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			errs = append(errs, fmt.Errorf("roll back traffic index: %w", err))
		}
	}
	if err := restoreTrees(s.stageDir, s.moves); err != nil {
		errs = append(errs, err)
	}
	s.done = true
	s.traffic.wmu.Unlock()
	return errors.Join(errs...)
}

// Commit makes the staged deletion permanent. SQLite is committed only after
// the caller has committed its PostgreSQL task deletion.
func (s *HostDeleteStage) Commit() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return nil
	}
	if err := s.tx.Commit(); err != nil {
		// A failed SQLite commit normally rolls the transaction back. Restore the
		// trees so the traffic store remains internally consistent and recoverable.
		restoreErr := restoreTrees(s.stageDir, s.moves)
		s.done = true
		s.traffic.wmu.Unlock()
		return errors.Join(fmt.Errorf("commit traffic index deletion: %w", err), restoreErr)
	}
	// Unlinking the staged trees is what used to hold the write lock for hours;
	// it now runs in the background, while collection below only needs them to be
	// out of the live tree — which the staging rename already guaranteed.
	s.traffic.reapStage(s.stageDir)
	s.traffic.reclaim()
	s.done = true
	s.traffic.wmu.Unlock()
	// TR-19: blob GC runs after the writer lock is released (it takes the
	// TR-8 index flock itself), so a long GC walk cannot stall recording.
	var errs []error
	if err := s.traffic.gcBlobs(); err != nil {
		errs = append(errs, fmt.Errorf("reclaim traffic blob: %w", err))
	}
	return errors.Join(errs...)
}

// indexBytes is the index's real footprint on disk: the database plus its
// write-ahead log and shared-memory file, since those are what an operator sees
// the data directory holding.
func (t *Traffic) indexBytes() int64 {
	base := filepath.Join(t.dir, "_index", "index.sqlite")
	var total int64
	for _, p := range []string{base, base + "-wal", base + "-shm"} {
		if st, err := os.Stat(p); err == nil {
			total += st.Size()
		}
	}
	return total
}

// reclaim hands space freed by a deletion back to the filesystem. Deleting rows
// only makes them invisible: SQLite chains their pages onto a freelist, and
// deleting from the contentless_delete full-text index writes tombstones rather
// than removing the postings they hide. Neither shrinks a single byte on disk,
// and since bodies below maxInlineBody live in that same file, an install that
// captures heavily ends up holding far more than the traffic it still has.
//
// The work is done in the background, in bounded steps that drop the write lock
// between them, because it is proportional to what was deleted — freeing several
// gigabytes under one lock would stall record(), which go-mitmproxy calls before
// it replies to the client, and so would stall the requests being recorded.
// Safe to call with wmu held: the background pass simply waits for it.
//
// Best-effort throughout. Failing to reclaim costs disk space, never
// correctness, so errors are logged and the next deletion resumes the work.
func (t *Traffic) reclaim() {
	if !t.reclaiming.CompareAndSwap(false, true) {
		return // one pass at a time; a second would only contend for the lock
	}
	t.reaping.Go(func() {
		defer t.reclaiming.Store(false)
		// One pinned connection for the whole pass: a long reclamation issues
		// hundreds of statements, and letting the pool hand each one a different
		// connection would both churn connections and split the freelist readings
		// that decide when to stop away from the vacuum they measure.
		ctx := context.Background()
		conn, err := t.db.Conn(ctx)
		if err != nil {
			log.Printf("[traffic] failed to reclaim index space (acquiring connection): %v", err)
			return
		}
		defer conn.Close()
		deadline := time.Now().Add(reclaimBudget)
		merges := reclaimMergeSteps
		for step := 0; ; step++ {
			t.wmu.Lock()
			progressed, err := t.reclaimChunk(ctx, conn, &merges)
			t.wmu.Unlock()
			if err != nil {
				log.Printf("[traffic] failed to reclaim index space: %v", err)
				return
			}
			if !progressed {
				break
			}
			if t.stopping() {
				return // shutdown must not wait out the remaining budget
			}
			if step+1 >= reclaimMaxSteps {
				log.Printf("[traffic] index space reclaim incomplete (used up the %d-step limit); it will continue on the next delete", reclaimMaxSteps)
				return
			}
			if time.Now().After(deadline) {
				log.Printf("[traffic] index space reclaim incomplete (used up the %s budget); it will continue on the next delete", reclaimBudget)
				return
			}
		}
		// Truncating the log is what makes the reclamation visible on disk: in WAL
		// mode the freed pages are recorded there first, and a PASSIVE checkpoint
		// would leave the log itself sitting at its high-water mark.
		t.wmu.Lock()
		defer t.wmu.Unlock()
		if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			log.Printf("[traffic] failed to truncate WAL: %v", err)
		}
	})
}

// reclaimChunk does one bounded step and reports whether it made progress, which
// is what the caller loops on. merges carries the remaining full-text merge
// budget and is spent down here. Callers must hold wmu.
func (t *Traffic) reclaimChunk(ctx context.Context, conn *sql.Conn, merges *int) (bool, error) {
	progressed := false
	if t.fts && *merges > 0 {
		// A negative rank is fts5's page budget for one incremental merge.
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts, rank) VALUES('merge', ?)`, -reclaimMergePages); err != nil {
			return false, fmt.Errorf("merge full-text index: %w", err)
		}
		*merges--
		progressed = true
	}
	if !t.incrementalVacuum {
		// incremental_vacuum is a silent no-op on a database created with
		// auto_vacuum=0; only a full compaction can convert one. Merging the
		// full-text index above still pays off, so stop here rather than earlier.
		return progressed, nil
	}
	var before, after int
	if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&before); err != nil {
		return false, err
	}
	if before == 0 {
		return progressed, nil
	}
	// The budget is a constant and PRAGMA arguments cannot be bound as parameters.
	if _, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, reclaimChunkPages)); err != nil {
		return false, fmt.Errorf("reclaim index free pages: %w", err)
	}
	if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&after); err != nil {
		return false, err
	}
	// Progress, not an empty freelist, is the right stopping condition:
	// incremental_vacuum can only release pages it manages to move to the end of
	// the file, so a residual freelist it cannot shrink is a normal outcome.
	return progressed || after < before, nil
}

// gcBlobs removes blobs that no remaining exchange references. Live references
// come from blob_refs, so collection is one query plus a sweep of the blob
// directory — no exchange body is ever read. Emptied bucket directories are
// removed as well; the previous file-scanning collector deleted only files and
// left the buckets behind permanently. Best-effort: walk errors only skip the
// affected entries. Callers must hold wmu so this never races a concurrent
// record() writing a fresh blob + reference.
func (t *Traffic) gcBlobs() error {
	// TR-8: GC must not delete a blob another instance just spilled whose
	// blob_refs row has not committed yet. Callers hold wmu; the flock is
	// taken after wmu everywhere (same order as recordLocked).
	if lock, _ := acquireIndexLock(t.dir); lock != nil {
		defer lock.unlock()
	}
	refs := make(map[string]struct{})
	rows, err := t.db.Query(`SELECT DISTINCT hash FROM blob_refs`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return err
		}
		refs[h] = struct{}{}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if err := t.legacyBlobRefs(refs); err != nil {
		return err
	}

	root := filepath.Join(t.dir, "_blobs", "sha256")
	var buckets []string
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		if d.IsDir() {
			if p != root {
				buckets = append(buckets, p)
			}
			return nil
		}
		h := strings.TrimSuffix(d.Name(), ".bin")
		if _, ok := refs[h]; !ok {
			os.Remove(p)
		}
		return nil
	}); err != nil {
		return err
	}
	// Deepest first, so a two-level bucket left by the old layout collapses fully.
	// Remove fails harmlessly on a non-empty directory — exactly the guard needed
	// to avoid deleting a bucket that still holds live blobs.
	sort.Slice(buckets, func(i, j int) bool { return len(buckets[i]) > len(buckets[j]) })
	for _, b := range buckets {
		os.Remove(b)
	}
	return nil
}

// legacyBlobRefs adds hashes referenced by pre-SQLite exchanges, whose bodies are
// still .http files on disk holding "@blob sha256:<hex>" pointers. Without this
// the first collection after the upgrade would delete blobs that history still
// points at. Skipped entirely once no legacy rows remain — the steady state — so
// the tree walk is transitional rather than a permanent cost.
func (t *Traffic) legacyBlobRefs(refs map[string]struct{}) error {
	var n int
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges WHERE path<>''`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	blobRe := regexp.MustCompile(`@blob sha256:([0-9a-f]{64})`)
	return filepath.WalkDir(t.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil // skip unreadable entries
		}
		if d.IsDir() {
			// _blobs/_index/_ca never contain references; skip their subtrees.
			if p != t.dir && strings.HasPrefix(d.Name(), "_") {
				return filepath.SkipDir
			}
			return nil
		}
		if nm := d.Name(); nm != "request.http" && nm != "response.http" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for _, m := range blobRe.FindAllSubmatch(b, -1) {
			refs[string(m[1])] = struct{}{}
		}
		return nil
	})
}

// query returns one page of exchange metadata filtered by host and/or a url
// substring. Default page size is intentionally small (3) to keep tool results
// lightweight and capped at 10; page is 0-based (page*limit offset).
func (t *Traffic) query(host, contains, bodyContains string, page, limit int) ([]ExchangeMeta, error) {
	if limit <= 0 {
		limit = 3
	}
	if limit > 10 {
		limit = 10
	}
	if page < 0 {
		page = 0
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges WHERE 1=1`
	args := []any{}
	if host != "" {
		hostName, port, err := normalizeSearchHost(host)
		if err != nil {
			return nil, err
		}
		q += ` AND host=?`
		args = append(args, hostName)
		if port != "" {
			// Recorded rows historically store URL.Hostname() (without the port),
			// so constrain the original URL authority as a compatibility fallback.
			// New and old captures therefore share the same search contract.
			authority := net.JoinHostPort(hostName, port)
			q += ` AND (url LIKE ? OR url LIKE ? OR url LIKE ?)`
			args = append(args,
				"%://"+authority+"/%",
				"%://"+authority+"?%",
				"%://"+authority,
			)
		}
	}
	if contains != "" {
		q += ` AND (url LIKE ? OR url_template LIKE ?)`
		args = append(args, "%"+contains+"%", "%"+contains+"%")
	}
	if b := strings.TrimSpace(bodyContains); b != "" {
		cond, arg, ok := t.ftsFilter(b)
		if !ok {
			if !t.fts {
				return nil, fmt.Errorf("full-text index is not enabled on this instance, cannot search by body")
			}
			return nil, fmt.Errorf("body search keyword needs at least %d characters (currently %d)", minTrigram, utf8.RuneCountInString(b))
		}
		q += ` AND ` + cond
		args = append(args, arg)
	}
	q += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, limit, page*limit)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// normalizeSearchHost accepts the forms agents commonly have at hand while
// keeping the stored host (URL.Hostname()) as the canonical host key. A port,
// when supplied, is applied to the URL authority so captures from different
// services on the same IP cannot be mixed.
func normalizeSearchHost(raw string) (host, port string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("host is a required parameter")
	}
	if strings.Contains(raw, "://") {
		u, parseErr := url.Parse(raw)
		if parseErr != nil || u.Host == "" {
			return "", "", fmt.Errorf("cannot parse host: %q", raw)
		}
		host, port = u.Hostname(), u.Port()
	} else if h, p, splitErr := net.SplitHostPort(raw); splitErr == nil {
		host, port = h, p
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	} else {
		host = raw
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return "", "", fmt.Errorf("cannot parse host: %q", raw)
	}
	if port != "" {
		p, parseErr := strconv.Atoi(port)
		if parseErr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("invalid port: %q", port)
		}
		port = strconv.Itoa(p)
	}
	return strings.ToLower(host), port, nil
}

// Tools exposes traffic lookup to work agents so they query already-captured
// traffic instead of re-curling the same resource (token + dedup win).
func (t *Traffic) Tools() []actool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	ro := func(json.RawMessage) bool { return true }

	search := actool.Build(actool.Spec{
		Name:        "traffic_search",
		Description: TrafficSearchDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":          map[string]any{"type": "string", "description": "Filter by host (required; e.g. '107.172.96.177', '107.172.96.177:8082', or 'http://107.172.96.177:8082/path')"},
				"contains":      map[string]any{"type": "string", "description": "URL substring filter (optional, e.g. 'api' / 'login')"},
				"body_contains": map[string]any{"type": "string", "description": "Body full-text search (optional, at least 3 characters); matches request/response headers and bodies, e.g. 'password' / 'root:x:0' / 'internal test'"},
				"limit":         map[string]any{"type": "integer", "description": "Rows per page, default 3, max 10"},
				"page":          map[string]any{"type": "integer", "description": "Page number, starts at 0, default 0 (pages in ts descending order)"},
			},
			"required": []any{"host"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Host, Contains string
				BodyContains   string `json:"body_contains"`
				Limit          int
				Page           int
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Host) == "" {
				return actool.Errorf("host is required: specify a bare host, host:port, or full URL to avoid scanning the whole database."), nil
			}
			rows, err := t.query(a.Host, a.Contains, a.BodyContains, a.Page, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(rows) == 0 {
				return actool.Text("No matching traffic."), nil
			}
			// Reduce to a minimal index: only the fields needed to locate a row plus status/length, with no response content.
			type liteRow struct {
				ID      string `json:"id"`
				Method  string `json:"method"`
				URL     string `json:"url"`
				Status  int    `json:"status"`
				RespLen int    `json:"resp_len"`
			}
			lite := make([]liteRow, 0, len(rows))
			for _, r := range rows {
				lite = append(lite, liteRow{ID: r.ID, Method: r.Method, URL: r.URL, Status: r.Status, RespLen: r.RespLen})
			}
			b, _ := json.Marshal(lite)
			return actool.Text(string(b)), nil
		},
	})

	get := actool.Build(actool.Spec{
		Name:        "traffic_get",
		Description: "Fetch the raw request/response of one captured row by id (truncated when too large). Use it with traffic_search to avoid re-curling the same URL.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"id": map[string]any{"type": "string", "description": "id returned by traffic_search"}},
			"required":   []any{"id"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct{ ID string }
			_ = json.Unmarshal(in, &a)
			req, resp, err := t.Get(a.ID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// Imported bytes were never observed through the proxy, so the reader
			// must know the row is a supplied capture before trusting a gap in it.
			note := ""
			if IsImportedTrafficID(a.ID) {
				note = ImportedTrafficCaveat + "\n"
			}
			respTitle := "=== RESPONSE ==="
			if respHead, dec, ok := t.decodedResponse(a.ID); ok {
				respTitle = "=== RESPONSE (body decoded from its Content-Encoding) ==="
				resp = respHead + "\n" + string(dec)
			}
			return actool.Text(note + "=== REQUEST ===\n" + clip(req, 2500) + "\n\n" + respTitle + "\n" + clip(resp, 4000)), nil
		},
	})

	blob := actool.Build(actool.Spec{
		Name:        "traffic_blob",
		Description: "Read the raw text of an oversized request/response body in chunks. The part shown in traffic_get as '…[truncated] @blob sha256:<hash>' is stored here; pass that hash to get the complete content. Returns at most 8KB per call; continue with offset to read further (the result reports the total length). Use it to page through backup files, leaked source code, large JSON exports, and other responses above the inline threshold.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"hash":   map[string]any{"type": "string", "description": "the 64-character hex value after @blob sha256: in traffic_get output"},
				"offset": map[string]any{"type": "integer", "description": "Starting byte offset, default 0"},
				"length": map[string]any{"type": "integer", "description": "Bytes to read this call, default and maximum 8192"},
			},
			"required": []any{"hash"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Hash   string
				Offset int64
				Length int64
			}
			_ = json.Unmarshal(in, &a)
			if a.Length <= 0 || a.Length > maxBlobRead {
				a.Length = maxBlobRead
			}
			data, total, err := t.BlobRange(a.Hash, a.Offset, a.Length)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(data) == 0 {
				return actool.Text(fmt.Sprintf("Offset %d is past the end of the content (total length %d bytes).", a.Offset, total)), nil
			}
			head := fmt.Sprintf("[offset=%d read=%d total=%d]\n", a.Offset, len(data), total)
			if isBinaryBody("", data) {
				return actool.Text(head + "Binary content; showing the first 512 bytes in hex:\n" + hex.EncodeToString(clipBytes(data, 512))), nil
			}
			return actool.Text(head + truncateUTF8(data, len(data))), nil
		},
	})

	return append([]actool.CoreTool{search, get, blob, t.StreamMessagesTool()}, append(t.PassiveSignalTools(), t.DiffTools()...)...)
}

// SeedToolMetas returns the traffic tools built on a ZERO receiver, for seeding the
// tools catalog (metadata only — Name/Description/InputSchema). The handlers close
// over the nil receiver but are never invoked on this instance, so it is safe.
func SeedToolMetas() []actool.CoreTool { return (&Traffic{}).Tools() }

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + fmt.Sprintf("\n... [truncated, %d bytes total; full body in the traffic file tree] ...", len(s))
}

// PruneOlderThan deletes up to limit exchanges older than cutoffUnix (unix
// seconds) together with their bodies, stream messages, blob refs and FTS
// rows — the bounded retention primitive for the capture index. It holds the
// writer lock for one small batch only; callers loop until it returns 0.
func (t *Traffic) PruneOlderThan(ctx context.Context, cutoffUnix int64, limit int) (int64, error) {
	if t == nil || t.db == nil {
		return 0, errors.New("traffic index unavailable")
	}
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	t.wmu.Lock()
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		t.wmu.Unlock()
		return 0, err
	}
	n, derr := t.deleteWhere(tx, `id IN (SELECT id FROM exchanges WHERE ts < ? ORDER BY ts ASC LIMIT ?)`, cutoffUnix, limit)
	if derr != nil {
		_ = tx.Rollback()
		t.wmu.Unlock()
		return 0, derr
	}
	if cerr := tx.Commit(); cerr != nil {
		t.wmu.Unlock()
		return 0, cerr
	}
	t.wmu.Unlock()
	if n > 0 {
		t.reclaim()
		// Blob files referenced only by the pruned exchanges would otherwise stay
		// on disk forever: DeleteHost/DeleteAll run the same GC after a delete.
		// Runs after wmu is released (the filesystem walk can take minutes).
		if gerr := t.gcBlobs(); gerr != nil {
			return n, gerr
		}
	}
	return n, nil
}
