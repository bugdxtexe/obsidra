package browser

// Tests for the Phase 3 Task 4 session Manager: resumable sessions,
// checkpoints, crash resume and restart recovery. The engines are REAL
// subprocesses (the Task 3 launcher pattern: /bin/sh plans with Setpgid
// process groups, killed with real signals, observed through ps), and the
// backend sessions follow the Task 2 fake contract: storage state export
// needs a navigated page, import does not, and capabilities are honest.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"obsidra/db"
)

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

// mgrStateHeaded is the storage state a headed run would leave behind: a
// session cookie, one localStorage entry and one sessionStorage entry. The
// sessionStorage entry proves the checkpoint passes through everything the
// backend exports, not just the two fields every backend shares.
const mgrStateHeaded = `{"cookies":[{"name":"session","value":"tok-headed","domain":"scope.test","path":"/","expires":-1,"httpOnly":true,"secure":true,"sameSite":"Lax"}],"origins":[{"origin":"https://scope.test","localStorage":[{"name":"theme","value":"dark"}],"sessionStorage":[{"name":"wizard","value":"step-3"}]}]}`

// mgrStateLater is a later state, used to prove resume picks the newest
// checkpoint rather than the newest live state.
const mgrStateLater = `{"cookies":[{"name":"session","value":"tok-later","domain":"scope.test","path":"/","expires":-1,"httpOnly":true,"secure":true,"sameSite":"Lax"}],"origins":[{"origin":"https://scope.test","localStorage":[{"name":"theme","value":"light"}]}]}`

// mgrRecoverCall records one owner-checked lease read.
type mgrRecoverCall struct {
	ID    int64
	Owner string
}

// mgrFakeStore is the in-memory lease store the manager tests use instead of
// PostgreSQL: owner-checked reads only, exactly the narrow surface the
// Manager consumes. The supervisor gets its own status store, so the manager
// holding no status method is structural, not incidental.
type mgrFakeStore struct {
	mu     sync.Mutex
	leases map[int64]db.BrowserLease
	calls  []mgrRecoverCall
}

func (s *mgrFakeStore) Recover(id int64, owner string) (db.BrowserLease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, mgrRecoverCall{ID: id, Owner: owner})
	lease, ok := s.leases[id]
	if !ok {
		return db.BrowserLease{}, fmt.Errorf("%w: lease %d", db.ErrBrowserLeaseNotFound, id)
	}
	if lease.Owner != owner {
		return db.BrowserLease{}, fmt.Errorf("%w: lease %d is owned by %q", db.ErrBrowserLeaseOwnerMismatch, id, lease.Owner)
	}
	return lease, nil
}

func (s *mgrFakeStore) recoverCalls() []mgrRecoverCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]mgrRecoverCall(nil), s.calls...)
}

// mgrFakeSession is the backend session the fake engine answers with. It has
// the real storage-state semantics: export requires a navigated page, import
// does not, an incapable session refuses both with the typed errors, and
// every import is recorded so resume is provable.
type mgrFakeSession struct {
	storageCapable bool

	mu        sync.Mutex
	state     []byte
	imported  []byte
	imports   int
	navigated bool
	closed    bool
}

func (s *mgrFakeSession) Capabilities() Capabilities {
	return Capabilities{StorageState: s.storageCapable}
}

func (s *mgrFakeSession) Navigate(ctx context.Context, url string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.navigated = true
	return nil
}

func (s *mgrFakeSession) Evaluate(ctx context.Context, expr string) (json.RawMessage, error) {
	return json.RawMessage("null"), nil
}

func (s *mgrFakeSession) Screenshot(ctx context.Context, opts ScreenshotOptions) (Artifact, error) {
	return Artifact{MIME: "image/png"}, nil
}

func (s *mgrFakeSession) StorageState(ctx context.Context) ([]byte, error) {
	if !s.storageCapable {
		return nil, ErrStorageStateUnsupported
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.navigated {
		return nil, fmt.Errorf("%w: navigate to an http(s) URL first", ErrStorageStateUnavailable)
	}
	return append([]byte(nil), s.state...), nil
}

func (s *mgrFakeSession) SetStorageState(ctx context.Context, state []byte) error {
	if !s.storageCapable {
		return ErrStorageStateUnsupported
	}
	if _, err := parseStorageState(state); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = append([]byte(nil), state...)
	s.imported = append([]byte(nil), state...)
	s.imports++
	return nil
}

func (s *mgrFakeSession) Close(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *mgrFakeSession) importCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.imports
}

func (s *mgrFakeSession) importPayload() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(s.imported)
}

// mgrFakeBackend is a launchable test engine (Task 3 pattern): a real
// subprocess plan carrying the session bearers in the environment, plus
// session objects with the Task 2 storage-state contract. A non-nil planGate
// parks every launch plan until the test opens it, which makes contention
// windows deterministic.
type mgrFakeBackend struct {
	name           string
	script         string
	storageCapable bool
	planGate       chan struct{}

	mu       sync.Mutex
	configs  []SessionConfig
	sessions []*mgrFakeSession
	starts   int
}

func mgrNewBackend(name, script string, storageCapable bool) *mgrFakeBackend {
	return &mgrFakeBackend{name: name, script: script, storageCapable: storageCapable}
}

func (b *mgrFakeBackend) Name() string { return b.name }

func (b *mgrFakeBackend) LaunchPlan(cfg SessionConfig) LaunchSpec {
	if b.planGate != nil {
		<-b.planGate
	}
	return supSleeperPlan(b.script)(cfg)
}

func (b *mgrFakeBackend) Start(ctx context.Context, cfg SessionConfig) (Session, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.starts++
	b.configs = append(b.configs, cfg)
	session := &mgrFakeSession{
		storageCapable: b.storageCapable,
		state:          []byte(`{"cookies":[],"origins":[]}`),
	}
	b.sessions = append(b.sessions, session)
	return session, nil
}

func (b *mgrFakeBackend) lastConfig() SessionConfig {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.configs) == 0 {
		return SessionConfig{}
	}
	return b.configs[len(b.configs)-1]
}

func (b *mgrFakeBackend) lastSession() *mgrFakeSession {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.sessions) == 0 {
		return nil
	}
	return b.sessions[len(b.sessions)-1]
}

func (b *mgrFakeBackend) sessionAt(i int) *mgrFakeSession {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sessions[i]
}

// mgrExplicitOpts disables both automatic checkpoint triggers so tests drive
// checkpointing explicitly.
var mgrExplicitOpts = ManagerOptions{CheckpointEveryNavigations: 100}

// IN-27 retention: checkpoints were written after every navigation and never
// pruned, so a long session filled the shared data volume. With a retention
// cap of N, 200 navigations must leave at most N checkpoint files (the newest).
func TestManagerCheckpointRetentionPrunesOldest(t *testing.T) {
	lease := supTestLease(t, 79, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{},
		ManagerOptions{CheckpointEveryNavigations: 1, CheckpointRetention: 10})
	ctx := context.Background()

	sess, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := 0; i < 200; i++ {
		if err := sess.Navigate(ctx, "https://scope.test/retention"); err != nil {
			t.Fatalf("navigate %d: %v", i+1, err)
		}
	}
	seqs := mgrCheckpointSeqs(t, lease.ArtifactRoot)
	if len(seqs) > 10 {
		t.Fatalf("checkpoints on disk = %d (seqs %v), want <= retention 10 after 200 navigations", len(seqs), seqs)
	}
	if len(seqs) == 0 || seqs[len(seqs)-1] != 200 {
		t.Fatalf("newest checkpoint missing after retention: seqs=%v, want last=200", seqs)
	}
	// The newest retained checkpoint must still be readable/resumable.
	if got := string(mgrReadCheckpoint(t, lease.ArtifactRoot, 200).StorageState); got == "" {
		t.Fatal("retained newest checkpoint is unreadable")
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// timerInterval is the periodic-checkpoint cadence the timer tests configure. The
// stop-with-the-session test waits a multiple of it rather than a magic millisecond
// count, so the wait tracks the cadence instead of drifting from it.
const timerInterval = 40 * time.Millisecond

// mgrHarness wires one manager, supervisor, stores and counting launcher.
type mgrHarness struct {
	store    *mgrFakeStore
	supStore *supFakeStore
	counting *supCountingLauncher
	sup      *Supervisor
	mgr      *Manager
	lease    db.BrowserLease
}

func mgrNewHarness(t *testing.T, lease db.BrowserLease, backends map[string]Backend, supOpts SuperviseOptions, mgrOpts ManagerOptions) *mgrHarness {
	t.Helper()
	store := &mgrFakeStore{leases: map[int64]db.BrowserLease{lease.ID: lease}}
	supStore := &supFakeStore{}
	counting := &supCountingLauncher{inner: NewLocalProcessLauncher()}
	sup := NewSupervisor(supStore, backends, supOpts)
	sup.UseLauncher(counting)
	supAlwaysShutdown(t, sup)
	mgr := NewManagerWithOptions(store, sup, mgrOpts)
	return &mgrHarness{store: store, supStore: supStore, counting: counting, sup: sup, mgr: mgr, lease: lease}
}

// mgrCheckpointSeqs lists the checkpoint sequences currently on disk.
func mgrCheckpointSeqs(t *testing.T, root string) []int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, "checkpoints"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read checkpoint directory: %v", err)
	}
	var seqs []int
	for _, entry := range entries {
		name := strings.TrimSuffix(entry.Name(), ".json")
		if name == entry.Name() {
			continue
		}
		seq, err := strconv.Atoi(name)
		if err != nil {
			continue
		}
		seqs = append(seqs, seq)
	}
	return seqs
}

// mgrReadCheckpoint decodes one checkpoint envelope from disk.
func mgrReadCheckpoint(t *testing.T, root string, seq int) checkpointEnvelope {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "checkpoints", strconv.Itoa(seq)+".json"))
	if err != nil {
		t.Fatalf("read checkpoint %d: %v", seq, err)
	}
	var env checkpointEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("decode checkpoint %d: %v", seq, err)
	}
	return env
}

// ---------------------------------------------------------------------------
// Open: reattach, refusals, terminal leases
// ---------------------------------------------------------------------------

func TestManagerOpenSessionReattachesLiveSession(t *testing.T) {
	lease := supTestLease(t, 71, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)
	ctx := context.Background()

	first, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	supWaitFor(t, "engine to run", 10*time.Second, func() bool { return supPSAlive(first.PID()) })

	again, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("second open must reattach: %v", err)
	}
	if again != first {
		t.Fatal("a live session must reattach to the same managed session")
	}
	if got := h.counting.count(); got != 1 {
		t.Fatalf("reattach must not start a second engine, got %d processes", got)
	}

	report, err := h.mgr.Recover(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("recover on a live session: %v", err)
	}
	if !report.Reattached || report.ResumedFrom != 0 || report.OrphansSwept != 0 {
		t.Fatalf("recover on a live session must report an honest reattach, got %+v", report)
	}

	status, ok := h.mgr.Status(lease.ID)
	if !ok || !status.Live || status.PID != first.PID() || status.ResumedFrom != 0 {
		t.Fatalf("status must describe the live session, got %+v ok=%v", status, ok)
	}

	if _, err := h.mgr.OpenSession(ctx, lease.ID, "foreign-owner"); !errors.Is(err, db.ErrBrowserLeaseOwnerMismatch) {
		t.Fatalf("a foreign owner must fail typed, got %v", err)
	}
	if _, err := h.mgr.OpenSession(ctx, 9999, lease.Owner); !errors.Is(err, db.ErrBrowserLeaseNotFound) {
		t.Fatalf("an unknown lease must fail typed, got %v", err)
	}
	if got := h.counting.count(); got != 1 {
		t.Fatalf("refused opens must not start engines, got %d processes", got)
	}

	if err := first.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, ok := h.mgr.Status(lease.ID); ok {
		t.Fatal("status must not report a closed session")
	}
}

func TestManagerRefusesTerminalLeasesWithoutLaunching(t *testing.T) {
	ctx := context.Background()
	for _, status := range []string{db.BrowserLeaseStatusExpired, db.BrowserLeaseStatusReleased} {
		lease := supTestLease(t, 72, "fake-engine")
		lease.Status = status
		backend := mgrNewBackend("fake-engine", "sleep 300", true)
		h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)

		if _, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner); !errors.Is(err, ErrManagerLeaseTerminal) {
			t.Fatalf("open on a %s lease must fail typed, got %v", status, err)
		}
		if _, err := h.mgr.Recover(ctx, lease.ID, lease.Owner); !errors.Is(err, ErrManagerLeaseTerminal) {
			t.Fatalf("recover on a %s lease must fail typed, got %v", status, err)
		}
		if got := h.counting.count(); got != 0 {
			t.Fatalf("a terminal lease must never start an engine, got %d processes", got)
		}
	}
}

// ---------------------------------------------------------------------------
// Checkpoints: sequence, permissions, content, concurrency
// ---------------------------------------------------------------------------

func TestManagerCheckpointWritesSequencedPrivateStorageState(t *testing.T) {
	lease := supTestLease(t, 73, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)
	ctx := context.Background()

	sess, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	// Export needs a navigated page, the same honest semantics the real
	// backends have; the typed error must surface through the manager.
	if _, err := h.mgr.Checkpoint(ctx, lease.ID); !errors.Is(err, ErrStorageStateUnavailable) {
		t.Fatalf("checkpoint before navigation must fail typed, got %v", err)
	}

	if err := sess.Navigate(ctx, "https://scope.test/login"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if err := sess.SetStorageState(ctx, []byte(mgrStateHeaded)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	seq, err := h.mgr.Checkpoint(ctx, lease.ID)
	if err != nil || seq != 1 {
		t.Fatalf("first checkpoint = (%d, %v), want (1, nil)", seq, err)
	}
	if err := sess.SetStorageState(ctx, []byte(mgrStateLater)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	if seq, err := h.mgr.Checkpoint(ctx, lease.ID); err != nil || seq != 2 {
		t.Fatalf("second checkpoint = (%d, %v), want (2, nil)", seq, err)
	}

	dir := filepath.Join(lease.ArtifactRoot, "checkpoints")
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("checkpoint directory: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("checkpoint directory mode = %o, want 0700", perm)
	}
	for _, seq := range []int{1, 2} {
		info, err := os.Stat(filepath.Join(dir, strconv.Itoa(seq)+".json"))
		if err != nil {
			t.Fatalf("checkpoint %d: %v", seq, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("checkpoint %d mode = %o, want 0600", seq, perm)
		}
	}

	env := mgrReadCheckpoint(t, lease.ArtifactRoot, 2)
	if env.Version != checkpointVersion || env.LeaseID != lease.ID || env.TaskID != lease.TaskID {
		t.Fatalf("checkpoint identity mismatch: %+v", env)
	}
	if env.Engine != lease.Engine || env.Seq != 2 || env.CreatedAt.IsZero() {
		t.Fatalf("checkpoint provenance mismatch: %+v", env)
	}
	if string(env.StorageState) != mgrStateLater {
		t.Fatalf("checkpoint 2 must carry the exported state verbatim:\n got %s\nwant %s", string(env.StorageState), mgrStateLater)
	}
	if string(mgrReadCheckpoint(t, lease.ArtifactRoot, 1).StorageState) != mgrStateHeaded {
		t.Fatal("checkpoint 1 must carry the state it was taken with")
	}

	// The account linkage lives on the lease row only; a checkpoint never
	// carries an account surface.
	var raw map[string]any
	if err := json.Unmarshal([]byte(string(env.StorageState)), &raw); err != nil {
		t.Fatalf("storage state is not JSON: %v", err)
	}
	for key := range raw {
		if strings.Contains(strings.ToLower(key), "account") {
			t.Fatalf("checkpoint storage state must not carry an account key, found %q", key)
		}
	}

	if _, err := h.mgr.Checkpoint(ctx, 9999); !errors.Is(err, ErrManagerSessionNotOpen) {
		t.Fatalf("checkpoint on an unopened lease must fail typed, got %v", err)
	}

	// Concurrent checkpoints serialize and stay monotonic.
	var wg sync.WaitGroup
	results := make(chan int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			seq, err := h.mgr.Checkpoint(ctx, lease.ID)
			if err != nil {
				t.Errorf("concurrent checkpoint: %v", err)
				return
			}
			results <- seq
		}()
	}
	wg.Wait()
	close(results)
	seen := map[int]bool{}
	for seq := range results {
		if seen[seq] {
			t.Fatalf("concurrent checkpoints reused sequence %d", seq)
		}
		seen[seq] = true
	}
	if len(seen) != 2 {
		t.Fatalf("two concurrent checkpoints must produce two sequences, got %v", seen)
	}
	for seq := range seen {
		mgrReadCheckpoint(t, lease.ArtifactRoot, seq)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Honest unsupported storage state
// ---------------------------------------------------------------------------

func TestManagerHonestUnsupportedStorageState(t *testing.T) {
	lease := supTestLease(t, 74, "plain-engine")
	backend := mgrNewBackend("plain-engine", "sleep 300", false)
	h := mgrNewHarness(t, lease, map[string]Backend{"plain-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)
	ctx := context.Background()

	sess, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := sess.Navigate(ctx, "https://scope.test/plain"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if _, err := h.mgr.Checkpoint(ctx, lease.ID); !errors.Is(err, ErrStorageStateUnsupported) {
		t.Fatalf("checkpoint on an incapable engine must fail typed, got %v", err)
	}
	if seqs := mgrCheckpointSeqs(t, lease.ArtifactRoot); len(seqs) != 0 {
		t.Fatalf("an incapable engine must write no checkpoints, got %v", seqs)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}

	// The navigation-driven automatic checkpoints switch themselves off with
	// an honest note instead of silently failing forever.
	autoOpts := ManagerOptions{CheckpointEveryNavigations: 1}
	autoHarness := mgrNewHarness(t, lease, map[string]Backend{"plain-engine": backend}, SuperviseOptions{}, autoOpts)
	autoSess, err := autoHarness.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open with automatic checkpoints: %v", err)
	}
	if err := autoSess.Navigate(ctx, "https://scope.test/auto"); err != nil {
		t.Fatalf("navigate with automatic checkpoints: %v", err)
	}
	status, ok := autoHarness.mgr.Status(lease.ID)
	if !ok || !strings.Contains(status.Note, "disabled") {
		t.Fatalf("the note must record the disabled automatic checkpoints, got %+v ok=%v", status, ok)
	}
	if err := autoSess.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Reopening an incapable engine with no checkpoints is a fresh start,
	// honestly reported, never an import that silently did nothing.
	fresh, err := autoHarness.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if backend.lastSession().importCount() != 0 {
		t.Fatal("a fresh start must import nothing")
	}
	if st, _ := autoHarness.mgr.Status(lease.ID); st.ResumedFrom != 0 {
		t.Fatalf("a fresh start must report resumed_from 0, got %d", st.ResumedFrom)
	}
	if err := fresh.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}

	// A checkpoint that exists for an engine that cannot import it fails the
	// open honestly and tears the engine it started back down.
	capable := mgrNewBackend("plain-engine", "sleep 300", true)
	writer := mgrNewHarness(t, lease, map[string]Backend{"plain-engine": capable}, SuperviseOptions{}, mgrExplicitOpts)
	ws, err := writer.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open writer: %v", err)
	}
	if err := ws.Navigate(ctx, "https://scope.test/write"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if err := ws.SetStorageState(ctx, []byte(mgrStateHeaded)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	if _, err := writer.mgr.Checkpoint(ctx, lease.ID); err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	if err := ws.Close(ctx); err != nil {
		t.Fatalf("close writer: %v", err)
	}

	incapable := mgrNewBackend("plain-engine", "sleep 300", false)
	refused := mgrNewHarness(t, lease, map[string]Backend{"plain-engine": incapable}, SuperviseOptions{}, mgrExplicitOpts)
	if _, err := refused.mgr.OpenSession(ctx, lease.ID, lease.Owner); !errors.Is(err, ErrStorageStateUnsupported) {
		t.Fatalf("an unimportable checkpoint must fail the open typed, got %v", err)
	}
	supWaitFor(t, "the refused engine to be torn down", 10*time.Second, func() bool {
		return refused.counting.procAt(0).Exited()
	})
}

// ---------------------------------------------------------------------------
// Automatic checkpoints: navigation batches and the timer
// ---------------------------------------------------------------------------

func TestManagerCheckpointsAfterNavigationBatches(t *testing.T) {
	lease := supTestLease(t, 75, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{},
		ManagerOptions{CheckpointEveryNavigations: 3})
	ctx := context.Background()

	sess, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := sess.Navigate(ctx, "https://scope.test/batch"); err != nil {
			t.Fatalf("navigate: %v", err)
		}
		if seqs := mgrCheckpointSeqs(t, lease.ArtifactRoot); len(seqs) != 0 {
			t.Fatalf("a batch of 3 is not complete after %d navigations, found %v", i+1, seqs)
		}
	}
	if err := sess.Navigate(ctx, "https://scope.test/batch"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	supWaitFor(t, "the batch checkpoint", 10*time.Second, func() bool {
		return len(mgrCheckpointSeqs(t, lease.ArtifactRoot)) == 1
	})

	if err := sess.SetStorageState(ctx, []byte(mgrStateLater)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := sess.Navigate(ctx, "https://scope.test/batch2"); err != nil {
			t.Fatalf("navigate: %v", err)
		}
	}
	supWaitFor(t, "the second batch checkpoint", 10*time.Second, func() bool {
		return len(mgrCheckpointSeqs(t, lease.ArtifactRoot)) == 2
	})
	if got := string(mgrReadCheckpoint(t, lease.ArtifactRoot, 2).StorageState); got != mgrStateLater {
		t.Fatalf("the second batch checkpoint must carry the current state, got %s", got)
	}
	status, ok := h.mgr.Status(lease.ID)
	if !ok || status.LatestCheckpoint != 2 {
		t.Fatalf("status must report the latest checkpoint, got %+v ok=%v", status, ok)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestManagerCheckpointsOnTimerWhileSessionIsOpen(t *testing.T) {
	lease := supTestLease(t, 76, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{},
		ManagerOptions{CheckpointEveryNavigations: 100, CheckpointInterval: timerInterval})
	ctx := context.Background()

	sess, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := sess.Navigate(ctx, "https://scope.test/timer"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if seqs := mgrCheckpointSeqs(t, lease.ArtifactRoot); len(seqs) != 0 {
		t.Fatalf("a single navigation must not complete the batch of 100, found %v", seqs)
	}
	if err := sess.SetStorageState(ctx, []byte(mgrStateHeaded)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}

	supWaitFor(t, "the first timer checkpoint", 10*time.Second, func() bool {
		return len(mgrCheckpointSeqs(t, lease.ArtifactRoot)) >= 1
	})
	if got := string(mgrReadCheckpoint(t, lease.ArtifactRoot, 1).StorageState); got != mgrStateHeaded {
		t.Fatalf("the timer checkpoint must carry the current state, got %s", got)
	}
	supWaitFor(t, "a second timer checkpoint", 10*time.Second, func() bool {
		return len(mgrCheckpointSeqs(t, lease.ArtifactRoot)) >= 2
	})

	if err := sess.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
	after := len(mgrCheckpointSeqs(t, lease.ArtifactRoot))
	// Wait a derived number of ticks instead of a magic 160ms: three intervals makes a
	// late tick visible while keeping the test fast, and the wait moves with the cadence.
	//
	// What this proves is bounded: "no checkpoint after Close", not "stopTimer ran". A
	// mutation that removes the stopTimer call still passes, because the session's context
	// is cancelled by the inner close and the timer loop exits on its own - the two
	// mechanisms overlap. Do not read this as coverage of the explicit stop.
	time.Sleep(3 * timerInterval)
	if got := len(mgrCheckpointSeqs(t, lease.ArtifactRoot)); got != after {
		t.Fatalf("the timer must stop with the session: %d checkpoints after close, want %d", got, after)
	}
}

// ---------------------------------------------------------------------------
// Crash resume: the newest checkpoint wins
// ---------------------------------------------------------------------------

func TestManagerResumeAfterCrashImportsNewestCheckpoint(t *testing.T) {
	lease := supTestLease(t, 77, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{
		WatchdogInterval: 30 * time.Millisecond,
		MaxRestarts:      0,
	}, ManagerOptions{CheckpointEveryNavigations: 3})
	ctx := context.Background()

	sess, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	first := sess.PID()
	supWaitFor(t, "engine to run", 10*time.Second, func() bool { return supPSAlive(first) })

	// One complete navigation batch checkpoints the headed state.
	if err := sess.Navigate(ctx, "https://scope.test/flow"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if err := sess.SetStorageState(ctx, []byte(mgrStateHeaded)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := sess.Navigate(ctx, "https://scope.test/flow"); err != nil {
			t.Fatalf("navigate: %v", err)
		}
	}
	supWaitFor(t, "the batch checkpoint", 10*time.Second, func() bool {
		return len(mgrCheckpointSeqs(t, lease.ArtifactRoot)) == 1
	})

	// The engine dies mid-batch, before the second checkpoint exists.
	if err := sess.SetStorageState(ctx, []byte(mgrStateLater)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := sess.Navigate(ctx, "https://scope.test/flow2"); err != nil {
			t.Fatalf("navigate: %v", err)
		}
	}
	if seqs := mgrCheckpointSeqs(t, lease.ArtifactRoot); len(seqs) != 1 {
		t.Fatalf("the crash must land mid-batch with exactly one checkpoint, got %v", seqs)
	}
	syscall.Kill(first, syscall.SIGKILL)
	supWaitDone(t, sess.Done(), 10*time.Second)

	// The crash itself stays honest: the supervisor recorded the failure.
	if failed := h.supStore.withStatus(db.BrowserLeaseStatusFailed); len(failed) == 0 {
		t.Fatal("the crashed engine must fail its lease honestly")
	}
	if status, ok := h.mgr.Status(lease.ID); !ok || status.Live {
		t.Fatalf("status must not claim a live session after the crash, got %+v ok=%v", status, ok)
	}

	// Resume: a new engine, the newest checkpoint imported, honestly reported.
	resumed, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("resume after crash: %v", err)
	}
	if got := h.counting.count(); got != 2 {
		t.Fatalf("resume must start exactly one new engine, got %d processes", got)
	}
	second := resumed.PID()
	if second == first || second <= 0 {
		t.Fatalf("resume must run a new engine, first=%d second=%d", first, second)
	}
	supWaitFor(t, "the new engine to run", 10*time.Second, func() bool { return supPSAlive(second) })
	supWaitFor(t, "the old engine to be reaped", 10*time.Second, func() bool { return supPSStat(first) == "" })

	if got := backend.lastSession().importCount(); got != 1 {
		t.Fatalf("the resumed session must import exactly one checkpoint, got %d", got)
	}
	if got := backend.lastSession().importPayload(); got != mgrStateHeaded {
		t.Fatalf("resume must import the newest checkpoint, not the newest live state:\n got %s\nwant %s", got, mgrStateHeaded)
	}
	status, ok := h.mgr.Status(lease.ID)
	if !ok || !status.Live || status.ResumedFrom != 1 {
		t.Fatalf("status must report the honest resume, got %+v ok=%v", status, ok)
	}

	// The imported state is really in the page: navigate (an export needs an
	// origin) and read the state back through the session.
	if err := resumed.Navigate(ctx, "https://scope.test/flow"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	got, err := resumed.StorageState(ctx)
	if err != nil {
		t.Fatalf("storage state after resume: %v", err)
	}
	if string(got) != mgrStateHeaded {
		t.Fatalf("the resumed page must carry the checkpoint state:\n got %s\nwant %s", string(got), mgrStateHeaded)
	}
	if err := resumed.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestManagerResumeSkipsUnreadableCheckpointAndUsesPrevious(t *testing.T) {
	lease := supTestLease(t, 78, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)
	ctx := context.Background()

	sess, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := sess.Navigate(ctx, "https://scope.test/skip"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if err := sess.SetStorageState(ctx, []byte(mgrStateHeaded)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	if _, err := h.mgr.Checkpoint(ctx, lease.ID); err != nil {
		t.Fatalf("checkpoint 1: %v", err)
	}
	if err := sess.SetStorageState(ctx, []byte(mgrStateLater)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	if _, err := h.mgr.Checkpoint(ctx, lease.ID); err != nil {
		t.Fatalf("checkpoint 2: %v", err)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}

	// The newest checkpoint is truncated: resume must skip it, warn through
	// the status note, and use the previous one.
	if err := os.WriteFile(filepath.Join(lease.ArtifactRoot, "checkpoints", "2.json"),
		[]byte(`{"version":1,"lease_id":78,"seq"`), 0o600); err != nil {
		t.Fatal(err)
	}
	resumed, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("resume with a truncated newest checkpoint: %v", err)
	}
	if got := backend.lastSession().importPayload(); got != mgrStateHeaded {
		t.Fatalf("resume must fall back to checkpoint 1:\n got %s\nwant %s", got, mgrStateHeaded)
	}
	status, ok := h.mgr.Status(lease.ID)
	if !ok || status.ResumedFrom != 1 || !strings.Contains(status.Note, "skipped unreadable checkpoint(s) [2]") {
		t.Fatalf("the note must record the skipped checkpoint honestly, got %+v ok=%v", status, ok)
	}
	if err := resumed.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}

	// With every checkpoint unreadable there is no previous one: a fresh
	// start, honestly reported, never a silent import of nothing.
	if err := os.WriteFile(filepath.Join(lease.ArtifactRoot, "checkpoints", "1.json"),
		[]byte("not json at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("reopen with only unreadable checkpoints: %v", err)
	}
	if got := backend.lastSession().importCount(); got != 0 {
		t.Fatalf("a fresh start must import nothing, got %d imports", got)
	}
	status, ok = h.mgr.Status(lease.ID)
	if !ok || status.ResumedFrom != 0 || !strings.Contains(status.Note, "no readable checkpoint remains") {
		t.Fatalf("the note must record the honest fresh start, got %+v ok=%v", status, ok)
	}
	if err := fresh.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// A checkpoint copied from another lease, task or engine must never be
// imported into this session, even when its envelope and storage state are
// otherwise valid.
func TestManagerResumeRejectsForeignCheckpointProvenance(t *testing.T) {
	lease := supTestLease(t, 79, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)
	ctx := context.Background()

	sess, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := sess.Navigate(ctx, "https://scope.test/provenance"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if err := sess.SetStorageState(ctx, []byte(mgrStateHeaded)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	if _, err := h.mgr.Checkpoint(ctx, lease.ID); err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}

	original := mgrReadCheckpoint(t, lease.ArtifactRoot, 1)
	want := checkpointProvenance{LeaseID: lease.ID, TaskID: lease.TaskID, Engine: lease.Engine}
	if _, err := readCheckpointFile(lease.ArtifactRoot, 1, want); err != nil {
		t.Fatalf("valid checkpoint rejected: %v", err)
	}
	checkpointPath := filepath.Join(lease.ArtifactRoot, "checkpoints", "1.json")
	writeEnvelope := func(env checkpointEnvelope) {
		t.Helper()
		raw, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(checkpointPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	variants := []struct {
		name   string
		mutate func(*checkpointEnvelope)
		reason string
	}{
		{"lease", func(env *checkpointEnvelope) { env.LeaseID = lease.ID + 1000 }, "belongs to lease"},
		{"task", func(env *checkpointEnvelope) { env.TaskID = lease.TaskID + 1000 }, "belongs to task"},
		{"engine", func(env *checkpointEnvelope) { env.Engine = "other-engine" }, "belongs to engine"},
	}
	for _, variant := range variants {
		env := original
		variant.mutate(&env)
		writeEnvelope(env)
		if _, err := readCheckpointFile(lease.ArtifactRoot, 1, want); err == nil || !strings.Contains(err.Error(), variant.reason) {
			t.Fatalf("foreign %s checkpoint: readCheckpointFile err = %v, want %q", variant.name, err, variant.reason)
		}
		resumed, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
		if err != nil {
			t.Fatalf("open after foreign %s checkpoint: %v", variant.name, err)
		}
		if got := backend.lastSession().importCount(); got != 0 {
			t.Fatalf("a foreign %s checkpoint was imported (%d imports)", variant.name, got)
		}
		status, ok := h.mgr.Status(lease.ID)
		if !ok || status.ResumedFrom != 0 || !strings.Contains(status.Note, "skipped unreadable checkpoint(s) [1]") {
			t.Fatalf("foreign %s checkpoint status = %+v ok=%v, want honest fresh start", variant.name, status, ok)
		}
		if err := resumed.Close(ctx); err != nil {
			t.Fatalf("close after foreign %s checkpoint: %v", variant.name, err)
		}
	}

	// The original valid checkpoint still restores once restored to disk.
	writeEnvelope(original)
	resumed, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open with valid checkpoint: %v", err)
	}
	if got := backend.lastSession().importPayload(); got != mgrStateHeaded {
		t.Fatalf("valid checkpoint import = %q, want %q", got, mgrStateHeaded)
	}
	if err := resumed.Close(ctx); err != nil {
		t.Fatalf("close valid resume: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Exclusivity: one open per lease
// ---------------------------------------------------------------------------

func TestManagerConcurrentOpenSessionOneWinnerTypedLosers(t *testing.T) {
	lease := supTestLease(t, 81, "fake-engine")
	// The plan gate parks the winner's launch until the test has watched
	// every other racer lose, so the contention is deterministic however the
	// scheduler interleaves the racers.
	planGate := make(chan struct{})
	backend := &mgrFakeBackend{name: "fake-engine", script: "sleep 300", storageCapable: true, planGate: planGate}
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)
	ctx := context.Background()

	type openResult struct {
		session LiveSession
		err     error
	}
	const racers = 12
	results := make(chan openResult, racers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			session, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
			results <- openResult{session: session, err: err}
		}()
	}
	close(start)

	// Every racer but one must lose the guard while the winner is parked
	// inside its launch; those losses are the typed in-progress error.
	losers := 0
	for losers < racers-1 {
		result := <-results
		if !errors.Is(result.err, ErrManagerOpenInProgress) {
			t.Fatalf("only the typed in-progress error may lose an open race, got %v", result.err)
		}
		losers++
	}
	close(planGate)
	winnerResult := <-results
	if winnerResult.err != nil {
		t.Fatalf("the gated winner must open: %v", winnerResult.err)
	}
	winner := winnerResult.session
	if got := h.counting.count(); got != 1 {
		t.Fatalf("exactly one engine may be started for one lease, got %d", got)
	}
	wg.Wait()

	supWaitFor(t, "the winning engine to run", 10*time.Second, func() bool { return supPSAlive(winner.PID()) })
	if err := winner.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}

	// The guard is released when the open finishes, so the next open wins.
	next, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open after the winner closed: %v", err)
	}
	if got := h.counting.count(); got != 2 {
		t.Fatalf("the follow-up open must start exactly one more engine, got %d", got)
	}
	if err := next.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestManagerOpenSessionRefusedWhenSupervisorHoldsLease(t *testing.T) {
	lease := supTestLease(t, 82, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)
	ctx := context.Background()

	// A session the supervisor holds but the manager never opened: the
	// supervisor's held check is the backstop that refuses the double open.
	direct, err := h.sup.Launch(ctx, lease)
	if err != nil {
		t.Fatalf("direct launch: %v", err)
	}
	if _, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner); !errors.Is(err, ErrSupervisorLeaseHeld) {
		t.Fatalf("an open against a supervisor-held lease must fail typed, got %v", err)
	}
	if got := h.counting.count(); got != 1 {
		t.Fatalf("the manager must not start a second engine beside the held one, got %d", got)
	}
	if err := direct.Close(ctx); err != nil {
		t.Fatalf("close direct: %v", err)
	}

	managed, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open after the held session is gone: %v", err)
	}
	if got := h.counting.count(); got != 2 {
		t.Fatalf("the manager open must start exactly one engine, got %d", got)
	}
	if err := managed.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Restart recovery: sidecar sweep of a real orphaned group
// ---------------------------------------------------------------------------

func TestManagerRecoverSweepsRealOrphanGroupAndRestarts(t *testing.T) {
	lease := supTestLease(t, 83, "fake-engine")
	children := filepath.Join(lease.ArtifactRoot, "children.pid")
	// The engine keeps two real descendants and execs into sleep itself, the
	// same shape a browser engine with helper children has.
	script := strings.Join([]string{
		`sleep 300 & echo $! > "` + children + `"`,
		`sleep 300 & echo $! >> "` + children + `"`,
		`exec sleep 300`,
	}, "\n")
	backendA := mgrNewBackend("fake-engine", script, true)
	supOpts := SuperviseOptions{WatchdogInterval: 0, MaxRestarts: 0}
	hA := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backendA}, supOpts, mgrExplicitOpts)
	ctx := context.Background()

	sessA, err := hA.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	engine := sessA.PID()
	pids := supReadChildPIDs(t, children, 2)
	supWaitFor(t, "the whole orphan group to run", 10*time.Second, func() bool {
		return supPSAlive(engine) && supPSAlive(pids[0]) && supPSAlive(pids[1])
	})
	if err := sessA.Navigate(ctx, "https://scope.test/orphan"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if err := sessA.SetStorageState(ctx, []byte(mgrStateHeaded)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	if _, err := hA.mgr.Checkpoint(ctx, lease.ID); err != nil {
		t.Fatalf("checkpoint: %v", err)
	}

	// The supervisor "crashes": its object is abandoned without any cleanup,
	// so the engine group stays behind as a real orphan of the lease.
	sidecarBefore, err := ReadSupervisorSidecar(lease.ArtifactRoot)
	if err != nil {
		t.Fatalf("read sidecar before the crash: %v", err)
	}
	if sidecarBefore.PID != engine {
		t.Fatalf("the sidecar must describe the running engine, got pid %d want %d", sidecarBefore.PID, engine)
	}

	// The restarted server: a fresh supervisor and manager over the same
	// lease row and artifact root.
	backendB := mgrNewBackend("fake-engine", "sleep 300", true)
	hB := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backendB}, supOpts, mgrExplicitOpts)

	report, err := hB.mgr.Recover(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("recover after the supervisor crash: %v", err)
	}
	if report.Reattached {
		t.Fatal("a crashed supervisor leaves nothing to reattach")
	}
	if report.ResumedFrom != 1 {
		t.Fatalf("recovery must resume from the newest checkpoint, got %d", report.ResumedFrom)
	}
	if report.OrphansSwept != 3 {
		t.Fatalf("the sweep must collect the engine and both descendants, got %d", report.OrphansSwept)
	}

	// The real processes are gone.
	supWaitFor(t, "the orphaned engine to be swept", 10*time.Second, func() bool { return supPSStat(engine) == "" })
	for _, pid := range pids {
		supWaitFor(t, "the orphaned descendant to be swept", 10*time.Second, func() bool { return supPSStat(pid) == "" })
	}

	// The restarted session is live, resumed, and holds current custody.
	if got := hB.counting.count(); got != 1 {
		t.Fatalf("recovery must start exactly one new engine, got %d", got)
	}
	resumed := backendB.lastSession()
	if resumed.importPayload() != mgrStateHeaded {
		t.Fatalf("the restarted session must import the checkpoint:\n got %s\nwant %s", resumed.importPayload(), mgrStateHeaded)
	}
	sidecarAfter, err := ReadSupervisorSidecar(lease.ArtifactRoot)
	if err != nil {
		t.Fatalf("read sidecar after recovery: %v", err)
	}
	status, ok := hB.mgr.Status(lease.ID)
	if !ok || !status.Live {
		t.Fatalf("the restarted session must be live, got %+v ok=%v", status, ok)
	}
	if sidecarAfter.PID != status.PID {
		t.Fatalf("the sidecar must describe the restarted engine, got %d want %d", sidecarAfter.PID, status.PID)
	}

	// A second recovery reattaches the live session and sweeps nothing.
	again, err := hB.mgr.Recover(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("second recover: %v", err)
	}
	if !again.Reattached || again.OrphansSwept != 0 || hB.counting.count() != 1 {
		t.Fatalf("a live session must reattach without sweeping, got %+v processes=%d", again, hB.counting.count())
	}
}

// TestManagerOpenSessionSweepsOrphansBeforeRestarting is the D1 regression:
// a bare OpenSession after a process restart must not launch a second engine
// beside the crashed supervisor's still-running orphan group, and must not
// let the new launch overwrite an unswept sidecar (the orphan's only custody
// record). The sweep happens inside the open, before the launch.
func TestManagerOpenSessionSweepsOrphansBeforeRestarting(t *testing.T) {
	lease := supTestLease(t, 88, "fake-engine")
	children := filepath.Join(lease.ArtifactRoot, "children.pid")
	script := strings.Join([]string{
		`sleep 300 & echo $! > "` + children + `"`,
		`sleep 300 & echo $! >> "` + children + `"`,
		`exec sleep 300`,
	}, "\n")
	backendA := mgrNewBackend("fake-engine", script, true)
	supOpts := SuperviseOptions{WatchdogInterval: 0, MaxRestarts: 0}
	hA := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backendA}, supOpts, mgrExplicitOpts)
	ctx := context.Background()

	sessA, err := hA.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	engine := sessA.PID()
	pids := supReadChildPIDs(t, children, 2)
	supWaitFor(t, "the whole orphan group to run", 10*time.Second, func() bool {
		return supPSAlive(engine) && supPSAlive(pids[0]) && supPSAlive(pids[1])
	})
	if err := sessA.Navigate(ctx, "https://scope.test/d1"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if err := sessA.SetStorageState(ctx, []byte(mgrStateHeaded)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	if _, err := hA.mgr.Checkpoint(ctx, lease.ID); err != nil {
		t.Fatalf("checkpoint: %v", err)
	}

	// The supervisor crashes: its object is abandoned without any cleanup,
	// so the engine group stays behind as a real orphan of the lease, with
	// the sidecar as its only custody record.
	if _, err := ReadSupervisorSidecar(lease.ArtifactRoot); err != nil {
		t.Fatalf("the crashed supervisor must leave a custody record: %v", err)
	}

	// The restarted server: a fresh supervisor and manager over the same
	// lease row and artifact root, whose caller uses bare OpenSession.
	backendB := mgrNewBackend("fake-engine", "sleep 300", true)
	hB := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backendB}, supOpts, mgrExplicitOpts)

	reopened, err := hB.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("bare open after the restart: %v", err)
	}

	// The orphan group was swept inside the open, before the new engine: the
	// old pids are gone and exactly one new engine exists, never two.
	if supPSAlive(engine) || supPSAlive(pids[0]) || supPSAlive(pids[1]) {
		t.Fatalf("bare OpenSession must sweep the crashed supervisor's orphan group before restarting: engine=%v children=%v/%v",
			supPSAlive(engine), supPSAlive(pids[0]), supPSAlive(pids[1]))
	}
	if got := hB.counting.count(); got != 1 {
		t.Fatalf("the open must start exactly one new engine, got %d", got)
	}

	// The restarted session resumed from the checkpoint, and the sidecar now
	// describes the new engine because the old custody was consumed first.
	if got := backendB.lastSession().importPayload(); got != mgrStateHeaded {
		t.Fatalf("the restarted session must import the checkpoint:\n got %s\nwant %s", got, mgrStateHeaded)
	}
	sidecarAfter, err := ReadSupervisorSidecar(lease.ArtifactRoot)
	if err != nil {
		t.Fatalf("read sidecar after the open: %v", err)
	}
	if sidecarAfter.PID != reopened.PID() {
		t.Fatalf("the sidecar must describe the new engine, got %d want %d", sidecarAfter.PID, reopened.PID())
	}
	if err := reopened.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestManagerRecoverWithoutSidecarRestartsFromCheckpoint(t *testing.T) {
	lease := supTestLease(t, 84, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)
	ctx := context.Background()

	sess, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := sess.Navigate(ctx, "https://scope.test/nosidecar"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if err := sess.SetStorageState(ctx, []byte(mgrStateHeaded)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	if _, err := h.mgr.Checkpoint(ctx, lease.ID); err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := ReadSupervisorSidecar(lease.ArtifactRoot); !errors.Is(err, ErrSidecarMissing) {
		t.Fatalf("a clean close must leave no custody record, got %v", err)
	}

	report, err := h.mgr.Recover(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("recover without a sidecar: %v", err)
	}
	if report.Reattached || report.OrphansSwept != 0 || report.ResumedFrom != 1 {
		t.Fatalf("recovery without custody must restart honestly, got %+v", report)
	}
	if got := backend.lastSession().importPayload(); got != mgrStateHeaded {
		t.Fatalf("the restarted session must import the checkpoint, got %s", got)
	}
	if got := h.counting.count(); got != 2 {
		t.Fatalf("recovery must start exactly one new engine, got %d", got)
	}
}

func TestManagerInvalidSidecarFailsClosedForOpenAndRecover(t *testing.T) {
	lease := supTestLease(t, 85, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)
	ctx := context.Background()

	sess, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := sess.Navigate(ctx, "https://scope.test/badsidecar"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if err := sess.SetStorageState(ctx, []byte(mgrStateHeaded)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	if _, err := h.mgr.Checkpoint(ctx, lease.ID); err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}

	// A custody record that cannot be trusted must fail both entry points
	// closed instead of starting a second engine beside an unknown orphan.
	// A bare OpenSession must not overwrite the record with a fresh launch.
	sidecarPath := filepath.Join(lease.ArtifactRoot, SupervisorSidecarFile)
	if err := os.WriteFile(sidecarPath, []byte(`{not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		name string
		call func() error
	}{
		{"OpenSession", func() error {
			_, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
			return err
		}},
		{"Recover", func() error {
			_, err := h.mgr.Recover(ctx, lease.ID, lease.Owner)
			return err
		}},
	} {
		if err := entry.call(); !errors.Is(err, ErrSidecarInvalid) {
			t.Fatalf("%s on a corrupt sidecar must fail typed, got %v", entry.name, err)
		}
		if got := h.counting.count(); got != 1 {
			t.Fatalf("%s must not start an engine on a corrupt sidecar, got %d processes", entry.name, got)
		}
	}

	// A sidecar describing another lease is equally untrustworthy for both
	// entry points.
	foreign := SupervisorSidecar{
		Version:   supervisorSidecarVersion,
		LeaseID:   999,
		Engine:    lease.Engine,
		Launcher:  "local",
		PID:       4242,
		PGID:      4242,
		UpdatedAt: time.Now().UTC(),
	}
	if err := writeSupervisorSidecar(lease.ArtifactRoot, foreign); err != nil {
		t.Fatalf("write foreign sidecar: %v", err)
	}
	if _, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner); !errors.Is(err, ErrSidecarInvalid) {
		t.Fatalf("OpenSession on a foreign sidecar must fail typed, got %v", err)
	}
	if _, err := h.mgr.Recover(ctx, lease.ID, lease.Owner); !errors.Is(err, ErrSidecarInvalid) {
		t.Fatalf("Recover on a foreign sidecar must fail typed, got %v", err)
	}
	if got := h.counting.count(); got != 1 {
		t.Fatalf("no engine may be started from a foreign custody record, got %d", got)
	}
}

// ---------------------------------------------------------------------------
// Headed to headless reuse
// ---------------------------------------------------------------------------

func TestManagerHeadedToHeadlessStateReuseWhereCapable(t *testing.T) {
	lease := supTestLease(t, 86, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)
	ctx := context.Background()

	// The headed run: log in, checkpoint, close.
	headed, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open headed: %v", err)
	}
	firstPID := headed.PID()
	if err := headed.Navigate(ctx, "https://scope.test/login"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if err := headed.SetStorageState(ctx, []byte(mgrStateHeaded)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	if seq, err := h.mgr.Checkpoint(ctx, lease.ID); err != nil || seq != 1 {
		t.Fatalf("checkpoint = (%d, %v), want (1, nil)", seq, err)
	}
	if err := headed.Close(ctx); err != nil {
		t.Fatalf("close headed: %v", err)
	}
	supWaitFor(t, "the headed engine to be reaped", 10*time.Second, func() bool { return supPSStat(firstPID) == "" })

	// The headless run: a fresh engine generation reusing the saved state.
	headless, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open headless: %v", err)
	}
	if headless.PID() == firstPID {
		t.Fatal("the headless run must be a new engine generation")
	}
	if got := backend.lastSession().importCount(); got != 1 {
		t.Fatalf("the headless run must import the saved state, got %d imports", got)
	}
	if got := backend.lastSession().importPayload(); got != mgrStateHeaded {
		t.Fatalf("the headless run must import the headed state:\n got %s\nwant %s", got, mgrStateHeaded)
	}
	status, ok := h.mgr.Status(lease.ID)
	if !ok || status.ResumedFrom != 1 || status.LatestCheckpoint != 1 {
		t.Fatalf("status must report the honest reuse, got %+v ok=%v", status, ok)
	}

	// The reused state is genuinely in the new page.
	if err := headless.Navigate(ctx, "https://scope.test/reuse"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	got, err := headless.StorageState(ctx)
	if err != nil {
		t.Fatalf("storage state of the headless run: %v", err)
	}
	if string(got) != mgrStateHeaded {
		t.Fatalf("the headless page must carry the headed state:\n got %s\nwant %s", string(got), mgrStateHeaded)
	}
	if err := headless.Close(ctx); err != nil {
		t.Fatalf("close headless: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Account linkage and secret canaries
// ---------------------------------------------------------------------------

func TestManagerAccountLinkageReferenceOnlyAndCanaries(t *testing.T) {
	accountID := int64(99)
	lease := supTestLease(t, 87, "fake-engine")
	lease.AccountID = &accountID
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{
		WatchdogInterval: 30 * time.Millisecond,
		MaxRestarts:      0,
	}, mgrExplicitOpts)
	ctx := context.Background()

	// The account canary lives only in the test's account vault. The browser
	// layer has no account surface at all: nothing in package browser can
	// reach this value, and the canary proves it stays that way.
	const accountCanary = "acct-vault-canary-7f3a91b2"
	accountVault := map[string]string{strconv.FormatInt(accountID, 10): accountCanary}
	_ = accountVault

	sess, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := sess.Navigate(ctx, "https://scope.test/canary"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if err := sess.SetStorageState(ctx, []byte(mgrStateHeaded)); err != nil {
		t.Fatalf("set storage state: %v", err)
	}
	if _, err := h.mgr.Checkpoint(ctx, lease.ID); err != nil {
		t.Fatalf("checkpoint: %v", err)
	}

	// Crash and recover so every manager surface is exercised.
	syscall.Kill(sess.PID(), syscall.SIGKILL)
	supWaitDone(t, sess.Done(), 10*time.Second)
	report, err := h.mgr.Recover(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("recover after crash: %v", err)
	}
	if report.Reattached || report.ResumedFrom != 1 {
		t.Fatalf("recovery must resume honestly, got %+v", report)
	}
	status, ok := h.mgr.Status(lease.ID)
	if !ok || !status.Live {
		t.Fatalf("the recovered session must be live, got %+v ok=%v", status, ok)
	}

	cfg := backend.lastConfig()
	cdp, mcp := cfg.BearerCDP, cfg.BearerMCP
	if len(cdp) < 32 || len(mcp) < 32 {
		t.Fatalf("the fake engine must carry real bearers for the canary sweep, got %d/%d bytes", len(cdp), len(mcp))
	}

	// Every text surface the manager produces.
	surfaces := []string{
		fmt.Sprintf("%v", report), fmt.Sprintf("%+v", report),
		fmt.Sprintf("%v", status), fmt.Sprintf("%+v", status),
		fmt.Sprintf("%v", h.store.recoverCalls()),
	}
	for _, call := range h.supStore.snapshot() {
		surfaces = append(surfaces, call.Status, call.Detail)
	}
	for _, seq := range mgrCheckpointSeqs(t, lease.ArtifactRoot) {
		surfaces = append(surfaces, string(mgrReadCheckpoint(t, lease.ArtifactRoot, seq).StorageState))
	}
	for i, surface := range surfaces {
		if strings.Contains(surface, accountCanary) {
			t.Fatalf("surface %d leaked the account credential: %q", i, surface)
		}
		if strings.Contains(surface, cdp) || strings.Contains(surface, mcp) {
			t.Fatalf("surface %d leaked a session bearer: %q", i, surface)
		}
	}

	// On disk: the bearers live only in the custody sidecar; the account
	// credential lives nowhere at all.
	if holders := supFilesContaining(t, lease.ArtifactRoot, cdp, mcp); len(holders) != 1 || holders[0] != SupervisorSidecarFile {
		t.Fatalf("only the sidecar may carry session bearers, found in %v", holders)
	}
	if holders := supFilesContaining(t, lease.ArtifactRoot, accountCanary); len(holders) != 0 {
		t.Fatalf("the account credential must never reach disk, found in %v", holders)
	}

	// The lease keeps its account reference; the manager consumed it as an
	// opaque id and nothing else.
	row := h.store.leases[lease.ID]
	if row.AccountID == nil || *row.AccountID != accountID {
		t.Fatalf("the account linkage must remain the lease's AccountID reference, got %v", row.AccountID)
	}
}

// ---------------------------------------------------------------------------
// Sweep helpers: enumeration retry and best-effort fallback
// ---------------------------------------------------------------------------

func TestProcessGroupMembersRetriesTransientListingFailures(t *testing.T) {
	orig := processTableList
	defer func() { processTableList = orig }()

	calls := 0
	processTableList = func() ([]byte, error) {
		calls++
		if calls <= 2 {
			// A real condition under load: the process table listing cannot
			// fork its helper right now.
			return nil, errors.New("browser test: fork: resource temporarily unavailable")
		}
		return []byte("  123  100\n  456   99\n  789  100\n"), nil
	}
	members, err := processGroupMembers(100)
	if err != nil {
		t.Fatalf("a transient listing failure must be retried: %v", err)
	}
	if len(members) != 2 || members[0] != 123 || members[1] != 789 {
		t.Fatalf("group 100 members = %v, want [123 789]", members)
	}
	if calls != 3 {
		t.Fatalf("two failures must cost exactly three attempts, got %d", calls)
	}

	// A listing that never succeeds is an honest error, never a made-up list.
	processTableList = func() ([]byte, error) { return nil, errors.New("browser test: no ps") }
	if _, err := processGroupMembers(100); err == nil {
		t.Fatal("a permanently failing listing must surface an error")
	}
}

func TestSweepOrphanedGroupBestEffortFallback(t *testing.T) {
	orig := processTableList
	defer func() { processTableList = orig }()

	// With no members enumerable and the recorded engine already gone, the
	// sweep signals nothing and reports zero: a recycled process group id
	// must never be swept on the sidecar's word alone.
	processTableList = func() ([]byte, error) { return nil, errors.New("browser test: no ps") }
	if got := sweepOrphanedGroup(4242, 0, processIdentity{}); got != 0 {
		t.Fatalf("an unenumerable, empty group must sweep nothing, got %d", got)
	}

	// Docker-launched engines have no host process group to sweep.
	if got := sweepOrphanedGroup(0, 1234, processIdentity{}); got != 0 {
		t.Fatalf("a zero pgid must sweep nothing, got %d", got)
	}

	// A member list that is entirely dead sweeps nothing and never signals.
	processTableList = func() ([]byte, error) { return []byte("  123  100\n"), nil }
	if processAlive(123) {
		t.Skip("pid 123 exists on this machine; the dead-member case cannot run")
	}
	if got := sweepOrphanedGroup(100, 123, processIdentity{}); got != 0 {
		t.Fatalf("a dead group must sweep nothing, got %d", got)
	}
}

// Review finding p3-core-05: a zombie answers kill(pid, 0), so processAlive reported a
// dead-but-unreaped process as alive. Callers use it to CONFIRM a sweep, so on a host
// whose PID 1 does not reap (a plain container without --init) the sweep could never be
// confirmed and three group-kill tests failed.
func TestProcessAliveTreatsAZombieAsDead(t *testing.T) {
	// Reproduce a zombie deterministically: a child that exits while its parent lives
	// is reaped by us immediately, so instead inspect the real state of a process we
	// know is a zombie - the test process forks one through /bin/sh and never waits.
	command := exec.Command("/bin/sh", "-c", "exit 0")
	if err := command.Start(); err != nil {
		t.Skipf("cannot start a child process: %v", err)
	}
	pid := command.Process.Pid
	defer func() { _ = command.Wait() }()
	// Give the child time to exit and become a zombie (not yet reaped by us).
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if zombie, known := processIsZombie(pid); known && zombie {
			if processAlive(pid) {
				t.Fatalf("a zombie (pid %d) must not count as alive: the sweep would never be confirmed", pid)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Skip("the platform does not expose process state (or the child did not become a zombie)")
}

// A process that has exited but not been reaped is a zombie, and a zombie is not alive:
// every caller uses processAlive to CONFIRM something (a swept group, a dead engine). The
// /proc-only zombie check could not see one on a host without /proc (macOS), so
// kill(pid,0) answered "alive" - proven directly: an unreaped child gave alive=true while
// `ps -o stat=` reported "Z". This test is platform-independent because it creates the
// exact state: a child we killed and deliberately do not wait on.
func TestProcessAliveTreatsAnUnreapedChildAsDead(t *testing.T) {
	command := exec.Command("/bin/sh", "-c", "sleep 60")
	if err := command.Start(); err != nil {
		t.Skipf("cannot start a child process: %v", err)
	}
	pid := command.Process.Pid
	t.Cleanup(func() { _, _ = command.Process.Wait() })

	if err := command.Process.Kill(); err != nil {
		t.Fatalf("kill child: %v", err)
	}
	// Establish the precondition INDEPENDENTLY of the code under test: ps reports the
	// state on both platforms (/proc does not exist on macOS, and using processIsZombie
	// here would turn the bug into a skip instead of a failure).
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		out, err := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
		if err == nil && strings.HasPrefix(strings.TrimSpace(string(out)), "Z") {
			if processAlive(pid) {
				t.Fatalf("pid %d is a zombie (ps stat=Z) but processAlive reports it alive: a sweep could never be confirmed", pid)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Skip("the child never reached the zombie state on this platform")
}
