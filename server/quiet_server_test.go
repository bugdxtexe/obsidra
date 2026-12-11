package server

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"obsidra/db"
)

// newQuietServer builds a Server whose background machinery is inert, for
// tests that only exercise HTTP routes and database state.
//
// server.New starts goroutines bound to its context: restoreTaskRuntimes
// resumes an engine loop for every non-terminal task already in the shared
// test database, and the trigger scheduler, notifier and program poller run
// beside them. Under context.Background() they live for the rest of the test
// process. Planners and workers of leftover tasks then call ensureRunDir,
// creating tasks/<id>/i<intent> inside the test's temporary manager directory
// while t.TempDir's cleanup is removing it, which fails the test with
// "unlinkat .../tasks: directory not empty" (the intermittent failure of
// TestInheritedActivityDetailAndRelationDeletion, TestMgmtAPI,
// TestTaskMetadataPatchReturnsRenameAndPin and
// TestTaskDetailMatchesListTokenMetrics).
//
// Starting from an already-cancelled context makes those goroutines exit
// immediately. The archive worker and the side-question writer need an
// explicit join, as in the archive and MCP tests that established this idiom.
// A test that needs a live engine or a live service context must not use this
// helper (see recon_archive_review_test.go, which restores s.ctx itself).
func newQuietServer(t *testing.T, m *Manager, skillDir, dataDir, keyDir string) *Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s, err := New(ctx, m, skillDir, dataDir, keyDir)
	if err != nil {
		t.Fatal(err)
	}
	s.archiveWG.Wait()
	<-s.side.done
	return s
}

// TestNewQuietServerKeepsLeftoverTasksInert pins the helper's contract with the
// state that made an unbounded server dangerous: an active LLM profile plus a
// leftover runnable task that still has an open intent (both are routinely left
// in the shared database by earlier tests and packages). A live server claims
// that intent within milliseconds and creates tasks/<id> inside the manager's
// data directory, which is what races t.TempDir's RemoveAll. A quiet server
// must start every engine runtime on an already-dead context and leave the
// intent and the directory untouched.
func TestNewQuietServerKeepsLeftoverTasksInert(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	// Registered first, so it runs last: the cleanups below still see an open
	// manager (a deferred Close would run before every t.Cleanup).
	t.Cleanup(func() { _ = m.Close() })

	// Make the engine ready, as earlier tests do by leaving a profile active.
	// The endpoint is a closed local port: nothing real is reachable.
	previous, _ := m.pg.ActiveProfile()
	profileID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("quiet-server-%d", time.Now().UnixNano()), Format: "anthropic",
		Model: "claude-quiet", APIKey: "sk-quiet", BaseURL: "http://127.0.0.1:1",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE id=$1`, profileID)
		_ = m.pg.DeleteProfile(profileID)
		if previous != nil {
			_ = m.pg.SetActiveProfile(previous.ID)
		}
	})
	if err := m.pg.SetActiveProfile(profileID); err != nil {
		t.Fatal(err)
	}

	// A leftover runnable task holding one open intent.
	task, err := m.CreateTaskWithOptions("quiet server probe", "leftover goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "leftover intent"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	td := t.TempDir()
	s := newQuietServer(t, m, td, td, td)

	// Deterministic part: the service context is dead and every engine runtime
	// (there must be one, for the leftover task) was started on a dead context.
	if s.ctx.Err() == nil {
		t.Fatal("a quiet server must start from an already-cancelled service context")
	}
	s.engine.runtimeMu.Lock()
	runtimes, live := len(s.engine.runtimes), 0
	for _, rt := range s.engine.runtimes {
		if rt.ctx.Err() == nil {
			live++
		}
	}
	s.engine.runtimeMu.Unlock()
	if runtimes == 0 {
		t.Fatal("the leftover task never got an engine runtime, so this scenario proves nothing")
	}
	if live != 0 {
		t.Fatalf("%d of %d engine runtimes were started on a live context", live, runtimes)
	}

	// Behavioral part: a live worker claims the intent and creates the run
	// directory within milliseconds; give it far longer than that.
	time.Sleep(500 * time.Millisecond)
	var state string
	if err := m.pg.QueryRow(`SELECT state FROM exploration_nodes WHERE id=$1`, intentID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "open" {
		t.Fatalf("leftover intent state = %q, want it untouched (open)", state)
	}
	if _, err := os.Stat(filepath.Join(dir, "tasks", task.ID)); !os.IsNotExist(err) {
		t.Fatalf("an engine goroutine created the run directory in the manager's data dir (stat err = %v)", err)
	}
}

// newLiveServer builds a Server on a live service context for the few tests
// that need one (a route that seeds goals or starts an engine), and stops it
// when the test ends. The context is cancelled and the goroutines the server
// can be joined on (the archive worker, the side-question writer and every
// engine runtime) are waited for, so none of them keeps ticking against the
// manager's pool after the test has closed it.
//
// The cleanup is registered after the caller's Close cleanup (cleanups run in
// reverse order), so it runs first. Register the manager's Close with
// t.Cleanup, not defer, before calling this.
func newLiveServer(t *testing.T, m *Manager, skillDir, dataDir, keyDir string) *Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s, err := New(ctx, m, skillDir, dataDir, keyDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		s.archiveWG.Wait()
		<-s.side.done

		s.engine.runtimeMu.Lock()
		runtimes := make([]*taskRuntime, 0, len(s.engine.runtimes))
		for _, rt := range s.engine.runtimes {
			runtimes = append(runtimes, rt)
		}
		s.engine.runtimeMu.Unlock()
		joined := make(chan struct{})
		go func() {
			for _, rt := range runtimes {
				rt.wg.Wait()
			}
			close(joined)
		}()
		select {
		case <-joined:
		case <-time.After(30 * time.Second):
			// Proceed to Close as before rather than hang the suite; the log
			// line makes a stuck loop visible.
			t.Logf("engine runtimes did not stop within 30s of cancelling the server")
		}
	})
	return s
}
