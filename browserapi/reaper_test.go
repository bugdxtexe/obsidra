package browserapi

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"obsidra/db"
)

type recordingDockerRunner struct {
	mu    sync.Mutex
	calls [][]string
}

func (r *recordingDockerRunner) Run(_ context.Context, args ...string) (string, error) {
	r.mu.Lock()
	r.calls = append(r.calls, append([]string(nil), args...))
	r.mu.Unlock()
	return "", nil
}

func TestSessionTTLExpiresAndCleansUpWorker(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("OBSIDRA_PG_DSN"))
	if dsn == "" {
		t.Skip("OBSIDRA_PG_DSN is not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	ctx := context.Background()
	store := pg.BrowserAPI()
	login := "ttl" + randomHex(8)
	account, err := store.CreateBrowserAPIAccount(ctx, login, "nonce-ttl", "TTL test", db.BrowserAPIProxyModeNone, db.BrowserAPIProxy{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.DeleteBrowserAPIAccount(ctx, account.ID) })
	profile, err := store.CreateBrowserAPIProfile(ctx, db.BrowserAPIProfile{
		AccountID: account.ID, ProfileID: "ttl_profile", IsDefault: true, ProxyMode: db.BrowserAPIProxyModeInherit,
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := store.AcquireBrowserAPISession(ctx, account.ID, profile.ID, "obsidra-browserapi-ttl", "127.0.0.1:1", time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.MarkBrowserAPISessionActive(ctx, sess.ID); err != nil {
		t.Fatal(err)
	}
	runner := &recordingDockerRunner{}
	svc := &Service{
		cfg: Config{SessionTTL: time.Second, MaxSessions: 4}, store: store, runner: runner,
		sessions: map[int64]*liveSession{}, profileLocks: map[int64]int64{},
	}
	ls := &liveSession{
		id: sess.ID, accountID: account.ID, profileRowID: profile.ID, profileKey: profile.ProfileID,
		containerName: sess.ContainerName, expiresAt: time.Now().Add(-time.Second), done: make(chan struct{}),
	}
	svc.sessions[ls.id] = ls
	svc.profileLocks[profile.ID] = ls.id

	svc.reapExpired(ctx)
	if !ls.expired.Load() {
		t.Fatal("reapExpired did not mark the expired session")
	}
	svc.finishSession(ctx, ls, db.BrowserAPISessionExpired, "session TTL expired")

	stored, err := store.ListBrowserAPISessions(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range stored {
		if item.ID == sess.ID {
			found = true
			if item.Status != db.BrowserAPISessionExpired || item.EndedAt == nil {
				t.Fatalf("expired session row = %+v", item)
			}
		}
	}
	if !found {
		t.Fatal("expired session row disappeared")
	}
	if svc.profileActive(profile.ID) {
		t.Fatal("profile lock was not released after TTL cleanup")
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	sawStop, sawRm := false, false
	for _, call := range runner.calls {
		if len(call) >= 2 && call[0] == "stop" && call[len(call)-1] == sess.ContainerName {
			sawStop = true
		}
		if len(call) >= 2 && call[0] == "rm" && call[len(call)-1] == sess.ContainerName {
			sawRm = true
		}
	}
	if !sawStop || !sawRm {
		t.Fatalf("TTL cleanup did not gracefully stop and remove the worker: %v", runner.calls)
	}
}
