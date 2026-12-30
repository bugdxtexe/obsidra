package db

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestBrowserAPIStoreAccountsProfilesAndSessionLock(t *testing.T) {
	d := openBrowserLeaseTestDB(t)
	ctx := context.Background()
	store := d.BrowserAPI()
	suffix := time.Now().UnixNano()
	login := fmt.Sprintf("bc%016x", suffix)
	nonce := fmt.Sprintf("nonce%016x", suffix)
	account, err := store.CreateBrowserAPIAccount(ctx, login, nonce, "Test account", BrowserAPIProxyModeCustomProxy, BrowserAPIProxy{
		Type: "http", Host: "proxy.example.test", Port: 8080, Login: "u", Password: "p",
	})
	if err != nil {
		t.Fatalf("create account: %v", err)
	}
	t.Cleanup(func() { _ = store.DeleteBrowserAPIAccount(ctx, account.ID) })
	if account.Login != login || account.ProxyMode != BrowserAPIProxyModeCustomProxy || account.CustomProxy.Host != "proxy.example.test" {
		t.Fatalf("created account = %+v", account)
	}
	got, err := store.GetBrowserAPIAccountByLogin(ctx, login)
	if err != nil || got.ID != account.ID || got.PasswordNonce != nonce {
		t.Fatalf("get by login = %+v, %v", got, err)
	}

	defaultProfile, err := store.CreateBrowserAPIProfile(ctx, BrowserAPIProfile{
		AccountID: account.ID, ProfileID: fmt.Sprintf("p%032x", suffix), Name: "Default profile",
		IsDefault: true, ProxyMode: BrowserAPIProxyModeInherit,
	})
	if err != nil {
		t.Fatalf("create default profile: %v", err)
	}
	secondProfile, err := store.CreateBrowserAPIProfile(ctx, BrowserAPIProfile{
		AccountID: account.ID, ProfileID: fmt.Sprintf("second_%d", suffix), Name: "Second",
		ProxyMode: BrowserAPIProxyModeNone, Timezone: "Europe/Paris",
	})
	if err != nil {
		t.Fatalf("create second profile: %v", err)
	}
	if _, err := store.CreateBrowserAPIProfile(ctx, BrowserAPIProfile{
		AccountID: account.ID, ProfileID: defaultProfile.ProfileID, ProxyMode: BrowserAPIProxyModeInherit,
	}); !errors.Is(err, ErrBrowserAPIConflict) {
		t.Fatalf("duplicate profileId error = %v, want conflict", err)
	}
	profiles, err := store.ListBrowserAPIProfiles(ctx, account.ID)
	if err != nil || len(profiles) != 2 {
		t.Fatalf("list profiles = %d, %v", len(profiles), err)
	}

	// One live session per profile: the partial unique index is the durable lock.
	sess, err := store.AcquireBrowserAPISession(ctx, account.ID, secondProfile.ID, "obsidra-browserapi-test", "127.0.0.1:1", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("acquire session: %v", err)
	}
	if _, err := store.AcquireBrowserAPISession(ctx, account.ID, secondProfile.ID, "obsidra-browserapi-test-2", "127.0.0.1:2", time.Now().Add(time.Hour)); !errors.Is(err, ErrBrowserAPIProfileLocked) {
		t.Fatalf("second acquire error = %v, want profile locked", err)
	}
	if err := store.MarkBrowserAPISessionActive(ctx, sess.ID); err != nil {
		t.Fatalf("mark active: %v", err)
	}
	if err := store.FinishBrowserAPISession(ctx, sess.ID, BrowserAPISessionEnded, 120, 340, 7, ""); err != nil {
		t.Fatalf("finish session: %v", err)
	}
	// Repeating a terminal transition is a no-op and must not double-count.
	if err := store.FinishBrowserAPISession(ctx, sess.ID, BrowserAPISessionEnded, 120, 340, 7, ""); err != nil {
		t.Fatalf("repeat finish session: %v", err)
	}
	after, err := store.GetBrowserAPIProfileByRowID(ctx, secondProfile.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.CDPBytesIn != 120 || after.CDPBytesOut != 340 || after.RequestCount != 7 || after.LastUsedAt == nil {
		t.Fatalf("profile counters after finish = %+v", after)
	}
	// The lock is released after a terminal status.
	sess2, err := store.AcquireBrowserAPISession(ctx, account.ID, secondProfile.ID, "obsidra-browserapi-test-3", "127.0.0.1:3", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("acquire after finish: %v", err)
	}
	if err := store.FinishBrowserAPISession(ctx, sess2.ID, BrowserAPISessionExpired, 0, 0, 0, "ttl"); err != nil {
		t.Fatal(err)
	}

	// Deleting the default profile promotes the oldest remaining profile.
	if err := store.DeleteBrowserAPIProfile(ctx, account.ID, defaultProfile.ID); err != nil {
		t.Fatalf("delete default profile: %v", err)
	}
	promoted, err := store.GetDefaultBrowserAPIProfile(ctx, account.ID)
	if err != nil || promoted.ID != secondProfile.ID || !promoted.IsDefault {
		t.Fatalf("promoted default = %+v, %v", promoted, err)
	}
	// Profile updates preserve stats and change only editable settings.
	promoted.Name = "Renamed"
	promoted.ProxyMode = BrowserAPIProxyModeCustomProxy
	promoted.CustomProxy = BrowserAPIProxy{Type: "socks5", Host: "proxy2.example.test", Port: 1080}
	updated, err := store.UpdateBrowserAPIProfile(ctx, promoted)
	if err != nil || updated.Name != "Renamed" || updated.CustomProxy.Host != "proxy2.example.test" || updated.RequestCount != 7 {
		t.Fatalf("update profile = %+v, %v", updated, err)
	}
	if live, err := store.ListLiveBrowserAPISessions(ctx); err != nil || len(live) != 0 {
		t.Fatalf("live sessions = %d, %v", len(live), err)
	}
}
