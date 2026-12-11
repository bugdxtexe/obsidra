package account

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	passwordCanary = "PW-CANARY-3f9d2c7b1a84e6"
	tokenCanary    = "TOKEN-CANARY-9c8b7a6d5e4f"
)

func newTempVault(t *testing.T) (*Vault, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nested", "test_accounts.json")
	return NewVault(path), path
}

func sampleAccount() Account {
	return Account{
		ID:                "acct-1",
		Host:              "example.com",
		Role:              "buyer",
		Email:             "buyer@example.com",
		Password:          passwordCanary,
		Status:            "active",
		Provider:          "mailtm",
		ProviderAccountID: "mailtm-acct-1",
		ProviderToken:     tokenCanary,
	}
}

func saveSample(t *testing.T, v *Vault) Account {
	t.Helper()
	acc := sampleAccount()
	if err := v.Save(acc); err != nil {
		t.Fatalf("Save sample account: %v", err)
	}
	return acc
}

func assertNoCanary(t *testing.T, label string, blobs ...string) {
	t.Helper()
	for _, b := range blobs {
		if strings.Contains(b, passwordCanary) {
			t.Fatalf("%s leaked the account password", label)
		}
		if strings.Contains(b, tokenCanary) {
			t.Fatalf("%s leaked the provider token", label)
		}
	}
}

func TestVaultSaveCreatesFile0600(t *testing.T) {
	v, path := newTempVault(t)
	saveSample(t, v)

	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat vault file: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("vault file mode = %04o, want 0600", perm)
	}
	dirSt, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("stat vault dir: %v", err)
	}
	if perm := dirSt.Mode().Perm(); perm != 0o700 {
		t.Fatalf("vault dir mode = %04o, want 0700", perm)
	}
}

// A leftover temp file with a permissive mode must not turn the vault
// world-readable: the temp file is chmodded 0600 before it is renamed over
// the target, so the vault is never visible at its final path with a weaker
// mode, not even briefly.
func TestVaultWriteKeepsMode0600WithStaleTemp(t *testing.T) {
	v, path := newTempVault(t)
	saveSample(t, v)
	if err := os.WriteFile(path+".tmp", []byte("junk"), 0o644); err != nil {
		t.Fatalf("plant permissive temp: %v", err)
	}
	if err := v.Save(sampleAccount()); err != nil {
		t.Fatalf("Save over stale temp: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat vault file: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("vault file mode = %04o, want 0600", perm)
	}
}

func TestVaultAtomicWriteIgnoresCrashTempFile(t *testing.T) {
	v, path := newTempVault(t)
	saveSample(t, v)

	// Simulate a crash mid-write: a truncated temp file must never be
	// mistaken for vault state.
	crashArtifact := `{"version":1,"accounts":[{"id":"ghost","password":"` + passwordCanary
	if err := os.WriteFile(path+".tmp", []byte(crashArtifact), 0o600); err != nil {
		t.Fatalf("plant crash artifact: %v", err)
	}

	if _, err := v.Reveal("acct-1"); err != nil {
		t.Fatalf("Reveal with leftover temp file: %v", err)
	}
	list, err := v.List()
	if err != nil {
		t.Fatalf("List with leftover temp file: %v", err)
	}
	if len(list) != 1 || list[0].ID != "acct-1" {
		t.Fatalf("List = %+v, want the single saved account", list)
	}

	second := sampleAccount()
	second.ID = "acct-2"
	if err := v.Save(second); err != nil {
		t.Fatalf("Save second account: %v", err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temp file remains after successful write")
	}
}

func TestVaultListOmitsSecrets(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)

	list, err := v.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("List returned %d accounts, want 1", len(list))
	}
	got := list[0]
	if got.ID != "acct-1" || got.Host != "example.com" || got.Role != "buyer" ||
		got.Email != "buyer@example.com" || got.Status != "active" || got.Provider != "mailtm" {
		t.Fatalf("List account = %+v", got)
	}
	raw, err := json.Marshal(list)
	if err != nil {
		t.Fatalf("marshal list: %v", err)
	}
	assertNoCanary(t, "List JSON", string(raw))
	assertNoCanary(t, "List fmt",
		fmt.Sprintf("%v", list), fmt.Sprintf("%+v", list), fmt.Sprintf("%#v", list))
}

func TestVaultRevealReturnsFullAccount(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)

	got, err := v.Reveal("acct-1")
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}
	if got.Password != passwordCanary {
		t.Fatalf("Reveal did not return the password")
	}
	if got.ProviderToken != tokenCanary {
		t.Fatalf("Reveal did not return the provider token")
	}
	if got.ProviderAccountID != "mailtm-acct-1" {
		t.Fatalf("Reveal ProviderAccountID = %q", got.ProviderAccountID)
	}
	if got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
		t.Fatalf("Reveal timestamps not populated: %+v", got)
	}
}

func TestVaultRevealUnknownAccount(t *testing.T) {
	v, _ := newTempVault(t)
	if _, err := v.Reveal("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Reveal missing: err = %v, want ErrNotFound", err)
	}
}

func TestVaultDelete(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)
	second := sampleAccount()
	second.ID = "acct-2"
	if err := v.Save(second); err != nil {
		t.Fatalf("Save second: %v", err)
	}

	if err := v.Delete("acct-1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	list, err := v.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 || list[0].ID != "acct-2" {
		t.Fatalf("List after delete = %+v", list)
	}
	if err := v.Delete("acct-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete missing: err = %v, want ErrNotFound", err)
	}
	if _, err := v.Reveal("acct-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Reveal deleted: err = %v, want ErrNotFound", err)
	}
}

func TestVaultSaveValidationAndDefaults(t *testing.T) {
	v, _ := newTempVault(t)

	if err := v.Save(Account{}); err == nil {
		t.Fatal("Save without ID must fail")
	}
	bad := sampleAccount()
	bad.Provider = "carrierpigeon"
	err := v.Save(bad)
	if err == nil {
		t.Fatal("Save with unknown provider must fail")
	}
	assertNoCanary(t, "Save provider rejection", err.Error())

	def := sampleAccount()
	def.ID = "acct-def"
	def.Provider = ""
	if err := v.Save(def); err != nil {
		t.Fatalf("Save with empty provider: %v", err)
	}
	got, err := v.Reveal("acct-def")
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}
	if got.Provider != "manual" {
		t.Fatalf("empty provider defaulted to %q, want manual", got.Provider)
	}
}

func TestVaultSavePreservesCreatedAt(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)
	first, err := v.Reveal("acct-1")
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}

	time.Sleep(2 * time.Millisecond)
	upd := sampleAccount()
	upd.Role = "seller"
	if err := v.Save(upd); err != nil {
		t.Fatalf("Save update: %v", err)
	}
	second, err := v.Reveal("acct-1")
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}
	if !second.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("CreatedAt changed across update: %v -> %v", first.CreatedAt, second.CreatedAt)
	}
	if !second.UpdatedAt.After(first.UpdatedAt) {
		t.Fatalf("UpdatedAt did not advance: %v -> %v", first.UpdatedAt, second.UpdatedAt)
	}
	if second.Role != "seller" {
		t.Fatalf("update not applied: %+v", second)
	}
}

// A full-record Save must not silently clobber an active lease: only the
// lease owner may re-save with lease fields, and anyone else must either keep
// the lease untouched or clear it explicitly.
func TestVaultSaveProtectsActiveLease(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)
	leased, err := v.Acquire("acct-1", "owner-a", time.Hour)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}

	// A different owner smuggling lease fields through Save is rejected.
	hostile := sampleAccount()
	hostile.Role = "attacker"
	hostile.LeaseOwner = "owner-b"
	hostile.LeaseExpiresAt = time.Now().Add(time.Hour)
	if err := v.Save(hostile); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("Save over active lease: err = %v, want ErrLeaseHeld", err)
	}
	got, err := v.Reveal("acct-1")
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}
	if got.Role != "buyer" || got.LeaseOwner != "owner-a" {
		t.Fatalf("rejected Save mutated state: %+v", got)
	}

	// The lease owner re-saving (keeping or adjusting its lease) is allowed.
	ownerCopy := sampleAccount()
	ownerCopy.Role = "seller"
	ownerCopy.LeaseOwner = "owner-a"
	ownerCopy.LeaseExpiresAt = leased.LeaseExpiresAt
	if err := v.Save(ownerCopy); err != nil {
		t.Fatalf("owner Save: %v", err)
	}
	got, err = v.Reveal("acct-1")
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}
	if got.Role != "seller" || got.LeaseOwner != "owner-a" {
		t.Fatalf("owner Save not applied: %+v", got)
	}

	// GD-21: an empty-owner Save must NOT clobber the live lease — it
	// inherits the lease fields. Clearing goes through Release.
	clear := sampleAccount()
	if err := v.Save(clear); err != nil {
		t.Fatalf("empty-owner Save: %v", err)
	}
	got, err = v.Reveal("acct-1")
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}
	if got.LeaseOwner != "owner-a" {
		t.Fatalf("empty-owner Save clobbered the lease: %+v", got)
	}

	// An expired lease is no protection: any lease state may be written.
	stale := sampleAccount()
	stale.LeaseOwner = "owner-a"
	stale.LeaseExpiresAt = time.Now().Add(-time.Minute)
	if err := v.Save(stale); err != nil {
		t.Fatalf("Save planting expired lease: %v", err)
	}
	over := sampleAccount()
	over.LeaseOwner = "owner-b"
	over.LeaseExpiresAt = time.Now().Add(time.Hour)
	if err := v.Save(over); err != nil {
		t.Fatalf("Save over expired lease: %v", err)
	}
}

func TestVaultAcquireBlocksOtherOwnerWhileActive(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)

	leased, err := v.Acquire("acct-1", "owner-a", time.Hour)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	// Ruling: Acquire must not return secrets — the result is a PublicAccount.
	if _, ok := any(leased).(PublicAccount); !ok {
		t.Fatalf("Acquire returned %T, want PublicAccount", leased)
	}
	raw, err := json.Marshal(leased)
	if err != nil {
		t.Fatalf("marshal acquired: %v", err)
	}
	assertNoCanary(t, "Acquire result JSON", string(raw))
	if leased.LeaseOwner != "owner-a" {
		t.Fatalf("LeaseOwner = %q", leased.LeaseOwner)
	}
	if !leased.LeaseExpiresAt.After(time.Now()) {
		t.Fatalf("LeaseExpiresAt not in the future: %v", leased.LeaseExpiresAt)
	}

	if _, err := v.Acquire("acct-1", "owner-b", time.Hour); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("Acquire by second owner: err = %v, want ErrLeaseHeld", err)
	}
}

func TestVaultAcquireSameOwnerExtends(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)

	if _, err := v.Acquire("acct-1", "owner-a", time.Minute); err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	leased, err := v.Acquire("acct-1", "owner-a", time.Hour)
	if err != nil {
		t.Fatalf("re-Acquire by same owner: %v", err)
	}
	if !leased.LeaseExpiresAt.After(time.Now().Add(30 * time.Minute)) {
		t.Fatalf("lease not extended: %v", leased.LeaseExpiresAt)
	}
}

func TestVaultExpiredLeaseAllowsNewOwner(t *testing.T) {
	v, _ := newTempVault(t)
	// Plant an already-expired lease deterministically instead of sleeping
	// past a short TTL.
	acc := sampleAccount()
	acc.LeaseOwner = "owner-a"
	acc.LeaseExpiresAt = time.Now().Add(-time.Minute)
	if err := v.Save(acc); err != nil {
		t.Fatalf("Save: %v", err)
	}

	leased, err := v.Acquire("acct-1", "owner-b", time.Hour)
	if err != nil {
		t.Fatalf("Acquire after lease expiry: %v", err)
	}
	if leased.LeaseOwner != "owner-b" {
		t.Fatalf("LeaseOwner = %q, want owner-b", leased.LeaseOwner)
	}
}

func TestVaultRenewRequiresOwnerAndActiveLease(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)

	if err := v.Renew("acct-1", "owner-a", time.Hour); !errors.Is(err, ErrNotLeased) {
		t.Fatalf("Renew unleased: err = %v, want ErrNotLeased", err)
	}
	if _, err := v.Acquire("acct-1", "owner-a", time.Hour); err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if err := v.Renew("acct-1", "owner-b", time.Hour); !errors.Is(err, ErrNotLeaseOwner) {
		t.Fatalf("Renew wrong owner: err = %v, want ErrNotLeaseOwner", err)
	}
	if err := v.Renew("acct-1", "owner-a", time.Hour); err != nil {
		t.Fatalf("Renew owner: %v", err)
	}
	got, err := v.Reveal("acct-1")
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}
	if !got.LeaseExpiresAt.After(time.Now().Add(30 * time.Minute)) {
		t.Fatalf("renewed expiry too soon: %v", got.LeaseExpiresAt)
	}

	// Already-expired lease, planted deterministically: renew must fail.
	exp := sampleAccount()
	exp.ID = "acct-exp"
	exp.LeaseOwner = "owner-a"
	exp.LeaseExpiresAt = time.Now().Add(-time.Minute)
	if err := v.Save(exp); err != nil {
		t.Fatalf("Save exp: %v", err)
	}
	if err := v.Renew("acct-exp", "owner-a", time.Hour); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("Renew expired lease: err = %v, want ErrLeaseExpired", err)
	}
}

func TestVaultReleaseRequiresOwner(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)

	if _, err := v.Acquire("acct-1", "owner-a", time.Hour); err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if err := v.Release("acct-1", "owner-b"); !errors.Is(err, ErrNotLeaseOwner) {
		t.Fatalf("Release wrong owner: err = %v, want ErrNotLeaseOwner", err)
	}
	if err := v.Release("acct-1", "owner-a"); err != nil {
		t.Fatalf("Release owner: %v", err)
	}
	got, err := v.Reveal("acct-1")
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}
	if got.LeaseOwner != "" || !got.LeaseExpiresAt.IsZero() {
		t.Fatalf("lease not cleared: %+v", got)
	}
	if err := v.Release("acct-1", "owner-a"); !errors.Is(err, ErrNotLeased) {
		t.Fatalf("Release unleased: err = %v, want ErrNotLeased", err)
	}
}

func TestVaultAcquireValidatesArguments(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)

	if _, err := v.Acquire("acct-1", "", time.Hour); err == nil {
		t.Fatal("Acquire with empty owner must fail")
	}
	if _, err := v.Acquire("acct-1", "owner-a", 0); err == nil {
		t.Fatal("Acquire with zero ttl must fail")
	}
	if _, err := v.Acquire("acct-1", "owner-a", -time.Second); err == nil {
		t.Fatal("Acquire with negative ttl must fail")
	}
	if _, err := v.Acquire("missing", "owner-a", time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Acquire missing: err = %v, want ErrNotFound", err)
	}
}

func TestVaultConcurrentAcquireSingleWinner(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	winner := ""
	var unexpected []error

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			owner := fmt.Sprintf("owner-%d", i)
			_, err := v.Acquire("acct-1", owner, time.Hour)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
				winner = owner
			case errors.Is(err, ErrLeaseHeld):
			default:
				unexpected = append(unexpected, err)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if len(unexpected) > 0 {
		t.Fatalf("unexpected acquire errors: %v", unexpected)
	}
	if wins != 1 {
		t.Fatalf("expected exactly one lease winner, got %d", wins)
	}
	got, err := v.Reveal("acct-1")
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}
	if got.LeaseOwner != winner {
		t.Fatalf("stored lease owner %q != winning goroutine %q", got.LeaseOwner, winner)
	}
}

func TestVaultStateSurvivesProcessRestart(t *testing.T) {
	v1, path := newTempVault(t)
	saveSample(t, v1)
	leased, err := v1.Acquire("acct-1", "agent-7", time.Hour)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}

	// A fresh Vault over the same path simulates a process restart.
	v2 := NewVault(path)
	got, err := v2.Reveal("acct-1")
	if err != nil {
		t.Fatalf("Reveal after restart: %v", err)
	}
	if got.Password != passwordCanary || got.ProviderToken != tokenCanary {
		t.Fatalf("secrets not restored")
	}
	if got.LeaseOwner != "agent-7" {
		t.Fatalf("LeaseOwner = %q, want agent-7", got.LeaseOwner)
	}
	if !got.LeaseExpiresAt.Equal(leased.LeaseExpiresAt) {
		t.Fatalf("LeaseExpiresAt = %v, want %v", got.LeaseExpiresAt, leased.LeaseExpiresAt)
	}
	if !got.CreatedAt.Equal(leased.CreatedAt) || !got.UpdatedAt.Equal(leased.UpdatedAt) {
		t.Fatalf("timestamps not restored: %+v", got)
	}

	list, err := v2.List()
	if err != nil {
		t.Fatalf("List after restart: %v", err)
	}
	if len(list) != 1 || list[0].LeaseOwner != "agent-7" {
		t.Fatalf("List after restart = %+v", list)
	}
}

func TestVaultCorruptStateFailsClosed(t *testing.T) {
	v, path := newTempVault(t)
	saveSample(t, v)

	// Truncated JSON carrying plaintext canaries: every operation must fail,
	// and no error may echo file content back.
	truncated := `{"version":1,"accounts":[{"id":"acct-1","host":"example.com","role":"buyer","email":"buyer@example.com","password":"` +
		passwordCanary + `","provider_token":"` + tokenCanary + `"`
	if err := os.WriteFile(path, []byte(truncated), 0o600); err != nil {
		t.Fatalf("plant truncated vault: %v", err)
	}

	var errs []error
	if _, err := v.List(); err != nil {
		errs = append(errs, err)
	} else {
		t.Fatal("List on truncated vault must fail")
	}
	if _, err := v.Reveal("acct-1"); err != nil {
		errs = append(errs, err)
	} else {
		t.Fatal("Reveal on truncated vault must fail")
	}
	if err := v.Save(sampleAccount()); err != nil {
		errs = append(errs, err)
	} else {
		t.Fatal("Save on truncated vault must fail (no clobber)")
	}
	if err := v.Delete("acct-1"); err != nil {
		errs = append(errs, err)
	} else {
		t.Fatal("Delete on truncated vault must fail")
	}
	if _, err := v.Acquire("acct-1", "owner-a", time.Hour); err != nil {
		errs = append(errs, err)
	} else {
		t.Fatal("Acquire on truncated vault must fail")
	}
	for _, err := range errs {
		assertNoCanary(t, "corrupt-state error", err.Error())
	}

	for _, content := range []string{
		`not json at all`,
		`{"version":2,"accounts":[]}`,
		`{"version":1,"accounts":[{"id":"x","provider":"carrierpigeon"}]}`,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("plant corrupt vault: %v", err)
		}
		if _, err := v.List(); err == nil {
			t.Fatalf("List must fail on corrupt vault content %q", content)
		}
	}

	// Recovery is explicit: remove the corrupt file, then the vault works.
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove corrupt vault: %v", err)
	}
	if err := v.Save(sampleAccount()); err != nil {
		t.Fatalf("Save after removing corrupt file: %v", err)
	}
}

// TestVaultLockExcludesSecondProcess proves the lock is mutual exclusion
// between processes: while a live child process holds it, this process is
// refused; once the child is killed without any cleanup, the lock is
// reclaimable with no stale state left behind.
func TestVaultLockExcludesSecondProcess(t *testing.T) {
	switch runtime.GOOS {
	case "darwin", "linux", "freebsd", "netbsd", "openbsd", "dragonfly":
	default:
		t.Skipf("stale-lock reclaim after process death is not supported on %s", runtime.GOOS)
	}

	// Child-process branch: claim the lock and hold it without releasing.
	if childPath := os.Getenv("OBSIDRA_LOCK_CHILD"); childPath != "" {
		if _, err := claimLock(childPath); err != nil {
			fmt.Fprintf(os.Stderr, "child claim: %v\n", err)
			os.Exit(2)
		}
		fmt.Println("LOCKED")
		time.Sleep(time.Minute)
		os.Exit(0)
	}

	v, path := newTempVault(t)
	saveSample(t, v)

	cmd := exec.Command(os.Args[0], "-test.run=^TestVaultLockExcludesSecondProcess$")
	cmd.Env = append(os.Environ(), "OBSIDRA_LOCK_CHILD="+path)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	locked := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err != nil {
			locked <- err
			return
		}
		if strings.TrimSpace(line) != "LOCKED" {
			locked <- fmt.Errorf("child printed %q, want LOCKED", line)
			return
		}
		locked <- nil
	}()
	select {
	case err := <-locked:
		if err != nil {
			t.Fatalf("child did not claim the lock: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for the child to claim the lock")
	}

	// While the child holds the lock, every operation here must be refused.
	if _, err := v.List(); err == nil {
		t.Fatal("List succeeded while another process holds the vault lock")
	} else if !strings.Contains(err.Error(), "locked") {
		t.Fatalf("List error = %v, want a lock refusal", err)
	}

	// Kill the child with no chance to clean up; the lock must then be
	// reclaimable from this process.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill child: %v", err)
	}
	_ = cmd.Wait()

	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := v.List(); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("lock not reclaimed after child death: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestVaultLockFileMode0600(t *testing.T) {
	v, path := newTempVault(t)
	saveSample(t, v)

	st, err := os.Stat(path + ".lock")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("lock file is removed after use on this platform")
	}
	if err != nil {
		t.Fatalf("stat lock file: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("lock file mode = %04o, want 0600", perm)
	}
}

func TestNoSecretLeakSurfaces(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)
	if _, err := v.Acquire("acct-1", "owner-a", time.Hour); err != nil {
		t.Fatalf("Acquire: %v", err)
	}

	var errs []error
	if _, err := v.Reveal("missing"); err != nil {
		errs = append(errs, err)
	}
	if err := v.Delete("missing"); err != nil {
		errs = append(errs, err)
	}
	if _, err := v.Acquire("acct-1", "owner-b", time.Hour); err != nil {
		errs = append(errs, err)
	}
	if err := v.Renew("acct-1", "owner-b", time.Hour); err != nil {
		errs = append(errs, err)
	}
	if err := v.Release("acct-1", "owner-b"); err != nil {
		errs = append(errs, err)
	}
	bad := sampleAccount()
	bad.Provider = "carrierpigeon"
	if err := v.Save(bad); err != nil {
		errs = append(errs, err)
	}
	hostile := sampleAccount()
	hostile.LeaseOwner = "owner-b"
	hostile.LeaseExpiresAt = time.Now().Add(time.Hour)
	if err := v.Save(hostile); err != nil {
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		t.Fatal("expected error surfaces to exercise")
	}
	for _, err := range errs {
		assertNoCanary(t, "error surface", err.Error())
		assertNoCanary(t, "error fmt", fmt.Sprintf("%v", err), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err))
	}

	acc, err := v.Reveal("acct-1")
	if err != nil {
		t.Fatalf("Reveal: %v", err)
	}
	assertNoCanary(t, "Account fmt",
		fmt.Sprintf("%v", acc), fmt.Sprintf("%+v", acc), fmt.Sprintf("%#v", acc),
		acc.String(), acc.GoString())

	raw, err := json.Marshal(acc)
	if err != nil {
		t.Fatalf("marshal account: %v", err)
	}
	assertNoCanary(t, "Account JSON", string(raw))
	// Secrets are omitted entirely, not blanked: no key, no hint.
	if strings.Contains(string(raw), "password") || strings.Contains(string(raw), "provider_token") {
		t.Fatalf("Account JSON contains secret keys: %s", raw)
	}
	if !strings.Contains(string(raw), "acct-1") {
		t.Fatalf("redacted JSON lost non-secret fields: %s", raw)
	}
}

// The vault file itself must retain the secrets (storage is not the
// redaction surface), proving redaction did not break persistence.

func TestVaultFileRetainsSecrets(t *testing.T) {
	v, path := newTempVault(t)
	saveSample(t, v)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vault file: %v", err)
	}
	if !strings.Contains(string(raw), passwordCanary) || !strings.Contains(string(raw), tokenCanary) {
		t.Fatal("vault file lost the secrets it must persist")
	}
}

func TestAccountPanicPayloadIsRedacted(t *testing.T) {
	acc := sampleAccount()
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("expected panic")
		}
		assertNoCanary(t, "panic payload",
			fmt.Sprintf("%v", r), fmt.Sprintf("%+v", r), fmt.Sprintf("%#v", r))
	}()
	panic(acc)
}

// The structural guard: a field that is classified neither secret nor public
// must fail serialization loudly instead of leaking by omission.
func TestMarshalRedactedFailsClosedOnUnclassifiedField(t *testing.T) {
	type probe struct {
		Safe   string `json:"safe"`
		Sneaky string `json:"sneaky"`
	}
	if _, err := marshalRedacted(probe{Safe: "ok", Sneaky: "x"},
		map[string]bool{}, map[string]bool{"Safe": true}); err == nil {
		t.Fatal("unclassified field must fail serialization")
	} else if !strings.Contains(err.Error(), "Sneaky") {
		t.Fatalf("error should name the unclassified field: %v", err)
	}

	out, err := marshalRedacted(probe{Safe: "ok", Sneaky: "x"},
		map[string]bool{"Sneaky": true}, map[string]bool{"Safe": true})
	if err != nil {
		t.Fatalf("marshalRedacted: %v", err)
	}
	if strings.Contains(string(out), "sneaky") || strings.Contains(string(out), `"x"`) {
		t.Fatalf("classified secret was serialized: %s", out)
	}
	if !strings.Contains(string(out), `"safe":"ok"`) {
		t.Fatalf("public field missing: %s", out)
	}
}

func writeEnvFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test-email.env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write env file: %v", err)
	}
	return path
}

func TestLoadConfigFromFile(t *testing.T) {
	path := writeEnvFile(t, strings.Join([]string{
		"# test email config",
		"",
		"OBSIDRA_TEST_EMAIL_PROVIDER=imap",
		"OBSIDRA_MAILTM_BASE=https://mail.tm",
		"OBSIDRA_MAILTM_DOMAIN=mail.tm",
		"OBSIDRA_IMAP_HOST=file-imap.example.com",
		"OBSIDRA_IMAP_PORT=993",
		"OBSIDRA_IMAP_USER=file-user",
		"OBSIDRA_IMAP_PASSWORD=" + passwordCanary,
		"OBSIDRA_IMAP_TLS=true",
	}, "\n"))

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Provider != "imap" || cfg.MailTMBase != "https://mail.tm" || cfg.MailTMDomain != "mail.tm" ||
		cfg.IMAPHost != "file-imap.example.com" || cfg.IMAPPort != 993 || cfg.IMAPUser != "file-user" ||
		cfg.IMAPPassword != passwordCanary || !cfg.IMAPTLS {
		t.Fatalf("Config = %+v", cfg)
	}
}

func TestLoadConfigEnvOverridesFile(t *testing.T) {
	path := writeEnvFile(t, strings.Join([]string{
		"OBSIDRA_TEST_EMAIL_PROVIDER=imap",
		"OBSIDRA_IMAP_HOST=file-host",
		"OBSIDRA_IMAP_PORT=993",
		"OBSIDRA_IMAP_USER=file-user",
		"OBSIDRA_IMAP_PASSWORD=file-password",
		"OBSIDRA_IMAP_TLS=true",
	}, "\n"))

	t.Setenv("OBSIDRA_IMAP_HOST", "env-host")
	t.Setenv("OBSIDRA_IMAP_PORT", "1443")
	t.Setenv("OBSIDRA_IMAP_TLS", "false")

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.IMAPHost != "env-host" {
		t.Fatalf("IMAPHost = %q, want env override env-host", cfg.IMAPHost)
	}
	if cfg.IMAPPort != 1443 {
		t.Fatalf("IMAPPort = %d, want env override 1443", cfg.IMAPPort)
	}
	if cfg.IMAPTLS {
		t.Fatalf("IMAPTLS = true, want env override false")
	}
	if cfg.IMAPUser != "file-user" || cfg.IMAPPassword != "file-password" {
		t.Fatalf("file values lost: %+v", cfg)
	}
	if cfg.Provider != "imap" {
		t.Fatalf("Provider = %q, want imap", cfg.Provider)
	}
}

// Empty means unset, uniformly: an empty value never overrides anything, in
// either direction, and never errors.
func TestLoadConfigEmptyValuesMeanUnset(t *testing.T) {
	path := writeEnvFile(t, "OBSIDRA_IMAP_HOST=file-host\nOBSIDRA_IMAP_PORT=993\nOBSIDRA_IMAP_TLS=\n")
	t.Setenv("OBSIDRA_IMAP_HOST", "")
	t.Setenv("OBSIDRA_IMAP_PORT", "")

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.IMAPHost != "file-host" {
		t.Fatalf("empty env var overrode the file: IMAPHost = %q", cfg.IMAPHost)
	}
	if cfg.IMAPPort != 993 {
		t.Fatalf("empty env var overrode the file: IMAPPort = %d", cfg.IMAPPort)
	}
	if cfg.IMAPTLS {
		t.Fatalf("empty file value must mean unset: IMAPTLS = %t", cfg.IMAPTLS)
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	path := writeEnvFile(t, "# nothing set\n")
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Provider != "manual" {
		t.Fatalf("Provider = %q, want manual default", cfg.Provider)
	}
	if cfg.IMAPPort != 0 || cfg.IMAPHost != "" || cfg.IMAPPassword != "" || cfg.IMAPTLS {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadConfigRejectsUnknownProvider(t *testing.T) {
	path := writeEnvFile(t, "OBSIDRA_TEST_EMAIL_PROVIDER=carrierpigeon\nOBSIDRA_IMAP_PASSWORD="+passwordCanary+"\n")
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("LoadConfig with unknown provider must fail")
	}
	assertNoCanary(t, "provider rejection", err.Error())

	t.Setenv("OBSIDRA_TEST_EMAIL_PROVIDER", "carrierpigeon")
	good := writeEnvFile(t, "OBSIDRA_TEST_EMAIL_PROVIDER=imap\n")
	if _, err := LoadConfig(good); err == nil {
		t.Fatal("LoadConfig with env-injected unknown provider must fail")
	}
}

func TestLoadConfigRejectsMalformed(t *testing.T) {
	for _, content := range []string{
		"OBSIDRA_IMAP_HOST=ok\nBROKEN LINE\n",
		"=nokey\n",
		"OBSIDRA_IMAP_PORT=notaport\n",
		"OBSIDRA_IMAP_TLS=maybe\n",
	} {
		if _, err := LoadConfig(writeEnvFile(t, content)); err == nil {
			t.Fatalf("LoadConfig must reject malformed content %q", content)
		}
	}
}

func TestLoadConfigMissingFile(t *testing.T) {
	// A missing env file is an empty file (env-only configuration works);
	// with no env either, the manual default provider applies.
	cfg, err := LoadConfig(filepath.Join(t.TempDir(), "absent.env"))
	if err != nil {
		t.Fatalf("LoadConfig on missing file must not fail: %v", err)
	}
	if cfg.Provider != "manual" {
		t.Fatalf("Provider = %q, want manual default", cfg.Provider)
	}
}

func TestConfigRedactsPassword(t *testing.T) {
	cfg := Config{Provider: "imap", IMAPUser: "user", IMAPPassword: passwordCanary, IMAPHost: "imap.example.com"}
	assertNoCanary(t, "Config fmt",
		fmt.Sprintf("%v", cfg), fmt.Sprintf("%+v", cfg), fmt.Sprintf("%#v", cfg), cfg.String())
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	assertNoCanary(t, "Config JSON", string(raw))
	if strings.Contains(string(raw), "IMAPPassword") {
		t.Fatalf("Config JSON contains the password key: %s", raw)
	}
}

func TestDefaultPaths(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("no home dir: %v", err)
	}
	accountsPath, emailEnvPath, err := DefaultPaths()
	if err != nil {
		t.Fatalf("DefaultPaths: %v", err)
	}
	if want := filepath.Join(home, ".obsidra", "test_accounts.json"); accountsPath != want {
		t.Fatalf("accountsPath = %q, want %q", accountsPath, want)
	}
	if want := filepath.Join(home, ".obsidra", "test-email.env"); emailEnvPath != want {
		t.Fatalf("emailEnvPath = %q, want %q", emailEnvPath, want)
	}
}

func TestDefaultPathsNoHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows resolves the home directory from other variables")
	}
	t.Setenv("HOME", "")
	accountsPath, emailEnvPath, err := DefaultPaths()
	if err == nil {
		t.Fatalf("DefaultPaths with no home must fail, got %q %q", accountsPath, emailEnvPath)
	}
	if accountsPath != "" || emailEnvPath != "" {
		t.Fatalf("paths must be empty on error, got %q %q", accountsPath, emailEnvPath)
	}
}

// TestLegacyVaultWithoutVersionLoads: pre-version vaults carried last_signup and
// no version field; they must load once and be rewritten at the current version.
func TestLegacyVaultWithoutVersionLoads(t *testing.T) {
	v, path := newTempVault(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := map[string]any{
		"accounts": []any{map[string]any{
			"id": "acct-1", "host": "example.com", "role": "buyer",
			"email": "buyer@example.com", "password": passwordCanary, "status": "active",
			"email_provider": "mailtm", "notes": "", "signup_url": "https://example.com/signup",
			"created_at": "2026-01-01T00:00:00Z",
		}},
		"last_signup": "2026-01-01T00:00:00Z",
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	list, err := v.List()
	if err != nil {
		t.Fatalf("legacy vault failed to load: %v", err)
	}
	if len(list) != 1 || list[0].Email != "buyer@example.com" || list[0].Provider != "mailtm" {
		t.Fatalf("legacy vault accounts = %+v", list)
	}

	second := sampleAccount()
	second.ID = "acct-2"
	if err := v.Save(second); err != nil {
		t.Fatalf("save into migrated vault: %v", err)
	}
	rewritten, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f vaultFile
	if err := json.Unmarshal(rewritten, &f); err != nil {
		t.Fatalf("rewritten vault is not valid: %v", err)
	}
	if f.Version != vaultVersion || len(f.Accounts) != 2 {
		t.Fatalf("migrated vault version=%d accounts=%d", f.Version, len(f.Accounts))
	}
}
