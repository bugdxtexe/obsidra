package account

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Sentinel errors for vault operations. They carry no secret material: only
// account IDs, owners and paths are ever attached.
var (
	ErrNotFound      = errors.New("account: account not found")
	ErrLeaseHeld     = errors.New("account: lease held by another owner")
	ErrNotLeaseOwner = errors.New("account: caller is not the lease owner")
	ErrLeaseExpired  = errors.New("account: lease has expired")
	ErrNotLeased     = errors.New("account: account is not leased")
)

const vaultVersion = 1

// storedAccount is the on-disk record. Unlike Account it has no redacting
// MarshalJSON, so the vault file keeps the secrets it exists to protect.
type storedAccount Account

type vaultFile struct {
	Version  int             `json:"version"`
	Accounts []storedAccount `json:"accounts"`
}

// legacyVaultFile is the pre-version on-disk shape: no version, the old
// last_signup field, and accounts with email_provider/notes/signup_url/verified_at
// instead of the current provider fields.
type legacyVaultFile struct {
	Version    int                   `json:"version"`
	Accounts   []legacyStoredAccount `json:"accounts"`
	LastSignup json.RawMessage       `json:"last_signup"`
}

type legacyStoredAccount struct {
	ID            string     `json:"id"`
	Host          string     `json:"host"`
	Role          string     `json:"role"`
	Email         string     `json:"email"`
	Password      string     `json:"password"`
	Status        string     `json:"status"`
	EmailProvider string     `json:"email_provider"`
	Notes         string     `json:"notes"`
	SignupURL     string     `json:"signup_url"`
	VerifiedAt    *time.Time `json:"verified_at"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

func (l legacyStoredAccount) toAccount() Account {
	provider := l.EmailProvider
	if provider == "" {
		provider = "manual"
	}
	return Account{
		ID: l.ID, Host: l.Host, Role: l.Role, Email: l.Email, Password: l.Password,
		Status: l.Status, Provider: provider, CreatedAt: l.CreatedAt, UpdatedAt: l.UpdatedAt,
	}
}

// Vault is a 0600 JSON file of test accounts, guarded by an in-process
// per-path mutex plus a one-process lock (see claimLock). Every operation
// reloads state under the lock, so a fresh Vault over an existing path
// behaves exactly like a process restart.
type Vault struct {
	path string
	// revealHook, when set, fires with the account ID on every successful
	// Reveal (GD-21 audit seam). It receives no secret material and runs
	// after the vault lock is released, so a hook may itself log to disk/DB.
	revealHook func(id string)
}

// SetRevealHook installs the Reveal audit callback (nil clears it). Hosts
// wire this to their audit log; Reveal previously returned credentials with
// no record anyone could attribute.
func (v *Vault) SetRevealHook(fn func(id string)) { v.revealHook = fn }

// NewVault returns a Vault backed by the file at path. The file is created on
// the first mutating operation.
func NewVault(path string) *Vault {
	return &Vault{path: path}
}

// vaultMu holds one mutex per vault path, serializing operations inside this
// process even across multiple Vault instances on the same file.
var vaultMu sync.Map // path (string) -> *sync.Mutex

func mutexFor(path string) *sync.Mutex {
	m, _ := vaultMu.LoadOrStore(path, &sync.Mutex{})
	return m.(*sync.Mutex)
}

// List returns every account with secrets structurally removed, sorted by ID.
func (v *Vault) List() ([]PublicAccount, error) {
	unlock, err := v.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	accounts, err := v.load()
	if err != nil {
		return nil, err
	}
	out := make([]PublicAccount, 0, len(accounts))
	for _, a := range accounts {
		out = append(out, a.Public())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Reveal returns the full account record, including secrets. It is the only
// way to read credentials: list and lease surfaces never carry them.
func (v *Vault) Reveal(id string) (Account, error) {
	unlock, err := v.lock()
	if err != nil {
		return Account{}, err
	}
	accounts, err := v.load()
	if err != nil {
		unlock()
		return Account{}, err
	}
	i := indexOf(accounts, id)
	if i < 0 {
		unlock()
		return Account{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	acc := accounts[i]
	hook := v.revealHook
	unlock()
	if hook != nil {
		hook(id) // GD-21: audited reveal (id only, never the secrets)
	}
	return acc, nil
}

// Save inserts or replaces an account by ID. CreatedAt is preserved across
// updates; UpdatedAt is always advanced. A missing provider defaults to
// "manual"; an unknown one is rejected.
//
// A Save must not silently clobber an active lease: while another owner's
// lease is live, a record carrying a different LeaseOwner is rejected with
// ErrLeaseHeld, and an empty LeaseOwner inherits (preserves) the live lease
// instead of clearing it (GD-21) — a full-record resave from a caller that
// never populated lease fields must not revoke someone else's lease.
// Clearing a lease goes through Release, by the owner.
func (v *Vault) Save(account Account) error {
	if account.ID == "" {
		return errors.New("account: account ID is required")
	}
	if account.Provider == "" {
		account.Provider = "manual"
	}
	if !validProvider(account.Provider) {
		return fmt.Errorf("account: unknown provider %q (allowed: manual, mailtm, imap)", account.Provider)
	}

	unlock, err := v.lock()
	if err != nil {
		return err
	}
	defer unlock()

	accounts, err := v.load()
	if err != nil {
		return err
	}
	now := time.Now()
	if i := indexOf(accounts, account.ID); i >= 0 {
		existing := accounts[i]
		if existing.LeaseOwner != "" && now.Before(existing.LeaseExpiresAt) &&
			account.LeaseOwner != "" && account.LeaseOwner != existing.LeaseOwner {
			return fmt.Errorf("%w: %s (save would overwrite the active lease; use Acquire/Renew/Release)", ErrLeaseHeld, account.ID)
		}
		if existing.LeaseOwner != "" && now.Before(existing.LeaseExpiresAt) && account.LeaseOwner == "" {
			// GD-21: empty-owner resave preserves the live lease fields.
			account.LeaseOwner = existing.LeaseOwner
			account.LeaseExpiresAt = existing.LeaseExpiresAt
		}
		account.CreatedAt = existing.CreatedAt
		account.UpdatedAt = now
		accounts[i] = account
	} else {
		if account.CreatedAt.IsZero() {
			account.CreatedAt = now
		}
		account.UpdatedAt = now
		accounts = append(accounts, account)
	}
	return v.store(accounts)
}

// Delete removes an account by ID.
func (v *Vault) Delete(id string) error {
	unlock, err := v.lock()
	if err != nil {
		return err
	}
	defer unlock()

	accounts, err := v.load()
	if err != nil {
		return err
	}
	i := indexOf(accounts, id)
	if i < 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	accounts = append(accounts[:i], accounts[i+1:]...)
	return v.store(accounts)
}

// Acquire takes a lease on an account. An active lease held by another owner
// blocks the caller with ErrLeaseHeld; an expired lease is treated as free.
// Re-acquiring as the current owner extends the lease.
//
// The result is deliberately a PublicAccount: credentials must be fetched
// through an explicit Reveal, never as a side effect of leasing.
func (v *Vault) Acquire(id, owner string, ttl time.Duration) (PublicAccount, error) {
	if owner == "" {
		return PublicAccount{}, errors.New("account: lease owner is required")
	}
	if ttl <= 0 {
		return PublicAccount{}, errors.New("account: lease ttl must be positive")
	}

	unlock, err := v.lock()
	if err != nil {
		return PublicAccount{}, err
	}
	defer unlock()

	accounts, err := v.load()
	if err != nil {
		return PublicAccount{}, err
	}
	i := indexOf(accounts, id)
	if i < 0 {
		return PublicAccount{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	now := time.Now()
	acc := accounts[i]
	if acc.LeaseOwner != "" && now.Before(acc.LeaseExpiresAt) && acc.LeaseOwner != owner {
		return PublicAccount{}, fmt.Errorf("%w: %s", ErrLeaseHeld, id)
	}
	acc.LeaseOwner = owner
	acc.LeaseExpiresAt = now.Add(ttl)
	acc.UpdatedAt = now
	accounts[i] = acc
	if err := v.store(accounts); err != nil {
		return PublicAccount{}, err
	}
	return acc.Public(), nil
}

// Renew extends an active lease; only the current owner may renew, and an
// expired lease must be re-acquired instead.
func (v *Vault) Renew(id, owner string, ttl time.Duration) error {
	if owner == "" {
		return errors.New("account: lease owner is required")
	}
	if ttl <= 0 {
		return errors.New("account: lease ttl must be positive")
	}

	unlock, err := v.lock()
	if err != nil {
		return err
	}
	defer unlock()

	accounts, err := v.load()
	if err != nil {
		return err
	}
	i := indexOf(accounts, id)
	if i < 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	acc := accounts[i]
	if acc.LeaseOwner == "" {
		return fmt.Errorf("%w: %s", ErrNotLeased, id)
	}
	if acc.LeaseOwner != owner {
		return fmt.Errorf("%w: %s", ErrNotLeaseOwner, id)
	}
	now := time.Now()
	if !now.Before(acc.LeaseExpiresAt) {
		return fmt.Errorf("%w: %s", ErrLeaseExpired, id)
	}
	acc.LeaseExpiresAt = now.Add(ttl)
	acc.UpdatedAt = now
	accounts[i] = acc
	return v.store(accounts)
}

// Release clears a lease; only the current owner may release.
func (v *Vault) Release(id, owner string) error {
	if owner == "" {
		return errors.New("account: lease owner is required")
	}

	unlock, err := v.lock()
	if err != nil {
		return err
	}
	defer unlock()

	accounts, err := v.load()
	if err != nil {
		return err
	}
	i := indexOf(accounts, id)
	if i < 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	acc := accounts[i]
	if acc.LeaseOwner == "" {
		return fmt.Errorf("%w: %s", ErrNotLeased, id)
	}
	if acc.LeaseOwner != owner {
		return fmt.Errorf("%w: %s", ErrNotLeaseOwner, id)
	}
	acc.LeaseOwner = ""
	acc.LeaseExpiresAt = time.Time{}
	acc.UpdatedAt = time.Now()
	accounts[i] = acc
	return v.store(accounts)
}

func indexOf(accounts []Account, id string) int {
	for i, a := range accounts {
		if a.ID == id {
			return i
		}
	}
	return -1
}

// lock takes the in-process per-path mutex and the cross-process lock,
// returning a release function. Callers must defer it.
func (v *Vault) lock() (func(), error) {
	mu := mutexFor(v.path)
	mu.Lock()
	release, err := claimLock(v.path)
	if err != nil {
		mu.Unlock()
		return nil, err
	}
	return func() {
		release()
		mu.Unlock()
	}, nil
}

// load reads and strictly validates the vault file. A missing file is an
// empty vault; a malformed, truncated, unknown-version or otherwise
// untrusted file fails closed rather than being silently reset.
func (v *Vault) load() ([]Account, error) {
	raw, err := readProtectedFile(v.path, "test_accounts.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("account: cannot read vault: %w", err)
	}
	var f vaultFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		// Pre-version vaults carried last_signup and no version field. Accept
		// that exact shape once; every other unknown field still fails closed.
		var legacy legacyVaultFile
		ldec := json.NewDecoder(bytes.NewReader(raw))
		ldec.DisallowUnknownFields()
		if lerr := ldec.Decode(&legacy); lerr != nil {
			// JSON errors quote at most the offending byte, never a span, so
			// wrapping them cannot echo a secret back.
			return nil, fmt.Errorf("account: vault state is malformed, refusing to use it: %w", err)
		}
		if err := ldec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("account: vault state has trailing data, refusing to use it")
		}
		if legacy.Version != 0 {
			return nil, fmt.Errorf("account: unsupported vault version %d, refusing to use it", legacy.Version)
		}
		accounts := make([]storedAccount, 0, len(legacy.Accounts))
		for _, la := range legacy.Accounts {
			accounts = append(accounts, storedAccount(la.toAccount()))
		}
		f = vaultFile{Version: vaultVersion, Accounts: accounts}
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("account: vault state has trailing data, refusing to use it")
	}
	if f.Version == 0 {
		f.Version = vaultVersion // legacy pre-version file, migrated on next store
	}
	if f.Version != vaultVersion {
		return nil, fmt.Errorf("account: unsupported vault version %d, refusing to use it", f.Version)
	}
	accounts := make([]Account, 0, len(f.Accounts))
	for i, sa := range f.Accounts {
		a := Account(sa)
		if a.ID == "" {
			return nil, fmt.Errorf("account: vault entry %d has no ID, refusing to use it", i)
		}
		if !validProvider(a.Provider) {
			return nil, fmt.Errorf("account: vault entry %q has unknown provider %q, refusing to use it", a.ID, a.Provider)
		}
		accounts = append(accounts, a)
	}
	return accounts, nil
}

// store writes the vault atomically: a temp file in the same directory,
// chmod 0600, fsync, rename over the target, then chmod again. The temp file
// is chmodded before the rename so the vault never exists at its final path
// with a weaker mode — not even briefly, and not even when the temp file is
// reused from a previous crashed write. A crash can leave a partial temp file
// behind but can never leave a partially written vault.
func (v *Vault) store(accounts []Account) error {
	dir := filepath.Dir(v.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("account: cannot create vault dir: %w", err)
	}
	stored := make([]storedAccount, 0, len(accounts))
	for _, a := range accounts {
		stored = append(stored, storedAccount(a))
	}

	tmp := v.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("account: cannot create temp vault file: %w", err)
	}
	// O_TRUNC on a pre-existing temp file keeps its old mode, so fix the mode
	// explicitly before the file can reach its final name.
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("account: cannot protect temp vault file: %w", err)
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	werr := enc.Encode(vaultFile{Version: vaultVersion, Accounts: stored})
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(tmp)
		return fmt.Errorf("account: cannot write vault: %w", werr)
	}
	if err := os.Rename(tmp, v.path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("account: cannot replace vault: %w", err)
	}
	// Best-effort directory fsync so the rename itself survives a crash; not
	// every platform supports syncing a directory, so the error is ignored.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	if err := os.Chmod(v.path, 0o600); err != nil {
		return fmt.Errorf("account: cannot protect vault file: %w", err)
	}
	return nil
}
