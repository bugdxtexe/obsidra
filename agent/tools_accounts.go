package agent

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/weppos/publicsuffix-go/publicsuffix"
	"golang.org/x/net/idna"
	acperm "obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/account"
)

const (
	accountToolName             = "obsidra_test_account"
	accountToolMaxPerCall       = 2
	accountToolMaxPerTarget     = 8
	accountToolRegisterCooldown = 60 * time.Second
)

var accountToolActions = []string{
	"plan", "register", "import", "list", "get", "verify", "confirm", "delete",
	"email_check", "lease", "renew_lease", "release_lease", "lease_status", "save_session", "role_coverage",
}

type accountSessionSaver interface {
	SaveSession(id, owner, cookie, authHeader, csrfToken, loginRecipe string, verifiedAt time.Time) (account.PublicAccount, error)
}

// accountVault is the vault boundary used by the tool. The concrete account
// implementation remains responsible for locking and secret-safe persistence.
type accountVault interface {
	List() ([]account.PublicAccount, error)
	Reveal(id string) (account.Account, error)
	Save(account.Account) error
	SaveOwned(record account.Account, owner string) error
	Delete(id string) error
	DeleteOwned(id, owner string) error
	RevealOwned(id, owner string) (account.Account, error)
	PatchVerification(id, owner, status, verificationError string) error
	Acquire(id, owner string, ttl time.Duration) (account.PublicAccount, error)
	Renew(id, owner string, ttl time.Duration) error
	Release(id, owner string) error
}

// AccountActionAuthorizer supplies an independent engagement decision for a
// sensitive account action. Metadata is sanitized by the tool and never carries
// passwords, provider tokens, OTPs, message bodies, or recipes.
type AccountActionAuthorizer func(ctx context.Context, action string, metadata json.RawMessage) acperm.Decision

// AuthorizeAccountAction is installed by the server using its real approval
// workflow. Nil is deliberately fail-closed for sensitive account actions.
var AuthorizeAccountAction AccountActionAuthorizer

// AccountConfigLoader, when installed by the server, supplies the effective test-email
// configuration (settings KV layered over the environment/env file) instead of the file-only
// default. Nil keeps the file-only behavior, which is what tests and bare tool sets want.
var AccountConfigLoader func() (account.Config, error)

// AccountIdentityForTask, when installed by the server, reports the test-account identity
// mode a task was created with. Nil fails closed: no task is treated as opted in, so the
// researcher alias stays unavailable rather than becoming a default.
var AccountIdentityForTask func(taskID int64) (string, error)

// AccountResearcherAliases, when installed by the server, returns every configured base
// alias by family (hackerone, bugcrowd). A family with no base is absent rather than empty.
var AccountResearcherAliases func() (map[string]string, error)

// AccountAliasFamilyForTask, when installed by the server, reports which alias family the
// task selected; empty means the default (HackerOne).
var AccountAliasFamilyForTask func(taskID int64) (string, error)

// AccountRoleCoverageForTask, when installed by the server, supplies the
// observed principal and auth-matrix summary for role_coverage. Nil keeps the
// action vault-only with an explicit note instead of inventing coverage.
var AccountRoleCoverageForTask func(ctx context.Context, taskID int64, host string) (map[string]any, error)

// AccountSessionSavedHook, when installed by the server, binds a saved vault
// session to its traffic-observed principal. It receives secrets only in memory
// so the server can derive the same credential fingerprint used by discovery.
var AccountSessionSavedHook func(ctx context.Context, taskID int64, pub account.PublicAccount, authHeader, cookie, csrf string) error

type accountToolDependencies struct {
	loadVault  func() (accountVault, error)
	loadConfig func() (account.Config, error)
	mailboxFor func(account.Config) account.Mailbox
	now        func() time.Time
	authorize  AccountActionAuthorizer
	// scopeAllows reports whether a task's declared scope covers a host. nil means
	// the check is unavailable (a bare tool set) and is skipped.
	scopeAllows func(taskID int64, host string) (bool, error)
	// registrationState persists the per-target registration cooldown. nil keeps it in
	// process memory, which is what it used to be: a restart (or a second process)
	// forgot every cooldown and the anti-bulk limit could be reset by restarting.
	registrationState accountRegistrationState
	// identityForTask reports the test-account identity mode of a task. nil fails closed.
	identityForTask func(taskID int64) (string, error)
	// researcherAliases returns the configured base addresses by family.
	researcherAliases func() (map[string]string, error)
	// aliasFamilyForTask reports the family a task selected.
	aliasFamilyForTask func(taskID int64) (string, error)
	// roleCoverage supplies observed principals/matrix counts for role_coverage.
	roleCoverage func(ctx context.Context, taskID int64, host string) (map[string]any, error)
	// sessionSaved binds a saved session to its observed principal.
	sessionSaved func(ctx context.Context, taskID int64, pub account.PublicAccount, authHeader, cookie, csrf string) error
}

type accountToolRuntime struct {
	mu    sync.Mutex
	deps  accountToolDependencies
	vault accountVault
}

// accountRegistrationState is where the per-target cooldown lives. The tool asks it
// instead of touching a package-level map, so the state can survive a restart.
type accountRegistrationState interface {
	LastAttempt(target string) (time.Time, bool, error)
	SetLastAttempt(target string, at time.Time) error
}

// accountRegistrationStorageKey is the settings key holding the cooldown map. It is
// state, not secrets: target hostnames and timestamps.
const accountRegistrationStorageKey = "account_register_last_attempt"

// settingsRegistrationState persists the cooldown in the settings table, which is the
// one store every process shares. A write failure is reported so the caller can decide;
// the registration itself is never silently unlocked.
type settingsRegistrationState struct {
	read  func(key string) (string, bool, error)
	write func(key, value string) error
}

// LastAttempt returns the last registration time recorded for one target.
func (s settingsRegistrationState) LastAttempt(target string) (time.Time, bool, error) {
	raw, found, err := s.read(accountRegistrationStorageKey)
	if err != nil || !found || raw == "" {
		return time.Time{}, false, err
	}
	stored := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		// Corrupt state must not unlock the cooldown: treat it as "no history" is
		// wrong, so report the corruption and let the caller refuse.
		return time.Time{}, false, fmt.Errorf("registration cooldown state is unreadable: %w", err)
	}
	encoded, exists := stored[target]
	if !exists {
		return time.Time{}, false, nil
	}
	at, err := time.Parse(time.RFC3339Nano, encoded)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("registration cooldown state is unreadable: %w", err)
	}
	return at, true, nil
}

// SetLastAttempt records a registration attempt for one target.
func (s settingsRegistrationState) SetLastAttempt(target string, at time.Time) error {
	raw, found, err := s.read(accountRegistrationStorageKey)
	if err != nil {
		return err
	}
	stored := map[string]string{}
	if found && raw != "" {
		if err := json.Unmarshal([]byte(raw), &stored); err != nil {
			stored = map[string]string{}
		}
	}
	stored[target] = at.UTC().Format(time.RFC3339Nano)
	encoded, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	return s.write(accountRegistrationStorageKey, string(encoded))
}

// accountRegistrationCoordinator is shared by reconstructed ToolSets. Holding
// its mutex across the capacity check and all saves prevents two independent
// instances from both reserving the final target slot.
var accountRegistrationCoordinator = struct {
	sync.Mutex
	lastAttempt map[string]time.Time
}{lastAttempt: map[string]time.Time{}}

// accountDenialCache remembers recent authorization denials for sensitive
// account actions process-wide (ToolSets are rebuilt per worker run). Without
// it, an unattended task whose reveal/verify asks time out retries the exact
// call hundreds of times (602 such errors observed on one deployment),
// re-asking the operator every time. A fresh denial short-circuits with the
// original reason and explicit do-not-retry guidance.
var accountDenialCache = struct {
	sync.Mutex
	denied map[string]accountDenial
}{denied: map[string]accountDenial{}}

type accountDenial struct {
	at     time.Time
	reason string
}

const accountDenialTTL = 3 * time.Minute

func accountDenialKey(ctx context.Context, in accountToolInput) string {
	return strings.Join([]string{
		in.Action, in.ID, accountToolOwner(ctx, ""), strconv.FormatBool(in.Reveal),
	}, "\x00")
}

func accountDenialFresh(ctx context.Context, in accountToolInput) string {
	accountDenialCache.Lock()
	defer accountDenialCache.Unlock()
	d, ok := accountDenialCache.denied[accountDenialKey(ctx, in)]
	if !ok || time.Since(d.at) > accountDenialTTL {
		return ""
	}
	return fmt.Sprintf("%s (denied moments ago for this exact call — do not retry it in a loop; proceed without reveal if the task allows it, or continue other work while the operator decides in the UI)", d.reason)
}

func accountDenialStore(ctx context.Context, in accountToolInput, reason string) {
	accountDenialCache.Lock()
	defer accountDenialCache.Unlock()
	accountDenialCache.denied[accountDenialKey(ctx, in)] = accountDenial{at: time.Now(), reason: reason}
	// Opportunistic purge: entries are only expiry-checked on read, so the
	// process-wide map would otherwise grow without bound over long runs.
	if len(accountDenialCache.denied) > 1024 {
		now := time.Now()
		for k, d := range accountDenialCache.denied {
			if now.Sub(d.at) > accountDenialTTL {
				delete(accountDenialCache.denied, k)
			}
		}
	}
}

type accountToolInput struct {
	Action                string          `json:"action"`
	ID                    string          `json:"id"`
	IDs                   []string        `json:"ids"`
	AccountIDs            []string        `json:"account_ids"`
	Host                  string          `json:"host"`
	SignupURL             string          `json:"signup_url"`
	Role                  string          `json:"role"`
	Roles                 []string        `json:"roles"`
	Email                 string          `json:"email"`
	Password              string          `json:"password"`
	Status                string          `json:"status"`
	Provider              string          `json:"provider"`
	ResearcherAliasFamily string          `json:"researcher_alias_family"`
	ProviderAccountID     string          `json:"provider_account_id"`
	ProviderToken         string          `json:"provider_token"`
	Owner                 string          `json:"owner"`
	Reveal                bool            `json:"reveal"`
	MaxAccounts           int             `json:"max_accounts"`
	Count                 int             `json:"count"`
	Slots                 int             `json:"slots"`
	LeaseTTLSeconds       int64           `json:"lease_ttl_s"`
	TTLSeconds            int64           `json:"ttl_seconds"`
	SubjectContains       string          `json:"subject_contains"`
	LinkRegex             string          `json:"link_regex"`
	OTPRegex              string          `json:"otp_regex"`
	Link                  string          `json:"link"`
	VerificationValue     string          `json:"verification_value"`
	Since                 string          `json:"since"`
	TimeoutSeconds        int64           `json:"timeout_seconds"`
	PollIntervalMS        int64           `json:"poll_interval_ms"`
	Recipe                json.RawMessage `json:"recipe"`
	SessionCookie         string          `json:"session_cookie"`
	SessionAuthHeader     string          `json:"session_auth_header"`
	SessionCSRFToken      string          `json:"session_csrf_token"`
	SessionLoginRecipe    string          `json:"session_login_recipe"`
}

// obsidraTestAccount constructs only the handler. Vault paths, provider
// configuration and network clients are resolved after an action is called.
func (t *ToolSet) obsidraTestAccount() actool.CoreTool {
	deps := accountToolDependencies{}
	if t.as != nil {
		deps.scopeAllows = t.as.TaskAllowsHostAuthorized
		deps.registrationState = settingsRegistrationState{read: t.as.Setting, write: t.as.PutSetting}
	}
	return newObsidraTestAccountTool(deps)
}

func newObsidraTestAccountTool(deps accountToolDependencies) actool.CoreTool {
	if deps.loadVault == nil {
		deps.loadVault = func() (accountVault, error) {
			accountsPath, _, err := account.DefaultPaths()
			if err != nil {
				return nil, errors.New("account vault paths are unavailable")
			}
			return account.NewVault(accountsPath), nil
		}
	}
	if deps.loadConfig == nil {
		deps.loadConfig = func() (account.Config, error) {
			if fn := CurrentAccountConfigLoader(); fn != nil {
				return fn()
			}
			_, emailEnvPath, err := account.DefaultPaths()
			if err != nil {
				return account.Config{}, errors.New("account email configuration is unavailable")
			}
			cfg, err := account.LoadConfig(emailEnvPath)
			if err != nil {
				return account.Config{}, errors.New("account email configuration is unavailable")
			}
			return cfg, nil
		}
	}
	if deps.identityForTask == nil {
		deps.identityForTask = func(taskID int64) (string, error) {
			fn := CurrentAccountIdentityForTask()
			if fn == nil {
				return account.IdentityDefault, nil
			}
			return fn(taskID)
		}
	}
	if deps.researcherAliases == nil {
		deps.researcherAliases = func() (map[string]string, error) {
			fn := CurrentAccountResearcherAliases()
			if fn == nil {
				return nil, errors.New("the researcher alias base addresses are not configured")
			}
			return fn()
		}
	}
	if deps.aliasFamilyForTask == nil {
		deps.aliasFamilyForTask = func(taskID int64) (string, error) {
			fn := CurrentAccountAliasFamilyForTask()
			if fn == nil {
				return account.AliasFamilyHackerOne, nil
			}
			return fn(taskID)
		}
	}
	if deps.roleCoverage == nil {
		deps.roleCoverage = func(ctx context.Context, taskID int64, host string) (map[string]any, error) {
			fn := CurrentAccountRoleCoverageForTask()
			if fn == nil {
				return nil, nil
			}
			return fn(ctx, taskID, host)
		}
	}
	if deps.sessionSaved == nil {
		deps.sessionSaved = func(ctx context.Context, taskID int64, pub account.PublicAccount, authHeader, cookie, csrf string) error {
			fn := CurrentAccountSessionSavedHook()
			if fn == nil {
				return nil
			}
			return fn(ctx, taskID, pub, authHeader, cookie, csrf)
		}
	}
	if deps.mailboxFor == nil {
		deps.mailboxFor = func(cfg account.Config) account.Mailbox {
			client := &http.Client{Timeout: 60 * time.Second}
			switch cfg.Provider {
			case "mailtm":
				return account.NewMailTM(cfg, client)
			case "imap":
				return account.NewIMAP(cfg, client)
			default:
				return nil
			}
		}
	}
	if deps.now == nil {
		deps.now = time.Now
	}
	if deps.authorize == nil {
		deps.authorize = func(ctx context.Context, action string, metadata json.RawMessage) acperm.Decision {
			fn := CurrentAuthorizeAccountAction()
			if fn == nil {
				return acperm.Denied("no engagement authorization provider is configured")
			}
			return fn(ctx, action, metadata)
		}
	}
	runtime := &accountToolRuntime{deps: deps}

	properties := map[string]any{
		"action": map[string]any{
			"type": "string", "enum": accountToolActions,
			"description": "Account operation to perform. Network access occurs only for explicitly requested register, verify, and email_check actions. confirm records an out-of-band email confirmation you already completed: pass the confirmation link (checked against the account host) or verification_value, and the account becomes verified.",
		},
		"host":                    str("Target hostname or host:port. signup_url can supply it instead."),
		"signup_url":              str("Absolute HTTP(S) signup URL used to derive the target host."),
		"id":                      str("One account ID. email_check checks this account's own mailbox and provider when given."),
		"ids":                     map[string]any{"type": "array", "items": str("Account ID."), "description": "Account IDs to lease, renew, or release."},
		"account_ids":             map[string]any{"type": "array", "items": str("Account ID."), "description": "Alias for ids."},
		"role":                    str("Role for import or every registered account."),
		"roles":                   map[string]any{"type": "array", "items": str("Role name."), "description": "Roles assigned in order during registration."},
		"email":                   str("Account email or mailbox address."),
		"password":                str("Credential used only for explicit import or reveal-enabled output."),
		"status":                  str("Initial status for an imported account."),
		"provider":                str("Imported account provider: manual, mailtm, or imap."),
		"researcher_alias_family": str("Register/import this account on the researcher alias: \"hackerone\" or \"bugcrowd\". Omit for a disposable mail.tm inbox. Choose it ONLY when the program's description or policy explicitly asks for your platform/researcher identity; the server derives the address, so do not type one."),
		"provider_account_id":     str("Provider-side account identifier for import."),
		"provider_token":          str("Provider credential accepted only by import; never returned without explicit reveal."),
		"owner":                   str("Required lease owner."),
		"reveal":                  map[string]any{"type": "boolean", "description": "Explicitly disclose credentials or the selected verification artifact. Defaults to false.", "default": false},
		"max_accounts":            intp("Accounts requested in one call. Registration accepts at most 2."),
		"count":                   intp("Alias for max_accounts. Registration accepts at most 2."),
		"slots":                   intp("Maximum account IDs selected by lease when no IDs are supplied; defaults to 1."),
		"lease_ttl_s":             intp("Lease TTL in seconds; defaults to 300."),
		"ttl_seconds":             intp("Alias for lease_ttl_s."),
		"session_cookie":          str("save_session only: live Cookie header for authenticated session reuse across workers (stored redacted in vault)"),
		"session_auth_header":     str("save_session only: live Authorization header e.g. Bearer <jwt> (stored redacted in vault)"),
		"session_csrf_token":      str("save_session only: live CSRF header/token value (stored redacted in vault)"),
		"session_login_recipe":    str("save_session only: short non-secret login/refresh recipe note so later workers can refresh expired sessions"),
		"subject_contains":        str("Optional exact substring filter for verification message subjects."),
		"link_regex":              str("Full-URL verification-link allowlist regex, passed unchanged to account.ExtractVerification."),
		"otp_regex":               str("Optional regex a one-time code must match; use it when a mail carries several numbers (order id vs code)."),
		"since":                   str("Optional RFC3339 earliest message time; defaults to account creation time."),
		"timeout_seconds":         intp("Mailbox polling timeout in seconds; defaults to 30 for provider inboxes and 120 for IMAP/forwarded mailboxes."),
		"poll_interval_ms":        intp("Mailbox polling interval in milliseconds; defaults to 1000."),
		"recipe":                  map[string]any{"type": "object", "description": "Declarative registration recipe validated structurally by plan without making requests."},
	}

	return actool.Build(actool.Spec{
		Name:        accountToolName,
		Description: "Manage protected test accounts and verification mail. Plan makes no requests; list, lease and role_coverage surfaces omit secrets; credentials and verification artifacts require explicit reveal. role_coverage reports requested vault roles alongside observed traffic principals and authorization-matrix counts.",
		Schema:      obj(properties, "action"),
		ReadOnly: func(in json.RawMessage) bool {
			var input struct {
				Action string `json:"action"`
			}
			if json.Unmarshal(in, &input) != nil {
				return false
			}
			switch input.Action {
			case "plan", "list", "get", "lease_status", "role_coverage":
				return true
			default:
				return false
			}
		},
		Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(_ context.Context, in json.RawMessage, _ acperm.Context) acperm.Decision {
			var input accountToolInput
			if json.Unmarshal(in, &input) != nil {
				return acperm.Denied("obsidra_test_account requires valid JSON input")
			}
			if accountToolInputSensitive(input) {
				return acperm.AskUser("obsidra_test_account requires explicit engagement authorization for " + input.Action)
			}
			return acperm.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (result actool.Result, err error) {
			defer func() {
				if recover() != nil {
					result = actool.Errorf(accountToolName + ": internal error")
					err = nil
				}
			}()
			var input accountToolInput
			if err := json.Unmarshal(in, &input); err != nil {
				return accountToolError("invalid JSON input")
			}
			if accountToolInputSensitive(input) {
				// The denial cache only applies when a real authorizer is
				// installed: "not configured" is a wiring state, not a
				// denial, and caching it would block a later legitimate
				// approval (or an operator flipping auto-approve on).
				denialCacheOn := CurrentAuthorizeAccountAction() != nil
				if denialCacheOn {
					if msg := accountDenialFresh(ctx, input); msg != "" {
						return accountToolError(msg)
					}
				}
				metadata := accountToolAuthorizationMetadata(input)
				decision := runtime.deps.authorize(ctx, input.Action, metadata)
				if decision.Behavior != acperm.Allow {
					reason := strings.TrimSpace(decision.Message)
					if reason == "" {
						reason = "engagement authorization was not granted"
					}
					if denialCacheOn {
						accountDenialStore(ctx, input, reason)
					}
					return accountToolError(reason + " — do not retry this exact call in a loop; proceed without reveal if the task allows it, or continue other work while the operator decides in the UI")
				}
			}
			runtime.mu.Lock()
			defer runtime.mu.Unlock()
			res, runErr := runtime.dispatch(ctx, input)
			runtime.recordOutcome(ctx, input, res, runErr)
			return res, runErr
		},
	})
}

// recordOutcome persists the outcome of account actions whose result the
// transcript redacts: verify/email_check/get/lease/delete failures were invisible
// after the fact (register/import already persist their own events).
func (r *accountToolRuntime) recordOutcome(ctx context.Context, in accountToolInput, res actool.Result, runErr error) {
	switch in.Action {
	case "register", "import":
		return
	}
	event := accountToolEvent{
		Action:    in.Action,
		AccountID: in.ID,
		Target:    in.Host,
		Owner:     accountToolOwner(ctx, ""),
		TaskID:    RunInfoFrom(ctx).TaskID,
		OK:        runErr == nil && !res.IsError,
	}
	if !event.OK {
		message := strings.TrimSpace(res.Flatten())
		if message == "" && runErr != nil {
			message = runErr.Error()
		}
		if len(message) > 300 {
			message = runeBoundaryHead(message, 300)
		}
		event.Error = message
	}
	recordAccountToolEvent(event)
}

func accountToolActionSensitive(action string) bool {
	switch action {
	case "register", "import", "delete", "verify", "confirm", "email_check":
		return true
	default:
		return false
	}
}

func accountToolInputSensitive(in accountToolInput) bool {
	return accountToolActionSensitive(in.Action) || (in.Action == "get" && in.Reveal)
}

func (r *accountToolRuntime) dispatch(ctx context.Context, in accountToolInput) (actool.Result, error) {
	// The lease owner is the RUN IDENTITY, not the string the model typed. Taking it
	// from the argument meant any caller that guessed or copied another task's owner
	// string WAS that owner: release, renew, delete, verify and reveal all succeeded,
	// so leases isolated callers only by their willingness to pick different strings.
	// RunInfo is attached by the run itself (see agent/runinfo.go), so the model
	// cannot choose it; the argument is ignored whenever an identity exists.
	in.Owner = accountToolOwner(ctx, in.Owner)
	switch in.Action {
	case "plan":
		return r.plan(ctx, in)
	case "register":
		return r.register(ctx, in)
	case "import":
		return r.importAccount(ctx, in)
	case "list":
		return r.list(ctx, in)
	case "get":
		return r.get(in)
	case "verify":
		return r.verify(ctx, in)
	case "confirm":
		return r.confirm(in)
	case "delete":
		return r.delete(in)
	case "email_check":
		return r.emailCheck(ctx, in)
	case "lease":
		return r.lease(in)
	case "renew_lease":
		return r.renew(in)
	case "release_lease":
		return r.release(in)
	case "lease_status":
		return r.leaseStatus(in)
	case "save_session":
		return r.saveSession(ctx, in)
	case "role_coverage":
		return r.roleCoverage(ctx, in)
	default:
		return accountToolError("unknown action")
	}
}

func accountToolError(message string) (actool.Result, error) {
	return actool.Errorf(accountToolName + ": " + message), nil
}

func accountToolJSON(value any) (actool.Result, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return accountToolError("could not serialize the safe result")
	}
	return actool.Text(string(encoded)), nil
}

func accountToolPartialJSON(value any) (actool.Result, error) {
	result, err := accountToolJSON(value)
	result.IsError = true
	return result, err
}

func (r *accountToolRuntime) getVault() (accountVault, error) {
	if r.vault != nil {
		return r.vault, nil
	}
	vault, err := r.deps.loadVault()
	if err != nil || vault == nil {
		return nil, errors.New("vault unavailable")
	}
	r.vault = vault
	return vault, nil
}

func (r *accountToolRuntime) config() (account.Config, error) {
	cfg, err := r.deps.loadConfig()
	if err != nil {
		return account.Config{}, errors.New("config unavailable")
	}
	return cfg, nil
}

// taskIdentity resolves the test-account identity mode of the task that owns this run. An
// unreadable or unrecognized mode is an error, never a silent default, so the alias gate
// fails closed instead of opening when the task lookup breaks.
func (r *accountToolRuntime) taskIdentity(ctx context.Context) (string, error) {
	taskID := RunInfoFrom(ctx).TaskID
	if taskID <= 0 || r.deps.identityForTask == nil {
		return account.IdentityDefault, nil
	}
	mode, err := r.deps.identityForTask(taskID)
	if err != nil {
		return "", errors.New("the task's test-account identity could not be read; refusing the researcher alias")
	}
	normalized, err := account.NormalizeIdentity(mode)
	if err != nil {
		return "", errors.New("the task's test-account identity is not recognized; refusing the researcher alias")
	}
	return normalized, nil
}

// accountAliasFamily resolves which alias family one account call selects:
//   - an explicit family on the call opts that account in, from any task (the worker or
//     planner decides from the program's description or policy);
//   - otherwise an opted-in task's family applies to all of its accounts;
//   - otherwise empty, meaning the default disposable inbox.
//
// A call that contradicts the task's opt-in is refused rather than silently resolved: two
// different intents for one task would split its accounts across identities.
func (r *accountToolRuntime) accountAliasFamily(ctx context.Context, requested string) (string, error) {
	taskFamily := ""
	identity, err := r.taskIdentity(ctx)
	if err != nil {
		return "", err
	}
	if identity == account.IdentityResearcherAlias {
		if taskFamily, err = r.taskAliasFamily(ctx); err != nil {
			return "", err
		}
	}
	requested = strings.TrimSpace(requested)
	if requested == "" {
		return taskFamily, nil
	}
	normalized, err := account.NormalizeAliasFamily(requested)
	if err != nil {
		return "", err
	}
	if taskFamily != "" && normalized != taskFamily {
		return "", fmt.Errorf("this task is opted in to the %s researcher alias; naming %s contradicts it", taskFamily, normalized)
	}
	return normalized, nil
}

// aliasBackends describes what mailboxes the caller can actually get: the default provider
// and every configured researcher-alias family, plus the field that opts one in. It is
// returned by list as well as plan because list is the call agents make to learn what is
// available — inventory alone hides a configured family until some account happens to use it,
// which is exactly how a configured Bugcrowd alias stayed invisible.
func (r *accountToolRuntime) aliasBackends() map[string]any {
	configured := []string{}
	if bases, err := r.aliases(); err == nil {
		for _, fam := range []string{account.AliasFamilyHackerOne, account.AliasFamilyBugcrowd} {
			if strings.TrimSpace(bases[fam]) != "" {
				configured = append(configured, fam)
			}
		}
	}
	note := "accounts use disposable mail.tm inboxes"
	if len(configured) > 0 {
		note += "; pass researcher_alias_family (" + strings.Join(configured, " or ") +
			") to register/import when the program's description or policy asks for the researcher identity"
	}
	return map[string]any{
		"default":                   "mail.tm",
		"researcher_alias_families": configured,
		"opt_in_field":              "researcher_alias_family",
		"note":                      note,
	}
}

// taskAliasSummary reports what an account registered by THIS task gets and how the alias is
// reached. An opted-in task must say so in every surface an agent reads: the live task 491 was
// created with account_identity=researcher_alias / family=bugcrowd, yet the agent inspecting
// the store saw only the inventory and offered disposable inboxes instead.
func (r *accountToolRuntime) taskAliasSummary(ctx context.Context) map[string]any {
	identity, err := r.taskIdentity(ctx)
	if err != nil {
		identity = account.IdentityDefault
	}
	family := ""
	if identity == account.IdentityResearcherAlias {
		if taskFamily, familyErr := r.taskAliasFamily(ctx); familyErr == nil {
			family = taskFamily
		}
	}
	backends := r.aliasBackends()
	note, _ := backends["note"].(string)
	if family != "" {
		// Replacing the note instead of prefixing it: the backend note describes the default
		// disposable inboxes and how to opt one account in, which contradicts this task's
		// resolved default. Live task 1940's plan read "this task defaults to the hackerone
		// researcher alias … accounts use disposable mail.tm inboxes".
		note = "this task defaults to the " + family +
			" researcher alias: register/import use it automatically, so no family needs to be named"
	}
	return map[string]any{
		"task_identity":           identity,
		"researcher_alias_family": family,
		"note":                    note,
	}
}

// aliases returns every configured base alias by family. A missing family is not an error
// here: only the family a task actually selected has to be configured.
func (r *accountToolRuntime) aliases() (map[string]string, error) {
	if r.deps.researcherAliases == nil {
		return nil, errors.New("the researcher alias base addresses are not configured")
	}
	bases, err := r.deps.researcherAliases()
	if err != nil {
		return nil, errors.New("the researcher alias base addresses could not be read")
	}
	return bases, nil
}

// taskAliasFamily resolves the alias family the task selected, defaulting to HackerOne. An
// unreadable family is an error, never a default: the wrong family sends accounts to a
// mailbox the task does not own.
func (r *accountToolRuntime) taskAliasFamily(ctx context.Context) (string, error) {
	taskID := RunInfoFrom(ctx).TaskID
	if taskID <= 0 || r.deps.aliasFamilyForTask == nil {
		return account.AliasFamilyHackerOne, nil
	}
	family, err := r.deps.aliasFamilyForTask(taskID)
	if err != nil {
		return "", errors.New("the task's researcher alias family could not be read; refusing the researcher alias")
	}
	return account.NormalizeAliasFamily(family)
}

func (r *accountToolRuntime) plan(ctx context.Context, in accountToolInput) (actool.Result, error) {
	host, ok := accountToolHost(in)
	if !ok {
		return accountToolError("a valid host or absolute HTTP(S) signup_url is required")
	}
	count, ok := accountToolCount(in)
	if !ok || count > accountToolMaxPerTarget {
		return accountToolError("max_accounts must be between 1 and 8")
	}
	steps := 0
	if len(in.Recipe) != 0 && string(in.Recipe) != "null" {
		var recipe struct {
			Steps []json.RawMessage `json:"steps"`
		}
		if err := json.Unmarshal(in.Recipe, &recipe); err != nil {
			return accountToolError("recipe must be a valid JSON object")
		}
		steps = len(recipe.Steps)
	}
	// State what an account from this task would get, and how the alias is reached, so the
	// field is discoverable before the first registration rather than after a refusal.
	backends := r.aliasBackends()
	taskSummary := r.taskAliasSummary(ctx)
	return accountToolJSON(map[string]any{
		"action": "plan", "host": host, "account_count": count,
		"steps": steps, "network_requests": 0,
		"task_identity":                        taskSummary["task_identity"],
		"researcher_alias_family":              taskSummary["researcher_alias_family"],
		"researcher_alias_families_configured": backends["researcher_alias_families"],
		"identity_note":                        taskSummary["note"],
	})
}

func (r *accountToolRuntime) register(ctx context.Context, in accountToolInput) (actool.Result, error) {
	host, ok := accountToolHost(in)
	if !ok {
		return accountToolError("a valid host or absolute HTTP(S) signup_url is required")
	}
	count, ok := accountToolCount(in)
	if !ok || count > accountToolMaxPerCall {
		return accountToolError("register accepts at most 2 accounts per call")
	}
	if len(in.Roles) > 0 && len(in.Roles) != count {
		return accountToolError("roles must match the requested account count when supplied")
	}
	accountRegistrationCoordinator.Lock()
	defer accountRegistrationCoordinator.Unlock()
	vault, err := r.getVault()
	if err != nil {
		return accountToolError("account vault is unavailable")
	}
	existing, err := vault.List()
	if err != nil {
		return accountToolVaultError(err)
	}
	// Both limits are keyed by the registrable domain, not by the host string. Keyed
	// by string, `example.org`, `www.example.org`, `example.org:8443` and
	// `example.org:8444` each carried their own cooldown and their own eight-account
	// quota, so a caller could multiply the anti-bulk limit by spelling.
	target := accountToolTarget(host)
	atTarget := 0
	for _, record := range existing {
		recordHost, valid := accountToolHost(accountToolInput{Host: record.Host})
		if valid && accountToolTarget(recordHost) == target {
			atTarget++
		}
	}
	if atTarget+count > accountToolMaxPerTarget {
		return accountToolError("register would exceed the limit of 8 accounts per target")
	}
	// The account goal, scope and approval must all pass before provisioning. The
	// approval gate exists (server/accounts.go), but nothing checked the target
	// against the task's declared scope, so a task could provision mailboxes on hosts
	// outside the operator's target set.
	if r.deps.scopeAllows != nil {
		if taskID := RunInfoFrom(ctx).TaskID; taskID > 0 {
			allowed, scopeErr := r.deps.scopeAllows(taskID, host)
			if scopeErr != nil {
				return accountToolError("the task scope could not be checked; refusing to register")
			}
			if !allowed {
				return accountToolError("the target host is outside the task scope; refusing to register")
			}
		}
	}
	now := r.deps.now()
	// Every attempt below leaves a durable event: the tool result reaches the model
	// but transcripts redact accounts and activity keeps only the call JSON, so a
	// failed registration would otherwise be undiagnosable after the fact.
	reject := func(message, provider string) {
		recordAccountToolEvent(accountToolEvent{
			Action: "register", Target: target, Owner: accountToolOwner(ctx, ""),
			TaskID: RunInfoFrom(ctx).TaskID, Provider: provider, OK: false, Error: message,
		})
	}
	// The cooldown is read from, and written to, the shared store when one is wired:
	// in process memory a restart (or a second process) forgot it, which reset the
	// anti-bulk control the owner asked for.
	last, hasLast := time.Time{}, false
	if r.deps.registrationState != nil {
		recorded, exists, stateErr := r.deps.registrationState.LastAttempt(target)
		if stateErr != nil {
			reject("the registration cooldown could not be checked; refusing to register", "")
			return accountToolError("the registration cooldown could not be checked; refusing to register")
		}
		last, hasLast = recorded, exists
	} else {
		last, hasLast = accountRegistrationCoordinator.lastAttempt[target]
	}
	if hasLast && now.Sub(last) < accountToolRegisterCooldown {
		reject("register is in cooldown for this target; retry after 60 seconds", "")
		return accountToolError("register is in cooldown for this target; retry after 60 seconds")
	}
	if r.deps.registrationState != nil {
		if stateErr := r.deps.registrationState.SetLastAttempt(target, now); stateErr != nil {
			reject("the registration cooldown could not be recorded; refusing to register", "")
			return accountToolError("the registration cooldown could not be recorded; refusing to register")
		}
	} else {
		accountRegistrationCoordinator.lastAttempt[target] = now
	}

	cfg, err := r.config()
	if err != nil {
		reject("account email configuration is unavailable", "")
		return accountToolError("account email configuration is unavailable")
	}
	// The identity mode is a task decision, not the provider configuration's. A task opted
	// into the researcher alias registers against the shared alias mailbox with an address
	// this code derives; every other task is refused when the configured provider is the
	// alias one, so the alias cannot reach a task that never opted in.
	aliasBase := ""
	family, familyErr := r.accountAliasFamily(ctx, in.ResearcherAliasFamily)
	if familyErr != nil {
		reject(familyErr.Error(), "")
		return accountToolError(familyErr.Error())
	}
	if family != "" {
		bases, basesErr := r.aliases()
		if basesErr != nil {
			reject(basesErr.Error(), "")
			return accountToolError(basesErr.Error())
		}
		aliasBase, err = account.AliasBaseForFamily(bases, family)
		if err != nil {
			reject(err.Error(), "")
			return accountToolError(err.Error())
		}
		cfg.Provider = "imap"
		// The alias is only as usable as the mailbox behind it. An operator can arm the
		// researcher alias while the IMAP host/user/TLS are still blank (live instance:
		// task 1940 was opted in against exactly that state), and the failure used to
		// surface only as a generic "test inbox creation failed: provider error" at the
		// first registration. Name the missing setting before any record is written.
		if imapErr := account.ValidateIMAP(cfg); imapErr != nil {
			message := "the researcher alias mailbox is not configured: " + imapErr.Error()
			reject(message, cfg.Provider)
			return accountToolError(message)
		}
	} else if cfg.Provider == "imap" {
		// The provider setting names the mailbox backend for tasks that DID opt into the
		// researcher alias; it must not decide what a task that never opted in gets. Falling
		// back keeps configuring the alias backend from breaking account provisioning for
		// every other task instance-wide — which is exactly what happened live with 17 tasks
		// created before the provider was switched to IMAP.
		cfg.Provider = "mailtm"
	}
	mailbox := r.deps.mailboxFor(cfg)
	if cfg.Provider != "manual" && mailbox == nil {
		reject("the configured mailbox provider is unavailable", cfg.Provider)
		return accountToolError("the configured mailbox provider is unavailable")
	}
	// Alias addresses are derived from the account's position, but a task can call
	// register more than once: indexing from the loop position alone re-derived
	// user-1 on the second call (task 467 had two accounts sharing one address and the
	// poller could not attribute verification mail). Track what the task already has.
	aliasTaken := map[string]bool{}
	if aliasBase != "" {
		if vault, verr := r.getVault(); verr == nil {
			if existing, lerr := vault.List(); lerr == nil {
				for _, rec := range existing {
					if rec.Email != "" {
						aliasTaken[strings.ToLower(rec.Email)] = true
					}
				}
			}
		}
	}
	created := make([]any, 0, count)
	completedIDs := make([]string, 0, count)
	partial := func(message string) (actool.Result, error) {
		return accountToolPartialJSON(map[string]any{
			"partial": true, "accounts": created, "completed_ids": completedIDs,
			"count": len(completedIDs), "error": message,
		})
	}
	fail := func(message string) (actool.Result, error) {
		recordAccountToolEvent(accountToolEvent{
			Action: "register", Target: target, Owner: accountToolOwner(ctx, ""),
			TaskID: RunInfoFrom(ctx).TaskID, Provider: cfg.Provider, OK: false, Error: message,
		})
		return partial(message)
	}
	for i := 0; i < count; i++ {
		record, err := newAccountToolRecord(host, accountToolRole(in, i), cfg.Provider)
		if err != nil {
			return fail("could not generate account credentials")
		}
		record.Email = in.Email
		if aliasBase != "" {
			role := accountToolRole(in, i)
			derived := ""
			for index, attempts := i+1, 0; attempts < 64; index, attempts = index+1, attempts+1 {
				candidate, deriveErr := account.ResearcherAliasFor(aliasBase, RunInfoFrom(ctx).TaskID, role, index)
				if deriveErr != nil {
					return fail("the researcher alias could not be derived: " + deriveErr.Error())
				}
				if !aliasTaken[strings.ToLower(candidate)] {
					derived = candidate
					break
				}
			}
			if derived == "" {
				return fail("no free researcher alias could be derived for this task and role")
			}
			aliasTaken[strings.ToLower(derived)] = true
			record.Email = derived
		}
		if cfg.Provider == "manual" {
			if record.Email == "" {
				return fail("email is required for manual registration")
			}
		} else {
			record, err = r.createInboxWithRetry(ctx, mailbox, record)
			if err != nil {
				return fail("test inbox creation failed: " + accountToolProviderReason(err))
			}
			record.Host = host
			record.Role = accountToolRole(in, i)
			if record.ID == "" {
				return fail("test inbox returned an invalid account")
			}
			record.Status = "pending_verification"
		}
		// Attribution for the registry: the run identity is not model-chosen.
		record.TaskID = RunInfoFrom(ctx).TaskID
		record.CreatedBy = accountToolOwner(ctx, "")
		if err := vault.Save(record); err != nil {
			return fail("could not save all registered accounts: " + accountToolVaultMessage(err))
		}
		completedIDs = append(completedIDs, record.ID)
		if in.Reveal {
			created = append(created, accountToolReveal(record))
		} else {
			created = append(created, record.Public())
		}
	}
	firstID := ""
	if len(completedIDs) > 0 {
		firstID = completedIDs[0]
	}
	recordAccountToolEvent(accountToolEvent{
		Action: "register", Target: target, AccountID: firstID, Owner: accountToolOwner(ctx, ""),
		TaskID: RunInfoFrom(ctx).TaskID, Provider: cfg.Provider, OK: true, Count: len(completedIDs),
	})
	return accountToolJSON(map[string]any{"accounts": created, "count": len(created)})
}

// createInboxWithRetry retries one mailbox creation when the provider rate-limits
// it with a short retry-after. Provider quotas are the normal failure for a task
// that provisions several accounts; without the retry the second registration of a
// hunt fails deterministically even though waiting fixes it.
func (r *accountToolRuntime) createInboxWithRetry(ctx context.Context, mailbox account.Mailbox, record account.Account) (account.Account, error) {
	created, err := mailbox.CreateInbox(ctx, record)
	var rate *account.RateLimitError
	if err == nil || !errors.As(err, &rate) || rate.RetryAfter <= 0 || rate.RetryAfter > 30*time.Second {
		return created, err
	}
	timer := time.NewTimer(rate.RetryAfter)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return account.Account{}, ctx.Err()
	case <-timer.C:
	}
	return mailbox.CreateInbox(ctx, record)
}

func (r *accountToolRuntime) importAccount(ctx context.Context, in accountToolInput) (actool.Result, error) {
	host, ok := accountToolHost(in)
	if !ok {
		return accountToolError("a valid host or absolute HTTP(S) signup_url is required")
	}
	id := strings.TrimSpace(in.ID)
	if id == "" {
		randomID, err := accountToolRandomID()
		if err != nil {
			return accountToolError("could not generate an account ID")
		}
		id = randomID
	}
	provider := in.Provider
	if provider == "" {
		provider = "manual"
	}
	// A provisioned provider addresses its inbox by the account email. Importing one
	// without an address would leave the poller matching on an empty recipient, and
	// recipientMatches treats an empty target as "any message": a shared alias mailbox
	// could then credit this account with another account's verification mail. Manual
	// accounts are never polled, so they stay address-optional.
	if (provider == "imap" || provider == "mailtm") && strings.TrimSpace(in.Email) == "" {
		return accountToolError("a " + provider + " account import requires its email address")
	}
	if provider == "imap" {
		// The alias mailbox is reachable when the task opted in or when this call names a
		// family, and only at the address the server derives for it: a model-typed address is
		// the typo and duplicate-address class this design removes.
		family, familyErr := r.accountAliasFamily(ctx, in.ResearcherAliasFamily)
		if familyErr != nil {
			return accountToolError(familyErr.Error())
		}
		if family == "" {
			return accountToolError("importing an imap account needs researcher_alias_family (hackerone or bugcrowd), or a task already opted in to one")
		}
		bases, basesErr := r.aliases()
		if basesErr != nil {
			return accountToolError(basesErr.Error())
		}
		base, baseErr := account.AliasBaseForFamily(bases, family)
		if baseErr != nil {
			return accountToolError(baseErr.Error())
		}
		// Importing an alias account is only useful if the alias mailbox can be read, and
		// the caller is told which setting is missing instead of discovering it at verify.
		cfg, cfgErr := r.config()
		if cfgErr != nil {
			return accountToolError("account email configuration is unavailable")
		}
		if imapErr := account.ValidateIMAP(cfg); imapErr != nil {
			return accountToolError("the researcher alias mailbox is not configured: " + imapErr.Error())
		}
		expected, deriveErr := account.ResearcherAliasFor(base, RunInfoFrom(ctx).TaskID, in.Role, 1)
		if deriveErr != nil {
			return accountToolError("the researcher alias could not be derived: " + deriveErr.Error())
		}
		if !strings.EqualFold(strings.TrimSpace(in.Email), expected) {
			return accountToolError("the researcher alias for this task is " + expected + "; import that address instead")
		}
	}
	status := in.Status
	if status == "" {
		status = "imported"
	}
	record := account.Account{
		ID: id, Host: host, Role: in.Role, Email: in.Email, Password: in.Password,
		Status: status, Provider: provider, ProviderAccountID: in.ProviderAccountID,
		ProviderToken: in.ProviderToken,
		TaskID:        RunInfoFrom(ctx).TaskID,
		CreatedBy:     accountToolOwner(ctx, ""),
	}
	vault, err := r.getVault()
	if err != nil {
		return accountToolError("account vault is unavailable")
	}
	if err := vault.SaveOwned(record, in.Owner); err != nil {
		message := accountToolVaultMessage(err)
		recordAccountToolEvent(accountToolEvent{
			Action: "import", Target: host, AccountID: record.ID, Owner: accountToolOwner(ctx, ""),
			TaskID: RunInfoFrom(ctx).TaskID, Provider: provider, OK: false, Error: message,
		})
		return accountToolError(message)
	}
	recordAccountToolEvent(accountToolEvent{
		Action: "import", Target: host, AccountID: record.ID, Owner: accountToolOwner(ctx, ""),
		TaskID: RunInfoFrom(ctx).TaskID, Provider: provider, OK: true, Count: 1,
	})
	return accountToolJSON(map[string]any{"account": record.Public()})
}

func (r *accountToolRuntime) list(ctx context.Context, in accountToolInput) (actool.Result, error) {
	vault, err := r.getVault()
	if err != nil {
		return accountToolError("account vault is unavailable")
	}
	records, err := vault.List()
	if err != nil {
		return accountToolVaultError(err)
	}
	filtered := accountToolFilterHost(records, in.Host)
	// The inventory says what exists; backends says what can be provisioned. An agent that
	// only sees the inventory concludes that the mailboxes in it are the only options.
	return accountToolJSON(map[string]any{
		"accounts": filtered, "count": len(filtered),
		"backends": r.aliasBackends(), "task": r.taskAliasSummary(ctx),
	})
}

func (r *accountToolRuntime) roleCoverage(ctx context.Context, in accountToolInput) (actool.Result, error) {
	vault, err := r.getVault()
	if err != nil {
		return accountToolError("account vault is unavailable")
	}
	records, err := vault.List()
	if err != nil {
		return accountToolVaultError(err)
	}
	hostFilter := ""
	if strings.TrimSpace(in.Host) != "" || strings.TrimSpace(in.SignupURL) != "" {
		host, ok := accountToolHost(in)
		if !ok {
			return accountToolError("a valid host or absolute HTTP(S) signup_url is required")
		}
		hostFilter = host
	}
	var observed any
	var matrix any
	observedRoles := map[string]bool{}
	var taskHosts []string
	note := "vault roles are requested roles; observed principals are traffic/session-attributed and matrix counts come from auth_matrix_cells."
	taskID := RunInfoFrom(ctx).TaskID
	if taskID > 0 && r.deps.roleCoverage != nil {
		cov, cerr := r.deps.roleCoverage(ctx, taskID, hostFilter)
		if cerr != nil {
			return accountToolError("observed principal and matrix coverage could not be read")
		}
		if cov != nil {
			observed = cov["observed_principals"]
			matrix = cov["matrix"]
			taskHosts = accountToolStringSlice(cov["task_hosts"])
			if principals, ok := cov["observed_principals"].([]map[string]any); ok {
				for _, p := range principals {
					// Only vault-linked principals count: an unlinked traffic
					// principal's role_label (member, device) is a heuristic and
					// must not be compared with vault role names (user, zota1...).
					if ref, _ := p["vault_account_ref"].(string); strings.TrimSpace(ref) == "" {
						continue
					}
					if role, _ := p["role_label"].(string); strings.TrimSpace(role) != "" {
						observedRoles[strings.ToLower(strings.TrimSpace(role))] = true
					}
				}
			}
		}
	}
	// Only the vault accounts that belong to this task: records linked to the
	// task, plus unscoped (task_id 0) global records whose host is one of the
	// task's hosts. The vault is shared by every task (466 accounts across
	// dozens of targets); without this, role_coverage without a host listed all
	// of them — e.g. 4 unrelated dashboard.metapwn.com accounts (zota1..zota4)
	// as "requested roles" of a basecamp task. Mirrors the overview card's
	// server-side vaultRecordBelongsToTask.
	records = accountToolVaultRecordsForTask(records, taskID, hostFilter, taskHosts)
	byRole := map[string][]map[string]any{}
	for _, record := range records {
		role := strings.TrimSpace(record.Role)
		if role == "" {
			role = "unassigned"
		}
		byRole[role] = append(byRole[role], map[string]any{
			"id": record.ID, "host": record.Host, "email": record.Email,
			"status": record.Status, "has_live_session": record.HasLiveSession,
			"lease_owner": record.LeaseOwner, "task_id": record.TaskID,
		})
	}
	roleNames := make([]string, 0, len(byRole))
	for role := range byRole {
		roleNames = append(roleNames, role)
	}
	sort.Strings(roleNames)
	requested := make([]map[string]any, 0, len(roleNames))
	for _, role := range roleNames {
		requested = append(requested, map[string]any{
			"role": role, "count": len(byRole[role]), "accounts": byRole[role],
		})
	}

	if observed == nil {
		note += " Observed principal/matrix data is unavailable on this deployment or outside a task context; only vault roles are reported."
	}
	missingRoles := make([]string, 0)
	for _, role := range roleNames {
		if !observedRoles[strings.ToLower(strings.TrimSpace(role))] {
			missingRoles = append(missingRoles, role)
		}
	}
	return accountToolJSON(map[string]any{
		"action":              "role_coverage",
		"host":                hostFilter,
		"requested_roles":     requested,
		"observed_principals": observed,
		"matrix":              matrix,
		"missing_roles":       missingRoles,
		"note":                note,
	})
}

func (r *accountToolRuntime) get(in accountToolInput) (actool.Result, error) {
	if in.ID == "" {
		return accountToolError("account id is required")
	}
	vault, err := r.getVault()
	if err != nil {
		return accountToolError("account vault is unavailable")
	}
	if in.Reveal {
		// Reveal ignores leases, so a caller could read the password of an account
		// another owner holds exclusively. RevealOwned refuses with ErrLeaseHeld,
		// which makes the lease mean what it says. The owner is still a caller-chosen
		// string (finding p1-accounts-05b remains), so this narrows the disclosure to
		// callers that name the lease owner rather than closing it.
		record, err := vault.RevealOwned(in.ID, in.Owner)
		if err != nil {
			return accountToolVaultError(err)
		}
		return accountToolJSON(map[string]any{"account": accountToolReveal(record)})
	}
	records, err := vault.List()
	if err != nil {
		return accountToolVaultError(err)
	}
	for _, record := range records {
		if record.ID == in.ID {
			return accountToolJSON(map[string]any{"account": record})
		}
	}
	return accountToolError("account not found")
}

func (r *accountToolRuntime) verify(ctx context.Context, in accountToolInput) (actool.Result, error) {
	if in.ID == "" {
		if strings.TrimSpace(in.Host) != "" {
			return accountToolError("verify needs the account id (from list/get): a host alone cannot select which account to verify")
		}
		return accountToolError("account id is required")
	}
	vault, err := r.getVault()
	if err != nil {
		return accountToolError("account vault is unavailable")
	}
	record, err := vault.RevealOwned(in.ID, in.Owner)
	if err != nil {
		return accountToolVaultError(err)
	}
	// Verification is selected by recipient address, and an empty target matches every
	// message. Refuse before dialling the mailbox: for a shared inbox that would credit
	// the account with the newest mail whoever it was addressed to.
	if strings.TrimSpace(record.Email) == "" {
		return accountToolError("account has no email address; verification mail cannot be attributed to it")
	}
	cfg, err := r.config()
	if err != nil {
		return accountToolError("account email configuration is unavailable")
	}
	cfg.Provider = record.Provider
	mailbox := r.deps.mailboxFor(cfg)
	if mailbox == nil {
		return accountToolError("the account mailbox provider is unavailable")
	}
	match, err := accountToolMatchRule(in, record, r.deps.now())
	if err != nil {
		return accountToolError(err.Error())
	}
	// Which delivery contract applies is a property of the account's address, so it is read
	// from the stored record instead of trusted from the caller: Bugcrowd's forward-bot
	// rewrites To: to this mailbox and leaves the alias only in the subject.
	//
	// On a wired instance (researcher aliases provider installed) the family map is required, not
	// a convenience: a relay account verified with exact To: matching can never succeed, and
	// its failure would read as "no verification mail" (a configuration conclusion) instead of
	// a refused contract. That silent downgrade hit every Bugcrowd verify whose bases could
	// not be read, and an address outside every configured family has no inferable contract at
	// all, so both are refused rather than guessed. Bare tool sets keep exact-recipient
	// behavior.
	if record.Provider == "imap" {
		aliasesWired := CurrentAccountResearcherAliases() != nil
		bases, basesErr := r.aliases()
		switch {
		case basesErr != nil:
			if aliasesWired {
				return accountToolError("the researcher alias families could not be read; refusing to verify an alias account without its delivery contract")
			}
		default:
			family, famErr := account.FamilyForAlias(bases, record.Email)
			if famErr != nil {
				if aliasesWired {
					return accountToolError("the account address does not belong to a configured researcher alias family; refusing to guess its delivery contract")
				}
			} else if account.RelayRewritesRecipient(family) {
				base, baseErr := account.AliasBaseForFamily(bases, family)
				if baseErr != nil {
					return accountToolError(baseErr.Error())
				}
				domain, domainErr := account.RelaySenderDomain(base)
				if domainErr != nil {
					return accountToolError(domainErr.Error())
				}
				match.To = ""
				match.SubjectCarries = record.Email
				match.FromDomain = domain
			}
		}
	}
	message, err := mailbox.Poll(ctx, record, match)
	if err != nil {
		// Name the mailbox, provider and window that were checked. The bare "could not be
		// read" sent a live worker hunting configuration bugs (it compared this against
		// email_check's default provider and concluded the account was broken) when the
		// truth was that no mail had arrived for that account yet.
		return accountToolError(fmt.Sprintf(
			"no verification mail for %s on provider %s within %s; email_check with id=%s tests that account's mailbox",
			record.Email, record.Provider, match.Timeout, record.ID))
	}
	verification, err := account.ExtractVerificationSelected(message, in.LinkRegex, in.OTPRegex)
	if strings.TrimSpace(in.LinkRegex) == "" && strings.TrimSpace(record.Host) != "" {
		// When the caller omits link_regex, probe for a verification-action URL on
		// the account's own host first so link-based confirmation mails are not
		// skipped or shadowed by numbers in the email body.
		hostOnly := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(record.Host), "."))
		if h, _, splitErr := net.SplitHostPort(hostOnly); splitErr == nil && h != "" {
			hostOnly = h
		}
		defaultHostRE := `https?://` + regexp.QuoteMeta(hostOnly) + `(?::\d+)?(?:/[^\s"'<>]*)?`
		if linkVer, linkErr := account.ExtractVerificationSelected(message, defaultHostRE, "__no_otp_fallback__"); linkErr == nil && linkVer.Kind == account.VerificationKindLink && account.IsVerificationActionURL(linkVer.Link) {
			verification = linkVer
			err = nil
		} else if errors.Is(linkErr, account.ErrAmbiguousVerification) && err != nil {
			err = linkErr
		}
	}
	if err != nil {
		msgText := "no safe verification value could be extracted"
		if errors.Is(err, account.ErrAmbiguousVerification) {
			msgText = "verification is ambiguous; pass subject_contains, link_regex or otp_regex to select the right value"
		}
		recordAccountToolEvent(accountToolEvent{
			Action: "verify", Target: record.Host, AccountID: record.ID, Owner: accountToolOwner(ctx, in.Owner),
			TaskID: RunInfoFrom(ctx).TaskID, Provider: record.Provider, OK: false, Error: msgText,
		})
		return accountToolError(msgText)
	}
	// The allowlist that keeps links on the account's host was the model's own
	// `link_regex`, so `.*` returned a link on any host - a hostile mail body chose
	// the text that entered the prompt. The extractor cannot be trusted to enforce a
	// policy it was handed, so the policy is enforced here against the account.
	if verification.Link != "" {
		if err := accountToolLinkAllowed(verification.Link, record.Host); err != nil {
			// Identity providers link to their own login host (Vend: an account on
			// www.finn.no verifies on account.vend.no). That host is inside the task
			// scope but is not the account host, and pinning to the account host alone
			// refused a legitimate verification link.
			if !r.linkHostInTaskScope(ctx, verification.Link) {
				return accountToolError(err.Error())
			}
		}
	}
	if err := vault.PatchVerification(in.ID, in.Owner, "verified", ""); err != nil {
		return accountToolVaultError(err)
	}
	record.Status = "verified"
	record.VerificationError = ""
	artifact := map[string]any{"kind": verification.Kind}
	if in.Reveal {
		artifact["source_message_id"] = verification.SourceMessageID
		artifact["value"] = verification.Value
		if verification.Link != "" {
			artifact["link"] = verification.Link
		}
	}
	return accountToolJSON(map[string]any{"account": record.Public(), "verification": artifact})
}

// confirm records an email confirmation the worker completed outside the tool
// (the target's mail arrives, the worker follows the link with curl/browser, and the
// platform used to have no way to persist that: accounts stayed pending_verification
// forever and were re-registered by later intents). The link is checked against the
// account's own host; the token is never echoed back.
func (r *accountToolRuntime) confirm(in accountToolInput) (actool.Result, error) {
	if in.ID == "" {
		return accountToolError("account id is required")
	}
	link := strings.TrimSpace(in.Link)
	value := strings.TrimSpace(in.VerificationValue)
	if link == "" && value == "" {
		return accountToolError("confirm needs the confirmation link or value you completed; pass link= or verification_value=")
	}
	vault, err := r.getVault()
	if err != nil {
		return accountToolError("account vault is unavailable")
	}
	record, err := vault.RevealOwned(in.ID, in.Owner)
	if err != nil {
		return accountToolVaultError(err)
	}
	if link != "" {
		if err := accountToolLinkAllowed(link, record.Host); err != nil {
			return accountToolError(err.Error())
		}
	}
	if err := vault.PatchVerification(in.ID, in.Owner, "verified", ""); err != nil {
		return accountToolVaultError(err)
	}
	record.Status = "verified"
	record.VerificationError = ""
	return accountToolJSON(map[string]any{
		"confirmed": true,
		"status":    "verified",
		"account":   record.Public(),
	})
}

// linkHostInTaskScope reports whether a verification link points at a host the
// task's own scope covers. The scope is the authority: a link outside it is still
// refused, but an in-scope login host no longer fails just because it differs from
// the account's registration host.
func (r *accountToolRuntime) linkHostInTaskScope(ctx context.Context, link string) bool {
	if r.deps.scopeAllows == nil {
		return false
	}
	parsed, err := url.Parse(link)
	if err != nil || parsed.Hostname() == "" {
		return false
	}
	taskID := RunInfoFrom(ctx).TaskID
	if taskID <= 0 {
		return false
	}
	allowed, err := r.deps.scopeAllows(taskID, parsed.Hostname())
	return err == nil && allowed
}

func (r *accountToolRuntime) delete(in accountToolInput) (actool.Result, error) {
	if in.ID == "" {
		return accountToolError("account id is required")
	}
	vault, err := r.getVault()
	if err != nil {
		return accountToolError("account vault is unavailable")
	}
	if err := vault.DeleteOwned(in.ID, in.Owner); err != nil {
		return accountToolVaultError(err)
	}
	return accountToolJSON(map[string]any{"deleted": true})
}

// emailCheck proves a mailbox is usable. When the caller names an account it checks THAT
// account's mailbox — the account's own provider, not the configured default. Before this it
// ignored the id entirely and always reported the default provider, so an agent asking about
// an IMAP alias account was told "provider: mailtm" and concluded the account was broken.
func (r *accountToolRuntime) emailCheck(ctx context.Context, in accountToolInput) (actool.Result, error) {
	cfg, err := r.config()
	if err != nil {
		return accountToolError("account email configuration is unavailable")
	}
	scope, accountID, accountEmail := "default", "", ""
	provider := cfg.Provider
	if id := strings.TrimSpace(in.ID); id != "" {
		vault, vaultErr := r.getVault()
		if vaultErr != nil {
			return accountToolError("account vault is unavailable")
		}
		records, listErr := vault.List()
		if listErr != nil {
			return accountToolVaultError(listErr)
		}
		var found bool
		for _, record := range records {
			if record.ID != id {
				continue
			}
			found = true
			accountID, accountEmail, provider = record.ID, record.Email, record.Provider
			break
		}
		if !found {
			return accountToolError("account not found")
		}
		switch provider {
		case "imap", "mailtm":
			scope = "account"
		case "manual":
			return accountToolError("account has no mailbox provider (manual)")
		default:
			return accountToolError("account has no usable mailbox provider")
		}
	}
	cfg.Provider = provider
	mailbox := r.deps.mailboxFor(cfg)
	if mailbox == nil {
		return accountToolError("no mailbox provider is configured")
	}
	result, err := mailbox.EmailCheck(ctx)
	if err != nil || !result.OK {
		return accountToolError("email provider check failed for " + scope + " provider " + provider)
	}
	// Provider detail strings can contain an upstream response or credentials.
	// Only the provider name and boolean outcome cross the tool boundary.
	out := map[string]any{"provider": provider, "scope": scope, "ok": true, "detail": "email provider check passed"}
	if accountID != "" {
		out["account_id"], out["account_email"] = accountID, accountEmail
	}
	return accountToolJSON(out)
}

func (r *accountToolRuntime) lease(in accountToolInput) (actool.Result, error) {
	if in.Owner == "" {
		return accountToolError("lease owner is required")
	}
	ttl, ok := accountToolTTL(in)
	if !ok {
		return accountToolError("lease TTL must be positive and within duration range")
	}
	vault, err := r.getVault()
	if err != nil {
		return accountToolError("account vault is unavailable")
	}
	requestedIDs := in.requestedIDs()
	explicit := len(requestedIDs) > 0
	slots := in.Slots
	if slots == 0 {
		slots = 1
	}
	if slots < 0 {
		return accountToolError("slots must be positive")
	}
	candidateIDs := requestedIDs
	if !explicit {
		records, err := vault.List()
		if err != nil {
			return accountToolVaultError(err)
		}
		now := r.deps.now()
		for _, record := range accountToolFilterHost(records, in.Host) {
			if record.LeaseOwner != "" && record.LeaseOwner != in.Owner && now.Before(record.LeaseExpiresAt) {
				continue
			}
			candidateIDs = append(candidateIDs, record.ID)
		}
	}
	leased := make([]account.PublicAccount, 0, len(candidateIDs))
	completedIDs := make([]string, 0, len(candidateIDs))
	failedIDs := make([]string, 0)
	failures := make([]map[string]string, 0)
	for _, id := range candidateIDs {
		record, err := vault.Acquire(id, in.Owner, ttl)
		if err != nil {
			failedIDs = append(failedIDs, id)
			failures = append(failures, map[string]string{"id": id, "error": accountToolVaultMessage(err)})
			continue
		}
		leased = append(leased, record)
		completedIDs = append(completedIDs, record.ID)
		if !explicit && len(leased) >= slots {
			break
		}
	}
	if !explicit && len(leased) >= slots {
		return accountToolJSON(map[string]any{"accounts": leased, "count": len(leased), "skipped_ids": failedIDs})
	}
	if len(leased) == 0 {
		reason := "no available account could be leased"
		if len(failures) > 0 {
			reason += ": " + failures[0]["error"]
		}
		return accountToolError(reason)
	}
	if len(failedIDs) > 0 {
		return accountToolPartialJSON(map[string]any{
			"partial": true, "accounts": leased, "completed_ids": completedIDs,
			"failed_ids": failedIDs, "failures": failures,
			"count": len(completedIDs), "error": "lease operation was incomplete",
		})
	}
	return accountToolJSON(map[string]any{"accounts": leased, "count": len(leased)})
}

func (r *accountToolRuntime) renew(in accountToolInput) (actool.Result, error) {
	if in.Owner == "" {
		return accountToolError("lease owner is required")
	}
	ttl, ok := accountToolTTL(in)
	if !ok {
		return accountToolError("lease TTL must be positive and within duration range")
	}
	return r.updateLeases(in, func(vault accountVault, id string) error {
		return vault.Renew(id, in.Owner, ttl)
	})
}

func (r *accountToolRuntime) release(in accountToolInput) (actool.Result, error) {
	if in.Owner == "" {
		return accountToolError("lease owner is required")
	}
	return r.updateLeases(in, func(vault accountVault, id string) error {
		return vault.Release(id, in.Owner)
	})
}

func (r *accountToolRuntime) updateLeases(in accountToolInput, update func(accountVault, string) error) (actool.Result, error) {
	vault, err := r.getVault()
	if err != nil {
		return accountToolError("account vault is unavailable")
	}
	ids := in.requestedIDs()
	if len(ids) == 0 {
		records, err := vault.List()
		if err != nil {
			return accountToolVaultError(err)
		}
		for _, record := range accountToolFilterHost(records, in.Host) {
			if record.LeaseOwner == in.Owner {
				ids = append(ids, record.ID)
			}
		}
	}
	completedIDs := make([]string, 0, len(ids))
	failedIDs := make([]string, 0)
	failures := make([]map[string]string, 0)
	for _, id := range ids {
		if err := update(vault, id); err != nil {
			failedIDs = append(failedIDs, id)
			failures = append(failures, map[string]string{"id": id, "error": accountToolVaultMessage(err)})
			continue
		}
		completedIDs = append(completedIDs, id)
	}
	if len(failedIDs) != 0 {
		return accountToolPartialJSON(map[string]any{
			"partial": true, "count": len(completedIDs), "updated": len(completedIDs),
			"completed_ids": completedIDs, "failed_ids": failedIDs, "failures": failures,
			"error": "lease operation was incomplete",
		})
	}
	return accountToolJSON(map[string]any{"updated": len(ids)})
}

func (r *accountToolRuntime) leaseStatus(in accountToolInput) (actool.Result, error) {
	vault, err := r.getVault()
	if err != nil {
		return accountToolError("account vault is unavailable")
	}
	records, err := vault.List()
	if err != nil {
		return accountToolVaultError(err)
	}
	now := r.deps.now()
	leased := make([]account.PublicAccount, 0)
	for _, record := range accountToolFilterHost(records, in.Host) {
		if in.Owner != "" && record.LeaseOwner != in.Owner {
			continue
		}
		if record.LeaseOwner != "" && now.Before(record.LeaseExpiresAt) {
			leased = append(leased, record)
		}
	}
	return accountToolJSON(map[string]any{"accounts": leased, "count": len(leased)})
}

func accountToolVaultMessage(err error) string {
	switch {
	case errors.Is(err, account.ErrNotFound):
		return "account not found"
	case errors.Is(err, account.ErrLeaseHeld):
		return "account is leased by another owner"
	case errors.Is(err, account.ErrNotLeaseOwner):
		return "caller is not the lease owner"
	case errors.Is(err, account.ErrLeaseExpired):
		return "account lease has expired"
	case errors.Is(err, account.ErrNotLeased):
		return "account is not leased"
	default:
		return "account vault operation failed"
	}
}

func accountToolVaultError(err error) (actool.Result, error) {
	return accountToolError(accountToolVaultMessage(err))
}

func accountToolHost(in accountToolInput) (string, bool) {
	candidate := strings.TrimSpace(in.SignupURL)
	if candidate == "" {
		candidate = strings.TrimSpace(in.Host)
	}
	if candidate == "" {
		return "", false
	}

	scheme := ""
	var host, port string
	if strings.Contains(candidate, "://") {
		parsed, err := url.Parse(candidate)
		if err != nil {
			return "", false
		}
		scheme = strings.ToLower(parsed.Scheme)
		if parsed.Host == "" || parsed.User != nil || (scheme != "http" && scheme != "https") {
			return "", false
		}
		host, port = parsed.Hostname(), parsed.Port()
	} else {
		if strings.ContainsAny(candidate, "/?#@") {
			return "", false
		}
		// Unbracketed IP literals are valid hosts, not URL authorities.
		if address, err := netip.ParseAddr(candidate); err == nil {
			return address.Unmap().String(), true
		}
		parsed, err := url.Parse("//" + candidate)
		if err != nil || parsed.Host == "" || parsed.User != nil {
			return "", false
		}
		host, port = parsed.Hostname(), parsed.Port()
	}

	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if address, err := netip.ParseAddr(host); err == nil {
		host = address.Unmap().String()
	} else {
		ascii, err := idna.ToASCII(host)
		if err != nil || ascii == "" {
			return "", false
		}
		host = strings.ToLower(ascii)
	}
	if port == "" {
		return host, host != ""
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return "", false
	}
	if (scheme == "https" && number == 443) || (scheme == "http" && number == 80) ||
		(scheme == "" && (number == 80 || number == 443)) {
		return host, true
	}
	return net.JoinHostPort(host, strconv.Itoa(number)), true
}

func accountToolCount(in accountToolInput) (int, bool) {
	count := in.MaxAccounts
	if in.Count != 0 {
		if count != 0 && count != in.Count {
			return 0, false
		}
		count = in.Count
	}
	if count == 0 {
		count = 1
	}
	return count, count > 0
}

func accountToolRole(in accountToolInput, index int) string {
	if in.Role != "" {
		return in.Role
	}
	if len(in.Roles) != 0 {
		return in.Roles[index]
	}
	return "user"
}

func accountToolRandomID() (string, error) {
	bytes := make([]byte, 16)
	if _, err := rand.Read(bytes); err != nil {
		return "", errors.New("random source unavailable")
	}
	return hex.EncodeToString(bytes), nil
}

func newAccountToolRecord(host, role, provider string) (account.Account, error) {
	id, err := accountToolRandomID()
	if err != nil {
		return account.Account{}, err
	}
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return account.Account{}, errors.New("random source unavailable")
	}
	now := time.Now()
	return account.Account{
		ID: id, Host: host, Role: role, Password: base64.RawURLEncoding.EncodeToString(secret),
		Status: "pending_verification", Provider: provider, CreatedAt: now, UpdatedAt: now,
	}, nil
}

func (r *accountToolRuntime) saveSession(ctx context.Context, in accountToolInput) (actool.Result, error) {
	if strings.TrimSpace(in.ID) == "" {
		return accountToolError("account id is required")
	}
	if strings.TrimSpace(in.SessionCookie) == "" && strings.TrimSpace(in.SessionAuthHeader) == "" &&
		strings.TrimSpace(in.SessionCSRFToken) == "" && strings.TrimSpace(in.SessionLoginRecipe) == "" {
		return accountToolError("save_session requires at least one of session_cookie, session_auth_header, session_csrf_token, or session_login_recipe")
	}
	vault, err := r.getVault()
	if err != nil {
		return accountToolError("account vault is unavailable")
	}
	saver, ok := vault.(accountSessionSaver)
	if !ok {
		return accountToolError("session persistence is unavailable on this vault")
	}
	pub, err := saver.SaveSession(
		in.ID, in.Owner,
		strings.TrimSpace(in.SessionCookie),
		strings.TrimSpace(in.SessionAuthHeader),
		strings.TrimSpace(in.SessionCSRFToken),
		strings.TrimSpace(in.SessionLoginRecipe),
		r.deps.now(),
	)
	if err != nil {
		return accountToolVaultError(err)
	}
	out := map[string]any{"account": pub}
	if taskID := RunInfoFrom(ctx).TaskID; taskID > 0 && r.deps.sessionSaved != nil {
		if bindErr := r.deps.sessionSaved(ctx, taskID, pub, strings.TrimSpace(in.SessionAuthHeader), strings.TrimSpace(in.SessionCookie), strings.TrimSpace(in.SessionCSRFToken)); bindErr != nil {
			out["principal_binding"] = "failed"
			out["principal_binding_note"] = "session saved, but the traffic principal binding could not be recorded"
		} else {
			out["principal_binding"] = "attempted"
		}
	}
	return accountToolJSON(out)
}

func accountToolReveal(record account.Account) map[string]any {
	out := map[string]any{
		"id": record.ID, "host": record.Host, "role": record.Role, "email": record.Email,
		"password": record.Password, "status": record.Status, "provider": record.Provider,
		"provider_account_id": record.ProviderAccountID, "provider_token": record.ProviderToken,
		"verification_error": record.VerificationError, "lease_owner": record.LeaseOwner,
		"lease_expires_at": record.LeaseExpiresAt, "created_at": record.CreatedAt, "updated_at": record.UpdatedAt,
	}
	if record.SessionCookie != "" {
		out["session_cookie"] = record.SessionCookie
	}
	if record.SessionAuthHeader != "" {
		out["session_auth_header"] = record.SessionAuthHeader
	}
	if record.SessionCSRFToken != "" {
		out["session_csrf_token"] = record.SessionCSRFToken
	}
	if record.SessionLoginRecipe != "" {
		out["session_login_recipe"] = record.SessionLoginRecipe
	}
	if !record.SessionVerifiedAt.IsZero() {
		out["session_verified_at"] = record.SessionVerifiedAt
	}
	return out
}

func accountToolFilterHost(records []account.PublicAccount, host string) []account.PublicAccount {
	if host == "" {
		return records
	}
	normalized, ok := accountToolHost(accountToolInput{Host: host})
	if !ok {
		return []account.PublicAccount{}
	}
	out := make([]account.PublicAccount, 0, len(records))
	for _, record := range records {
		recordHost, valid := accountToolHost(accountToolInput{Host: record.Host})
		if valid && recordHost == normalized {
			out = append(out, record)
		}
	}
	return out
}

func (in accountToolInput) requestedIDs() []string {
	values := append(append([]string{}, in.IDs...), in.AccountIDs...)
	if in.ID != "" {
		values = append(values, in.ID)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, id := range values {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func accountToolTTL(in accountToolInput) (time.Duration, bool) {
	seconds := in.LeaseTTLSeconds
	if in.TTLSeconds != 0 {
		if seconds != 0 && seconds != in.TTLSeconds {
			return 0, false
		}
		seconds = in.TTLSeconds
	}
	if seconds == 0 {
		seconds = 300
	}
	if seconds < 0 || seconds > int64(time.Duration(1<<63-1)/time.Second) {
		return 0, false
	}
	// A lease has no maximum before this: a caller could ask for 9e9 seconds and
	// hold the account until the year 2312, which nothing but that caller (or hand
	// editing the 0600 vault file) can clear. Cap it at a working shift.
	if seconds > int64(maxAccountLeaseTTL/time.Second) {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, seconds > 0
}

func accountToolMatchRule(in accountToolInput, record account.Account, now time.Time) (account.MatchRule, error) {
	// Alias forwarding adds latency, so an IMAP/forwarded mailbox gets a longer
	// window than a provider-hosted inbox; 30s is why the first verify in task 467
	// reported "verification mail could not be read" before the mail landed.
	timeout := 30 * time.Second
	if strings.EqualFold(strings.TrimSpace(record.Provider), "imap") {
		timeout = 120 * time.Second
	}
	match := account.MatchRule{
		To: record.Email, SubjectContains: in.SubjectContains, LinkRegex: in.LinkRegex,
		Since: record.CreatedAt, Timeout: timeout, PollInterval: time.Second,
	}
	if in.Since != "" {
		since, err := time.Parse(time.RFC3339, in.Since)
		if err != nil {
			return account.MatchRule{}, errors.New("since must be RFC3339")
		}
		match.Since = since
	}
	if match.Since.IsZero() {
		match.Since = now.Add(-24 * time.Hour)
	}
	if in.TimeoutSeconds < 0 || in.TimeoutSeconds > int64(time.Duration(1<<63-1)/time.Second) {
		return account.MatchRule{}, errors.New("timeout_seconds is outside the duration range")
	}
	if in.TimeoutSeconds > 0 {
		match.Timeout = time.Duration(in.TimeoutSeconds) * time.Second
	}
	if in.PollIntervalMS < 0 || in.PollIntervalMS > int64(time.Duration(1<<63-1)/time.Millisecond) {
		return account.MatchRule{}, errors.New("poll_interval_ms is outside the duration range")
	}
	if in.PollIntervalMS > 0 {
		match.PollInterval = time.Duration(in.PollIntervalMS) * time.Millisecond
	}
	return match, nil
}

// maxAccountLeaseTTL bounds how long one owner can hold a leased account.
const maxAccountLeaseTTL = 24 * time.Hour

// maxAccountVerificationLinkBytes bounds the link text handed back to the model.
const maxAccountVerificationLinkBytes = 2 << 10

// accountToolLinkAllowed enforces that a verification link stays on the account's
// own host. The extractor applies the caller's regex, but the caller here is a
// model, so this is the boundary that actually holds.
func accountToolLinkAllowed(link, accountHost string) error {
	if len(link) > maxAccountVerificationLinkBytes {
		return errors.New("the verification link is longer than the allowed 2 KiB; refusing to return it")
	}
	parsed, err := url.Parse(link)
	if err != nil || parsed.Hostname() == "" {
		return errors.New("the verification link is not an absolute URL; refusing to return it")
	}
	want := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(accountHost), "."))
	got := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if want == "" || got != want {
		return errors.New("the verification link is not on the account's host; refusing to return it")
	}
	return nil
}

// accountToolTarget reduces a host to the registrable domain the registration
// limits are keyed by, so every spelling of one target shares one cooldown and one
// quota. An IP literal is its own target, and a host the public suffix list cannot
// reduce is left as declared rather than silently merged.
func accountToolTarget(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return ""
	}
	if trimmed, _, err := net.SplitHostPort(host); err == nil {
		host = trimmed
	}
	// A bracketed IPv6 literal without a port keeps its brackets after SplitHostPort.
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if net.ParseIP(host) != nil {
		return host
	}
	domain, err := publicsuffix.Parse(host)
	if err != nil {
		return host
	}
	// publicsuffix.Parse accepts a bare registrable domain or a subdomain of it and
	// reports the registrable part as Domain.
	return domain.SLD + "." + domain.TLD
}

// accountToolOwner derives the lease owner from the run identity in ctx. A worker
// run is its own owner (the intent id distinguishes two workers in one task), a task
// run without a worker is owned by the task, a chat session by its session id. When
// no identity is attached - unit tests, a bare tool set - the supplied value is kept,
// because refusing outright would break every caller that cannot attach one.
func accountToolOwner(ctx context.Context, supplied string) string {
	info := RunInfoFrom(ctx)
	switch {
	case info.TaskID > 0 && info.IntentID > 0:
		return fmt.Sprintf("task-%d-worker-%d", info.TaskID, info.IntentID)
	case info.TaskID > 0:
		return fmt.Sprintf("task-%d", info.TaskID)
	case info.SessionID != "":
		return "chat-" + info.SessionID
	}
	return strings.TrimSpace(supplied)
}

// accountToolStringSlice converts a []string / []any value from a coverage map.
func accountToolStringSlice(v any) []string {
	switch hs := v.(type) {
	case []string:
		return hs
	case []any:
		out := make([]string, 0, len(hs))
		for _, h := range hs {
			if s, ok := h.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// accountToolVaultRecordsForTask keeps the vault accounts relevant to one task.
//   - With an explicit host filter: the record's host must match, and the
//     record must be linked to the task or unscoped (task_id 0).
//   - Without a host filter: task-linked records are relevant; an unscoped
//     record only when its host is one of the task's hosts (exact, or a
//     subdomain of a scoped root domain).
//   - Records linked to another task are never relevant.
//   - Without a task context (taskID <= 0) the legacy inventory view is kept:
//     host filter only.
//
// Mirrors server.vaultRecordBelongsToTask so the agent tool and the overview
// Role & Authorization Matrix card agree on which vault roles a task has.
func accountToolVaultRecordsForTask(records []account.PublicAccount, taskID int64, hostFilter string, taskHosts []string) []account.PublicAccount {
	if taskID <= 0 {
		return accountToolFilterHost(records, hostFilter)
	}
	out := make([]account.PublicAccount, 0, len(records))
	for _, rec := range records {
		recHost, valid := accountToolHost(accountToolInput{Host: rec.Host})
		if hostFilter != "" {
			if !valid || recHost != hostFilter {
				continue
			}
			if rec.TaskID == 0 || rec.TaskID == taskID {
				out = append(out, rec)
			}
			continue
		}
		if rec.TaskID != 0 {
			if rec.TaskID == taskID {
				out = append(out, rec)
			}
			continue
		}
		if !valid {
			continue
		}
		for _, h := range taskHosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" {
				continue
			}
			if recHost == h || strings.HasSuffix(recHost, "."+h) {
				out = append(out, rec)
				break
			}
		}
	}
	return out
}
