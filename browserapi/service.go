// Package browserapi implements Obsidra's self-hosted Browser API: browser
// logins, persistent profiles, connection URIs, and a CDP WebSocket gateway
// that runs one Obscura container per active profile session.
//
// Obscura's serve mode keeps each CDP connection's pages and V8 isolates
// separate, but --storage-dir is process-global and multi-worker serve drops
// the storage directory. The gateway therefore gives every live session its
// own single-worker Obscura container and mounts that profile's private
// directory at /profile. The durable partial unique index in
// browser_api_sessions is the profile lock.
package browserapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"obsidra/db"
)

const (
	defaultObscuraImage = "h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a"
	defaultSessionTTL   = 30 * time.Minute
	defaultMaxSessions  = 4
	defaultReadyTimeout = 20 * time.Second
	containerCDPPort    = 9222
	containerProfileDir = "/profile"
)

var (
	ErrAuthentication  = errors.New("browser api: authentication required")
	ErrProfileLocked   = errors.New("browser api: profile locked")
	ErrMaxSessions     = errors.New("browser api: maximum live sessions reached")
	ErrLaunchFailed    = errors.New("browser api: browser launch failed")
	ErrInvalidArgument = errors.New("browser api: invalid argument")
)

var (
	profileIDRe    = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	dockerDigestRe = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
)

// Config is the deployment shape of the Browser API gateway.
type Config struct {
	PublicURL           string
	Image               string
	Network             string
	ProfilesRoot        string
	ProfilesVolume      string
	ProfileSubdir       string
	SessionTTL          time.Duration
	MaxSessions         int
	Memory              string
	CPUs                string
	PidsLimit           int
	AllowPrivateNetwork bool
	AllowedOrigins      string
	ReadyTimeout        time.Duration
}

// ConfigFromEnv reads the Browser API deployment configuration. The gateway
// listener address is read by cmd/obsidra; this config covers the data plane
// and the public connection URL.
func ConfigFromEnv(dataDir string) (Config, error) {
	cfg := Config{
		PublicURL:           strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_API_PUBLIC_URL")),
		Image:               strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_API_IMAGE")),
		Network:             strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_API_NETWORK")),
		ProfilesRoot:        strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_API_PROFILES")),
		ProfilesVolume:      strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_API_PROFILE_VOLUME")),
		ProfileSubdir:       strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_API_PROFILE_SUBDIR")),
		SessionTTL:          defaultSessionTTL,
		MaxSessions:         defaultMaxSessions,
		Memory:              strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_API_MEMORY")),
		CPUs:                strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_API_CPUS")),
		PidsLimit:           256,
		AllowPrivateNetwork: envTruthy(os.Getenv("OBSIDRA_BROWSER_API_ALLOW_PRIVATE_NETWORK")),
		AllowedOrigins:      strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_API_ALLOWED_ORIGINS")),
		ReadyTimeout:        defaultReadyTimeout,
	}
	if cfg.PublicURL == "" {
		cfg.PublicURL = "ws://127.0.0.1:9222"
	}
	if cfg.Image == "" {
		cfg.Image = strings.TrimSpace(os.Getenv("OBSIDRA_OBSCURA_IMAGE"))
	}
	if cfg.Image == "" {
		cfg.Image = defaultObscuraImage
	}
	if cfg.Network == "" {
		cfg.Network = strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_NETWORK"))
	}
	if cfg.Network == "" {
		cfg.Network = "obsidra_default"
	}
	if cfg.ProfilesRoot == "" {
		cfg.ProfilesRoot = filepath.Join(dataDir, "browser-api-profiles")
	}
	if cfg.ProfilesVolume == "" {
		cfg.ProfilesVolume = strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_PROFILE_VOLUME"))
	}
	if cfg.ProfileSubdir == "" {
		cfg.ProfileSubdir = "browser-api-profiles"
	}
	if cfg.Memory == "" {
		cfg.Memory = "1g"
	}
	if cfg.CPUs == "" {
		cfg.CPUs = "1"
	}
	if raw := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_API_SESSION_TTL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return cfg, fmt.Errorf("OBSIDRA_BROWSER_API_SESSION_TTL must be a positive duration, got %q", raw)
		}
		cfg.SessionTTL = d
	}
	if raw := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_API_MAX_SESSIONS")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return cfg, fmt.Errorf("OBSIDRA_BROWSER_API_MAX_SESSIONS must be a positive integer, got %q", raw)
		}
		cfg.MaxSessions = n
	}
	if raw := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_API_READY_TIMEOUT")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return cfg, fmt.Errorf("OBSIDRA_BROWSER_API_READY_TIMEOUT must be a positive duration, got %q", raw)
		}
		cfg.ReadyTimeout = d
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func envTruthy(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// Validate checks the deployment shape before the service starts.
func (c Config) Validate() error {
	u, err := url.Parse(strings.TrimSpace(c.PublicURL))
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Host == "" || u.User != nil {
		return fmt.Errorf("OBSIDRA_BROWSER_API_PUBLIC_URL must be a ws:// or wss:// URL without userinfo, got %q", c.PublicURL)
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("OBSIDRA_BROWSER_API_PUBLIC_URL must not include a path, got %q", c.PublicURL)
	}
	if !dockerDigestRe.MatchString(strings.TrimSpace(c.Image)) {
		return fmt.Errorf("OBSIDRA_BROWSER_API_IMAGE must be pinned by sha256 digest, got %q", c.Image)
	}
	if strings.TrimSpace(c.Network) == "" {
		return errors.New("OBSIDRA_BROWSER_API_NETWORK must name the shared Docker network")
	}
	if c.SessionTTL <= 0 {
		return errors.New("browser api session TTL must be positive")
	}
	if c.MaxSessions <= 0 {
		return errors.New("browser api max sessions must be positive")
	}
	return nil
}

// Proxy is the API-facing proxy shape. The durable row type is db.BrowserAPIProxy.
type Proxy = db.BrowserAPIProxy

func normalizeProxy(p Proxy) (Proxy, error) {
	if strings.ContainsAny(p.Host, "\r\n\t ") || strings.ContainsAny(p.Login, "\r\n") || strings.ContainsAny(p.Password, "\r\n") {
		return Proxy{}, fmt.Errorf("%w: proxy fields must not contain whitespace or newlines", ErrInvalidArgument)
	}
	p.Type = strings.ToLower(strings.TrimSpace(p.Type))
	p.Host = strings.TrimSpace(p.Host)
	p.Login = strings.TrimSpace(p.Login)
	if p.IsZero() {
		return Proxy{}, nil
	}
	if p.Type != "http" && p.Type != "https" && p.Type != "socks5" {
		return Proxy{}, fmt.Errorf("%w: proxy type must be http, https or socks5", ErrInvalidArgument)
	}
	if p.Host == "" || strings.ContainsAny(p.Host, "/") {
		return Proxy{}, fmt.Errorf("%w: proxy host is invalid", ErrInvalidArgument)
	}
	if p.Port < 1 || p.Port > 65535 {
		return Proxy{}, fmt.Errorf("%w: proxy port must be 1-65535", ErrInvalidArgument)
	}
	return p, nil
}

func proxyURL(p Proxy) (*url.URL, error) {
	p, err := normalizeProxy(p)
	if err != nil {
		return nil, err
	}
	if p.IsZero() {
		return nil, nil
	}
	u := &url.URL{Scheme: p.Type, Host: net.JoinHostPort(p.Host, strconv.Itoa(p.Port))}
	if p.Login != "" || p.Password != "" {
		u.User = url.UserPassword(p.Login, p.Password)
	}
	return u, nil
}

// RedactProxy returns a safe view for API responses.
func RedactProxy(p Proxy) Proxy {
	if p.Password != "" {
		p.Password = "***"
	}
	return p
}

// MergeProxy keeps an existing proxy password when a control-plane update
// echoes the redacted value or omits the password for the same endpoint/user.
func MergeProxy(existing, incoming Proxy) Proxy {
	if incoming.Password == "" || incoming.Password == "***" {
		if existing.Password != "" &&
			strings.EqualFold(strings.TrimSpace(existing.Type), strings.TrimSpace(incoming.Type)) &&
			strings.EqualFold(strings.TrimSpace(existing.Host), strings.TrimSpace(incoming.Host)) &&
			existing.Port == incoming.Port &&
			strings.TrimSpace(existing.Login) == strings.TrimSpace(incoming.Login) {
			incoming.Password = existing.Password
		}
	}
	return incoming
}

// ParseProxyURL validates a proxy URL from the -proxy-<base64url> username
// segment.
func ParseProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "\r\n") {
		return nil, fmt.Errorf("%w: proxy URL is invalid", ErrInvalidArgument)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: proxy URL is invalid", ErrInvalidArgument)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" {
		return nil, fmt.Errorf("%w: proxy URL scheme must be http, https or socks5", ErrInvalidArgument)
	}
	if u.Hostname() == "" || u.Port() == "" {
		return nil, fmt.Errorf("%w: proxy URL needs host and port", ErrInvalidArgument)
	}
	if u.Fragment != "" {
		return nil, fmt.Errorf("%w: proxy URL must not carry a fragment", ErrInvalidArgument)
	}
	return u, nil
}

// ConnectionAuth is the parsed form of a Browser API CDP username.
type ConnectionAuth struct {
	Login         string
	ProfileID     string
	ProxyOverride *url.URL
}

// ParseConnectionUsername parses the 2Captcha-style
// login-country-cc-pid-profileId[-proxy-base64url] username.
func ParseConnectionUsername(username string) (ConnectionAuth, error) {
	username = strings.TrimSpace(username)
	if username == "" || strings.ContainsAny(username, "\r\n") {
		return ConnectionAuth{}, fmt.Errorf("%w: username is invalid", ErrInvalidArgument)
	}
	var out ConnectionAuth
	left, right, hasPID := strings.Cut(username, "-pid-")
	if countryIdx := strings.Index(left, "-country-"); countryIdx >= 0 {
		left = left[:countryIdx]
	}
	out.Login = left
	if out.Login == "" {
		return ConnectionAuth{}, fmt.Errorf("%w: login is missing", ErrInvalidArgument)
	}
	if !hasPID || right == "" {
		return out, nil
	}
	parts := strings.Split(right, "-")
	out.ProfileID = parts[0]
	if !profileIDRe.MatchString(out.ProfileID) {
		return ConnectionAuth{}, fmt.Errorf("%w: profileId is invalid", ErrInvalidArgument)
	}
	for i := 1; i < len(parts); i++ {
		switch parts[i] {
		case "proxy":
			if i+1 >= len(parts) || parts[i+1] == "" {
				return ConnectionAuth{}, fmt.Errorf("%w: proxy segment is missing its encoded value", ErrInvalidArgument)
			}
			encoded := parts[i+1]
			decoded, err := base64.RawURLEncoding.DecodeString(encoded)
			if err != nil {
				decoded, err = base64.URLEncoding.DecodeString(encoded)
			}
			if err != nil {
				return ConnectionAuth{}, fmt.Errorf("%w: proxy segment is not base64url", ErrInvalidArgument)
			}
			proxy, err := ParseProxyURL(string(decoded))
			if err != nil {
				return ConnectionAuth{}, err
			}
			out.ProxyOverride = proxy
			i++
		case "dt":
			if i+1 >= len(parts) || parts[i+1] == "" {
				return ConnectionAuth{}, fmt.Errorf("%w: dt segment is missing its value", ErrInvalidArgument)
			}
			i++
		case "clickcaptcha", "nocaptcha":
			// Accepted compatibility flags; click vs token mode is outside
			// this gateway's scope.
		default:
			return ConnectionAuth{}, fmt.Errorf("%w: unknown username segment %q", ErrInvalidArgument, parts[i])
		}
	}
	return out, nil
}

func derivePassword(secret []byte, login, nonce string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("obsidra-browser-api-password\x00"))
	mac.Write([]byte(login))
	mac.Write([]byte{0})
	mac.Write([]byte(nonce))
	sum := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(sum[:24])
}

func constantTimeEqual(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failing is not recoverable for a login/password/session.
		panic("browser api: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func (s *Service) password(account db.BrowserAPIAccount) string {
	return derivePassword(s.secret, account.Login, account.PasswordNonce)
}

func (s *Service) connectionURI(account db.BrowserAPIAccount, profile db.BrowserAPIProfile, override *url.URL) string {
	u := *s.publicURL
	username := account.Login
	if cc := strings.TrimSpace(profile.Country); cc != "" {
		cc = strings.ToLower(cc)
		var b strings.Builder
		for _, r := range cc {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				b.WriteRune(r)
			}
		}
		if b.Len() > 0 {
			username += "-country-" + b.String()
		}
	}
	username += "-pid-" + profile.ProfileID
	if override != nil {
		encoded := base64.RawURLEncoding.EncodeToString([]byte(override.String()))
		username += "-proxy-" + encoded
	}
	u.User = url.UserPassword(username, s.password(account))
	return u.String()
}

// AccountView is the control-plane representation of a browser login.
type AccountView struct {
	ID            int64     `json:"id"`
	Login         string    `json:"login"`
	Password      string    `json:"password"`
	Name          string    `json:"name"`
	Status        string    `json:"status"`
	ProxyMode     string    `json:"proxy_mode"`
	CustomProxy   Proxy     `json:"custom_proxy"`
	ProfilesCount int       `json:"profiles_count"`
	ConnectionURI string    `json:"connection_uri,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ProfileView is the control-plane representation of a persistent profile.
type ProfileView struct {
	ID              int64      `json:"id"`
	AccountID       int64      `json:"account_id"`
	ProfileID       string     `json:"profile_id"`
	Name            string     `json:"name"`
	IsDefault       bool       `json:"is_default"`
	ProxyMode       string     `json:"proxy_mode"`
	CustomProxy     Proxy      `json:"custom_proxy"`
	Country         string     `json:"country"`
	Timezone        string     `json:"timezone"`
	Geolocation     string     `json:"geolocation"`
	FingerprintSeed *int64     `json:"fingerprint_seed,omitempty"`
	Platform        string     `json:"platform"`
	ConnectionURI   string     `json:"connection_uri,omitempty"`
	Active          bool       `json:"active"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
	CDPBytesIn      int64      `json:"cdp_bytes_in"`
	CDPBytesOut     int64      `json:"cdp_bytes_out"`
	RequestCount    int64      `json:"request_count"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// ConnectionView is returned by POST /api/browser/connection.
type ConnectionView struct {
	Status        string      `json:"status"`
	ConnectionURI string      `json:"connection_uri"`
	Account       AccountView `json:"account"`
	Profile       ProfileView `json:"profile"`
	CustomProxy   Proxy       `json:"custom_proxy"`
}

// StatusView is returned by GET /api/browser/status.
type StatusView struct {
	Status          string `json:"status"`
	PublicURL       string `json:"public_url"`
	SessionTTL      int    `json:"session_ttl_seconds"`
	MaxSessions     int    `json:"max_sessions"`
	LiveSessions    int    `json:"live_sessions"`
	Image           string `json:"image"`
	Network         string `json:"network"`
	ProfilesRoot    string `json:"profiles_root"`
	ProfilesVolume  string `json:"profiles_volume"`
	ProfileSubdir   string `json:"profile_subdir"`
	AllowPrivateNet bool   `json:"allow_private_network"`
}

type liveSession struct {
	id            int64
	accountID     int64
	profileRowID  int64
	profileKey    string
	containerName string
	token         string
	wsURL         string
	startedAt     time.Time
	expiresAt     time.Time

	expired  atomic.Bool
	failed   atomic.Bool
	bytesIn  atomic.Int64
	bytesOut atomic.Int64
	requests atomic.Int64

	connMu     sync.Mutex
	clientConn *wsConn
	workerConn *wsConn
	closeOnce  sync.Once
	finishOnce sync.Once
	done       chan struct{}
}

func (ls *liveSession) closeConns() {
	ls.closeOnce.Do(func() {
		ls.connMu.Lock()
		c, w := ls.clientConn, ls.workerConn
		ls.connMu.Unlock()
		if c != nil {
			_ = c.close()
		}
		if w != nil {
			_ = w.close()
		}
	})
}

func (ls *liveSession) setConns(client, worker *wsConn) {
	ls.connMu.Lock()
	ls.clientConn, ls.workerConn = client, worker
	ls.connMu.Unlock()
}

// Service owns the Browser API control plane and the live session table.
type Service struct {
	cfg       Config
	store     *db.BrowserAPIStore
	secret    []byte
	dataDir   string
	publicURL *url.URL
	runner    dockerRunner

	mu           sync.Mutex
	sessions     map[int64]*liveSession
	profileLocks map[int64]int64

	reaperCancel context.CancelFunc
	reaperWG     sync.WaitGroup
}

// New constructs a Browser API service. Call Start to recover stale sessions
// and begin the expiry reaper.
func New(pg *db.DB, secret []byte, dataDir string, cfg Config) (*Service, error) {
	if pg == nil {
		return nil, errors.New("browser api: database is required")
	}
	if len(secret) == 0 {
		return nil, errors.New("browser api: server key is required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	publicURL, err := url.Parse(strings.TrimSpace(cfg.PublicURL))
	if err != nil {
		return nil, err
	}
	publicURL.Path = ""
	return &Service{
		cfg:          cfg,
		store:        pg.BrowserAPI(),
		secret:       append([]byte(nil), secret...),
		dataDir:      dataDir,
		publicURL:    publicURL,
		runner:       execDockerRunner{},
		sessions:     map[int64]*liveSession{},
		profileLocks: map[int64]int64{},
	}, nil
}

// Config returns the active deployment configuration.
func (s *Service) Config() Config { return s.cfg }

// Store returns the durable Browser API store.
func (s *Service) Store() *db.BrowserAPIStore { return s.store }

// Start recovers sessions left behind by a previous process and starts the
// periodic expiry reaper.
func (s *Service) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.recoverStale(ctx)
	reaperCtx, cancel := context.WithCancel(ctx)
	s.reaperCancel = cancel
	s.reaperWG.Add(1)
	go func() {
		defer s.reaperWG.Done()
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-reaperCtx.Done():
				return
			case <-ticker.C:
				s.reapExpired(reaperCtx)
			}
		}
	}()
}

// recoverStale marks durable live sessions failed and removes their labelled
// containers. A Browser API session is bound to an in-process WebSocket, so
// no session from a previous process can be reattached.
func (s *Service) recoverStale(ctx context.Context) {
	sessions, err := s.store.ListLiveBrowserAPISessions(ctx)
	if err == nil {
		for _, sess := range sessions {
			s.stopWorker(ctx, sess.ContainerName)
			_ = s.store.FinishBrowserAPISession(ctx, sess.ID, db.BrowserAPISessionFailed, 0, 0, 0, "server restarted")
		}
	}
	s.removeStaleContainers(ctx)
}

// reapExpired closes sessions whose TTL elapsed and cleans any durable live
// rows this process no longer holds.
func (s *Service) reapExpired(ctx context.Context) {
	now := time.Now()
	s.mu.Lock()
	var expired []*liveSession
	for _, ls := range s.sessions {
		if !ls.expiresAt.After(now) {
			expired = append(expired, ls)
		}
	}
	s.mu.Unlock()
	for _, ls := range expired {
		ls.expired.Store(true)
		ls.closeConns()
	}
	sessions, err := s.store.ListLiveBrowserAPISessions(ctx)
	if err != nil {
		return
	}
	s.mu.Lock()
	live := make(map[int64]bool, len(s.sessions))
	for id := range s.sessions {
		live[id] = true
	}
	s.mu.Unlock()
	for _, sess := range sessions {
		if live[sess.ID] {
			continue
		}
		if sess.ExpiresAt.After(now) && sess.Status == db.BrowserAPISessionStarting {
			continue
		}
		s.stopWorker(ctx, sess.ContainerName)
		_ = s.store.FinishBrowserAPISession(ctx, sess.ID, db.BrowserAPISessionExpired, 0, 0, 0, "stale session reaped")
	}
}

// Close stops live sessions, removes their containers, and waits for cleanup.
func (s *Service) Close(ctx context.Context) {
	if s.reaperCancel != nil {
		s.reaperCancel()
	}
	s.mu.Lock()
	live := make([]*liveSession, 0, len(s.sessions))
	for _, ls := range s.sessions {
		live = append(live, ls)
	}
	s.mu.Unlock()
	for _, ls := range live {
		ls.closeConns()
		s.finishSession(context.Background(), ls, db.BrowserAPISessionEnded, "server shutting down")
	}
	done := make(chan struct{})
	go func() {
		s.reaperWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (s *Service) profileActive(rowID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.profileLocks[rowID]
	return ok
}

func (s *Service) isActive(profileRowID int64) bool { return s.profileActive(profileRowID) }

// CreateAccount creates a browser login and its default profile.
func (s *Service) CreateAccount(ctx context.Context, name, proxyMode string, custom Proxy) (AccountView, error) {
	if proxyMode == "" {
		proxyMode = db.BrowserAPIProxyModeNone
	}
	proxyMode = strings.ToLower(strings.TrimSpace(proxyMode))
	if proxyMode != db.BrowserAPIProxyModeNone && proxyMode != db.BrowserAPIProxyModeCustomProxy {
		return AccountView{}, fmt.Errorf("%w: account proxy_mode must be none or custom_proxy", ErrInvalidArgument)
	}
	custom, err := normalizeProxy(custom)
	if err != nil {
		return AccountView{}, err
	}
	if proxyMode == db.BrowserAPIProxyModeNone {
		custom = Proxy{}
	}
	if proxyMode == db.BrowserAPIProxyModeCustomProxy && custom.IsZero() {
		return AccountView{}, fmt.Errorf("%w: custom_proxy is required for custom_proxy mode", ErrInvalidArgument)
	}
	login := "bc" + randomHex(9)
	nonce := randomHex(16)
	account, err := s.store.CreateBrowserAPIAccount(ctx, login, nonce, name, proxyMode, custom)
	if err != nil {
		return AccountView{}, err
	}
	profileID := "p" + randomHex(16)
	if _, err := s.store.CreateBrowserAPIProfile(ctx, db.BrowserAPIProfile{
		AccountID: account.ID,
		ProfileID: profileID,
		Name:      "Default profile",
		IsDefault: true,
		ProxyMode: db.BrowserAPIProxyModeInherit,
	}); err != nil {
		_ = s.store.DeleteBrowserAPIAccount(ctx, account.ID)
		return AccountView{}, err
	}
	account.ProfilesCount = 1
	return s.accountView(ctx, account), nil
}

// ListAccounts returns all accounts with derived connection URIs.
func (s *Service) ListAccounts(ctx context.Context) ([]AccountView, error) {
	accounts, err := s.store.ListBrowserAPIAccounts(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]AccountView, 0, len(accounts))
	for _, a := range accounts {
		out = append(out, s.accountView(ctx, a))
	}
	return out, nil
}

// UpdateAccount updates editable account fields and optionally rotates the
// derived CDP password.
func (s *Service) UpdateAccount(ctx context.Context, id int64, name *string, proxyMode *string, custom *Proxy, regenerate bool) (AccountView, error) {
	current, err := s.store.GetBrowserAPIAccount(ctx, id)
	if err != nil {
		return AccountView{}, err
	}
	if name != nil {
		current.Name = *name
	}
	if proxyMode != nil {
		current.ProxyMode = strings.ToLower(strings.TrimSpace(*proxyMode))
	}
	if current.ProxyMode != db.BrowserAPIProxyModeNone && current.ProxyMode != db.BrowserAPIProxyModeCustomProxy {
		return AccountView{}, fmt.Errorf("%w: account proxy_mode must be none or custom_proxy", ErrInvalidArgument)
	}
	if custom != nil {
		merged := MergeProxy(current.CustomProxy, *custom)
		normalized, nerr := normalizeProxy(merged)
		if nerr != nil {
			return AccountView{}, nerr
		}
		current.CustomProxy = normalized
	}
	if current.ProxyMode == db.BrowserAPIProxyModeNone {
		current.CustomProxy = Proxy{}
	}
	if current.ProxyMode == db.BrowserAPIProxyModeCustomProxy && current.CustomProxy.IsZero() {
		return AccountView{}, fmt.Errorf("%w: custom_proxy is required for custom_proxy mode", ErrInvalidArgument)
	}
	updated, err := s.store.UpdateBrowserAPIAccount(ctx, id, current.Name, current.ProxyMode, current.CustomProxy)
	if err != nil {
		return AccountView{}, err
	}
	if regenerate {
		if err := s.store.SetBrowserAPIPasswordNonce(ctx, id, randomHex(16)); err != nil {
			return AccountView{}, err
		}
		updated, err = s.store.GetBrowserAPIAccount(ctx, id)
		if err != nil {
			return AccountView{}, err
		}
	}
	return s.accountView(ctx, updated), nil
}

// DeleteAccount deletes an account only when it has no live session.
func (s *Service) DeleteAccount(ctx context.Context, id int64) error {
	profiles, err := s.store.ListBrowserAPIProfiles(ctx, id)
	if err != nil {
		return err
	}
	for _, p := range profiles {
		if s.profileActive(p.ID) {
			return ErrProfileLocked
		}
	}
	if err := s.store.DeleteBrowserAPIAccount(ctx, id); err != nil {
		return err
	}
	for _, p := range profiles {
		_ = os.RemoveAll(filepath.Join(s.cfg.ProfilesRoot, strconv.FormatInt(p.ID, 10)))
	}
	return nil
}

// CreateProfile creates an independent profile in an account.
func (s *Service) CreateProfile(ctx context.Context, accountID int64, profileID, name, proxyMode string, custom *Proxy, country, timezone, geolocation string, seed *int64, platform string) (ProfileView, error) {
	account, err := s.store.GetBrowserAPIAccount(ctx, accountID)
	if err != nil {
		return ProfileView{}, err
	}
	if profileID == "" {
		profileID = "p" + randomHex(16)
	}
	if proxyMode == "" {
		proxyMode = db.BrowserAPIProxyModeInherit
	}
	proxyMode = strings.ToLower(strings.TrimSpace(proxyMode))
	if proxyMode != db.BrowserAPIProxyModeInherit && proxyMode != db.BrowserAPIProxyModeNone && proxyMode != db.BrowserAPIProxyModeCustomProxy {
		return ProfileView{}, fmt.Errorf("%w: profile proxy_mode must be inherit, none or custom_proxy", ErrInvalidArgument)
	}
	var proxy Proxy
	if custom != nil {
		proxy, err = normalizeProxy(*custom)
		if err != nil {
			return ProfileView{}, err
		}
	}
	if proxyMode == db.BrowserAPIProxyModeCustomProxy && proxy.IsZero() {
		return ProfileView{}, fmt.Errorf("%w: custom_proxy is required for custom_proxy mode", ErrInvalidArgument)
	}
	if proxyMode != db.BrowserAPIProxyModeCustomProxy {
		proxy = Proxy{}
	}
	if name == "" {
		name = "Profile " + profileID
	}
	created, err := s.store.CreateBrowserAPIProfile(ctx, db.BrowserAPIProfile{
		AccountID: accountID, ProfileID: profileID, Name: name, ProxyMode: proxyMode, CustomProxy: proxy,
		Country: country, Timezone: timezone, Geolocation: geolocation, FingerprintSeed: seed, Platform: platform,
	})
	if err != nil {
		return ProfileView{}, err
	}
	return s.profileView(account, created), nil
}

// ListProfiles returns all profiles of an account.
func (s *Service) ListProfiles(ctx context.Context, accountID int64) ([]ProfileView, error) {
	account, err := s.store.GetBrowserAPIAccount(ctx, accountID)
	if err != nil {
		return nil, err
	}
	profiles, err := s.store.ListBrowserAPIProfiles(ctx, accountID)
	if err != nil {
		return nil, err
	}
	out := make([]ProfileView, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, s.profileView(account, p))
	}
	return out, nil
}

// UpdateProfile updates editable profile settings.
func (s *Service) UpdateProfile(ctx context.Context, accountID, rowID int64, name, proxyMode *string, custom *Proxy, country, timezone, geolocation, platform *string, seed *int64, seedSet bool) (ProfileView, error) {
	account, err := s.store.GetBrowserAPIAccount(ctx, accountID)
	if err != nil {
		return ProfileView{}, err
	}
	current, err := s.store.GetBrowserAPIProfileByRowID(ctx, rowID)
	if err != nil {
		return ProfileView{}, err
	}
	if current.AccountID != accountID {
		return ProfileView{}, db.ErrBrowserAPINotFound
	}
	if name != nil {
		current.Name = *name
	}
	if proxyMode != nil {
		current.ProxyMode = strings.ToLower(strings.TrimSpace(*proxyMode))
	}
	if current.ProxyMode != db.BrowserAPIProxyModeInherit && current.ProxyMode != db.BrowserAPIProxyModeNone && current.ProxyMode != db.BrowserAPIProxyModeCustomProxy {
		return ProfileView{}, fmt.Errorf("%w: profile proxy_mode must be inherit, none or custom_proxy", ErrInvalidArgument)
	}
	if custom != nil {
		merged := MergeProxy(current.CustomProxy, *custom)
		normalized, nerr := normalizeProxy(merged)
		if nerr != nil {
			return ProfileView{}, nerr
		}
		current.CustomProxy = normalized
	}
	if current.ProxyMode == db.BrowserAPIProxyModeCustomProxy && current.CustomProxy.IsZero() {
		return ProfileView{}, fmt.Errorf("%w: custom_proxy is required for custom_proxy mode", ErrInvalidArgument)
	}
	if current.ProxyMode != db.BrowserAPIProxyModeCustomProxy {
		current.CustomProxy = Proxy{}
	}
	if country != nil {
		current.Country = *country
	}
	if timezone != nil {
		current.Timezone = *timezone
	}
	if geolocation != nil {
		current.Geolocation = *geolocation
	}
	if platform != nil {
		current.Platform = *platform
	}
	if seedSet {
		if seed == nil || *seed == 0 {
			current.FingerprintSeed = nil
		} else {
			v := *seed
			current.FingerprintSeed = &v
		}
	}
	updated, err := s.store.UpdateBrowserAPIProfile(ctx, current)
	if err != nil {
		return ProfileView{}, err
	}
	return s.profileView(account, updated), nil
}

// DeleteProfile removes a profile when no live session holds it.
func (s *Service) DeleteProfile(ctx context.Context, accountID, rowID int64) error {
	if s.profileActive(rowID) {
		return ErrProfileLocked
	}
	if err := s.store.DeleteBrowserAPIProfile(ctx, accountID, rowID); err != nil {
		return err
	}
	_ = os.RemoveAll(filepath.Join(s.cfg.ProfilesRoot, strconv.FormatInt(rowID, 10)))
	return nil
}

// Connection returns a ready CDP connection URI without starting a session.
func (s *Service) Connection(ctx context.Context, accountID int64, profileID string, override *Proxy) (ConnectionView, error) {
	account, err := s.store.GetBrowserAPIAccount(ctx, accountID)
	if err != nil {
		return ConnectionView{}, err
	}
	var profile db.BrowserAPIProfile
	if strings.TrimSpace(profileID) != "" {
		profile, err = s.store.GetBrowserAPIProfileByProfileID(ctx, accountID, profileID)
	} else {
		profile, err = s.store.GetDefaultBrowserAPIProfile(ctx, accountID)
	}
	if err != nil {
		return ConnectionView{}, err
	}
	var overrideURL *url.URL
	if override != nil {
		normalized, nerr := normalizeProxy(*override)
		if nerr != nil {
			return ConnectionView{}, nerr
		}
		overrideURL, err = proxyURL(normalized)
		if err != nil {
			return ConnectionView{}, err
		}
	}
	uri := s.connectionURI(account, profile, overrideURL)
	av := s.accountView(ctx, account)
	pv := s.profileView(account, profile)
	var custom Proxy
	if override != nil {
		custom = RedactProxy(*override)
	}
	return ConnectionView{Status: "OK", ConnectionURI: uri, Account: av, Profile: pv, CustomProxy: custom}, nil
}

func (s *Service) accountView(ctx context.Context, a db.BrowserAPIAccount) AccountView {
	view := AccountView{
		ID: a.ID, Login: a.Login, Password: s.password(a), Name: a.Name, Status: a.Status,
		ProxyMode: a.ProxyMode, CustomProxy: RedactProxy(a.CustomProxy), ProfilesCount: a.ProfilesCount,
		CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt,
	}
	if a.ProfilesCount > 0 {
		if p, err := s.store.GetDefaultBrowserAPIProfile(ctx, a.ID); err == nil {
			view.ConnectionURI = s.connectionURI(a, p, nil)
		}
	}
	return view
}

func (s *Service) profileView(a db.BrowserAPIAccount, p db.BrowserAPIProfile) ProfileView {
	return ProfileView{
		ID: p.ID, AccountID: p.AccountID, ProfileID: p.ProfileID, Name: p.Name, IsDefault: p.IsDefault,
		ProxyMode: p.ProxyMode, CustomProxy: RedactProxy(p.CustomProxy), Country: p.Country,
		Timezone: p.Timezone, Geolocation: p.Geolocation, FingerprintSeed: p.FingerprintSeed,
		Platform: p.Platform, ConnectionURI: s.connectionURI(a, p, nil), Active: s.profileActive(p.ID),
		LastUsedAt: p.LastUsedAt, CDPBytesIn: p.CDPBytesIn, CDPBytesOut: p.CDPBytesOut,
		RequestCount: p.RequestCount, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
	}
}

// ResolveProxy selects the per-session proxy using the same priority as the
// 2Captcha Browser API: connection URL override, profile, then account.
func (s *Service) ResolveProxy(account db.BrowserAPIAccount, profile db.BrowserAPIProfile, override *url.URL) (*url.URL, error) {
	if override != nil {
		return override, nil
	}
	switch profile.ProxyMode {
	case db.BrowserAPIProxyModeNone:
		return nil, nil
	case db.BrowserAPIProxyModeCustomProxy:
		return proxyURL(profile.CustomProxy)
	case db.BrowserAPIProxyModeInherit, "":
		if account.ProxyMode == db.BrowserAPIProxyModeCustomProxy {
			return proxyURL(account.CustomProxy)
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("%w: invalid profile proxy mode %q", ErrInvalidArgument, profile.ProxyMode)
	}
}

// Status returns the deployment status and live session count.
func (s *Service) Status(ctx context.Context) StatusView {
	s.mu.Lock()
	live := len(s.sessions)
	s.mu.Unlock()
	return StatusView{
		Status: "OK", PublicURL: s.cfg.PublicURL, SessionTTL: int(s.cfg.SessionTTL.Seconds()),
		MaxSessions: s.cfg.MaxSessions, LiveSessions: live, Image: s.cfg.Image, Network: s.cfg.Network,
		ProfilesRoot: s.cfg.ProfilesRoot, ProfilesVolume: s.cfg.ProfilesVolume,
		ProfileSubdir: s.cfg.ProfileSubdir, AllowPrivateNet: s.cfg.AllowPrivateNetwork,
	}
}

// Sessions returns recent durable sessions, newest first.
func (s *Service) Sessions(ctx context.Context, limit int) ([]db.BrowserAPISession, error) {
	return s.store.ListBrowserAPISessions(ctx, limit)
}

// startSession claims the profile lock, launches one Obscura container, waits
// for its discovery endpoint, and registers the live session.
func (s *Service) startSession(ctx context.Context, account db.BrowserAPIAccount, profile db.BrowserAPIProfile, proxy *url.URL, clientAddr string) (*liveSession, error) {
	containerName := "obsidra-browserapi-" + randomHex(12)
	expiresAt := time.Now().Add(s.cfg.SessionTTL)
	s.mu.Lock()
	if len(s.sessions) >= s.cfg.MaxSessions {
		s.mu.Unlock()
		return nil, ErrMaxSessions
	}
	if _, held := s.profileLocks[profile.ID]; held {
		s.mu.Unlock()
		return nil, ErrProfileLocked
	}
	sess, err := s.store.AcquireBrowserAPISession(ctx, account.ID, profile.ID, containerName, clientAddr, expiresAt)
	if err != nil {
		s.mu.Unlock()
		if errors.Is(err, db.ErrBrowserAPIProfileLocked) {
			return nil, ErrProfileLocked
		}
		return nil, err
	}
	ls := &liveSession{
		id: sess.ID, accountID: account.ID, profileRowID: profile.ID, profileKey: profile.ProfileID,
		containerName: containerName, startedAt: time.Now(), expiresAt: expiresAt, done: make(chan struct{}),
	}
	s.sessions[sess.ID] = ls
	s.profileLocks[profile.ID] = sess.ID
	s.mu.Unlock()

	cleanupFailed := func(err error) (*liveSession, error) {
		s.finishSession(context.Background(), ls, db.BrowserAPISessionFailed, "launch failed")
		return nil, fmt.Errorf("%w: %v", ErrLaunchFailed, err)
	}
	worker, err := s.launchWorker(ctx, ls, profile, proxy)
	if err != nil {
		return cleanupFailed(err)
	}
	ls.token = worker.token
	ls.wsURL = worker.wsURL
	if err := s.store.MarkBrowserAPISessionActive(ctx, ls.id); err != nil {
		return cleanupFailed(err)
	}
	return ls, nil
}

func (s *Service) finishSession(ctx context.Context, ls *liveSession, status, lastErr string) {
	if ls == nil {
		return
	}
	ls.finishOnce.Do(func() {
		defer close(ls.done)
		ls.closeConns()
		stopCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		s.stopWorker(stopCtx, ls.containerName)
		cancel()
		_ = s.store.FinishBrowserAPISession(ctx, ls.id, status, ls.bytesIn.Load(), ls.bytesOut.Load(), ls.requests.Load(), lastErr)
		s.mu.Lock()
		delete(s.sessions, ls.id)
		if s.profileLocks[ls.profileRowID] == ls.id {
			delete(s.profileLocks, ls.profileRowID)
		}
		s.mu.Unlock()
	})
	<-ls.done
}

// authenticate validates a Basic-auth username/password pair and resolves the
// requested profile.
func (s *Service) authenticate(ctx context.Context, username, password string) (db.BrowserAPIAccount, db.BrowserAPIProfile, *url.URL, error) {
	parsed, err := ParseConnectionUsername(username)
	if err != nil {
		return db.BrowserAPIAccount{}, db.BrowserAPIProfile{}, nil, ErrAuthentication
	}
	account, err := s.store.GetBrowserAPIAccountByLogin(ctx, parsed.Login)
	if err != nil {
		return db.BrowserAPIAccount{}, db.BrowserAPIProfile{}, nil, ErrAuthentication
	}
	if account.Status != "active" || !constantTimeEqual(password, s.password(account)) {
		return db.BrowserAPIAccount{}, db.BrowserAPIProfile{}, nil, ErrAuthentication
	}
	var profile db.BrowserAPIProfile
	if parsed.ProfileID != "" {
		profile, err = s.store.GetBrowserAPIProfileByProfileID(ctx, account.ID, parsed.ProfileID)
	} else {
		profile, err = s.store.GetDefaultBrowserAPIProfile(ctx, account.ID)
	}
	if err != nil {
		return db.BrowserAPIAccount{}, db.BrowserAPIProfile{}, nil, db.ErrBrowserAPINotFound
	}
	return account, profile, parsed.ProxyOverride, nil
}
