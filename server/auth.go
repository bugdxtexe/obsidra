package server

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename = "jwt.key"
	authPassKey    = "auth.password_hash"
	// authSessionEpochKey stores the unix second before which issued tokens are
	// no longer valid. Password changes bump it, so sessions issued under the old
	// password die with it.
	authSessionEpochKey = "auth.session_epoch"
	jwtTTL              = 7 * 24 * time.Hour
	keyChars            = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// The lower bound matches the setup page's frontend validation -- validation only on the frontend is no validation at all,
	// since hitting the API directly bypasses it. Twelve characters keeps a single short passphrase from being brute forced
	// against an endpoint that is reachable from the internet. The upper bound is bcrypt's hard limit: past 72 bytes
	// GenerateFromPassword returns ErrPasswordTooLong, and blocking it up front beats the user getting an opaque
	// "password encryption failed".
	minPasswordRunes = 12
	maxPasswordBytes = 72

	// maxAuthRequestBytes caps the unauthenticated auth endpoints (init, login,
	// change-password). Their legitimate bodies are a username plus a password
	// of at most 72 bytes, so 16KiB is generous headroom while keeping memory
	// abuse on internet-reachable routes trivially bounded (SV-2). Tighter
	// than the generic decode cap on purpose: these routes have no file or
	// payload fields at all.
	maxAuthRequestBytes = 16 << 10
)

// errDataSourceUnavailable is the uniform reply when a password-related read fails. These handlers must never
// treat "cannot read" as "not set": authInit once let unauthenticated requests through on a database error and let them overwrite
// the existing admin password.
const errDataSourceUnavailable = "datasource is temporarily unavailable, please retry later"

// validatePassword returns an empty string when it passes, otherwise a reason that can be shown to the user as-is.
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("password must be at least %d characters", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("password must not exceed %d bytes", maxPasswordBytes)
	}
	return ""
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string, legacyDirs ...string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// One-time migration from earlier locations: the browsable data dir, and the
	// binary's own directory (an image layer, replaced on every deploy — which
	// silently invalidated every session).
	candidates := append([]string{dataDir}, legacyDirs...)
	for _, dir := range candidates {
		legacy := filepath.Join(dir, jwtKeyFilename)
		if legacy == path {
			continue
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			break
		}
		data, rerr := os.ReadFile(legacy)
		if rerr != nil {
			continue
		}
		if werr := os.MkdirAll(keyDir, 0o700); werr != nil {
			return nil, werr
		}
		if werr := os.WriteFile(path, data, 0o600); werr != nil {
			continue
		}
		_ = os.Remove(legacy)
		log.Printf("[auth] JWT key migrated from %s to %s (persistent, not in the browsable workspace)", legacy, path)
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create jwt key directory: %w", err)
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] new JWT key written to %s", path)
	return buf, nil
}

// signJWT issues a 7-day HS256 token for user Obsidra.
func signJWT(key []byte) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "obsidra",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}).SignedString(key)
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token.
// A token without an exp claim is refused: every token this server issues
// carries one (signJWT), so a signature-valid token with no exp can only be
// foreign or tampered and must not live forever.
func verifyJWT(tokenStr string, key []byte) bool {
	t, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	}, jwt.WithExpirationRequired())
	return err == nil && t.Valid
}

// jwtIssuedAt parses a token and returns the moment it was issued. ok=false means
// the token is not valid at all (including a token without exp, see verifyJWT);
// a valid token without iat reports 0, which the
// session-epoch check treats as expired once a rotation has happened.
func jwtIssuedAt(tokenStr string, key []byte) (int64, bool) {
	t, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	}, jwt.WithExpirationRequired())
	if err != nil || !t.Valid {
		return 0, false
	}
	claims, ok := t.Claims.(jwt.MapClaims)
	if !ok {
		return 0, false
	}
	iat, err := claims.GetIssuedAt()
	if err != nil || iat == nil {
		return 0, true
	}
	return iat.Unix(), true
}

// epochRevoked decides whether stored session-epoch state revokes a token
// issued at iat. It fails closed (SV-18): an epoch row that is present but
// malformed or ≤0 revokes every token. The old parse in sessionRevoked
// returned not-revoked for garbage, so a corrupted epoch silently un-revoked
// every session — the opposite of the fail-closed contract. Only a genuinely
// absent epoch (no password rotation ever recorded) does not revoke.
func epochRevoked(raw string, present bool, iat int64) bool {
	if !present {
		return false
	}
	epoch, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || epoch <= 0 {
		return true
	}
	// Tokens are second-granular and iat is truncated to seconds, so a token
	// issued in the same second as the rotation cannot be told apart from one
	// issued before it: revoke both.
	return iat <= epoch
}

// sessionRevoked reports whether a token issued at iat predates the last password
// rotation. A read failure is treated as revoked: the endpoint is the security
// boundary, so it fails closed.
func (s *Server) sessionRevoked(iat int64) (revoked bool, err error) {
	if s.m == nil || s.m.pg == nil {
		return false, nil
	}
	raw, ok, err := s.m.pg.GetSetting(authSessionEpochKey)
	if err != nil {
		return true, err
	}
	return epochRevoked(raw, ok, iat), nil
}

// sessionCookieName is the HttpOnly session cookie set at login/init (FE-1).
// The JWT also still returns in the login JSON body for non-browser API
// clients, but the web UI keeps it in memory only — JS-readable storage was
// the XSS exfiltration path.
const sessionCookieName = "obsidra_token"

func setSessionCookie(w http.ResponseWriter, r *http.Request, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		MaxAge:   int(jwtTTL / time.Second),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
	})
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
	})
}

// POST /api/auth/logout clears the browser's HttpOnly session cookie. The UI
// calls this before redirecting to /login; clearing only in-memory JS state
// leaves the seven-day cookie valid, so the login page's /api/auth/me probe
// would redirect the operator straight back into the app. Clearing is
// idempotent and deliberately succeeds even if the caller is already logged out
// or the cookie is stale.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	clearSessionCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}

// isStreamPath reports whether a ?token=/?ticket= credential is acceptable
// for this route. Long-lived JWTs in URLs leak to logs/history, so query
// credentials are restricted to the streaming endpoints that cannot set
// headers (EventSource/<img>/H.264); everything else uses header or cookie.
// isBrowserTakeoverStreamPath matches exactly
// /api/tasks/{task}/browser/leases/{lease}/takeover/stream. Only this GET
// stream route accepts a single-use ticket; state-changing POSTs never accept
// query credentials, and the long-lived JWT is never accepted in its query.
func isBrowserTakeoverStreamPath(p string) bool {
	if !strings.HasPrefix(p, "/api/tasks/") || !strings.HasSuffix(p, "/takeover/stream") {
		return false
	}
	rest := strings.TrimPrefix(p, "/api/tasks/")
	parts := strings.Split(rest, "/")
	return len(parts) == 6 && parts[0] != "" && parts[1] == "browser" && parts[2] == "leases" && parts[3] != "" && parts[4] == "takeover" && parts[5] == "stream"
}

func isStreamPath(p string) bool {
	switch p {
	case "/api/exploration/activity/stream",
		"/api/logs/stream",
		"/api/mobile/device/stream",
		"/api/mobile/device/h264",
		"/api/mobile/device/screenshot":
		return true
	}
	if isBrowserTakeoverStreamPath(p) {
		return true
	}
	// Only the GET /api/side-questions/{requestID}/events stream route takes
	// query credentials. The sibling POST .../cancel is mutating and must
	// never accept a JWT or ticket from its URL.
	const prefix = "/api/side-questions/"
	if !strings.HasPrefix(p, prefix) || !strings.HasSuffix(p, "/events") {
		return false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(p, prefix), "/events")
	return id != "" && !strings.Contains(id, "/")
}

// sseTicketStore issues single-use, 60-second tickets bound to a validated
// JWT, so cross-origin dev-mode SSE (direct :8787, cookies not sent by
// EventSource) never needs the long-lived JWT in the URL.
type sseTicketEntry struct {
	token   string
	expires time.Time
}

type sseTicketStore struct {
	mu      sync.Mutex
	tickets map[string]sseTicketEntry
}

var globalSseTickets = &sseTicketStore{tickets: make(map[string]sseTicketEntry)}

func (s *sseTicketStore) issue(token string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	id := hex.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, e := range s.tickets {
		if now.After(e.expires) {
			delete(s.tickets, k)
		}
	}
	s.tickets[id] = sseTicketEntry{token: token, expires: now.Add(60 * time.Second)}
	return id
}

func (s *sseTicketStore) consume(id string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.tickets[id]
	if !ok {
		return "", false
	}
	delete(s.tickets, id)
	if time.Now().After(e.expires) {
		return "", false
	}
	return e.token, true
}

// tokenFromHeaderOrCookie reads the JWT without consulting the query string;
// used by the self-validating /api/auth/me and /api/auth/sse-ticket handlers.
func tokenFromHeaderOrCookie(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	return ""
}

// extractToken reads the JWT from Authorization: Bearer header, the
// HttpOnly session cookie, or — on streaming routes only — a single-use
// ?ticket= (preferred) or legacy ?token= query credential.
func extractToken(r *http.Request) string {
	if tok := tokenFromHeaderOrCookie(r); tok != "" && r.Header.Get("Authorization") != "" {
		return tok
	}
	// EventSource (GET) cannot set headers; every mutating request must carry
	// its credential in Authorization or the HttpOnly cookie. Refusing query
	// credentials here also means a refused POST never consumes a ticket.
	if r.Method == http.MethodGet && isStreamPath(r.URL.Path) {
		if t := r.URL.Query().Get("ticket"); t != "" {
			if tok, ok := globalSseTickets.consume(t); ok {
				return tok
			}
		}
		if q := r.URL.Query().Get("token"); q != "" && !isBrowserTakeoverStreamPath(r.URL.Path) {
			// Legacy ?token= remains for older SSE streams, but never for the
			// browser takeover WebSocket: it accepts only cookie/Bearer or a
			// single-use ticket.
			return q
		}
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	return ""
}

// requireAuth wraps h with JWT validation.
// /api/auth/* and /api/health are exempt.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, "unauthorized")
			return
		}
		iat, ok := jwtIssuedAt(tok, s.jwtKey)
		if !ok {
			writeErr(w, 401, "invalid or expired token")
			return
		}
		if revoked, err := s.sessionRevoked(iat); err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		} else if revoked {
			writeErr(w, 401, "session expired, sign in again")
			return
		}
		// Destructive operations are rare enough to audit individually. Keep this
		// at the authenticated boundary so a disappearing task can always be tied
		// back to the API caller instead of inferred from the resulting DB state.
		if r.Method == http.MethodDelete || strings.HasSuffix(p, "/archive") || strings.Contains(p, "/task-archives/") {
			log.Printf("[audit] destructive API %s %s remote=%s ua=%q", r.Method, p, r.RemoteAddr, r.UserAgent())
		}
		h.ServeHTTP(w, r)
	})
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// A read failure must return 503 rather than initialized:false: on initialized:false the frontend sends the user
// to /setup to set a password (login/page.tsx), so wrapping a database failure as 200 pushes the user
// down the road of overwriting the existing password.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

// validatedSessionToken resolves and validates the caller's JWT from the
// header or HttpOnly cookie (never the query string), returning the token
// string. Used by the self-validating handlers under the /api/auth/ prefix,
// which requireAuth exempts.
func (s *Server) validatedSessionToken(w http.ResponseWriter, r *http.Request) (string, bool) {
	tok := tokenFromHeaderOrCookie(r)
	iat, ok := jwtIssuedAt(tok, s.jwtKey)
	if !ok {
		writeErr(w, 401, "unauthorized")
		return "", false
	}
	pg := s.pg(w)
	if pg == nil {
		return "", false
	}
	revoked, err := s.sessionRevoked(iat)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return "", false
	}
	if revoked {
		writeErr(w, 401, "session expired, sign in again")
		return "", false
	}
	return tok, true
}

// GET /api/auth/me — session probe for the browser (FE-1): after a reload the
// web UI holds no in-memory token, so it asks the HttpOnly cookie who it is
// instead of trusting JS-readable storage.
func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.validatedSessionToken(w, r); !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"username": "obsidra", "subject": "obsidra"})
}

// POST /api/auth/sse-ticket — mint a single-use 60s ticket bound to the
// caller's validated JWT for cross-origin dev-mode EventSource URLs (FE-2),
// so the long-lived JWT never has to ride in a query string.
func (s *Server) authSseTicket(w http.ResponseWriter, r *http.Request) {
	tok, ok := s.validatedSessionToken(w, r)
	if !ok {
		return
	}
	ticket := globalSseTickets.issue(tok)
	if ticket == "" {
		writeErr(w, 500, "failed to generate ticket")
		return
	}
	writeJSON(w, 200, map[string]any{"ticket": ticket, "expires_in": 60})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != "" {
		writeErr(w, 403, "password already set")
		return
	}
	if !setupAuthorized(r, s.setupToken) {
		writeErr(w, 403, "first-run setup requires the setup token printed on the server console (stderr) (or a direct loopback connection)")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeLimit(r, &req, maxAuthRequestBytes); err != nil {
		writeDecodeError(w, err, "password cannot be empty")
		return
	}
	if req.Password == "" {
		writeErr(w, 400, "password cannot be empty")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "password encryption failed")
		return
	}
	// INSERT ... ON CONFLICT DO NOTHING rather than an upsert: the GetSetting above is only the
	// fast-fail path; the real "settable only once" guarantee rests on the primary-key constraint. bcrypt takes tens of milliseconds,
	// during which another request may well set the password first, and the read check itself can fail on a fault.
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeErr(w, 500, "save failed: "+err.Error())
		return
	}
	if !inserted {
		writeErr(w, 403, "password already set")
		return
	}
	// The one-time token has done its job; drop it so it cannot be replayed
	// if the password row is ever cleared while this process keeps running.
	s.setupToken = ""
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		writeErr(w, 500, "failed to generate token")
		return
	}
	setSessionCookie(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}

// settingStore is the slice of the settings store that password rotation
// needs. SetSettingsAtomic commits the hash and epoch together so a failed
// epoch write rolls the password hash back with it.
type settingStore interface {
	GetSetting(key string) (string, bool, error)
	SetSetting(key, value string) error
	SetSettingsAtomic(values map[string]string) error
}

// rotatePasswordHash stores the new password hash and bumps the session epoch
// so every token issued under the old password dies with the rotation. Both
// settings are written in one transaction: either both land or neither does.
func rotatePasswordHash(store settingStore, newHash string, now time.Time) error {
	return store.SetSettingsAtomic(map[string]string{
		authPassKey:         newHash,
		authSessionEpochKey: strconv.FormatInt(now.Unix(), 10),
	})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	iat, ok := jwtIssuedAt(extractToken(r), s.jwtKey)
	if !ok {
		writeErr(w, 401, "unauthorized")
		return
	}
	if revoked, err := s.sessionRevoked(iat); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	} else if revoked {
		writeErr(w, 401, "session expired, sign in again")
		return
	}
	// Per-IP throttle on guessing the current password, mirroring the login
	// limiter: a stolen session token must not get unlimited guesses at the
	// old password. Only a wrong current password counts (below); malformed
	// requests do not burn the budget. Checked only after the session is
	// valid, so unauthenticated calls cannot lock an IP out of this route.
	ip := clientIP(r, s.trustedProxies)
	if ok, wait := s.pwdLimit.allow(ip, time.Now()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds()+0.999)))
		writeErr(w, http.StatusTooManyRequests, "too many failed password change attempts, retry later")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeLimit(r, &req, maxAuthRequestBytes); err != nil {
		writeDecodeError(w, err, "malformed request")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "new password cannot be empty")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "password not initialized, set one first")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		s.pwdLimit.fail(ip, time.Now())
		writeErr(w, 401, "current password is wrong")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "password encryption failed")
		return
	}
	// Revoke every session issued under the old password, including this one.
	// Never answer 200 unless the epoch bump landed (SV-3): the old code
	// logged an epoch-write failure and still returned 200, leaving stolen
	// JWTs valid after the rotation that was meant to kill them.
	if err := rotatePasswordHash(pg, string(newHash), time.Now()); err != nil {
		log.Printf("[auth] password rotation failed: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	s.pwdLimit.reset(ip)
	// Rotation revoked every outstanding token including the caller's
	// cookie session; clear it so the client re-authenticates cleanly.
	clearSessionCookie(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/login — validates username/password and returns a JWT.
// Login throttling: the login endpoint is reachable from the internet, so
// unlimited guesses against a short password are the cheapest way in. Counters
// are per client IP, reset by a success and expire with the window.
const (
	maxLoginFailures    = 5
	loginFailureWindow  = 5 * time.Minute
	loginFailureCleanup = 10 * time.Minute
)

type loginFailures struct {
	count int
	until time.Time // when the current window ends
}

type loginLimiter struct {
	mu        sync.Mutex
	byIP      map[string]*loginFailures
	lastSweep time.Time
}

// allow reports whether this IP may attempt a login now, and how long to wait
// when it may not.
func (l *loginLimiter) allow(ip string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, ok := l.byIP[ip]
	if !ok || !now.Before(f.until) {
		if ok {
			delete(l.byIP, ip)
		}
		return true, 0
	}
	if f.count < maxLoginFailures {
		return true, 0
	}
	return false, f.until.Sub(now)
}

// fail records one failed attempt and starts or extends the window.
func (l *loginLimiter) fail(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byIP == nil {
		l.byIP = map[string]*loginFailures{}
	}
	f, ok := l.byIP[ip]
	if !ok || !now.Before(f.until) {
		f = &loginFailures{until: now.Add(loginFailureWindow)}
		l.byIP[ip] = f
	}
	f.count++
	if now.Sub(l.lastSweep) > loginFailureCleanup {
		for k, v := range l.byIP {
			if !now.Before(v.until) {
				delete(l.byIP, k)
			}
		}
		l.lastSweep = now
	}
}

// reset clears this IP's failures after a successful login.
func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.byIP, ip)
}

// peerIP is the host part of the TCP peer address. It is the actual wire
// peer, never a forwarded header value.
func peerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		return r.RemoteAddr
	}
	return host
}

// clientIP is the address the auth limiters count against. It is the TCP
// peer unless the peer is in trusted: then X-Forwarded-For is read from the
// right, past trusted hops, and the first untrusted hop is the client.
// Entries left of that hop come from the client itself and are never used,
// so a client cannot pick its own bucket by spoofing the header. With
// trusted empty (the default) the header is ignored entirely.
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	peer := peerIP(r)
	addr, err := netip.ParseAddr(peer)
	if err != nil || !isTrustedProxy(addr, trusted) {
		return peer
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, raw := range slices.Backward(hops) {
		hop, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			break // keep the last address a trusted proxy reported
		}
		addr = hop
		if !isTrustedProxy(addr, trusted) {
			break
		}
	}
	return addr.Unmap().WithZone("").String()
}

func isTrustedProxy(a netip.Addr, trusted []netip.Prefix) bool {
	a = a.Unmap().WithZone("")
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ParseTrustedProxies parses OBSIDRA_TRUSTED_PROXIES: comma-separated CIDRs
// (a bare address means that one host). Empty means no trusted proxy, so
// X-Forwarded-For is ignored. Server.New applies it; an invalid value is
// dropped (fail closed: nobody is trusted) rather than guessed at.
func ParseTrustedProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("%q is not a CIDR or an IP address", f)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// dummyPasswordHash is a bcrypt hash, at bcrypt.DefaultCost, of a random
// value nobody knows. Login compares the supplied password with it when the
// username is not the known admin (or no password is stored), so those
// failures take as long as a wrong password instead of returning instantly
// and leaking which usernames exist by timing.
const dummyPasswordHash = "$2a$10$q3PtCPdK54phQysOf2IZZOHePImU5CNoJzh0KZMQzAGcM38h3tthy"

func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeLimit(r, &req, maxAuthRequestBytes); err != nil {
		writeDecodeError(w, err, "malformed request")
		return
	}
	ip := clientIP(r, s.trustedProxies)
	if ok, wait := s.login.allow(ip, time.Now()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds()+0.999)))
		writeErr(w, http.StatusTooManyRequests, "too many failed login attempts, retry later")
		return
	}
	hash, stored, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	// Always run one bcrypt comparison, against the dummy hash when the
	// username is unknown or no password is stored, so a wrong username is
	// not distinguishable from a wrong password by response time. The dummy
	// comparison can never authenticate: the known-user and stored checks
	// below still gate the token.
	knownUser := strings.EqualFold(strings.TrimSpace(req.Username), "obsidra")
	compareHash := dummyPasswordHash
	if knownUser && stored && hash != "" {
		compareHash = hash
	}
	match := bcrypt.CompareHashAndPassword([]byte(compareHash), []byte(req.Password)) == nil
	if !knownUser {
		s.login.fail(ip, time.Now())
		writeErr(w, 401, "wrong username or password")
		return
	}
	if !stored || hash == "" {
		writeErr(w, 403, "password not initialized, set one first")
		return
	}
	if !match {
		s.login.fail(ip, time.Now())
		writeErr(w, 401, "wrong username or password")
		return
	}
	s.login.reset(ip)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		writeErr(w, 500, "failed to generate token")
		return
	}
	setSessionCookie(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}
