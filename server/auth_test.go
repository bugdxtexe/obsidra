package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

// GetSetting's return values for "key does not exist" and "read failed" differ only by an error: in both cases value is the
// empty string. Once a password-related handler treats the error as "no password set yet", it opens the initialization
// entry point during a database blip -- authInit would let an unauthenticated request overwrite the existing admin password,
// and authStatus would send the frontend straight to /setup to do exactly that.
//
// snapshotAuthSettings captures the admin password hash and the session epoch so a
// test that rewrites them (login, change-password, uninitialized-setup scenarios)
// restores the shared database's real state. Call it right after NewManager and run
// the returned func in the same cleanup as Close.
func snapshotAuthSettings(t *testing.T, m *Manager) func() {
	t.Helper()
	type saved struct {
		key, value string
		ok         bool
	}
	var snaps []saved
	for _, key := range []string{authPassKey, authSessionEpochKey} {
		v, ok, err := m.pg.GetSetting(key)
		if err != nil {
			t.Fatalf("snapshot %s: %v", key, err)
		}
		snaps = append(snaps, saved{key: key, value: v, ok: ok})
	}
	return func() {
		for _, snap := range snaps {
			if snap.ok {
				_ = m.pg.SetSetting(snap.key, snap.value)
				continue
			}
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, snap.key)
		}
	}
}

// These two tests shut down the handler's connection pool to force a read failure and assert both areas fail closed.
func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	// Shut the pool down so subsequent GetSetting calls return an error instead of sql.ErrNoRows.
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (treating a read failure as uninitialized sends the user to /setup to overwrite the password); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("a read failure must not answer initialized, got %v", *payload.Initialized)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"password":"correct horse battery"}`)
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", body))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (letting a read failure through lets an unauthenticated request overwrite the existing password); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("a read failure must not issue a token: %s", w.Body.String())
	}
}

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"empty", "", true},
		{"eleven characters are under the new minimum", "12345678901", true},
		{"twelve characters meet it", "123456789012", false},
		{"eleven Cyrillic characters count by characters, not bytes", "жжжжжжжжжжж", true},
		{"twelve Cyrillic characters meet it", "жжжжжжжжжжжж", false},
		{"72 bytes", strings.Repeat("a", 72), false},
		{"73 bytes exceeds the bcrypt limit", strings.Repeat("a", 73), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatePassword(tc.pw); (got != "") != tc.wantErr {
				t.Fatalf("validatePassword(%q)=%q, wantErr=%v", tc.pw, got, tc.wantErr)
			}
		})
	}
}

// loginAs calls the login handler from a fixed IP.
func loginAs(s *Server, ip, password string) *httptest.ResponseRecorder {
	body := strings.NewReader(fmt.Sprintf(`{"username":"obsidra","password":%q}`, password))
	req := httptest.NewRequest("POST", "/api/auth/login", body)
	req.RemoteAddr = ip + ":40001"
	w := httptest.NewRecorder()
	s.authLogin(w, req)
	return w
}

// TestLoginRateLimitPerIP: a password endpoint reachable from the internet must
// not accept unlimited guesses. After the failure budget the IP gets 429 with a
// Retry-After, while another IP is unaffected.
func TestLoginRateLimitPerIP(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	restoreAuth := snapshotAuthSettings(t, m)
	t.Cleanup(func() { restoreAuth(); m.Close() })
	hash, err := bcrypt.GenerateFromPassword([]byte("correct horse battery staple"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(authPassKey, string(hash)); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}

	for i := 0; i < maxLoginFailures; i++ {
		if w := loginAs(s, "203.0.113.9", "wrong-password"); w.Code != 401 {
			t.Fatalf("failure %d = %d, want 401 (body %s)", i+1, w.Code, w.Body.String())
		}
	}
	w := loginAs(s, "203.0.113.9", "correct horse battery staple")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("after the failure budget = %d, want 429", w.Code)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
	if w := loginAs(s, "203.0.113.10", "correct horse battery staple"); w.Code != 200 {
		t.Fatalf("another IP = %d, want 200; the limiter is global instead of per IP", w.Code)
	}
}

// TestLoginSuccessResetsFailures: a legitimate session must not be locked out by
// an earlier typo streak.
func TestLoginSuccessResetsFailures(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	restoreAuth := snapshotAuthSettings(t, m)
	t.Cleanup(func() { restoreAuth(); m.Close() })
	hash, err := bcrypt.GenerateFromPassword([]byte("correct horse battery staple"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(authPassKey, string(hash)); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	for i := 0; i < maxLoginFailures-1; i++ {
		if w := loginAs(s, "198.51.100.4", "wrong-password"); w.Code != 401 {
			t.Fatalf("failure %d = %d", i+1, w.Code)
		}
	}
	if w := loginAs(s, "198.51.100.4", "correct horse battery staple"); w.Code != 200 {
		t.Fatalf("login after typo streak = %d, want 200", w.Code)
	}
	for i := 0; i < maxLoginFailures-1; i++ {
		if w := loginAs(s, "198.51.100.4", "wrong-password"); w.Code != 401 {
			t.Fatalf("failure after success %d = %d, want 401; the counter did not reset", i+1, w.Code)
		}
	}
}

// protectedProbe reports the status of a protected request carrying a token.
func protectedProbe(s *Server, token string) int {
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest("GET", "/api/tasks", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Code
}

// TestPasswordChangeRevokesExistingSessions: changing the password must end the
// sessions that were issued under the old password, otherwise a stolen cookie
// outlives the rotation that was meant to invalidate it.
func TestPasswordChangeRevokesExistingSessions(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	restoreAuth := snapshotAuthSettings(t, m)
	t.Cleanup(func() { restoreAuth(); m.Close() })
	oldHash, err := bcrypt.GenerateFromPassword([]byte("old password is long"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(authPassKey, string(oldHash)); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	oldToken, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if code := protectedProbe(s, oldToken); code != 204 {
		t.Fatalf("token before change = %d, want 204", code)
	}

	body := strings.NewReader(`{"old_password":"old password is long","new_password":"new password is longer"}`)
	req := httptest.NewRequest("POST", "/api/auth/change-password", body)
	req.Header.Set("Authorization", "Bearer "+oldToken)
	w := httptest.NewRecorder()
	s.authChangePassword(w, req)
	if w.Code != 200 {
		t.Fatalf("change password = %d, body %s", w.Code, w.Body.String())
	}

	if code := protectedProbe(s, oldToken); code != 401 {
		t.Fatalf("token after change = %d, want 401; the old session outlived the password rotation", code)
	}
	// Revoked token must ALSO be rejected by /api/auth/change-password itself.
	replayReq := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"new password is longer","new_password":"third password is longer"}`))
	replayReq.Header.Set("Authorization", "Bearer "+oldToken)
	replayW := httptest.NewRecorder()
	s.authChangePassword(replayW, replayReq)
	if replayW.Code != 401 || !strings.Contains(replayW.Body.String(), "session expired") {
		t.Fatalf("revoked token on change-password = %d (%s), want 401 session expired", replayW.Code, replayW.Body.String())
	}
	// A session issued after the change works. Wait past the rotation second: iat
	// is second-granular, so a token signed in the same second is intentionally
	// treated as stale.
	time.Sleep(1100 * time.Millisecond)
	newToken, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if code := protectedProbe(s, newToken); code != 204 {
		t.Fatalf("fresh token = %d, want 204", code)
	}
}

func callSetupInit(s *Server, ip, token, password string) *httptest.ResponseRecorder {
	body := strings.NewReader(fmt.Sprintf(`{"password":%q}`, password))
	req := httptest.NewRequest("POST", "/api/auth/init", body)
	req.RemoteAddr = ip + ":33001"
	// The loopback bypass needs a loopback Host as well as a loopback peer
	// (see setupAuthorized), so a loopback caller presents one by default.
	if ip == "127.0.0.1" {
		req.Host = "127.0.0.1:8787"
	} else if ip == "::1" {
		req.Host = "[::1]:8787"
	}
	if token != "" {
		req.Header.Set("X-Obsidra-Setup-Token", token)
	}
	w := httptest.NewRecorder()
	s.authInit(w, req)
	return w
}

// TestSetupTokenRequiredForNonLoopback: an uninitialized instance reachable from
// the network must not let the first caller claim the admin account.
func TestSetupTokenRequiredForNonLoopback(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	restoreAuth := snapshotAuthSettings(t, m)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key = ANY($1)`, []string{authPassKey, authSessionEpochKey})
		restoreAuth()
		m.Close()
	})
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key = ANY($1)`, []string{authPassKey, authSessionEpochKey})
	s := &Server{m: m, setupToken: "setup-token-xyz"}

	w := callSetupInit(s, "203.0.113.77", "", "a long enough password")
	if w.Code != 403 {
		t.Fatalf("init without setup token = %d, want 403; body %s", w.Code, w.Body.String())
	}

	w = callSetupInit(s, "203.0.113.77", "wrong-token", "a long enough password")
	if w.Code != 403 {
		t.Fatalf("init with a wrong setup token = %d, want 403", w.Code)
	}

	w = callSetupInit(s, "203.0.113.77", "setup-token-xyz", "a long enough password")
	if w.Code != 200 {
		t.Fatalf("init with the setup token = %d, want 200; body %s", w.Code, w.Body.String())
	}
}

// TestSetupFromLoopbackWithoutToken: a local operator setting up over SSH/tunnel
// does not need to copy a token.
func TestSetupFromLoopbackWithoutToken(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	restoreAuth := snapshotAuthSettings(t, m)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key = ANY($1)`, []string{authPassKey, authSessionEpochKey})
		restoreAuth()
		m.Close()
	})
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key = ANY($1)`, []string{authPassKey, authSessionEpochKey})
	s := &Server{m: m}
	w := callSetupInit(s, "127.0.0.1", "", "a long enough password")
	if w.Code != 200 {
		t.Fatalf("loopback init = %d, want 200; body %s", w.Code, w.Body.String())
	}
}

// TestExtractTokenPrefersExplicitQueryTokenOverStaleCookie: SSE/MJPEG/H.264 stream URLs
// pass the fresh localStorage JWT via ?token=. If an older/expired obsidra_token cookie is
// still present in the browser, the explicit ?token= must win instead of returning 401.
func TestExtractTokenPrefersExplicitQueryTokenOverStaleCookie(t *testing.T) {
	req := httptest.NewRequest("GET", "/api/mobile/device/stream?serial=localhost:54333&token=fresh-query-jwt", nil)
	req.AddCookie(&http.Cookie{Name: "obsidra_token", Value: "stale-expired-cookie-jwt"})
	if got := extractToken(req); got != "fresh-query-jwt" {
		t.Fatalf("extractToken = %q, want fresh-query-jwt (explicit ?token= must beat stale cookie)", got)
	}
	// Authorization: Bearer still takes highest precedence
	req.Header.Set("Authorization", "Bearer header-jwt")
	if got := extractToken(req); got != "header-jwt" {
		t.Fatalf("extractToken with Bearer = %q, want header-jwt", got)
	}
	// Cookie alone still works when neither Bearer nor ?token= is sent
	reqCookie := httptest.NewRequest("GET", "/api/mobile/device/stream?serial=localhost:54333", nil)
	reqCookie.AddCookie(&http.Cookie{Name: "obsidra_token", Value: "cookie-only-jwt"})
	if got := extractToken(reqCookie); got != "cookie-only-jwt" {
		t.Fatalf("extractToken cookie-only = %q, want cookie-only-jwt", got)
	}
}

// fakeSettingStore models atomic password rotation. Its SetSettingsAtomic
// applies all values only after checking the injected failure, so the test
// verifies that an epoch failure leaves no partial password change behind.
type fakeSettingStore struct {
	values         map[string]string
	failEpochWrite bool
}

func (f *fakeSettingStore) GetSetting(key string) (string, bool, error) {
	v, ok := f.values[key]
	return v, ok, nil
}

func (f *fakeSettingStore) SetSetting(key, value string) error {
	if f.values == nil {
		f.values = map[string]string{}
	}
	f.values[key] = value
	return nil
}

func (f *fakeSettingStore) SetSettingsAtomic(values map[string]string) error {
	if f.failEpochWrite {
		if _, ok := values[authSessionEpochKey]; ok {
			return errors.New("epoch write failed")
		}
	}
	if f.values == nil {
		f.values = map[string]string{}
	}
	for key, value := range values {
		f.values[key] = value
	}
	return nil
}

// TestRotatePasswordHashEpochFailureIsError: epoch-write failure must be
// returned, never swallowed (SV-3).
func TestRotatePasswordHashEpochFailureIsError(t *testing.T) {
	store := &fakeSettingStore{failEpochWrite: true}
	err := rotatePasswordHash(store, "new-hash", time.Unix(1_700_000_100, 0))
	if err == nil {
		t.Fatal("rotatePasswordHash swallowed the epoch-write failure; the handler would answer 200 with old sessions still valid (SV-3), want an error")
	}
	if got := store.values[authPassKey]; got != "" {
		t.Fatalf("failed rotation stored password hash %q, want no partial write", got)
	}
}

// TestRotatePasswordHashSuccess: the happy path writes both keys, epoch = now.
func TestRotatePasswordHashSuccess(t *testing.T) {
	store := &fakeSettingStore{}
	now := time.Unix(1_700_000_100, 0)
	if err := rotatePasswordHash(store, "new-hash", now); err != nil {
		t.Fatalf("rotatePasswordHash = %v, want nil", err)
	}
	if got := store.values[authPassKey]; got != "new-hash" {
		t.Fatalf("password hash stored = %q, want new-hash", got)
	}
	if got := store.values[authSessionEpochKey]; got != "1700000100" {
		t.Fatalf("session epoch stored = %q, want 1700000100", got)
	}
}

// TestEpochRevokedFailsClosedOnGarbage (SV-18): a stored epoch that is present
// but malformed or ≤0 must revoke (fail closed), contradicting the old parse
// path that returned not-revoked. Only a genuinely absent epoch (no rotation
// ever happened) is not revoked.
func TestEpochRevokedFailsClosedOnGarbage(t *testing.T) {
	for _, tc := range []struct {
		name    string
		raw     string
		present bool
		iat     int64
		want    bool
	}{
		{"absent epoch, no rotation ever", "", false, 100, false},
		{"garbage epoch fails closed", "not-a-number", true, 100, true},
		{"empty stored epoch fails closed", "", true, 100, true},
		{"zero epoch fails closed", "0", true, 100, true},
		{"negative epoch fails closed", "-7", true, 100, true},
		{"token issued before rotation revoked", "200", true, 100, true},
		{"token issued after rotation valid", "50", true, 100, false},
		{"token issued in rotation second revoked", "100", true, 100, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := epochRevoked(tc.raw, tc.present, tc.iat); got != tc.want {
				t.Fatalf("epochRevoked(%q, present=%v, iat=%d) = %v, want %v", tc.raw, tc.present, tc.iat, got, tc.want)
			}
		})
	}
}

// FE-1/FE-2: query credentials are accepted on streaming routes only, and
// single-use tickets bind to the validated JWT instead of embedding it.
func TestExtractTokenQueryOnlyOnStreamPaths(t *testing.T) {
	mk := func(target string) *http.Request { return httptest.NewRequest(http.MethodGet, target, nil) }
	if got := extractToken(mk("/api/tasks?token=jwt123")); got != "" {
		t.Fatalf("non-stream ?token= accepted: %q", got)
	}
	if got := extractToken(mk("/api/exploration/activity/stream?task=1&token=jwt123")); got != "jwt123" {
		t.Fatalf("stream ?token= = %q, want jwt123", got)
	}
	r := mk("/api/tasks?token=jwt123")
	r.Header.Set("Authorization", "Bearer headerTok")
	if got := extractToken(r); got != "headerTok" {
		t.Fatalf("header precedence = %q, want headerTok", got)
	}
	ticket := globalSseTickets.issue("ticketTok")
	if ticket == "" {
		t.Fatal("issue returned empty ticket")
	}
	if got := extractToken(mk("/api/logs/stream?ticket=" + ticket)); got != "ticketTok" {
		t.Fatalf("stream ?ticket= = %q, want ticketTok", got)
	}
	if got := extractToken(mk("/api/logs/stream?ticket=" + ticket)); got != "" {
		t.Fatalf("ticket replayed: %q, want single-use", got)
	}
	if got := extractToken(mk("/api/tasks?ticket=" + globalSseTickets.issue("x"))); got != "" {
		t.Fatalf("non-stream ?ticket= accepted: %q", got)
	}
}

func TestSetSessionCookieHttpOnly(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	setSessionCookie(rec, req, "abc.def.ghi")
	var found *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			found = c
		}
	}
	if found == nil {
		t.Fatal("session cookie not set")
	}
	if !found.HttpOnly || found.Path != "/" || found.Value != "abc.def.ghi" {
		t.Fatalf("cookie = %+v, want HttpOnly Path=/ with token value", found)
	}
}

// P1-12: a signature-valid token without exp must not be accepted — it
// would otherwise live forever. signJWT always sets exp, so anything
// without one is not a token this server issued.
func TestJWTRequiresExp(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	mk := func(claims jwt.RegisteredClaims) string {
		t.Helper()
		tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	now := time.Now()
	noExp := mk(jwt.RegisteredClaims{Subject: "obsidra", IssuedAt: jwt.NewNumericDate(now)})
	withExp := mk(jwt.RegisteredClaims{Subject: "obsidra", IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour))})
	expired := mk(jwt.RegisteredClaims{Subject: "obsidra", IssuedAt: jwt.NewNumericDate(now.Add(-2 * time.Hour)), ExpiresAt: jwt.NewNumericDate(now.Add(-time.Hour))})

	issued, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyJWT(issued, key) {
		t.Fatal("signJWT token rejected: issuance must set exp")
	}
	if verifyJWT(noExp, key) {
		t.Fatal("token without exp accepted by verifyJWT")
	}
	if _, ok := jwtIssuedAt(noExp, key); ok {
		t.Fatal("token without exp accepted by jwtIssuedAt")
	}
	if !verifyJWT(withExp, key) {
		t.Fatal("token with exp rejected")
	}
	if _, ok := jwtIssuedAt(withExp, key); !ok {
		t.Fatal("jwtIssuedAt rejected a token with exp")
	}
	if verifyJWT(expired, key) {
		t.Fatal("expired token accepted")
	}
}

func mustTrusted(t *testing.T, s string) []netip.Prefix {
	t.Helper()
	p, err := ParseTrustedProxies(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseTrustedProxies(t *testing.T) {
	if p, err := ParseTrustedProxies(" "); err != nil || len(p) != 0 {
		t.Fatalf("empty: %v, %v; want no proxies", p, err)
	}
	p, err := ParseTrustedProxies(" 127.0.0.1/32, 10.1.2.3/8 ,::1")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(p); got != "[127.0.0.1/32 10.0.0.0/8 ::1/128]" {
		t.Fatalf("got %s", got)
	}
	for _, bad := range []string{"proxy.local", "10.0.0.0/33", "127.0.0.1,nope"} {
		if _, err := ParseTrustedProxies(bad); err == nil {
			t.Fatalf("%q: want an error", bad)
		}
	}
}

// P1-12: X-Forwarded-For is honoured only from configured proxy peers, and
// only the hops to the right of the first untrusted address count — a
// client must not be able to pick (or escape) its limiter bucket.
func TestClientIP(t *testing.T) {
	trusted := mustTrusted(t, "127.0.0.1/32,10.0.0.0/8")
	for _, tc := range []struct {
		name, remote string
		xff          []string
		trusted      []netip.Prefix
		want         string
	}{
		{"direct client, no proxies configured", "198.51.100.9:5000", nil, nil, "198.51.100.9"},
		{"direct client, proxies configured", "198.51.100.9:5000", nil, trusted, "198.51.100.9"},
		{"spoofed header, no proxies configured", "198.51.100.9:5000", []string{"203.0.113.1"}, nil, "198.51.100.9"},
		{"spoofed header from an untrusted peer", "198.51.100.9:5000", []string{"203.0.113.1"}, trusted, "198.51.100.9"},
		{"spoofed header claiming a trusted address", "198.51.100.9:5000", []string{"127.0.0.1"}, trusted, "198.51.100.9"},
		{"one trusted proxy", "127.0.0.1:5000", []string{"198.51.100.7"}, trusted, "198.51.100.7"},
		{"client-supplied entries left of the real hop", "127.0.0.1:5000", []string{"203.0.113.1, 10.0.0.9, 198.51.100.7"}, trusted, "198.51.100.7"},
		{"chain of trusted proxies", "127.0.0.1:5000", []string{"203.0.113.1, 198.51.100.7, 10.0.0.5"}, trusted, "198.51.100.7"},
		{"chain split over header lines", "127.0.0.1:5000", []string{"203.0.113.1", "198.51.100.7, 10.0.0.5"}, trusted, "198.51.100.7"},
		{"trusted proxy without the header", "127.0.0.1:5000", nil, trusted, "127.0.0.1"},
		{"unparsable hop stops the walk", "127.0.0.1:5000", []string{"198.51.100.7, garbage, 10.0.0.5"}, trusted, "10.0.0.5"},
		{"IPv6 client behind the proxy", "127.0.0.1:5000", []string{"2001:db8::7"}, trusted, "2001:db8::7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tc.remote
			for _, v := range tc.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := clientIP(r, tc.trusted); got != tc.want {
				t.Fatalf("clientIP=%s want %s", got, tc.want)
			}
		})
	}
}

// P1-12: the loopback setup bypass is for direct local access only. Behind
// a same-host reverse proxy the peer is loopback but the Host is public, so
// the token is required; a remote caller spoofing a loopback Host gains
// nothing because its peer is not loopback.
func TestSetupAuthorizedLoopbackRequiresLoopbackHost(t *testing.T) {
	const token = "setup-token-xyz"
	for _, tc := range []struct {
		name, remote, host, header string
		want                       bool
	}{
		{"direct ipv4 loopback", "127.0.0.1:33001", "127.0.0.1:8787", "", true},
		{"direct localhost name", "127.0.0.1:33001", "localhost:8787", "", true},
		{"direct ipv6 loopback", "[::1]:33001", "[::1]:8787", "", true},
		{"loopback peer, public host (behind proxy)", "127.0.0.1:33001", "example.com", "", false},
		{"loopback peer, public host, with token", "127.0.0.1:33001", "example.com", token, true},
		{"remote peer, spoofed loopback host", "203.0.113.77:33001", "127.0.0.1:8787", "", false},
		{"remote peer, with token", "203.0.113.77:33001", "example.com", token, true},
		{"remote peer, wrong token", "203.0.113.77:33001", "example.com", "nope", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/auth/init", nil)
			r.RemoteAddr = tc.remote
			r.Host = tc.host
			if tc.header != "" {
				r.Header.Set(setupTokenHeader, tc.header)
			}
			if got := setupAuthorized(r, token); got != tc.want {
				t.Fatalf("setupAuthorized(peer=%s host=%s header=%q)=%v want %v", tc.remote, tc.host, tc.header, got, tc.want)
			}
		})
	}
}

// lockedBuffer is a bytes.Buffer that goroutines still logging in the
// background can write to while the test reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// captureLogSink routes the standard logger through a fresh log sink for
// the test, as StartLogCapture does in the binary, and makes it the sink
// the /api/logs endpoints read. passthrough receives what the sink
// forwards to stderr.
func captureLogSink(t *testing.T) (sink *logSinkT, passthrough *lockedBuffer) {
	t.Helper()
	passthrough = &lockedBuffer{}
	sink = &logSinkT{cap: 3000, subs: map[chan LogLine]struct{}{}, out: passthrough}
	prevSink, prevOut := logSink, log.Writer()
	logSink = sink
	log.SetOutput(sink)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		logSink = prevSink
	})
	return sink, passthrough
}

func sinkText(s *logSinkT) string {
	lines, _ := s.recent(0, 0)
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l.Text)
		b.WriteByte('\n')
	}
	return b.String()
}

// P1-12: the setup token claims the instance, and /api/logs serves the log
// sink to any session; the sink (ring, persisted rows, stream) must never
// hold it. It goes to the server console (stderr) only.
func TestSetupTokenStaysOutOfLogSink(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	restoreAuth := snapshotAuthSettings(t, m)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key = ANY($1)`, []string{authPassKey, authSessionEpochKey})
		restoreAuth()
		m.Close()
	})
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key = ANY($1)`, []string{authPassKey, authSessionEpochKey})
	sink, passthrough := captureLogSink(t)
	console := &lockedBuffer{}
	prevConsole := setupTokenOut
	setupTokenOut = console
	t.Cleanup(func() { setupTokenOut = prevConsole })

	s := &Server{m: m}
	s.initSetupToken()
	if s.setupToken == "" {
		t.Fatal("no setup token generated while no password is set")
	}
	if got := console.String(); !strings.Contains(got, s.setupToken) {
		t.Errorf("the server console does not show the setup token: %q", strings.ReplaceAll(got, s.setupToken, "<token>"))
	}
	if got := sinkText(sink); strings.Contains(got, s.setupToken) {
		t.Errorf("the log sink holds the setup token:\n%s", got)
	}
	if got := passthrough.String(); strings.Contains(got, s.setupToken) {
		t.Errorf("the sink forwarded the setup token:\n%s", got)
	}
	// The operator is still told where to find it.
	if got := sinkText(sink); !strings.Contains(got, "[auth]") || !strings.Contains(got, "server console") {
		t.Errorf("the log sink does not say where the setup token was printed:\n%s", got)
	}
}

// P1-12: wrong-current-password guesses on change-password are throttled
// per client IP, mirroring the login limiter; another IP is unaffected and
// a success resets the counter.
func TestChangePasswordRateLimitPerIP(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	restoreAuth := snapshotAuthSettings(t, m)
	t.Cleanup(func() { restoreAuth(); m.Close() })
	hash, err := bcrypt.GenerateFromPassword([]byte("correct horse battery staple"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(authPassKey, string(hash)); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	changeAs := func(ip, oldPassword string) *httptest.ResponseRecorder {
		body := strings.NewReader(fmt.Sprintf(`{"old_password":%q,"new_password":"new password is longer"}`, oldPassword))
		req := httptest.NewRequest("POST", "/api/auth/change-password", body)
		req.RemoteAddr = ip + ":40001"
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		s.authChangePassword(w, req)
		return w
	}
	for i := 0; i < maxLoginFailures; i++ {
		if w := changeAs("203.0.113.9", "wrong-password"); w.Code != 401 {
			t.Fatalf("failure %d = %d, want 401 (body %s)", i+1, w.Code, w.Body.String())
		}
	}
	w := changeAs("203.0.113.9", "correct horse battery staple")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("after the failure budget = %d, want 429; body %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
	if w := changeAs("203.0.113.10", "correct horse battery staple"); w.Code != 200 {
		t.Fatalf("another IP = %d, want 200; the limiter is global instead of per IP (body %s)", w.Code, w.Body.String())
	}
}

// P1-12: an unknown username gets the same 401 as a wrong password (after a
// dummy bcrypt comparison) and counts against the login limiter, so
// username probing is throttled too.
func TestLoginWrongUsernameCountsAndFails(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	restoreAuth := snapshotAuthSettings(t, m)
	t.Cleanup(func() { restoreAuth(); m.Close() })
	hash, err := bcrypt.GenerateFromPassword([]byte("correct horse battery staple"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(authPassKey, string(hash)); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	loginNamed := func(ip, username, password string) *httptest.ResponseRecorder {
		body := strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, username, password))
		req := httptest.NewRequest("POST", "/api/auth/login", body)
		req.RemoteAddr = ip + ":40001"
		w := httptest.NewRecorder()
		s.authLogin(w, req)
		return w
	}
	for i := 0; i < maxLoginFailures; i++ {
		if w := loginNamed("198.51.100.99", "notobsidra", "correct horse battery staple"); w.Code != 401 {
			t.Fatalf("wrong-username attempt %d = %d, want 401 (body %s)", i+1, w.Code, w.Body.String())
		}
	}
	if w := loginNamed("198.51.100.99", "obsidra", "correct horse battery staple"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("correct login after wrong-username budget = %d, want 429; wrong usernames did not count", w.Code)
	}
	if w := loginNamed("198.51.100.100", "obsidra", "correct horse battery staple"); w.Code != 200 {
		t.Fatalf("another IP = %d, want 200 (body %s)", w.Code, w.Body.String())
	}
}
