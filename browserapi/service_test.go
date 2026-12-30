package browserapi

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestConnectionURIRoundTripAndPasswordDerivation(t *testing.T) {
	svc := &Service{secret: []byte("unit-test-secret"), publicURL: mustURL(t, "wss://browser.example.test:9222")}
	account := db.BrowserAPIAccount{Login: "bc0123456789abcdef0123", PasswordNonce: "nonce-1"}
	profile := db.BrowserAPIProfile{ProfileID: "profile_1", Country: "US"}
	override := mustURL(t, "socks5://user:pass@proxy.example.test:1080")
	uri := svc.connectionURI(account, profile, override)
	parsed, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Scheme != "wss" || parsed.Host != "browser.example.test:9222" {
		t.Fatalf("uri = %q", uri)
	}
	username := parsed.User.Username()
	password, _ := parsed.User.Password()
	if password != derivePassword(svc.secret, account.Login, account.PasswordNonce) {
		t.Fatal("derived password does not match URI password")
	}
	if !strings.Contains(username, "-country-us-pid-profile_1-proxy-") {
		t.Fatalf("username = %q", username)
	}
	auth, err := ParseConnectionUsername(username)
	if err != nil {
		t.Fatalf("parse username: %v", err)
	}
	if auth.Login != account.Login || auth.ProfileID != profile.ProfileID {
		t.Fatalf("parsed auth = %+v", auth)
	}
	if auth.ProxyOverride == nil || auth.ProxyOverride.String() != override.String() {
		t.Fatalf("parsed proxy override = %v", auth.ProxyOverride)
	}
}

func TestParseConnectionUsernameCases(t *testing.T) {
	proxy := "http://u:p@1.2.3.4:8080"
	encoded := base64.RawURLEncoding.EncodeToString([]byte(proxy))
	cases := []struct {
		username string
		login    string
		profile  string
		proxy    string
		wantErr  bool
	}{
		{username: "bc123", login: "bc123"},
		{username: "bc123-country-de-pid-profile_1", login: "bc123", profile: "profile_1"},
		{username: "bc123-pid-p1-proxy-" + encoded, login: "bc123", profile: "p1", proxy: proxy},
		{username: "bc123-pid-p1-dt-android-proxy-" + encoded, login: "bc123", profile: "p1", proxy: proxy},
		{username: "bc123-pid-bad-id", wantErr: true},
		{username: "bc123-pid-p1-proxy-***", wantErr: true},
		{username: "", wantErr: true},
	}
	for _, tc := range cases {
		got, err := ParseConnectionUsername(tc.username)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseConnectionUsername(%q) succeeded, want error", tc.username)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseConnectionUsername(%q): %v", tc.username, err)
			continue
		}
		if got.Login != tc.login || got.ProfileID != tc.profile {
			t.Errorf("ParseConnectionUsername(%q) = %+v", tc.username, got)
		}
		if tc.proxy != "" && (got.ProxyOverride == nil || got.ProxyOverride.String() != tc.proxy) {
			t.Errorf("proxy for %q = %v, want %s", tc.username, got.ProxyOverride, tc.proxy)
		}
	}
}

func TestResolveProxyPriority(t *testing.T) {
	svc := &Service{}
	accountProxy := db.BrowserAPIProxy{Type: "http", Host: "account.proxy", Port: 8080}
	profileProxy := db.BrowserAPIProxy{Type: "socks5", Host: "profile.proxy", Port: 1080}
	account := db.BrowserAPIAccount{ProxyMode: db.BrowserAPIProxyModeCustomProxy, CustomProxy: accountProxy}
	override := mustURL(t, "http://override.proxy:3128")
	profile := db.BrowserAPIProfile{ProxyMode: db.BrowserAPIProxyModeInherit}

	got, err := svc.ResolveProxy(account, profile, nil)
	if err != nil || got == nil || got.Host != "account.proxy:8080" {
		t.Fatalf("inherit = %v, %v", got, err)
	}
	profile.ProxyMode = db.BrowserAPIProxyModeCustomProxy
	profile.CustomProxy = profileProxy
	got, err = svc.ResolveProxy(account, profile, nil)
	if err != nil || got == nil || got.String() != "socks5://profile.proxy:1080" {
		t.Fatalf("profile custom = %v, %v", got, err)
	}
	got, err = svc.ResolveProxy(account, profile, override)
	if err != nil || got == nil || got.String() != override.String() {
		t.Fatalf("override = %v, %v", got, err)
	}
	profile.ProxyMode = db.BrowserAPIProxyModeNone
	got, err = svc.ResolveProxy(account, profile, nil)
	if err != nil || got != nil {
		t.Fatalf("none = %v, %v", got, err)
	}
}

func TestProxyValidationAndRedaction(t *testing.T) {
	good := db.BrowserAPIProxy{Type: "HTTP", Host: "proxy.example.test", Port: 8080, Login: "u", Password: "secret"}
	normalized, err := normalizeProxy(good)
	if err != nil || normalized.Type != "http" || normalized.Password != "secret" {
		t.Fatalf("normalize = %+v, %v", normalized, err)
	}
	redacted := RedactProxy(normalized)
	if redacted.Password != "***" {
		t.Fatalf("redacted password = %q", redacted.Password)
	}
	merged := MergeProxy(normalized, redacted)
	if merged.Password != "secret" {
		t.Fatalf("merge did not preserve password: %+v", merged)
	}
	for _, bad := range []db.BrowserAPIProxy{
		{Type: "ftp", Host: "h", Port: 1},
		{Type: "http", Host: "", Port: 1},
		{Type: "http", Host: "h", Port: 0},
		{Type: "http", Host: "h\n", Port: 1},
	} {
		if _, err := normalizeProxy(bad); err == nil {
			t.Errorf("normalizeProxy(%+v) succeeded, want error", bad)
		}
	}
	if _, err := ParseProxyURL("http://proxy.example.test"); err == nil {
		t.Fatal("ParseProxyURL accepted a proxy without a port")
	}
}

func TestConfigValidation(t *testing.T) {
	cfg := Config{
		PublicURL: "ws://127.0.0.1:9222", Image: defaultObscuraImage, Network: "obsidra_default",
		SessionTTL: 30 * time.Minute, MaxSessions: 4,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	cfg.PublicURL = "http://127.0.0.1:9222"
	if err := cfg.Validate(); err == nil {
		t.Fatal("http public URL accepted")
	}
	cfg.PublicURL = "ws://user:pass@127.0.0.1:9222"
	if err := cfg.Validate(); err == nil {
		t.Fatal("userinfo public URL accepted")
	}
	cfg.PublicURL = "ws://127.0.0.1:9222/path"
	if err := cfg.Validate(); err == nil {
		t.Fatal("public URL with path accepted")
	}
	cfg.PublicURL = "ws://127.0.0.1:9222"
	cfg.Image = "h4ckf0r0day/obscura:latest"
	if err := cfg.Validate(); err == nil {
		t.Fatal("unpinned image accepted")
	}
}

func TestStageEnvFileRejectsNewlines(t *testing.T) {
	path, err := stageEnvFile([]string{"A=1", "B=x=y"})
	if err != nil {
		t.Fatal(err)
	}
	if path == "" {
		t.Fatal("empty env file path")
	}
	t.Cleanup(func() { _ = os.Remove(path) })
	if _, err := stageEnvFile([]string{"A=1\nB=2"}); err == nil {
		t.Fatal("newline env entry accepted")
	}
}

func TestOriginAllowlist(t *testing.T) {
	svc := &Service{cfg: Config{}}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	if !svc.checkOrigin(req) {
		t.Fatal("missing Origin should be accepted")
	}
	req.Header.Set("Origin", "https://evil.example")
	if svc.checkOrigin(req) {
		t.Fatal("foreign Origin should be rejected by default")
	}
	svc.cfg.AllowedOrigins = "https://app.example, https://other.example"
	req.Header.Set("Origin", "https://app.example")
	if !svc.checkOrigin(req) {
		t.Fatal("allowlisted Origin should be accepted")
	}
}
