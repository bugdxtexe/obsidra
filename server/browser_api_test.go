package server

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestBrowserAPIControlPlaneAccountsProfilesAndConnection(t *testing.T) {
	s, token := newAccountsFixture(t)

	code, body, raw := accountsRequest(t, s, token, http.MethodPost, "/api/browser/accounts", map[string]any{
		"name": "Test browser login", "proxy_mode": "none",
	})
	if code != http.StatusCreated {
		t.Fatalf("create account = %d: %s", code, raw)
	}
	account, _ := body["account"].(map[string]any)
	accountID, _ := account["id"].(float64)
	login, _ := account["login"].(string)
	password, _ := account["password"].(string)
	uri, _ := account["connection_uri"].(string)
	if accountID <= 0 || login == "" || password == "" || uri == "" {
		t.Fatalf("create account response = %s", raw)
	}
	t.Cleanup(func() {
		_, _ = s.m.PG().Exec(`DELETE FROM browser_api_accounts WHERE id=$1`, int64(accountID))
	})
	if !strings.Contains(uri, "-pid-") || !strings.Contains(uri, login+"-pid-") {
		t.Fatalf("connection_uri = %q", uri)
	}
	// The derived password must not be stored as plaintext.
	var storedNonce string
	if err := s.m.PG().QueryRow(`SELECT password_nonce FROM browser_api_accounts WHERE id=$1`, int64(accountID)).Scan(&storedNonce); err != nil {
		t.Fatal(err)
	}
	if storedNonce == password || strings.Contains(raw, storedNonce) {
		t.Fatalf("password nonce leaked or password stored as nonce")
	}

	code, body, raw = accountsRequest(t, s, token, http.MethodGet, "/api/browser/accounts", nil)
	if code != http.StatusOK {
		t.Fatalf("list accounts = %d: %s", code, raw)
	}
	foundAccount := false
	if accounts, _ := body["accounts"].([]any); accounts != nil {
		for _, item := range accounts {
			if a, _ := item.(map[string]any); a["login"] == login {
				foundAccount = true
				break
			}
		}
	}
	if !foundAccount {
		t.Fatalf("created account missing from list: %s", raw)
	}

	// Add a custom proxy profile and verify the profile-level connection URI.
	code, body, raw = accountsRequest(t, s, token, http.MethodPost, "/api/browser/profiles", map[string]any{
		"account_id": accountID,
		"profile_id": "profile_1",
		"name":       "Custom proxy profile",
		"proxy_mode": "custom_proxy",
		"custom_proxy": map[string]any{
			"type": "http", "host": "proxy.example.test", "port": 8080, "login": "u", "password": "p",
		},
		"country": "us", "timezone": "America/New_York",
	})
	if code != http.StatusCreated {
		t.Fatalf("create profile = %d: %s", code, raw)
	}
	profile, _ := body["profile"].(map[string]any)
	profileRowID, _ := profile["id"].(float64)
	profileURI, _ := profile["connection_uri"].(string)
	if profileRowID <= 0 || !strings.Contains(profileURI, "-pid-profile_1") || !strings.Contains(profileURI, "-country-us") {
		t.Fatalf("profile response = %s", raw)
	}
	if strings.Contains(raw, `"password":"p"`) {
		t.Fatal("profile response leaked custom proxy password")
	}

	code, body, raw = accountsRequest(t, s, token, http.MethodGet, "/api/browser/profiles?account_id="+browserAPIItoa(int64(accountID)), nil)
	if code != http.StatusOK {
		t.Fatalf("list profiles = %d: %s", code, raw)
	}
	if profiles, _ := body["profiles"].([]any); len(profiles) != 2 {
		t.Fatalf("profiles = %s", raw)
	}

	// Connection with a per-connection proxy override embeds base64url(proxy URL).
	code, body, raw = accountsRequest(t, s, token, http.MethodPost, "/api/browser/connection", map[string]any{
		"account_id": accountID, "profile_id": "profile_1",
		"custom_proxy": map[string]any{"type": "socks5", "host": "override.example.test", "port": 1080},
	})
	if code != http.StatusOK {
		t.Fatalf("connection = %d: %s", code, raw)
	}
	connURI, _ := body["connection_uri"].(string)
	parsed, err := url.Parse(connURI)
	if err != nil {
		t.Fatal(err)
	}
	username := parsed.User.Username()
	marker := "-proxy-"
	idx := strings.Index(username, marker)
	if idx < 0 {
		t.Fatalf("connection URI missing proxy override: %q", connURI)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(username[idx+len(marker):])
	if err != nil || string(decoded) != "socks5://override.example.test:1080" {
		t.Fatalf("decoded proxy = %q, %v", decoded, err)
	}
	if gotPass, _ := parsed.User.Password(); gotPass != password {
		t.Fatalf("connection password changed unexpectedly")
	}

	// Rotating the password changes the derived connection URI password.
	code, body, raw = accountsRequest(t, s, token, http.MethodPut, "/api/browser/accounts", map[string]any{
		"id": accountID, "regenerate_password": true,
	})
	if code != http.StatusOK {
		t.Fatalf("rotate account password = %d: %s", code, raw)
	}
	rotated, _ := body["account"].(map[string]any)
	if newPass, _ := rotated["password"].(string); newPass == "" || newPass == password {
		t.Fatalf("password did not rotate: %s", raw)
	}

	code, body, raw = accountsRequest(t, s, token, http.MethodPut, "/api/browser/profiles", map[string]any{
		"account_id": accountID, "profile_id": "profile_1", "name": "Renamed profile",
	})
	if code != http.StatusOK {
		t.Fatalf("update profile = %d: %s", code, raw)
	}
	if updated, _ := body["profile"].(map[string]any); updated["name"] != "Renamed profile" {
		t.Fatalf("updated profile = %s", raw)
	}

	code, _, raw = accountsRequest(t, s, token, http.MethodDelete, "/api/browser/profiles?account_id="+browserAPIItoa(int64(accountID))+"&id="+browserAPIItoa(int64(profileRowID)), nil)
	if code != http.StatusOK {
		t.Fatalf("delete profile = %d: %s", code, raw)
	}
	code, _, raw = accountsRequest(t, s, token, http.MethodDelete, "/api/browser/accounts?id="+browserAPIItoa(int64(accountID)), nil)
	if code != http.StatusOK {
		t.Fatalf("delete account = %d: %s", code, raw)
	}
}

func browserAPIItoa(n int64) string {
	// Small local helper so this test does not need to import strconv just for
	// two query parameters.
	if n == 0 {
		return "0"
	}
	var buf [24]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
