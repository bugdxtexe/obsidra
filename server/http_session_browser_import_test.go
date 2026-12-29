package server

import "testing"

func TestCookiesFromBrowserStorageStateMapsCookiesAndScopesToDomain(t *testing.T) {
	state := []byte(`{"cookies":[{"name":"session","value":"abc","domain":".app.test","path":"/","httpOnly":true},{"name":"csrf","value":"x","domain":"app.test","path":"/"}],"origins":[{"origin":"https://app.test","localStorage":[{"name":"token","value":"secret-value"},{"name":"theme","value":"dark"}]}]}`)
	cookies, cookieURL, localKeys, err := cookiesFromBrowserStorageState(state)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cookies["session"] != "abc" || cookies["csrf"] != "x" || len(cookies) != 2 {
		t.Fatalf("cookies = %v", cookies)
	}
	if cookieURL != "https://app.test" {
		t.Fatalf("cookieURL = %q, want https://app.test", cookieURL)
	}
	if len(localKeys) != 2 || localKeys[0] != "theme" || localKeys[1] != "token" {
		t.Fatalf("localStorage keys = %v, want [theme token]", localKeys)
	}
}

func TestCookiesFromBrowserStorageStateFallsBackToOriginAndRejectsGarbage(t *testing.T) {
	cookies, cookieURL, _, err := cookiesFromBrowserStorageState([]byte(`{"cookies":[],"origins":[{"origin":"https://web.test","localStorage":[]}]}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cookies) != 0 || cookieURL != "https://web.test" {
		t.Fatalf("cookies=%v cookieURL=%q", cookies, cookieURL)
	}
	if _, _, _, err := cookiesFromBrowserStorageState([]byte("not-json")); err == nil {
		t.Fatal("invalid storage state must be rejected")
	}
}
