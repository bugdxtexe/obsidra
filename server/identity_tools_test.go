package server

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func jwtPart(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestInspectJWTFindsAlgNoneAndExpiryIssues(t *testing.T) {
	token := jwtPart(t, map[string]any{"alg": "none", "kid": "k1"}) + "." +
		jwtPart(t, map[string]any{"sub": "user-1", "role": "admin", "exp": time.Now().Add(-time.Hour).Unix()}) + "."
	out, err := inspectJWT(token)
	if err != nil {
		t.Fatal(err)
	}
	flags, _ := out["flags"].([]string)
	joined := strings.Join(flags, ",")
	for _, want := range []string{"alg_none_or_missing", "kid_header", "expired"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("flags = %v, want %s", flags, want)
		}
	}
	if out["alg"] != "none" || out["signature_present"] != false || out["sub"] != "user-1" {
		t.Fatalf("inspect = %+v", out)
	}
}

func TestInspectJWTRequiresThreeSegments(t *testing.T) {
	if _, err := inspectJWT("not-a-jwt"); err == nil {
		t.Fatal("malformed token was accepted")
	}
}

func TestMutateOAuthURLSetsAndDeletesParams(t *testing.T) {
	raw, err := mutateOAuthURL("https://idp.example/authorize?client_id=a&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&state=s1",
		map[string]string{"redirect_uri": "https://attacker.example/cb", "state": ""})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, "redirect_uri=https%3A%2F%2Fattacker.example%2Fcb") || strings.Contains(raw, "state=") {
		t.Fatalf("mutated URL = %s", raw)
	}
}

func TestNumericClaimAcceptsNumericStringAndRedirectHostNormalizes(t *testing.T) {
	if v, ok := numericClaim("1700000000"); !ok || int64(v) != 1700000000 {
		t.Fatalf("numericClaim string = %v, %v", v, ok)
	}
	if got := normalizeRedirectHost("https://App.Example:8443/cb"); got != "app.example" {
		t.Fatalf("normalizeRedirectHost = %q", got)
	}
	if got := normalizeRedirectHost("App.Example:8443"); got != "app.example" {
		t.Fatalf("normalizeRedirectHost host:port = %q", got)
	}
}
