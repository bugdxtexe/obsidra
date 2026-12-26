package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func psJWT(header, payload map[string]any, sig string) string {
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(payload)
	return base64.RawURLEncoding.EncodeToString(hb) + "." +
		base64.RawURLEncoding.EncodeToString(pb) + "." + sig
}

func psGzip(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// psFlow builds a synthetic recorded exchange. Headers are passed as name/value
// pairs so a header may repeat (e.g. multiple Set-Cookie lines).
func psFlow(method, rawURL string, reqHdr, respHdr [][2]string, reqBody, respBody []byte, status int) *mproxy.Flow {
	u, err := url.Parse(rawURL)
	if err != nil {
		panic(err)
	}
	rh := http.Header{}
	for _, kv := range reqHdr {
		rh.Add(kv[0], kv[1])
	}
	if rh.Get("Content-Type") == "" {
		rh.Set("Content-Type", "application/json")
	}
	sh := http.Header{}
	for _, kv := range respHdr {
		sh.Add(kv[0], kv[1])
	}
	if sh.Get("Content-Type") == "" {
		sh.Set("Content-Type", "application/json")
	}
	return &mproxy.Flow{
		Request:  &mproxy.Request{Method: method, URL: u, Proto: "HTTP/1.1", Header: rh, Body: reqBody},
		Response: &mproxy.Response{StatusCode: status, Header: sh, Body: respBody},
	}
}

func psRecord(t *testing.T, tr *Traffic, method, rawURL string, reqHdr, respHdr [][2]string, reqBody, respBody []byte, status int) string {
	t.Helper()
	tr.record(psFlow(method, rawURL, reqHdr, respHdr, reqBody, respBody, status))
	var id string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges ORDER BY rowid DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatalf("read recorded exchange id: %v", err)
	}
	return id
}

func psJSON() [][2]string { return [][2]string{{"Content-Type", "application/json"}} }

func psFindSignal(rep SignalReport, kind, param, ctx string) *PassiveSignal {
	for i := range rep.Signals {
		s := &rep.Signals[i]
		if s.Kind == kind && (param == "" || s.Param == param) && (ctx == "" || s.Context == ctx) {
			return s
		}
	}
	return nil
}

func TestPassiveSignalDetectorsAndRedaction(t *testing.T) {
	tr, _ := openTraffic(t)
	noneJWT := psJWT(map[string]any{"alg": "none", "typ": "JWT"}, map[string]any{"sub": "alice"}, "secret-sig-value")
	jkuJWT := psJWT(map[string]any{"alg": "RS256", "jku": "https://evil.example/jwks.json", "kid": "../../etc/passwd"}, map[string]any{"sub": "bob"}, "secret-sig-2")
	benignKidJWT := psJWT(map[string]any{"alg": "RS256", "kid": "keys/2026-rot1"}, map[string]any{"sub": "carol", "exp": 2000000000}, "sig-3")
	awsSecret := "AKIAIOSFODNN7EXAMPLE"
	ghSecret := "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
	googleKey := "AIzaSyD-1234567890abcdefghijklmnopqrstu"

	// 1. CORS reflected cross-origin + credentials + accepted weak JWT.
	psRecord(t, tr, "GET", "https://app.example.test/api/me",
		[][2]string{{"Origin", "https://attacker.example"}, {"Authorization", "Bearer " + noneJWT}},
		[][2]string{{"Content-Type", "application/json"}, {"Access-Control-Allow-Origin", "https://attacker.example"}, {"Access-Control-Allow-Credentials", "true"}},
		nil, []byte(`{"user":"alice"}`), 200)
	// 2. Rejected 401 alg=none probe must not flag weak_jwt.
	psRecord(t, tr, "GET", "https://app.example.test/api/rejected-probe",
		[][2]string{{"Authorization", "Bearer " + noneJWT}}, psJSON(), nil, []byte(`{"error":"unauthorized"}`), 401)
	// 3. Benign kid containing a single '/' must not flag suspicious_kid.
	psRecord(t, tr, "GET", "https://app.example.test/api/benign-kid",
		[][2]string{{"Authorization", "Bearer " + benignKidJWT}}, psJSON(), nil, []byte(`{"ok":true}`), 200)
	// 4. Same-origin CORS must not flag.
	psRecord(t, tr, "GET", "https://app.example.test/api/same-origin",
		[][2]string{{"Origin", "https://app.example.test"}},
		[][2]string{{"Content-Type", "application/json"}, {"Access-Control-Allow-Origin", "https://app.example.test"}, {"Access-Control-Allow-Credentials", "true"}},
		nil, []byte(`{"ok":true}`), 200)
	// 5. Wildcard + credentials is low (browsers block it).
	psRecord(t, tr, "GET", "https://app.example.test/api/wildcard-cors", nil,
		[][2]string{{"Content-Type", "application/json"}, {"Access-Control-Allow-Origin", "*"}, {"Access-Control-Allow-Credentials", "true"}},
		nil, []byte(`{"ok":true}`), 200)
	// 6. Weak JWT with jku + traversal kid + missing cookie flags.
	psRecord(t, tr, "POST", "https://app.example.test/api/login",
		[][2]string{{"Authorization", "Bearer " + jkuJWT}},
		[][2]string{{"Content-Type", "application/json"}, {"Set-Cookie", "session_id=SUPER_SECRET_COOKIE_VAL; Path=/"}},
		nil, []byte(`{"ok":true}`), 200)
	// 7. SQL error disclosure + reflected HTML attr with unescaped metacharacters (gzipped).
	psRecord(t, tr, "GET", `https://app.example.test/search?q=probe%22%3E%3Cimg&password=MY_SUPER_SECRET_PASSWORD`, nil,
		[][2]string{{"Content-Type", "text/html; charset=utf-8"}, {"Content-Encoding", "gzip"}},
		nil, psGzip(t, `<html><body><input value="probe"><img">ERROR: syntax error at or near "probe" MY_SUPER_SECRET_PASSWORD</body></html>`), 500)
	// 8. Newer harmless reflection on the same route/param/context (medium) to
	// verify the sample still points to the high-severity exchange.
	psRecord(t, tr, "GET", "https://app.example.test/search?q=harmless1", nil,
		[][2]string{{"Content-Type", "text/html; charset=utf-8"}},
		nil, []byte(`<html><body><input value="harmless1"></body></html>`), 200)
	// 9. Reflected parameter in Location redirect header + script block.
	psRecord(t, tr, "GET", "https://app.example.test/redirect?next=https://evil.example/landing&cb=callbackMarker99", nil,
		[][2]string{{"Content-Type", "text/html"}, {"Location", "https://evil.example/landing"}},
		nil, []byte(`<html><script>var x = "callbackMarker99";</script></html>`), 302)
	// 10. Exposed JS source map directive + redacted secrets.
	psRecord(t, tr, "GET", "https://app.example.test/static/app.js", nil,
		[][2]string{{"Content-Type", "application/javascript"}},
		nil, []byte("const cfg = {aws: '"+awsSecret+"', gh: '"+ghSecret+"', maps: '"+googleKey+"'};\n//# sourceMappingURL=app.js.map\n"), 200)
	// 11. Served .js.map file (medium).
	psRecord(t, tr, "GET", "https://app.example.test/static/app.js.map", nil,
		[][2]string{{"Content-Type", "application/json"}},
		nil, []byte(`{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}`), 200)
	// 12. Body > 128 KiB (140 KiB): the secret is in the prefix and the
	// source-map directive at the very end (read through the JS tail).
	psRecord(t, tr, "GET", "https://app.example.test/large-bundle.js", nil,
		[][2]string{{"Content-Type", "application/javascript"}},
		nil, []byte("const k = 'sk_live_9876543210abcdefgh';\n"+strings.Repeat("x", 140<<10)+"\n//# sourceMappingURL=late.js.map\n"), 200)
	// 13. Different root host must not appear in app.example.test reports.
	psRecord(t, tr, "GET", "https://other.invalid/leak", nil,
		[][2]string{{"Content-Type", "text/plain"}}, nil, []byte(awsSecret), 200)
	// 14. Duplicate CORS hit to verify deduplication count increments.
	psRecord(t, tr, "GET", "https://app.example.test/api/me",
		[][2]string{{"Origin", "https://attacker2.example"}},
		[][2]string{{"Content-Type", "application/json"}, {"Access-Control-Allow-Origin", "https://attacker2.example"}, {"Access-Control-Allow-Credentials", "true"}},
		nil, []byte(`{"user":"alice"}`), 200)

	rep, err := tr.Signals(context.Background(), "app.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scanned != 13 {
		t.Fatalf("scanned = %d, want 13", rep.Scanned)
	}
	rawJSON, _ := json.Marshal(rep)
	text := string(rawJSON)
	for _, forbidden := range []string{awsSecret, ghSecret, googleKey, "sk_live_9876543210abcdefgh", noneJWT, jkuJWT, "secret-sig-value", "SUPER_SECRET_COOKIE_VAL", "MY_SUPER_SECRET_PASSWORD"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("passive signal output leaked sensitive value %q: %s", forbidden, text)
		}
	}

	for _, s := range rep.Signals {
		if s.Kind == "weak_jwt" && (s.Template == "/api/rejected-probe" || s.Template == "/api/benign-kid") {
			t.Fatalf("unexpected JWT false positive: %+v", s)
		}
		if s.Kind == "cors_misconfig" && s.Template == "/api/same-origin" {
			t.Fatalf("same-origin CORS falsely flagged: %+v", s)
		}
	}

	cors := psFindSignal(rep, "cors_misconfig", "Access-Control-Allow-Origin", "reflected_origin_with_credentials")
	if cors == nil || cors.Severity != "high" || cors.Count != 2 || cors.SampleID == "" {
		t.Fatalf("expected deduped high cors_misconfig count=2, got %+v", cors)
	}
	wildcardCORS := psFindSignal(rep, "cors_misconfig", "Access-Control-Allow-Origin", "wildcard_with_credentials")
	if wildcardCORS == nil || wildcardCORS.Severity != "low" {
		t.Fatalf("expected low wildcard CORS signal, got %+v", wildcardCORS)
	}
	for _, ctx := range []string{"alg_none", "header_jku", "suspicious_kid", "missing_exp"} {
		if psFindSignal(rep, "weak_jwt", "Authorization", ctx) == nil {
			t.Fatalf("missing weak_jwt context %q in %+v", ctx, rep.Signals)
		}
	}
	if psFindSignal(rep, "error_disclosure", "postgres_error", "sql_error") == nil {
		t.Fatalf("missing postgres_error signal (gzipped response)")
	}
	reflAttr := psFindSignal(rep, "reflected_param", "q", "html_attr")
	if reflAttr == nil || reflAttr.Severity != "high" || reflAttr.Count != 2 {
		t.Fatalf("expected upgraded high html_attr reflected_param count=2, got %+v", reflAttr)
	}
	sampleReq, sampleResp, err := tr.Get(reflAttr.SampleID)
	if err != nil || !strings.Contains(sampleReq, "probe") || !strings.Contains(sampleResp, "500") {
		t.Fatalf("upgraded signal sample_id=%s pointed to req=%q resp=%q (err=%v), want 500 high-severity exchange", reflAttr.SampleID, sampleReq, sampleResp, err)
	}
	if psFindSignal(rep, "reflected_param", "password", "") != nil {
		t.Fatal("password parameter must never be reported as reflected_param")
	}
	if psFindSignal(rep, "reflected_param", "next", "redirect_header") == nil {
		t.Fatalf("missing redirect_header reflection for next")
	}
	if psFindSignal(rep, "reflected_param", "cb", "script_block") == nil {
		t.Fatalf("missing script_block reflection for cb")
	}
	awsSig := psFindSignal(rep, "secret_leak", "aws_access_key", "response_body")
	if awsSig == nil || awsSig.Severity != "high" || !strings.Contains(awsSig.Detail, "AKIA****MPLE") {
		t.Fatalf("expected high redacted aws_access_key, got %+v", awsSig)
	}
	googleSig := psFindSignal(rep, "secret_leak", "google_api_key", "response_body")
	if googleSig == nil || googleSig.Severity != "info" {
		t.Fatalf("expected info google_api_key, got %+v", googleSig)
	}
	if psFindSignal(rep, "secret_leak", "stripe_live_key", "response_body") == nil {
		t.Fatal("expected stripe_live_key inside >128 KiB response body prefix to be detected")
	}
	var sawAppMap, sawLateMap bool
	for _, s := range rep.Signals {
		if s.Kind == "sourcemap_exposed" && s.Context == "js_directive" {
			if strings.Contains(s.Detail, "app.js.map") {
				sawAppMap = true
			}
			if strings.Contains(s.Detail, "late.js.map") {
				sawLateMap = true
			}
		}
	}
	if !sawAppMap || !sawLateMap {
		t.Fatalf("missing js_directive sourcemaps (app=%v late=%v): %+v", sawAppMap, sawLateMap, rep.Signals)
	}
	mapFile := psFindSignal(rep, "sourcemap_exposed", "", "map_file")
	if mapFile == nil || mapFile.Severity != "medium" {
		t.Fatalf("expected medium map_file sourcemap signal, got %+v", mapFile)
	}
	if psFindSignal(rep, "cookie_flags", "session_id", "missing_flags") == nil {
		t.Fatalf("missing cookie_flags for session_id")
	}

	// Subdomain suffix matching for declared root domain example.test.
	subRep, err := tr.SignalsWithOptions(context.Background(), SignalOptions{Host: "example.test", IncludeSubdomains: true, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if subRep.Scanned != 13 || len(subRep.Signals) == 0 {
		t.Fatalf("subdomain scan on example.test = scanned %d signals %d, want 13 and >0", subRep.Scanned, len(subRep.Signals))
	}
	for _, s := range subRep.Signals {
		if s.Host != "app.example.test" {
			t.Fatalf("expected preserved subdomain host app.example.test, got %q", s.Host)
		}
	}

	lastRank := -1
	for _, s := range rep.Signals {
		r := severityRank(s.Severity)
		if r < lastRank {
			t.Fatalf("signals out of severity order: %+v", rep.Signals)
		}
		lastRank = r
	}
	capped, err := tr.Signals(context.Background(), "app.example.test", 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(capped.Signals) != 3 || !capped.SignalTruncated || capped.SignalCount != rep.SignalCount {
		t.Fatalf("capped report = %+v, want 3 truncated out of %d", capped, rep.SignalCount)
	}
}

// A forged alg=none token proves nothing on a route that never checks
// credentials. It is a high lead only where the same route refuses other requests.
func TestPassiveSignalWeakJWTRequiresRefusingRoute(t *testing.T) {
	tr, _ := openTraffic(t)
	noneJWT := psJWT(map[string]any{"alg": "none"}, map[string]any{"sub": "alice"}, "")
	// Public-looking route accepts the forged token; no refusal seen yet.
	psRecord(t, tr, "GET", "https://jwt.example.test/api/private",
		[][2]string{{"Authorization", "Bearer " + noneJWT}}, psJSON(), nil, []byte(`{"ok":true}`), 200)
	rep, err := tr.Signals(context.Background(), "jwt.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	s := psFindSignal(rep, "weak_jwt", "Authorization", "alg_none")
	if s == nil || s.Severity != "low" || !strings.Contains(s.Detail, "route never seen answering 401/403") {
		t.Fatalf("unverified alg_none lead = %+v, want low with unverified caveat", s)
	}
	// The same route refuses an unauthenticated request: now the forged token
	// was accepted where credentials are checked.
	psRecord(t, tr, "GET", "https://jwt.example.test/api/private", nil, psJSON(), nil, []byte(`{"error":"unauthorized"}`), 401)
	rep, err = tr.Signals(context.Background(), "jwt.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	s = psFindSignal(rep, "weak_jwt", "Authorization", "alg_none")
	if s == nil || s.Severity != "high" || !strings.Contains(s.Detail, "on a route that answers 401/403") {
		t.Fatalf("verified alg_none lead = %+v, want high with refusal evidence", s)
	}
	// A 401-rejected forged token is not an accepted-token signal at all.
	psRecord(t, tr, "GET", "https://jwt.example.test/api/refused",
		[][2]string{{"Authorization", "Bearer " + noneJWT}}, psJSON(), nil, []byte(`{"error":"unauthorized"}`), 401)
	rep, err = tr.Signals(context.Background(), "jwt.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	if s := psFindSignal(rep, "weak_jwt", "Authorization", "alg_none"); s == nil || s.Template == "/api/refused" {
		t.Fatalf("401-rejected JWT was reported as accepted: %+v", s)
	}
}

func psAccessGaps(t *testing.T, tr *Traffic, host string) map[string]PassiveSignal {
	t.Helper()
	rep, err := tr.Signals(context.Background(), host, 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]PassiveSignal{}
	for _, s := range rep.Signals {
		if s.Kind == "access_gap" {
			got[s.Context+" "+s.Method+" "+s.Template] = s
		}
	}
	return got
}

func TestPassiveSignalAccessGaps(t *testing.T) {
	tr, _ := openTraffic(t)
	alice := [][2]string{{"Authorization", "Bearer alice-token"}}
	bob := [][2]string{{"Authorization", "Bearer bob-token"}}
	carol := [][2]string{{"Cookie", "consent=yes; sessionid=carol-cookie"}}
	const host = "https://app.example.test"
	psRecord(t, tr, "GET", host+"/api/admin/users", nil, psJSON(), nil, []byte(`{"error":"forbidden"}`), 403)
	psRecord(t, tr, "GET", host+"/api/orders/1001", alice, psJSON(), nil, []byte(`{"id":1001}`), 200)
	psRecord(t, tr, "GET", host+"/api/orders/1002", alice, psJSON(), nil, []byte(`{"id":1002}`), 200)
	psRecord(t, tr, "GET", host+"/api/payments/3", nil, psJSON(), nil, []byte(`{"error":"unauthorized"}`), 401)
	psRecord(t, tr, "GET", host+"/api/payments/3", alice, psJSON(), nil, []byte(`{"id":3}`), 200)
	psRecord(t, tr, "GET", host+"/api/products/6", nil, psJSON(), nil, []byte(`{"id":6}`), 200)
	psRecord(t, tr, "GET", host+"/api/products/6", alice, psJSON(), nil, []byte(`{"id":6}`), 200)
	psRecord(t, tr, "GET", host+"/api/profile", alice, psJSON(), nil, []byte(`{"name":"a"}`), 200)
	psRecord(t, tr, "GET", host+"/api/items/5", alice, psJSON(), nil, []byte(`{"id":5}`), 200)
	psRecord(t, tr, "GET", host+"/api/items/5", bob, psJSON(), nil, []byte(`{"id":5}`), 200)
	psRecord(t, tr, "GET", host+"/api/invoices/7", alice, psJSON(), nil, []byte(`{"id":7}`), 200)
	psRecord(t, tr, "GET", host+"/api/invoices/7", bob, psJSON(), nil, []byte(`{"error":"forbidden"}`), 403)
	psRecord(t, tr, "GET", host+"/api/secret", nil, psJSON(), nil, []byte(`{"error":"forbidden"}`), 403)
	psRecord(t, tr, "GET", host+"/api/secret", alice, psJSON(), nil, []byte(`{"error":"forbidden"}`), 403)
	psRecord(t, tr, "GET", host+"/api/secret", bob, psJSON(), nil, []byte(`{"error":"forbidden"}`), 403)
	psRecord(t, tr, "GET", host+"/api/secret", carol, psJSON(), nil, []byte(`{"error":"forbidden"}`), 403)
	psRecord(t, tr, "GET", host+"/static/img/9", alice, [][2]string{{"Content-Type", "image/png"}}, nil, []byte("PNG"), 200)
	psRecord(t, tr, "GET", host+"/api/public/4", [][2]string{{"Cookie", "consent=yes"}}, psJSON(), nil, []byte(`{"id":4}`), 200)
	psRecord(t, tr, "GET", host+"/api/carts/8", carol, psJSON(), nil, []byte(`{"id":8}`), 200)
	psRecord(t, tr, "GET", "https://solo.example.test/admin", nil, psJSON(), nil, []byte(`{"error":"forbidden"}`), 403)

	got := psAccessGaps(t, tr, "app.example.test")
	want := []string{
		"refused_only GET /api/admin/users",
		"single_identity GET /api/orders/{id}",
		"single_identity GET /api/payments/{id}",
	}
	if len(got) != len(want) {
		t.Fatalf("access gaps = %v, want exactly %v", got, want)
	}
	for _, k := range want {
		s, ok := got[k]
		if !ok {
			t.Fatalf("missing access gap %q in %v", k, got)
		}
		if s.Severity != "medium" || s.SampleID == "" {
			t.Fatalf("%s = %+v, want a medium lead with a sample exchange", k, s)
		}
		for _, secret := range []string{"alice-token", "bob-token", "carol-cookie"} {
			if strings.Contains(s.Detail, secret) {
				t.Fatalf("%s leaks a credential value: %q", k, s.Detail)
			}
		}
	}
	if s := got["refused_only GET /api/admin/users"]; !strings.Contains(s.Detail, "to anon;") || strings.Count(s.Detail, "id-") != 2 {
		t.Fatalf("refused route detail = %q, want it to name anon and the 2 identities that never tried", s.Detail)
	}
	if s := got["single_identity GET /api/orders/{id}"]; s.Count != 2 {
		t.Fatalf("orders route count = %d, want 2", s.Count)
	}
	if solo := psAccessGaps(t, tr, "solo.example.test"); len(solo) != 0 {
		t.Fatalf("host without a credentialed identity reported %v", solo)
	}
}

// A session cookie is an identity once a login the server accepted handed it
// out, and it stays that identity when its value changes on the way.
func TestPassiveSignalAccessGapFollowsCookieSession(t *testing.T) {
	tr, _ := openTraffic(t)
	const host = "https://shop.example.test"
	page := [][2]string{{"Content-Type", "text/html; charset=utf-8"}}
	psRecord(t, tr, "GET", host+"/admin", nil, [][2]string{{"Location", "/login?next=/admin"}}, nil, nil, 302)
	psRecord(t, tr, "GET", host+"/login", nil, [][2]string{{"Content-Type", "text/html; charset=utf-8"}, {"Set-Cookie", "session=visitor-session-secret; Path=/"}}, nil, []byte("<form></form>"), 200)
	psRecord(t, tr, "POST", host+"/login", [][2]string{{"Content-Type", "application/x-www-form-urlencoded"}, {"Cookie", "session=visitor-session-secret"}},
		[][2]string{{"Location", "/dashboard"}, {"Set-Cookie", "session=alice-session-one; Path=/"}},
		[]byte("username=Alice&password=alice-password-secret"), nil, 302)
	psRecord(t, tr, "GET", host+"/orders/7", [][2]string{{"Cookie", "session=alice-session-one"}},
		[][2]string{{"Content-Type", "text/html; charset=utf-8"}, {"Set-Cookie", "session=alice-session-two; Path=/"}}, nil, []byte("<p>order 7</p>"), 200)
	psRecord(t, tr, "GET", host+"/orders/8", [][2]string{{"Cookie", "session=alice-session-two"}}, page, nil, []byte("<p>order 8</p>"), 200)

	got := psAccessGaps(t, tr, "shop.example.test")
	if len(got) != 2 {
		t.Fatalf("access gaps = %v, want the orders route and the admin page", got)
	}
	if s := got["single_identity GET /orders/{id}"]; s.Count != 2 || !strings.Contains(s.Detail, "to alice only") {
		t.Fatalf("orders route = %+v, want one lead naming alice over both requests", s)
	}
	if s := got["refused_only GET /admin"]; !strings.Contains(s.Detail, "to anon;") || !strings.HasSuffix(s.Detail, "never requested by alice") {
		t.Fatalf("admin page = %+v, want it refused to anon and never requested by alice", s)
	}
	for _, secret := range []string{"session-secret", "session-one", "session-two", "password-secret"} {
		for _, s := range got {
			if strings.Contains(s.Detail, secret) {
				t.Fatalf("access gap leaks credential value %q: %q", secret, s.Detail)
			}
		}
	}
}

// A login the server refused, and a session after logout, are no identity.
func TestPassiveSignalAccessGapNeedsAcceptedLogin(t *testing.T) {
	tr, _ := openTraffic(t)
	const host = "https://shop.example.test"
	form := [][2]string{{"Content-Type", "application/x-www-form-urlencoded"}}
	page := [][2]string{{"Content-Type", "text/html; charset=utf-8"}}
	psRecord(t, tr, "POST", host+"/login", form, [][2]string{{"Content-Type", "text/html; charset=utf-8"}, {"Set-Cookie", "session=flash-session-one; Path=/"}}, []byte("username=alice&password=wrong"), []byte("<form>invalid</form>"), 200)
	psRecord(t, tr, "GET", host+"/items/4", [][2]string{{"Cookie", "session=flash-session-one"}}, page, nil, []byte("<p>item 4</p>"), 200)
	psRecord(t, tr, "POST", host+"/login", form, [][2]string{{"Location", "/login?error=1"}, {"Set-Cookie", "session=flash-session-two; Path=/"}}, []byte("username=alice&password=wrong"), nil, 302)
	psRecord(t, tr, "GET", host+"/notes/5", [][2]string{{"Cookie", "session=flash-session-two"}}, page, nil, []byte("<p>note 5</p>"), 200)
	psRecord(t, tr, "POST", host+"/login", form, [][2]string{{"Location", "/home"}, {"Set-Cookie", "session=alice-session-one; Path=/"}}, []byte("username=alice&password=right"), nil, 302)
	psRecord(t, tr, "GET", host+"/logout", [][2]string{{"Cookie", "session=alice-session-one"}}, [][2]string{{"Location", "/login"}, {"Set-Cookie", "session=after-logout-session; Path=/"}}, nil, nil, 302)
	psRecord(t, tr, "GET", host+"/orders/3", [][2]string{{"Cookie", "session=after-logout-session"}}, page, nil, []byte("<p>order 3</p>"), 200)
	if got := psAccessGaps(t, tr, "shop.example.test"); len(got) != 0 {
		t.Fatalf("sessions that are not logged in found a lead: %v", got)
	}
}

// A session cookie that is a JWT with a subject is a token: the login that set
// it names it, and a renewed cookie keeps the name.
func TestPassiveSignalAccessGapReadsJWTCookieAsToken(t *testing.T) {
	tr, _ := openTraffic(t)
	const host = "https://spa.example.test"
	jsonCT := psJSON()
	cookie := func(iat int, sig string) string {
		return "access_token=" + psJWT(map[string]any{"alg": "HS256"}, map[string]any{"sub": 7, "iat": iat}, sig)
	}
	psRecord(t, tr, "POST", host+"/api/session", [][2]string{{"Content-Type", "application/json"}},
		[][2]string{{"Content-Type", "application/json"}, {"Set-Cookie", cookie(1, "signature-one") + "; HttpOnly"}},
		[]byte(`{"user":{"email":"dana@example.test","password":"cookie-password-secret"}}`), []byte(`{"ok":true}`), 200)
	psRecord(t, tr, "GET", host+"/api/files/1", [][2]string{{"Cookie", cookie(1, "signature-one")}}, jsonCT, nil, []byte(`{"id":1}`), 200)
	psRecord(t, tr, "GET", host+"/api/files/2", [][2]string{{"Cookie", cookie(2, "signature-two")}}, jsonCT, nil, []byte(`{"id":2}`), 200)
	psRecord(t, tr, "POST", host+"/api/login", [][2]string{{"Content-Type", "application/json"}, {"Cookie", cookie(2, "signature-two")}},
		[][2]string{{"Content-Type", "application/json"}, {"Set-Cookie", cookie(3, "signature-three") + "; HttpOnly"}},
		[]byte(`{"email":"erin@example.test","password":"wrong"}`), []byte(`{"ok":false}`), 200)
	psRecord(t, tr, "GET", host+"/api/files/3", [][2]string{{"Cookie", cookie(3, "signature-three")}}, jsonCT, nil, []byte(`{"id":3}`), 200)
	got := psAccessGaps(t, tr, "spa.example.test")
	if s := got["single_identity GET /api/files/{id}"]; len(got) != 1 || s.Count != 3 || !strings.Contains(s.Detail, "to dana@example.test only") {
		t.Fatalf("access gaps = %v, want one lead naming dana@example.test over the three cookies", got)
	}
	for _, secret := range []string{"password-secret", "signature-"} {
		for _, s := range got {
			if strings.Contains(s.Detail, secret) {
				t.Fatalf("access gap leaks credential value %q: %q", secret, s.Detail)
			}
		}
	}
}

// Clearing a session cookie via Max-Age=0 or an expired Expires attribute must
// not bind the tombstone value (e.g. "deleted") to the previous user account.
func TestPassiveSignalAccessGapIgnoresClearedSetCookie(t *testing.T) {
	tr, _ := openTraffic(t)
	const host = "https://clear.example.test"
	form := [][2]string{{"Content-Type", "application/x-www-form-urlencoded"}}
	page := [][2]string{{"Content-Type", "text/html; charset=utf-8"}}
	psRecord(t, tr, "POST", host+"/login", form, [][2]string{{"Location", "/home"}, {"Set-Cookie", "session=alice-live-cookie; Path=/"}}, []byte("username=alice&password=clear-password-secret"), nil, 302)
	psRecord(t, tr, "POST", host+"/session/end", [][2]string{{"Cookie", "session=alice-live-cookie"}}, [][2]string{{"Content-Type", "text/html; charset=utf-8"}, {"Set-Cookie", "session=deleted; Path=/; Max-Age=0"}}, nil, []byte("<p>ended</p>"), 200)
	psRecord(t, tr, "POST", host+"/session/expire", [][2]string{{"Cookie", "session=alice-live-cookie"}}, [][2]string{{"Content-Type", "text/html; charset=utf-8"}, {"Set-Cookie", "session=expired-val; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"}}, nil, []byte("<p>expired</p>"), 200)
	psRecord(t, tr, "GET", host+"/orders/44", [][2]string{{"Cookie", "session=deleted"}}, page, nil, []byte("<p>order 44</p>"), 200)
	psRecord(t, tr, "GET", host+"/orders/45", [][2]string{{"Cookie", "session=expired-val"}}, page, nil, []byte("<p>order 45</p>"), 200)
	if got := psAccessGaps(t, tr, "clear.example.test"); len(got) != 0 {
		t.Fatalf("cleared cookie tombstone values must not inherit alice's identity, got %v", got)
	}
}

// Object-flow leads need a login that explains the identity; build one login
// per account plus requests carrying the issued opaque bearer token.
func psLoginFlow(t *testing.T, tr *Traffic, host, who string) {
	t.Helper()
	tok := "tok-" + who + "-0123456789abcdef"
	psRecord(t, tr, "POST", host+"/api/login", nil, psJSON(),
		[]byte(`{"username":"`+who+`","password":"x"}`), []byte(`{"access":"`+tok+`"}`), 200)
}

func psWhoFlow(t *testing.T, tr *Traffic, host, who, method, path string, status int, answer string, extraReq [][2]string) string {
	t.Helper()
	hdr := [][2]string{}
	if who != "" {
		hdr = append(hdr, [2]string{"Authorization", "Bearer tok-" + who + "-0123456789abcdef"})
	}
	hdr = append(hdr, extraReq...)
	var body []byte
	if answer != "" {
		body = []byte(answer)
	}
	return psRecord(t, tr, method, host+path, hdr, psJSON(), nil, body, status)
}

func TestPassiveSignalObjectFlowLeads(t *testing.T) {
	const host = "shop.test"
	cases := []struct {
		name string
		run  func(t *testing.T, tr *Traffic) string // returns want key without host, "" for none
	}{
		{"list then one of its objects", func(t *testing.T, tr *Traffic) string {
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/orders", 200, `{"data":[{"id":88421},{"id":88422}]}`, nil)
			psWhoFlow(t, tr, "https://"+host, "bob", "GET", "/api/orders/88421", 200, `{"total":12}`, nil)
			return "GET|/api/orders/{id}||path"
		}},
		{"asked for in a query", func(t *testing.T, tr *Traffic) string {
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`, nil)
			psWhoFlow(t, tr, "https://"+host, "bob", "GET", "/api/export?order_id=88421", 200, `{}`, nil)
			return "GET|/api/export|order_id|query"
		}},
		{"asked for in a body", func(t *testing.T, tr *Traffic) string {
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`, nil)
			psRecord(t, tr, "POST", "https://"+host+"/api/refund",
				[][2]string{{"Authorization", "Bearer tok-bob-0123456789abcdef"}, {"Content-Type", "application/json"}},
				psJSON(), []byte(`{"order":{"id":88421}}`), []byte(`{}`), 200)
			return "POST|/api/refund|id|body"
		}},
		{"created object via Location header", func(t *testing.T, tr *Traffic) string {
			psRecord(t, tr, "POST", "https://"+host+"/api/orders",
				[][2]string{{"Authorization", "Bearer tok-alice-0123456789abcdef"}},
				[][2]string{{"Content-Type", "application/json"}, {"Location", "/api/orders/88421"}}, nil, nil, 201)
			psWhoFlow(t, tr, "https://"+host, "bob", "GET", "/api/orders/88421", 200, `{}`, nil)
			return "GET|/api/orders/{id}||path"
		}},
		{"given under its own id", func(t *testing.T, tr *Traffic) string {
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/mine", 200, `{"orders":{"88421":{"id":88421}}}`, nil)
			psWhoFlow(t, tr, "https://"+host, "bob", "GET", "/api/orders/88421", 200, `{}`, nil)
			return "GET|/api/orders/{id}||path"
		}},
		{"uuid unique without a noun", func(t *testing.T, tr *Traffic) string {
			const uuid = "0b2c4d6e-1111-4222-8333-444455556666"
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/files", 200, `{"ref":"`+uuid+`"}`, nil)
			psWhoFlow(t, tr, "https://"+host, "bob", "GET", "/download/"+uuid, 200, `{}`, nil)
			return "GET|/download/{uuid}||path"
		}},
		{"owner reads it", func(t *testing.T, tr *Traffic) string {
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`, nil)
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/orders/88421", 200, `{}`, nil)
			return ""
		}},
		{"refused", func(t *testing.T, tr *Traffic) string {
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`, nil)
			psWhoFlow(t, tr, "https://"+host, "bob", "GET", "/api/orders/88421", 403, `{}`, nil)
			return ""
		}},
		{"refused with a 200 error body", func(t *testing.T, tr *Traffic) string {
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`, nil)
			psWhoFlow(t, tr, "https://"+host, "bob", "GET", "/api/orders/88421", 200, `{"error":"Access denied"}`, nil)
			return ""
		}},
		{"anonymous reader", func(t *testing.T, tr *Traffic) string {
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`, nil)
			psWhoFlow(t, tr, "https://"+host, "", "GET", "/api/orders/88421", 200, `{}`, nil)
			return ""
		}},
		{"listed to the reader too", func(t *testing.T, tr *Traffic) string {
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`, nil)
			psWhoFlow(t, tr, "https://"+host, "bob", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`, nil)
			psWhoFlow(t, tr, "https://"+host, "bob", "GET", "/api/orders/88421", 200, `{}`, nil)
			return ""
		}},
		{"asked for before it was given", func(t *testing.T, tr *Traffic) string {
			psWhoFlow(t, tr, "https://"+host, "bob", "GET", "/api/orders/88421", 200, `{}`, nil)
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`, nil)
			return ""
		}},
		{"same number of something else", func(t *testing.T, tr *Traffic) string {
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`, nil)
			psWhoFlow(t, tr, "https://"+host, "bob", "GET", "/api/users/88421", 200, `{}`, nil)
			return ""
		}},
		{"number 1 is not an object id", func(t *testing.T, tr *Traffic) string {
			psWhoFlow(t, tr, "https://"+host, "alice", "GET", "/api/orders", 200, `[{"id":1}]`, nil)
			psWhoFlow(t, tr, "https://"+host, "bob", "GET", "/api/orders/1", 200, `{}`, nil)
			return ""
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			psLoginFlow(t, tr, "https://"+host, "alice")
			psLoginFlow(t, tr, "https://"+host, "bob")
			psLoginFlow(t, tr, "https://"+host, "carol")
			want := tc.run(t, tr)
			rep, err := tr.Signals(context.Background(), host, 100)
			if err != nil {
				t.Fatal(err)
			}
			var leads []PassiveSignal
			for _, s := range rep.Signals {
				if s.Kind == "OBJECT_CROSS_ACCOUNT" {
					leads = append(leads, s)
				}
			}
			if want == "" {
				if len(leads) != 0 {
					t.Fatalf("leads %+v", leads)
				}
				return
			}
			wantKey := "OBJECT_CROSS_ACCOUNT|" + host + "|" + want
			if len(leads) != 1 || leads[0].Key != wantKey || !strings.Contains(leads[0].Detail, "given to one account only") {
				t.Fatalf("leads %+v, want %s", leads, wantKey)
			}
			if strings.Contains(leads[0].Key+leads[0].Template+leads[0].Detail, "88421") {
				t.Fatalf("lead leaked the object id or target data: %+v", leads[0])
			}
		})
	}
}

func TestObjectFlowCandidatesAcrossActors(t *testing.T) {
	tr, _ := openTraffic(t)
	alice := [][2]string{{"Authorization", "Bearer alice-secret-jwt-token"}}
	bob := [][2]string{{"Authorization", "Bearer bob-secret-jwt-token"}}
	prodOrder := psRecord(t, tr, "POST", "https://api.shop.test/v1/orders", alice, psJSON(),
		[]byte(`{"item":"laptop"}`), []byte(`{"order_id":"ord_88421","status":"created","password":"SUPER_SECRET_PASSWORD","access_token":"tok_99999"}`), 201)
	psRecord(t, tr, "GET", "https://api.shop.test/v1/orders/ord_88421", alice, psJSON(), nil, []byte(`{"order_id":"ord_88421","owner":"alice"}`), 200)
	bobOrder := psRecord(t, tr, "GET", "https://api.shop.test/v1/orders/ord_88421", bob, psJSON(), nil, []byte(`{"order_id":"ord_88421","owner":"alice"}`), 200)
	const invUUID = "550e8400-e29b-41d4-a716-446655440000"
	prodInv := psRecord(t, tr, "POST", "https://api.shop.test/v1/invoices", alice,
		[][2]string{{"Content-Type", "application/json"}, {"Location", "/v1/invoices/" + invUUID}},
		[]byte(`{"amount":42}`), []byte(`{"invoice_id":"`+invUUID+`"}`), 201)
	consInv := psRecord(t, tr, "GET", "https://api.shop.test/v1/invoices/"+invUUID, alice, psJSON(), nil, []byte(`{"invoice_id":"`+invUUID+`","amount":42}`), 200)

	rep, err := tr.ObjectFlow(context.Background(), "shop.test", 20)
	if err != nil {
		t.Fatalf("ObjectFlow failed: %v", err)
	}
	if rep.Scanned != 5 {
		t.Fatalf("scanned=%d, want 5", rep.Scanned)
	}
	if len(rep.ObservedActors) != 2 {
		t.Fatalf("observed_actors=%v, want 2 distinct actor hashes", rep.ObservedActors)
	}
	raw, _ := json.Marshal(rep)
	s := string(raw)
	for _, secret := range []string{"alice-secret-jwt-token", "bob-secret-jwt-token", "SUPER_SECRET_PASSWORD", "tok_99999"} {
		if strings.Contains(s, secret) {
			t.Fatalf("secret %q leaked into ObjectFlow report: %s", secret, s)
		}
	}
	var sawOverlap, sawUntested bool
	for _, c := range rep.Candidates {
		if c.Kind == "cross_actor_2xx_overlap" && c.ProducerSampleID == prodOrder && c.ConsumerSampleID == bobOrder {
			sawOverlap = true
			if c.IDField != "order_id" || c.ConsumerLocation != "path" || c.Host != "api.shop.test" {
				t.Errorf("unexpected overlap fields: %+v", c)
			}
		}
		if c.Kind == "cross_actor_untested" && c.ProducerSampleID == prodInv && c.ConsumerSampleID == consInv {
			sawUntested = true
			if len(c.UntestedActors) != 1 {
				t.Errorf("expected 1 untested actor (bob), got %v", c.UntestedActors)
			}
		}
	}
	if !sawOverlap {
		t.Fatalf("missing cross_actor_2xx_overlap candidate: %+v", rep.Candidates)
	}
	if !sawUntested {
		t.Fatalf("missing cross_actor_untested candidate: %+v", rep.Candidates)
	}
	if rep.Candidates[0].Kind != "cross_actor_2xx_overlap" {
		t.Fatalf("expected overlap ranked first, got %s", rep.Candidates[0].Kind)
	}
}

func TestObjectFlowIDKeyRules(t *testing.T) {
	for key, want := range map[string]bool{
		"id": true, "order_id": true, "orderId": true, "orderID": true, "ORDER_ID": true, "userid": true, "jobid": true,
		"itemid": true, "invoice-uuid": true, "parent_ref": true, "author_id": true, "authorId": true,
		"valid": false, "is_valid": false, "isValid": false, "paid": false, "amountPaid": false, "android": false,
		"grid": false, "bid": false, "min_bid": false,
		"session_id": false, "authorization": false, "auth_id": false, "token_id": false, "api_key_id": false,
		"name": false, "": false,
	} {
		if got := pcIsIDKey(key); got != want {
			t.Errorf("pcIsIDKey(%q) = %v, want %v", key, got, want)
		}
	}
	if pcIsSecretKey("author") || !pcIsSecretKey("authorization") || !pcIsSecretKey("Authorization") {
		t.Errorf("author / authorization: %v %v", pcIsSecretKey("author"), pcIsSecretKey("authorization"))
	}
}

func TestObjectFlowIgnoresNonIDKeysAndWarnsOnMutation(t *testing.T) {
	tr, _ := openTraffic(t)
	alice := [][2]string{{"Authorization", "Bearer alice-secret-jwt-token"}}
	bob := [][2]string{{"Authorization", "Bearer bob-secret-jwt-token"}}
	psRecord(t, tr, "POST", "https://api.shop.test/v1/checkout", alice, psJSON(),
		[]byte(`{"cart":"c"}`), []byte(`{"paid":100777,"is_valid":100778,"status":"ok"}`), 201)
	psRecord(t, tr, "GET", "https://api.shop.test/v1/products/100777", bob, psJSON(), nil, []byte(`{"name":"desk"}`), 200)
	psRecord(t, tr, "GET", "https://api.shop.test/v1/products/100778", bob, psJSON(), nil, []byte(`{"name":"lamp"}`), 200)
	rep, err := tr.ObjectFlow(context.Background(), "shop.test", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Candidates) != 0 {
		t.Fatalf("an amount and a flag were read as object IDs: %+v", rep.Candidates)
	}

	tr2, _ := openTraffic(t)
	psRecord(t, tr2, "POST", "https://api.shop.test/v1/notes", alice, psJSON(), []byte(`{"text":"n"}`), []byte(`{"note_id":"note_55120"}`), 201)
	psRecord(t, tr2, "DELETE", "https://api.shop.test/v1/notes/note_55120", alice, psJSON(), nil, nil, 204)
	psRecord(t, tr2, "GET", "https://api.shop.test/v1/me", bob, psJSON(), nil, []byte(`{"name":"bob"}`), 200)
	rep, err = tr2.ObjectFlow(context.Background(), "shop.test", 20)
	if err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, c := range rep.Candidates {
		if c.Kind != "cross_actor_untested" || !strings.HasPrefix(c.ConsumerRoute, "DELETE ") {
			continue
		}
		seen = true
		if !strings.Contains(c.NextStep, "changes state") {
			t.Errorf("no warning on a DELETE consumer: %q", c.NextStep)
		}
	}
	if !seen {
		t.Fatalf("no cross_actor_untested candidate on the DELETE route: %+v", rep.Candidates)
	}
}

func TestPassiveSignalHostScopeAndPortFiltering(t *testing.T) {
	tr, _ := openTraffic(t)
	alice := [][2]string{{"Authorization", "Bearer alice-token"}}
	bob := [][2]string{{"Authorization", "Bearer bob-token"}}
	// Same secret marker on three hosts to tell which hosts were scanned.
	for _, h := range []string{"app.example.test", "sub.app.example.test", "other.example.test", "evil.test"} {
		psRecord(t, tr, "GET", "https://"+h+"/leak", nil, [][2]string{{"Content-Type", "text/plain"}}, nil, []byte("AKIAIOSFODNN7EXAMPLE"), 200)
	}
	rep, err := tr.Signals(context.Background(), "app.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scanned != 1 || len(rep.Signals) != 1 || rep.Signals[0].Host != "app.example.test" {
		t.Fatalf("exact host scan = %+v, want only app.example.test", rep)
	}
	rep, err = tr.SignalsWithOptions(context.Background(), SignalOptions{Host: "app.example.test", IncludeSubdomains: true, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scanned != 2 {
		t.Fatalf("include_subdomains scanned=%d, want 2", rep.Scanned)
	}
	rep, err = tr.SignalsWithOptions(context.Background(), SignalOptions{Hosts: []string{"*.example.test"}, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	hosts := map[string]bool{}
	for _, s := range rep.Signals {
		hosts[s.Host] = true
	}
	if !hosts["app.example.test"] || !hosts["sub.app.example.test"] || !hosts["other.example.test"] || hosts["evil.test"] {
		t.Fatalf("wildcard scope hosts = %v, want the three *.example.test hosts and not evil.test", hosts)
	}
	// A wildcard matches subdomains only: *.app.example.test excludes the apex.
	rep, err = tr.SignalsWithOptions(context.Background(), SignalOptions{Hosts: []string{"*.app.example.test"}, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	hosts = map[string]bool{}
	for _, s := range rep.Signals {
		hosts[s.Host] = true
	}
	if len(hosts) != 1 || !hosts["sub.app.example.test"] {
		t.Fatalf("subdomain wildcard scope hosts = %v, want only sub.app.example.test", hosts)
	}
	// Both Host and Hosts are intersected: an allowed host outside Host is not scanned.
	rep, err = tr.SignalsWithOptions(context.Background(), SignalOptions{Host: "app.example.test", Hosts: []string{"other.example.test"}, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scanned != 0 || len(rep.Signals) != 0 {
		t.Fatalf("Host∩Hosts scan = %+v, want empty", rep)
	}
	// CIDR scope allowlist resolves against recorded hosts and still filters.
	psRecord(t, tr, "GET", "http://10.20.30.40/leak", nil, [][2]string{{"Content-Type", "text/plain"}}, nil, []byte("AKIAIOSFODNN7EXAMPLE"), 200)
	rep, err = tr.SignalsForHosts(context.Background(), []string{"10.20.0.0/16"}, 50)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scanned != 1 || len(rep.Signals) != 1 || rep.Signals[0].Host != "10.20.30.40" {
		t.Fatalf("CIDR scope scan = %+v, want only 10.20.30.40", rep)
	}

	// Port filtering for object flow: default ports match captures that omit them,
	// while :8080, query-string URLs and subdomains stay out.
	psRecord(t, tr, "POST", "https://shop.test/v1/orders", alice, psJSON(), []byte(`{"item":"a"}`), []byte(`{"order_id":"ord_44301"}`), 201)
	psRecord(t, tr, "GET", "https://shop.test/v1/orders/ord_44301", bob, psJSON(), nil, []byte(`{"order_id":"ord_44301"}`), 200)
	psRecord(t, tr, "POST", "http://shop.test/v1/orders", alice, psJSON(), []byte(`{"item":"b"}`), []byte(`{"order_id":"ord_80001"}`), 201)
	psRecord(t, tr, "GET", "http://shop.test/v1/orders/ord_80001", bob, psJSON(), nil, []byte(`{"order_id":"ord_80001"}`), 200)
	psRecord(t, tr, "POST", "http://shop.test:8080/v1/orders", alice, psJSON(), []byte(`{"item":"c"}`), []byte(`{"order_id":"ord_80801"}`), 201)
	psRecord(t, tr, "GET", "https://shop.test/v1/orders/ord_44301?ref=http://evil.test:80/", bob, psJSON(), nil, []byte(`{"order_id":"ord_44301"}`), 200)
	psRecord(t, tr, "POST", "http://sub.shop.test:80/v1/orders", alice, psJSON(), []byte(`{"item":"d"}`), []byte(`{"order_id":"ord_99901"}`), 201)
	rep80, err := tr.ObjectFlow(context.Background(), "shop.test:80", 20)
	if err != nil {
		t.Fatal(err)
	}
	if rep80.Host != "shop.test:80" || rep80.Scanned != 2 || rep80.TrackedObjectIDs != 1 {
		t.Fatalf("shop.test:80: host=%q scanned=%d tracked=%d, want host=shop.test:80 scanned=2 tracked=1", rep80.Host, rep80.Scanned, rep80.TrackedObjectIDs)
	}
	rep443, err := tr.ObjectFlow(context.Background(), "https://shop.test:443", 20)
	if err != nil {
		t.Fatal(err)
	}
	if rep443.Host != "shop.test:443" || rep443.Scanned != 3 || rep443.TrackedObjectIDs != 1 {
		t.Fatalf("shop.test:443: host=%q scanned=%d tracked=%d, want host=shop.test:443 scanned=3 tracked=1", rep443.Host, rep443.Scanned, rep443.TrackedObjectIDs)
	}
}

func TestPassiveSignalToolsContractAndEmpty(t *testing.T) {
	// Construction on the zero-value Traffic used for tool seeding must not
	// dereference a store.
	if tools := (&Traffic{}).PassiveSignalTools(); len(tools) != 2 {
		t.Fatalf("PassiveSignalTools on zero value = %d tools, want 2", len(tools))
	}
	tr, _ := openTraffic(t)
	var signalsTool, flowTool bool
	for _, tool := range tr.PassiveSignalTools() {
		switch tool.Name() {
		case "traffic_signals":
			signalsTool = true
			if !tool.IsReadOnly(json.RawMessage(`{"host":"app.example.test"}`)) {
				t.Fatal("traffic_signals must be read-only")
			}
			res, err := tool.Call(context.Background(), json.RawMessage(`{"host":"empty.example.test"}`), nil)
			if err != nil || res.IsError || !strings.Contains(res.Flatten(), "No passive signals") {
				t.Fatalf("empty traffic_signals call = (%v, %s)", err, res.Flatten())
			}
			res, err = tool.Call(context.Background(), json.RawMessage(`{"scope_hosts":["empty.example.test"]}`), nil)
			if err != nil || res.IsError || !strings.Contains(res.Flatten(), "No passive signals") {
				t.Fatalf("scope_hosts-only traffic_signals call = (%v, %s)", err, res.Flatten())
			}
		case "traffic_object_flow":
			flowTool = true
			if !tool.IsReadOnly(nil) {
				t.Fatal("traffic_object_flow must be read-only")
			}
			res, err := tool.Call(context.Background(), json.RawMessage(`{"host":"empty.example.test"}`), nil)
			if err != nil || res.IsError || !strings.Contains(res.Flatten(), "No producer->consumer") {
				t.Fatalf("empty traffic_object_flow call = (%v, %s)", err, res.Flatten())
			}
		}
	}
	if !signalsTool || !flowTool {
		t.Fatalf("missing tools: signals=%v flow=%v", signalsTool, flowTool)
	}
}

func TestPassiveSignalDeterministicParamsAndCaps(t *testing.T) {
	tr, _ := openTraffic(t)
	var qs, bodyParts []string
	for i := 0; i < 24; i++ {
		k := fmt.Sprintf("p%02d", i)
		v := fmt.Sprintf("markerVal%02d", i)
		qs = append(qs, k+"="+v)
		bodyParts = append(bodyParts, v)
	}
	psRecord(t, tr, "GET", "https://det.example.test/page?"+strings.Join(qs, "&"), nil,
		[][2]string{{"Content-Type", "text/html"}}, nil, []byte("<html><body>"+strings.Join(bodyParts, " ")+"</body></html>"), 200)
	var baseline []string
	for run := 0; run < 5; run++ {
		rep, err := tr.Signals(context.Background(), "det.example.test", 50)
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for _, s := range rep.Signals {
			keys = append(keys, s.Key)
		}
		if run == 0 {
			baseline = keys
			if len(baseline) != 16 {
				t.Fatalf("expected 16 capped deterministic params, got %d", len(baseline))
			}
		} else if strings.Join(keys, "\n") != strings.Join(baseline, "\n") {
			t.Fatalf("run %d non-deterministic: got %v, want %v", run, keys, baseline)
		}
	}
}

// The access-gap lead kinds are bounded per scan so a wordlist run answered 403
// on every path cannot crowd out the other signals.
func TestPassiveSignalAccessGapsAreBounded(t *testing.T) {
	tr, _ := openTraffic(t)
	for i := 0; i < accessGapMaxPerKind+5; i++ {
		psRecord(t, tr, "GET", fmt.Sprintf("https://app.example.test/api/kind-%c/1", 'a'+i),
			[][2]string{{"Authorization", "Bearer alice-token"}}, psJSON(), nil, []byte(`{"id":1}`), 200)
	}
	if got := psAccessGaps(t, tr, "app.example.test"); len(got) != accessGapMaxPerKind {
		t.Fatalf("reported %d access gaps, want the cap of %d", len(got), accessGapMaxPerKind)
	}
}
