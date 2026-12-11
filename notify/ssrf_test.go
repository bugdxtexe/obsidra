package notify

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

// This file covers two related hardening measures:
//   ① a delivery address must not turn the server into a pivot into the internal network or
//     cloud metadata (SSRF)
//   ② address-validation error messages must not carry the credential embedded in the address
//
// About the test environment: a large part of this package's cases use httptest fake
// receivers on 127.0.0.1, which the guard blocks by default. So TestMain turns
// AllowLocalTargetsEnv on globally, and each SSRF case below explicitly clears it again to
// assert the **default refuse** behaviour.

func TestMain(m *testing.M) {
	// Let ordinary cases reach the local fake receivers; the SSRF cases temporarily clear it
	// themselves.
	_ = os.Setenv(AllowLocalTargetsEnv, "1")
	os.Exit(m.Run())
}

// TestDialGuardRejectsLoopbackByDefault is the core assertion of the SSRF defence: under the
// default configuration, delivery to a loopback address must be refused **at the connection
// layer**.
func TestDialGuardRejectsLoopbackByDefault(t *testing.T) {
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit = true
		_, _ = io.WriteString(w, `{"errcode":0}`)
	}))
	defer srv.Close()

	t.Setenv(AllowLocalTargetsEnv, "") // escape hatch off = default behaviour
	_, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": srv.URL + "/robot/send"}, Message{Items: []Item{{Severity: "high"}}})
	if err == nil {
		t.Fatal("delivery to a loopback address should not be allowed by default")
	}
	if hit {
		t.Fatal("the request already reached the local service -- the guard did not take effect")
	}
	// The error message must explain how to allow it (a local SMTP relay is a legitimate
	// configuration).
	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("the refusal message should explain how to explicitly allow it: %v", err)
	}
}

// TestDialGuardAllowsLoopbackWhenOptedIn is the reverse case: once explicitly enabled it must
// work, otherwise legitimate deployments such as a local postfix or an internal relay would be
// blocked outright.
func TestDialGuardAllowsLoopbackWhenOptedIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"errcode":0,"errmsg":"ok"}`)
	}))
	defer srv.Close()

	t.Setenv(AllowLocalTargetsEnv, "1")
	if _, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": srv.URL + "/robot/send"}, Message{Items: []Item{{Severity: "high"}}}); err != nil {
		t.Fatalf("delivery should work once explicitly allowed: %v", err)
	}
}

func TestIsBlockedDialIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.1.2.3", "::1",
		"169.254.169.254", // cloud metadata endpoint -- the main reason this function exists
		"169.254.1.1", "fe80::1",
		"0.0.0.0", "::",
		"224.0.0.1", "ff02::1",
		"::ffff:127.0.0.1", // the IPv4-mapped form must be reduced before the check, or it is a bypass
		"",
	}
	for _, s := range blocked {
		if !isBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s should be refused", s)
		}
	}
	// IN-18: RFC1918/CGNAT/0.0.0.0/8 are now blocked by default too. The
	// conscious decision was recorded in the audit (IN-18): a compromised or
	// borrowed admin session could otherwise use a private-range webhook as a
	// read primitive into the LAN. Legitimate internal relays opt back in
	// with OBSIDRA_NOTIFY_ALLOW_PRIVATE=1 (layered in blockedDialIP, tested in
	// in18_in19_test.go); the pure classification stays blocked.
	for _, s := range []string{"10.0.0.5", "172.16.3.4", "192.168.1.10", "100.64.0.1", "0.1.2.3"} {
		if !isBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s should be refused by default (IN-18)", s)
		}
	}
	allowed := []string{"8.8.8.8", "2606:4700::1111"}
	for _, s := range allowed {
		if isBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s should be allowed (public address)", s)
		}
	}
}

// TestValidateHTTPURLRejectsLiteralPrivateTargets covers the early hint at configuration time:
// a literal IP should be refused when saving, not when the first delivery fails.
func TestValidateHTTPURLRejectsLiteralPrivateTargets(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	t.Setenv(AllowPrivateTargetsEnv, "")
	for _, raw := range []string{
		"http://127.0.0.1:8080/hook",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]:8080/hook",
		// IN-18: private literals are refused by default now too.
		"https://10.0.0.9/hook",
		"https://192.168.1.5/hook",
	} {
		if err := validateHTTPURL(raw); err == nil {
			t.Errorf("%s should be refused at configuration time", raw)
		}
	}
	// A public address passes; a private one passes only with the explicit
	// ALLOW_PRIVATE opt-in (IN-18).
	if err := validateHTTPURL("https://oapi.dingtalk.com/robot/send"); err != nil {
		t.Errorf("public address should pass validation: %v", err)
	}
	t.Setenv(AllowPrivateTargetsEnv, "1")
	if err := validateHTTPURL("https://10.0.0.9/hook"); err != nil {
		t.Errorf("private address with ALLOW_PRIVATE=1 should pass validation: %v", err)
	}
}

// TestValidateHTTPURLErrorNeverLeaksCredentials covers a branch the audit flagged as missed in
// the previous round.
//
// When url.Parse **fails** it returns a *url.Error whose Error() contains the full original
// address. The previous round only redacted the error returned by http.Client.Do and missed
// this one; the "permanent failure paths" (file://, gopher://, ftp://) added at the time all
// parse successfully and take the scheme branch, so a green run proved nothing about this path
// -- a false guarantee.
func TestValidateHTTPURLErrorNeverLeaksCredentials(t *testing.T) {
	cases := []string{
		"http://127.0.0.1/%zz?access_token=" + leakProbeToken,         // invalid percent escape
		"https://a.example.com:port/x?access_token=" + leakProbeToken, // non-numeric port
		"http://[::1?access_token=" + leakProbeToken,                  // unbalanced bracket
	}
	for _, raw := range cases {
		// First confirm the input **really** makes url.Parse fail. Without this step a case can
		// silently take a different branch (that is exactly how the previous round's false
		// guarantee happened).
		if _, err := url.Parse(raw); err == nil {
			t.Errorf("%q should fail to parse, otherwise this case does not cover the target branch", raw)
			continue
		}
		err := validateHTTPURL(raw)
		if err == nil {
			t.Errorf("%q should fail validation", raw)
			continue
		}
		assertNoSecret(t, err.Error(), leakProbeToken)
	}
	// Confirm the channel-level wrapper does not leak the address either.
	t.Setenv(AllowLocalTargetsEnv, "")
	err := (dingTalkChannel{}).Validate(map[string]any{"webhook": cases[0]})
	if err == nil {
		t.Fatal("an invalid address should fail validation")
	}
	assertNoSecret(t, err.Error(), leakProbeToken)
}

// TestEmailDialGuardRejectsLoopbackByDefault covers the SMTP channel's dial guard.
//
// The email channel used a bare net.Dialer and was the only gap in the whole SSRF defence: host
// set to 169.254.169.254 or 127.0.0.1 would connect straight through, and when smtp.NewClient's
// handshake fails it wraps the line the peer returned into the error, which last_error then
// echoes through the delivery history API -- exactly the semi-blind read primitive the other
// channels had already closed; the timing difference between "connection refused" and "timed
// out" also allows port probing.
//
// This package's TestMain turns AllowLocalTargetsEnv on globally (many cases use fake receivers
// on 127.0.0.1), so this case has to clear it itself -- otherwise it passes whether or not the
// guard exists, which is exactly why the gap went unnoticed by any test.
func TestEmailDialGuardRejectsLoopbackByDefault(t *testing.T) {
	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, nil)

	t.Setenv(AllowLocalTargetsEnv, "") // escape hatch off = default behaviour
	_, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil {
		t.Fatal("delivering email to a loopback address should not be allowed by default")
	}
	// The connection must never be established: the guard stops it in the Control hook, so EHLO
	// never goes out.
	if f.sawCommand("EHLO") || f.sawCommand("HELO") {
		t.Fatal("the SMTP session was established -- the guard did not take effect")
	}
	// The error message must explain how to allow it (a local postfix relay is a legitimate
	// configuration).
	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("the refusal message should explain how to explicitly allow it: %v", err)
	}
}

// TestEmailDialGuardAllowsLoopbackWhenOptedIn is the paired reverse case: once explicitly
// enabled it must deliver normally. An internal self-hosted SMTP or a local relay is a very
// common deployment and the guard cannot be all-or-nothing.
func TestEmailDialGuardAllowsLoopbackWhenOptedIn(t *testing.T) {
	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, nil)

	t.Setenv(AllowLocalTargetsEnv, "1")
	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("local SMTP should be deliverable once explicitly allowed: %v", err)
	}
	if !f.sawCommand("EHLO") {
		t.Fatal("no EHLO seen -- the session was never really established")
	}
}
