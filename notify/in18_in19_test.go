package notify

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// IN-18: RFC1918, CGNAT and 0.0.0.0/8 targets are blocked by default at the
// pure classification layer.
func TestIsBlockedDialIPPrivateRanges(t *testing.T) {
	for _, s := range []string{"10.0.0.5", "172.16.3.4", "192.168.1.10", "100.64.1.1", "0.1.2.3", "0.255.255.255"} {
		if !isBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s should be blocked by default (IN-18)", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700::1111", "1.1.1.1"} {
		if isBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s should not be blocked", s)
		}
	}
}

// IN-18: literal private targets are refused at validation by default and
// allowed only with the explicit OBSIDRA_NOTIFY_ALLOW_PRIVATE=1 opt-in.
func TestValidatePrivateTargetRequiresAllowPrivateEnv(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	t.Setenv(AllowPrivateTargetsEnv, "")
	if err := validateHTTPURL("https://10.0.0.9/hook"); err == nil {
		t.Fatal("private literal target should be refused by default")
	}
	t.Setenv(AllowPrivateTargetsEnv, "1")
	if err := validateHTTPURL("https://10.0.0.9/hook"); err != nil {
		t.Fatalf("private literal target with ALLOW_PRIVATE=1 should pass: %v", err)
	}
	// ALLOW_PRIVATE does not unlock loopback — that remains ALLOW_LOCAL's job.
	if err := validateHTTPURL("https://127.0.0.1/hook"); err == nil {
		t.Fatal("loopback must stay refused under ALLOW_PRIVATE alone")
	}
}

// IN-18: the notify transport never follows the process proxy environment
// (ProxyFromEnvironment would bypass the dial guard entirely).
func TestNotifyTransportDisablesEnvProxy(t *testing.T) {
	if notifyTransport.Proxy != nil {
		t.Fatal("notify transport must have Proxy=nil (no ProxyFromEnvironment bypass)")
	}
}

// IN-19: cleartext http to a non-loopback host is rejected when the URL
// carries credentials; loopback and credential-free URLs are unaffected.
func TestHTTPSRequiredForCredentialURLs(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	bad := []string{
		"http://oapi.dingtalk.com/robot/send?access_token=tok123",
		"http://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc",
		"http://user:pass@example.com/hook",
		"http://open.feishu.cn/open-apis/bot/v2/hook/hook-id-value",
	}
	for _, raw := range bad {
		if err := validateHTTPURL(raw); err == nil {
			t.Errorf("%s should require https (credentials in cleartext)", raw)
		}
	}
	good := []string{
		"https://oapi.dingtalk.com/robot/send?access_token=tok123",
		"http://localhost:9999/hook?access_token=tok123", // loopback exempt from https rule
		"http://example.com/plain-hook",                  // no credentials in URL
	}
	for _, raw := range good {
		if err := validateHTTPURL(raw); err != nil {
			t.Errorf("%s should pass: %v", raw, err)
		}
	}
}

// IN-19: a generic webhook that sends credential headers over cleartext
// http to a non-loopback host is rejected; without headers it is not.
func TestWebhookCredentialHeadersRequireHTTPS(t *testing.T) {
	withHeaders := map[string]any{
		"url":     "http://hooks.example.com/incoming",
		"headers": map[string]any{"Authorization": "Bearer secret-token"},
	}
	if err := (webhookChannel{}).Validate(withHeaders); err == nil {
		t.Fatal("http webhook with Authorization header should require https")
	}
	noHeaders := map[string]any{"url": "http://hooks.example.com/incoming"}
	if err := (webhookChannel{}).Validate(noHeaders); err != nil {
		t.Fatalf("credential-free http webhook should pass: %v", err)
	}
}

// IN-19: Telegram's bot token travels in the URL path, so a cleartext
// non-loopback base_url is a credential downgrade and is rejected.
func TestTelegramBaseURLRequiresHTTPS(t *testing.T) {
	bad := map[string]any{"bot_token": "123:abc", "chat_id": "42", "base_url": "http://tg.example.com"}
	if err := (telegramChannel{}).Validate(bad); err == nil {
		t.Fatal("http non-loopback telegram base_url should require https")
	}
	good := map[string]any{"bot_token": "123:abc", "chat_id": "42", "base_url": "http://127.0.0.1:8081"}
	if err := (telegramChannel{}).Validate(good); err != nil {
		t.Fatalf("loopback telegram base_url (local bot API) should pass: %v", err)
	}
}

// IN-19: PrepareConfigUpdate rejects an https→http scheme downgrade on a
// destination change, even when credentials are resubmitted.
func TestPrepareConfigUpdateRejectsSchemeDowngrade(t *testing.T) {
	stored := map[string]any{"url": "https://old.example.com/hook", "headers": map[string]any{"Authorization": "Bearer x"}}
	downgrade := map[string]any{"url": "http://new.example.com/hook", "headers": map[string]any{"Authorization": "Bearer y"}}
	if _, err := PrepareConfigUpdate(KindWebhook, stored, downgrade); err == nil {
		t.Fatal("https→http destination downgrade should be rejected")
	} else if !strings.Contains(err.Error(), "https") {
		t.Fatalf("downgrade error should mention https: %v", err)
	}
	sameScheme := map[string]any{"url": "https://new.example.com/hook", "headers": map[string]any{"Authorization": "Bearer y"}}
	if _, err := PrepareConfigUpdate(KindWebhook, stored, sameScheme); err != nil {
		t.Fatalf("https→https destination change with credentials resubmitted should pass: %v", err)
	}
}

// IN-18: error snippets stored in last_error must not echo credential-bearing
// URLs back from the peer (internal-target read primitive).
func TestErrorSnippetRedactsCredentialURLs(t *testing.T) {
	const secret = "snippet-secret-token-123"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"error":"bad webhook http://hooks.example.com/hook?access_token=`+secret+` failed"}`)
	}))
	defer srv.Close()

	_, err := (webhookChannel{}).Send(context.Background(),
		map[string]any{"url": srv.URL + "/hook"}, Message{Items: []Item{{Severity: "high"}}})
	if err == nil {
		t.Fatal("500 from peer should be an error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error snippet leaked the credential URL: %v", err)
	}
}
