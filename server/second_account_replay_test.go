package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidateSecondAccountReplayInput(t *testing.T) {
	base := SecondAccountReplayRequest{
		FindingID: 7, AuthHeader: "Authorization", AuthValue: "Bearer second-token",
		SecondAccount: "acct-b", ExpectedMarker: "account-b-invoice",
	}
	if err := validateSecondAccountReplayInput(base); err != nil {
		t.Fatalf("valid replay input rejected: %v", err)
	}
	for name, mut := range map[string]func(*SecondAccountReplayRequest){
		"no finding":        func(r *SecondAccountReplayRequest) { r.FindingID = 0 },
		"bad header":        func(r *SecondAccountReplayRequest) { r.AuthHeader = "X-Evil" },
		"empty value":       func(r *SecondAccountReplayRequest) { r.AuthValue = "" },
		"crlf value":        func(r *SecondAccountReplayRequest) { r.AuthValue = "Bearer x\r\nX: y" },
		"empty account":     func(r *SecondAccountReplayRequest) { r.SecondAccount = "" },
		"missing marker":    func(r *SecondAccountReplayRequest) { r.ExpectedMarker = "" },
		"short marker":      func(r *SecondAccountReplayRequest) { r.ExpectedMarker = "ab" },
		"bad status":        func(r *SecondAccountReplayRequest) { r.ExpectedStatus = 999 },
		"oversized timeout": func(r *SecondAccountReplayRequest) { r.TimeoutSeconds = 181 },
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			mut(&r)
			if err := validateSecondAccountReplayInput(r); err == nil {
				t.Fatalf("invalid input accepted: %+v", r)
			}
		})
	}
}

func TestRewriteRecordedRequestReplacesOnlyAuthHeader(t *testing.T) {
	raw := "POST http://target.example/api/partner/v1/export?x=1 HTTP/1.1\r\nHost: target.example\r\n" +
		"Authorization: Bearer writer-token\r\nCookie: sid=writer\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{\"a\":true}"
	method, target, out, err := rewriteRecordedRequest(raw, "Authorization", "Bearer second-token")
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if method != "POST" || target != "http://target.example/api/partner/v1/export?x=1" {
		t.Fatalf("method/target = %q %q", method, target)
	}
	if got := out.Header.Get("Authorization"); got != "Bearer second-token" {
		t.Fatalf("Authorization = %q", got)
	}
	if got := out.Header.Get("Cookie"); got != "sid=writer" {
		t.Fatalf("other header changed: Cookie=%q", got)
	}
	if out.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("content-type changed")
	}
}

func TestReplaySecondAccountRequestAgainstTestServer(t *testing.T) {
	seenAuth := ""
	seenBody := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		buf := make([]byte, 64)
		n, _ := r.Body.Read(buf)
		seenBody = string(buf[:n])
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"owner":"account-b","invoice":"SECOND_ACCOUNT_MARKER"}`))
	}))
	defer srv.Close()
	raw := fmt.Sprintf("POST %s/api/invoices/42 HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer writer-token\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"q\":1}", srv.URL, strings.TrimPrefix(srv.URL, "http://"))
	client := srv.Client()
	client.Timeout = 2 * time.Second
	status, body, err := replaySecondAccountRequest(context.Background(), client, raw, "Authorization", "Bearer second-token")
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if status != 200 || !strings.Contains(string(body), "SECOND_ACCOUNT_MARKER") {
		t.Fatalf("replay result status=%d body=%q", status, body)
	}
	if seenAuth != "Bearer second-token" {
		t.Fatalf("replayed Authorization = %q, writer token leaked", seenAuth)
	}
	if seenBody != `{"q":1}` {
		t.Fatalf("replayed body = %q", seenBody)
	}
	excerpt := replayEvidenceExcerpt([]byte(`Authorization: Bearer second-token; invoice=SECOND_ACCOUNT_MARKER`), "Bearer second-token")
	if strings.Contains(excerpt, "second-token") {
		t.Fatalf("excerpt leaked second-account auth value: %q", excerpt)
	}
	if !strings.Contains(excerpt, "[redacted-auth]") || !strings.Contains(excerpt, "SECOND_ACCOUNT_MARKER") {
		t.Fatalf("excerpt did not redact auth while keeping marker: %q", excerpt)
	}
	if strings.Contains(excerpt, "\n[truncated]") {
		t.Fatalf("short excerpt unexpectedly truncated")
	}
	if got := safeReplayURL("https://user:pass@target.example/api/export?list_ref=SECRET_QUERY&x=1#frag"); got != "https://target.example/api/export" {
		t.Fatalf("safeReplayURL leaked query/userinfo: %q", got)
	}
}
