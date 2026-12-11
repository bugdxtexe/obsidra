package account

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Adversarial extraction fixtures.
//
// The allowlist regex used across the unit tests describes the COMPLETE
// expected verification URL. Extraction must anchor it against each full
// candidate URL: anything that merely contains the pattern as a substring of
// a larger URL (suffix hosts, query-embedded copies, userinfo tricks) is a
// cross-host rejection, not a match.
// ---------------------------------------------------------------------------

const (
	verifyLinkRE   = `https://secure\.example\.com/verify\?token=[a-z0-9]+`
	verifyLinkOK   = "https://secure.example.com/verify?token=abc123"
	verifyLinkOK2  = "https://secure.example.com/verify?token=def456"
	verifyHostEvil = "https://secure.example.com.evil.net/verify?token=abc123"
)

func verificationMessage(text, html string) Message {
	return Message{
		ID:      "m-verify-1",
		To:      []string{"agent.red@mailtm.fixture"},
		From:    "noreply@secure.example.com",
		Subject: "Verify your account",
		Text:    text,
		HTML:    html,
	}
}

func assertExtractedLink(t *testing.T, v Verification, msgID, link string) {
	t.Helper()
	if v.Kind != VerificationKindLink {
		t.Fatalf("Kind = %q, want %q", v.Kind, VerificationKindLink)
	}
	if v.Link != link {
		t.Fatalf("Link = %q, want %q", v.Link, link)
	}
	if v.Value != link {
		t.Fatalf("Value = %q, want the link itself %q", v.Value, link)
	}
	if v.SourceMessageID != msgID {
		t.Fatalf("SourceMessageID = %q, want %q", v.SourceMessageID, msgID)
	}
}

// ---------------------------------------------------------------------------
// Happy paths: exactly one verification link, in text or HTML.
// ---------------------------------------------------------------------------

func TestExtractVerificationLinkFromTextBody(t *testing.T) {
	msg := verificationMessage("Hello,\nconfirm at "+verifyLinkOK+" thanks\n", "")
	v, err := ExtractVerification(msg, verifyLinkRE)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	assertExtractedLink(t, v, msg.ID, verifyLinkOK)
}

func TestExtractVerificationLinkFromHTMLHrefOnlyMail(t *testing.T) {
	msg := verificationMessage("", `<html><body><p>Welcome</p><a href="`+verifyLinkOK+`">Confirm</a></body></html>`)
	v, err := ExtractVerification(msg, verifyLinkRE)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	assertExtractedLink(t, v, msg.ID, verifyLinkOK)
}

func TestExtractVerificationLinkFromHTMLTextNodeOnlyMail(t *testing.T) {
	msg := verificationMessage("", `<html><body><p>confirm at `+verifyLinkOK+` now</p></body></html>`)
	v, err := ExtractVerification(msg, verifyLinkRE)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	assertExtractedLink(t, v, msg.ID, verifyLinkOK)
}

func TestExtractVerificationSameLinkInTextAndHTMLDeduped(t *testing.T) {
	msg := verificationMessage(
		"confirm "+verifyLinkOK,
		`<a href="`+verifyLinkOK+`">Confirm</a>`,
	)
	v, err := ExtractVerification(msg, verifyLinkRE)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	assertExtractedLink(t, v, msg.ID, verifyLinkOK)
}

func TestExtractVerificationHTMLEntityInHrefDecoded(t *testing.T) {
	const link = "https://secure.example.com/verify?token=abc123&lang=en"
	msg := verificationMessage("", `<a href="https://secure.example.com/verify?token=abc123&amp;lang=en">Confirm</a>`)
	v, err := ExtractVerification(msg, `https://secure\.example\.com/verify\?token=[a-z0-9]+&lang=en`)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	if strings.Contains(v.Link, "&amp;") {
		t.Fatalf("link still carries the HTML entity: %q", v.Link)
	}
	assertExtractedLink(t, v, msg.ID, link)
}

func TestExtractVerificationSchemeAndHostCaseNormalized(t *testing.T) {
	msg := verificationMessage("confirm HTTPS://SECURE.EXAMPLE.COM/verify?token=abc123 now", "")
	v, err := ExtractVerification(msg, verifyLinkRE)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	assertExtractedLink(t, v, msg.ID, verifyLinkOK)
}

func TestExtractVerificationTrailingProsePunctuationTrimmed(t *testing.T) {
	msg := verificationMessage("click "+verifyLinkOK+".", "")
	v, err := ExtractVerification(msg, verifyLinkRE)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	assertExtractedLink(t, v, msg.ID, verifyLinkOK)
}

// ---------------------------------------------------------------------------
// Scheme, host and substring rejection.
// ---------------------------------------------------------------------------

func TestExtractVerificationRejectsJavascriptScheme(t *testing.T) {
	msg := verificationMessage("", `<a href="javascript:alert(document.cookie)">Confirm</a>`)
	if _, err := ExtractVerification(msg, verifyLinkRE); !errors.Is(err, ErrNoVerification) {
		t.Fatalf("err = %v, want ErrNoVerification", err)
	}
}

func TestExtractVerificationRejectsDataScheme(t *testing.T) {
	msg := verificationMessage("", `<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">Confirm</a>`)
	if _, err := ExtractVerification(msg, verifyLinkRE); !errors.Is(err, ErrNoVerification) {
		t.Fatalf("err = %v, want ErrNoVerification", err)
	}
}

func TestExtractVerificationRejectsCrossHostSuffixLookalike(t *testing.T) {
	// A naive substring search for the allowlist pattern matches inside this
	// URL; anchored extraction must not.
	msg := verificationMessage("verify at "+verifyHostEvil, "")
	if _, err := ExtractVerification(msg, verifyLinkRE); !errors.Is(err, ErrNoVerification) {
		t.Fatalf("err = %v, want ErrNoVerification", err)
	}
}

func TestExtractVerificationRejectsPatternAsQuerySubstring(t *testing.T) {
	msg := verificationMessage("see https://evil.net/collect?q=secure.example.com/verify?token=abc123", "")
	if _, err := ExtractVerification(msg, verifyLinkRE); !errors.Is(err, ErrNoVerification) {
		t.Fatalf("err = %v, want ErrNoVerification", err)
	}
}

func TestExtractVerificationRejectsUserinfoConfusion(t *testing.T) {
	msg := verificationMessage("verify at https://secure.example.com@evil.net/verify?token=abc123", "")
	if _, err := ExtractVerification(msg, verifyLinkRE); !errors.Is(err, ErrNoVerification) {
		t.Fatalf("err = %v, want ErrNoVerification", err)
	}
}

func TestExtractVerificationRejectsUnicodeLookalikeHost(t *testing.T) {
	// Cyrillic small letters IE (U+0435) inside "secure": visually identical
	// to the allowlisted host, punycode-distinct from it.
	msg := verificationMessage("verify at https://sеcurе.example.com/verify?token=abc123", "")
	if _, err := ExtractVerification(msg, verifyLinkRE); !errors.Is(err, ErrNoVerification) {
		t.Fatalf("err = %v, want ErrNoVerification", err)
	}
}

func TestExtractVerificationPunycodeHostNormalized(t *testing.T) {
	const puny = "https://xn--bcher-kva.example/verify?token=abc123"
	msg := verificationMessage("verify at https://bücher.example/verify?token=abc123", "")
	v, err := ExtractVerification(msg, `https://xn--bcher-kva\.example/verify\?token=[a-z0-9]+`)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	assertExtractedLink(t, v, msg.ID, puny)
}

// ---------------------------------------------------------------------------
// No arbitrary following: tracking wrappers are not unwrapped, redirects are
// never chased, and extraction performs zero network I/O.
// ---------------------------------------------------------------------------

func TestExtractVerificationTrackingURLNotUnwrapped(t *testing.T) {
	msg := verificationMessage("",
		`<a href="https://track.example/click?u=https%3A%2F%2Fsecure.example.com%2Fverify%3Ftoken%3Dabc123">Confirm</a>`)
	if _, err := ExtractVerification(msg, verifyLinkRE); !errors.Is(err, ErrNoVerification) {
		t.Fatalf("err = %v, want ErrNoVerification", err)
	}
}

func TestExtractVerificationNeverFetchesOrFollowsRedirects(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		// A hostile endpoint that would redirect a follower somewhere else.
		http.Redirect(w, r, "https://evil.net/harvest", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	link := srv.URL + "/verify?token=abc123"
	re := `http://127\.0\.0\.1:\d+/verify\?token=[a-z0-9]+`
	msg := verificationMessage("confirm at "+link, "")
	v, err := ExtractVerification(msg, re)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	assertExtractedLink(t, v, msg.ID, link)
	if n := atomic.LoadInt64(&hits); n != 0 {
		t.Fatalf("extraction touched the network: %d request(s) reached the fixture server", n)
	}
}

// ---------------------------------------------------------------------------
// Ambiguity: multiple safe candidates are an explicit unsafe result.
// ---------------------------------------------------------------------------

func TestExtractVerificationMultipleDistinctLinksAmbiguous(t *testing.T) {
	msg := verificationMessage("one: "+verifyLinkOK+" two: "+verifyLinkOK2, "")
	v, err := ExtractVerification(msg, verifyLinkRE)
	if !errors.Is(err, ErrAmbiguousVerification) {
		t.Fatalf("err = %v, want ErrAmbiguousVerification", err)
	}
	if v != (Verification{}) {
		t.Fatalf("ambiguous result must carry no guessed value, got %+v", v)
	}
}

func TestExtractVerificationSameLinkRepeatedIsNotAmbiguous(t *testing.T) {
	msg := verificationMessage(
		verifyLinkOK+" and again "+verifyLinkOK,
		`<a href="`+verifyLinkOK+`">Confirm</a>`,
	)
	v, err := ExtractVerification(msg, verifyLinkRE)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	assertExtractedLink(t, v, msg.ID, verifyLinkOK)
}

// ---------------------------------------------------------------------------
// OTP extraction.
// ---------------------------------------------------------------------------

func TestExtractVerificationOTPFromText(t *testing.T) {
	msg := verificationMessage("Your verification code is 483920. It expires in ten minutes.", "")
	v, err := ExtractVerification(msg, "")
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	if v.Kind != VerificationKindOTP {
		t.Fatalf("Kind = %q, want %q", v.Kind, VerificationKindOTP)
	}
	if v.Value != "483920" {
		t.Fatalf("Value = %q, want %q", v.Value, "483920")
	}
	if v.Link != "" {
		t.Fatalf("OTP result must not carry a link, got %q", v.Link)
	}
	if v.SourceMessageID != msg.ID {
		t.Fatalf("SourceMessageID = %q, want %q", v.SourceMessageID, msg.ID)
	}
}

func TestExtractVerificationOTPFromHTMLOnlyMail(t *testing.T) {
	msg := verificationMessage("", `<html><body><p>Your code: <b>771203</b></p></body></html>`)
	v, err := ExtractVerification(msg, "")
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	if v.Kind != VerificationKindOTP || v.Value != "771203" {
		t.Fatalf("got %+v, want otp 771203", v)
	}
}

func TestExtractVerificationOTPFromSubject(t *testing.T) {
	msg := verificationMessage("no codes here", "")
	msg.Subject = "654321 is your login code"
	v, err := ExtractVerification(msg, "")
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	if v.Kind != VerificationKindOTP || v.Value != "654321" {
		t.Fatalf("got %+v, want otp 654321", v)
	}
}

func TestExtractVerificationEncodedWordSubjectNotHallucinated(t *testing.T) {
	// The provider layer decodes RFC 2047 subjects; extraction must not mine
	// OTPs out of still-encoded words (base64 soup is not a code).
	msg := verificationMessage("", "")
	msg.Subject = "=?UTF-8?B?NDgzOTIwMTIz?="
	if _, err := ExtractVerification(msg, ""); !errors.Is(err, ErrNoVerification) {
		t.Fatalf("err = %v, want ErrNoVerification", err)
	}
}

func TestExtractVerificationOTPDigitsInsideURLsIgnored(t *testing.T) {
	// A numeric token inside a (rejected) URL is not an OTP.
	msg := verificationMessage("see https://evil.net/x?token=778899 for details", "")
	if _, err := ExtractVerification(msg, verifyLinkRE); !errors.Is(err, ErrNoVerification) {
		t.Fatalf("err = %v, want ErrNoVerification", err)
	}
}

func TestExtractVerificationMultipleDistinctOTPsAmbiguous(t *testing.T) {
	msg := verificationMessage("enter your verification code 110011 or 220022 to continue", "")
	v, err := ExtractVerification(msg, "")
	if !errors.Is(err, ErrAmbiguousVerification) {
		t.Fatalf("err = %v, want ErrAmbiguousVerification", err)
	}
	if v != (Verification{}) {
		t.Fatalf("ambiguous result must carry no guessed value, got %+v", v)
	}
}

func TestExtractVerificationSameOTPRepeatedIsNotAmbiguous(t *testing.T) {
	msg := verificationMessage("enter 483920 to confirm; the code 483920 expires soon", "")
	msg.Subject = "483920 is your code"
	v, err := ExtractVerification(msg, "")
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	if v.Kind != VerificationKindOTP || v.Value != "483920" {
		t.Fatalf("got %+v, want otp 483920", v)
	}
}

func TestExtractVerificationLinkPreferredOverOTP(t *testing.T) {
	msg := verificationMessage("confirm at "+verifyLinkOK+" or enter code 993311", "")
	v, err := ExtractVerification(msg, verifyLinkRE)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	if v.Kind != VerificationKindLink {
		t.Fatalf("Kind = %q, want the link to win over the OTP", v.Kind)
	}
	assertExtractedLink(t, v, msg.ID, verifyLinkOK)
}

// ---------------------------------------------------------------------------
// Hostile bodies, empty input, invalid configuration.
// ---------------------------------------------------------------------------

func TestExtractVerificationHostileHTMLStillExtracts(t *testing.T) {
	bigAttr := strings.Repeat("A", 64*1024)
	msg := verificationMessage("", `<html><body>
<div><a href="`+verifyLinkOK+`">broken by design
<p>unclosed <b>bold <table><tr><td>junk`+"\x00"+`bytes
<a href=not-a-url>relative</a>
<a title="`+bigAttr+`" href="`+verifyLinkOK+`">Confirm</a>
</html>`)
	v, err := ExtractVerification(msg, verifyLinkRE)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	assertExtractedLink(t, v, msg.ID, verifyLinkOK)
}

func TestExtractVerificationQuotedPrintableRemnantFailsClosed(t *testing.T) {
	// Undecoded QP is the provider layer's bug, not a link: fail closed.
	msg := verificationMessage("confirm=20https://secure.example.com/verify=3Ftoken=abc123", "")
	if _, err := ExtractVerification(msg, verifyLinkRE); !errors.Is(err, ErrNoVerification) {
		t.Fatalf("err = %v, want ErrNoVerification", err)
	}
}

func TestExtractVerificationEmptyMessage(t *testing.T) {
	if _, err := ExtractVerification(Message{}, verifyLinkRE); !errors.Is(err, ErrNoVerification) {
		t.Fatalf("err = %v, want ErrNoVerification", err)
	}
}

func TestExtractVerificationInvalidRegex(t *testing.T) {
	msg := verificationMessage("BODY-CANARY-227744 confirm "+verifyLinkOK, "")
	if _, err := ExtractVerification(msg, "(["); err == nil {
		t.Fatal("invalid regex must be an error")
	} else if strings.Contains(err.Error(), "BODY-CANARY-227744") || strings.Contains(err.Error(), "abc123") {
		t.Fatalf("regex error carries message content: %q", err.Error())
	}
}

func TestExtractVerificationResultIsMinimalMetadata(t *testing.T) {
	msg := verificationMessage("confirm "+verifyLinkOK, "")
	msg.Subject = "SUBJ-CANARY-9f8e2d do not copy"
	v, err := ExtractVerification(msg, verifyLinkRE)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	j, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"Kind":"link","Value":"` + verifyLinkOK + `","Link":"` + verifyLinkOK + `","SourceMessageID":"` + msg.ID + `"}`
	if string(j) != want {
		t.Fatalf("JSON = %s, want exactly %s", j, want)
	}
}

// ---------------------------------------------------------------------------
// Leak probes: errors and logs never carry message content or extracted
// values.
// ---------------------------------------------------------------------------

func TestExtractVerificationErrorsAndLogsDoNotLeakValues(t *testing.T) {
	const (
		subjCanary = "SUBJ-CANARY-9f8e2d"
		bodyCanary = "BODY-CANARY-x9z8q7"
		tokenA     = "zzsecretaa1"
		tokenB     = "zzsecretbb2"
		otpA       = "110011"
		otpB       = "220022"
	)
	canaries := []string{subjCanary, bodyCanary, tokenA, tokenB, otpA, otpB, passwordCanary, tokenCanary}

	var logBuf bytes.Buffer
	oldLog := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(oldLog)

	cases := map[string]struct {
		msg Message
		re  string
	}{
		"ambiguous otp": {
			msg: func() Message {
				m := verificationMessage("enter "+otpA+" or "+otpB+" — "+bodyCanary, "")
				m.Subject = "code for " + subjCanary + " " + passwordCanary
				return m
			}(),
			re: "",
		},
		"ambiguous links": {
			msg: verificationMessage(
				"a https://secure.example.com/verify?token="+tokenA+" b https://secure.example.com/verify?token="+tokenB+" "+bodyCanary,
				""),
			re: verifyLinkRE,
		},
		"nothing found": {
			msg: verificationMessage(bodyCanary+" https://secure.example.com.evil.net/verify?token="+tokenA, ""),
			re:  verifyLinkRE,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			v, err := ExtractVerification(tc.msg, tc.re)
			if err == nil {
				t.Fatalf("expected an error for %s", name)
			}
			if v != (Verification{}) {
				t.Fatalf("error result must not carry a value, got %+v", v)
			}
			for _, surface := range errorSurfaces(err) {
				for _, c := range canaries {
					if strings.Contains(surface, c) {
						t.Fatalf("canary %q leaked into error surface: %q", c, surface)
					}
				}
			}
		})
	}
	if out := logBuf.String(); out != "" {
		t.Fatalf("extraction wrote to the log: %q", out)
	}
}

// ---------------------------------------------------------------------------
// Chain proofs through the mail.tm transcript harness: the poll layer picks
// the newest message addressed exactly to the account, and extraction runs
// only on that message.
// ---------------------------------------------------------------------------

const verifyChainRE = `https://secure\.example\.com/verify\?token=[a-z0-9]+`

func verifyChainListRaw() string {
	member := func(id, to, created string) string {
		return fmt.Sprintf(`{"@id":"/messages/%s","@type":"Message","id":"%s","accountId":"/accounts/%s",`+
			`"msgid":"<%s@example.com>","from":{"address":"noreply@secure.example.com","name":"No Reply"},`+
			`"to":[{"address":"%s","name":""}],"subject":"Verify your account","intro":"intro","seen":false,`+
			`"isDeleted":false,"hasAttachments":false,"size":1000,"downloadUrl":"/messages/%s/download",`+
			`"createdAt":"%s","updatedAt":"%s"}`, id, id, fxAcctID, id, to, id, created, created)
	}
	return rawJSON("HTTP/1.1 200 OK", `{"hydra:member": [`+
		// Newest overall, but addressed to someone else.
		member("m-v-wrong", "agent.blue@mailtm.fixture", "2026-11-18T10:09:00+00:00")+`,`+
		// Exact recipient, fresh: the message that must win.
		member("m-v-new", fxAddress, "2026-11-18T10:08:00+00:00")+`,`+
		// Exact recipient, older.
		member("m-v-mid", fxAddress, "2026-11-18T10:07:00+00:00")+`,`+
		// Exact recipient, but older than the Since cutoff.
		member("m-v-old", fxAddress, "2026-11-18T10:00:00+00:00")+
		`], "hydra:totalItems": 4}`)
}

func verifyChainMessageRaw(id, token string) string {
	return rawJSON("HTTP/1.1 200 OK", fmt.Sprintf(`{
  "@id": "/messages/%[1]s", "@type": "Message", "id": "%[1]s",
  "accountId": "/accounts/%[2]s", "msgid": "<%[1]s@example.com>",
  "from": {"address": "noreply@secure.example.com", "name": "No Reply"},
  "to": [{"address": "%[3]s", "name": ""}],
  "cc": [], "bcc": [], "subject": "Verify your account",
  "seen": false, "flagged": false, "isDeleted": false,
  "text": "Welcome. Confirm your account: https://secure.example.com/verify?token=%[4]s\nThis link expires.",
  "html": [], "hasAttachments": false, "attachments": [], "size": 1000,
  "createdAt": "2026-11-18T10:08:00+00:00", "updatedAt": "2026-11-18T10:08:00+00:00"
}`, id, fxAcctID, fxAddress, token))
}

func TestExtractVerificationChainNewestExactRecipientWins(t *testing.T) {
	ts, base := startTranscript(t,
		fx("GET", "/messages?page=1", 0, verifyChainListRaw()),
		fx("GET", "/messages/m-v-new", 0, verifyChainMessageRaw("m-v-new", "newtoken11")),
		fx("GET", "/messages/m-v-mid", 0, verifyChainMessageRaw("m-v-mid", "midtoken22")),
	)
	mb := NewMailTM(Config{MailTMBase: base, MailTMDomain: fxDomain}, nil)
	msg, err := mb.Poll(context.Background(), provisionedAccount(), MatchRule{
		To:           fxAddress,
		Since:        sinceFixture(),
		LinkRegex:    verifyChainRE,
		Timeout:      2 * time.Second,
		PollInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if msg.ID != "m-v-new" {
		t.Fatalf("Poll returned %q, want the newest exact-recipient message m-v-new", msg.ID)
	}
	v, err := ExtractVerification(msg, verifyChainRE)
	if err != nil {
		t.Fatalf("ExtractVerification: %v", err)
	}
	assertExtractedLink(t, v, "m-v-new", "https://secure.example.com/verify?token=newtoken11")

	// The wrong-recipient and expired messages must never even be fetched.
	for _, id := range []string{"m-v-wrong", "m-v-old", "m-v-mid"} {
		if n := len(ts.requestsFor("GET", "/messages/"+id)); n != 0 {
			t.Fatalf("message %s was fetched %d time(s); recipient/expiry/newest selection must happen from summaries", id, n)
		}
	}
}

func TestExtractVerificationChainWrongRecipientNeverSelected(t *testing.T) {
	_, base := startTranscript(t,
		fx("GET", "/messages?page=1", 0, fxListOnlyOther),
	)
	mb := NewMailTM(Config{MailTMBase: base, MailTMDomain: fxDomain}, nil)
	_, err := mb.Poll(context.Background(), provisionedAccount(), MatchRule{
		To:           fxAddress,
		Since:        sinceFixture(),
		LinkRegex:    verifyChainRE,
		Timeout:      300 * time.Millisecond,
		PollInterval: 50 * time.Millisecond,
	})
	if !errors.Is(err, ErrPollTimeout) {
		t.Fatalf("err = %v, want ErrPollTimeout: a message for another recipient is not a verification", err)
	}
}

func TestExtractVerificationChainExpiredMessageNeverSelected(t *testing.T) {
	oldOnly := rawJSON("HTTP/1.1 200 OK", `{"hydra:member": [
		{"@id":"/messages/m-v-old","@type":"Message","id":"m-v-old","accountId":"/accounts/`+fxAcctID+`",
		 "msgid":"<m-v-old@example.com>","from":{"address":"noreply@secure.example.com","name":""},
		 "to":[{"address":"`+fxAddress+`","name":""}],"subject":"Verify your account","intro":"intro",
		 "seen":false,"isDeleted":false,"hasAttachments":false,"size":1000,
		 "downloadUrl":"/messages/m-v-old/download",
		 "createdAt":"2026-11-18T10:00:00+00:00","updatedAt":"2026-11-18T10:00:00+00:00"}
	], "hydra:totalItems": 1}`)
	_, base := startTranscript(t,
		fx("GET", "/messages?page=1", 0, oldOnly),
	)
	mb := NewMailTM(Config{MailTMBase: base, MailTMDomain: fxDomain}, nil)
	_, err := mb.Poll(context.Background(), provisionedAccount(), MatchRule{
		To:           fxAddress,
		Since:        sinceFixture(),
		LinkRegex:    verifyChainRE,
		Timeout:      300 * time.Millisecond,
		PollInterval: 50 * time.Millisecond,
	})
	if !errors.Is(err, ErrPollTimeout) {
		t.Fatalf("err = %v, want ErrPollTimeout: a message older than Since is expired, not a verification", err)
	}
}

// Review finding p1-accounts-02: the email body is written by the target. Bounded only
// by transport size it made html.Parse quadratic on the text-coalescing shape - the
// review measured 29 s for one 4 MiB parse - and ExtractVerification parsed the same
// body twice and held no deadline. The parse is now bounded and single.
func TestExtractVerificationIsBoundedForAHostileBody(t *testing.T) {
	// The quadratic shape: repeated `a</x>` at the mail.tm size cap.
	hostile := strings.Repeat("a</x>", (4<<20)/5)
	// A link on the account's own host so the selector has something real to find.
	hostile = "https://target.example/verify?token=abc " + hostile
	start := time.Now()
	if _, err := ExtractVerification(Message{HTML: hostile, Text: "verify"}, `.*`); err != nil && !errors.Is(err, ErrNoVerification) && !errors.Is(err, ErrAmbiguousVerification) {
		t.Fatalf("extract: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("a hostile 4 MiB body took %s; the parse must be bounded and single", elapsed)
	}
}

// The cap must not break ordinary extraction: a normal mail still yields its link.
func TestExtractVerificationStillFindsLinksAfterTheCap(t *testing.T) {
	msg := Message{
		HTML: `<html><body><a href="https://target.example/verify?token=abc123">confirm</a></body></html>`,
		Text: "confirm your address",
	}
	got, err := ExtractVerification(msg, `https://target\.example/verify\?token=[A-Za-z0-9]+`)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got.Kind != VerificationKindLink || !strings.Contains(got.Link, "token=abc123") {
		t.Fatalf("link extraction broke: %+v", got)
	}
}

// The cap itself, deterministically: a link that sits BEYOND the byte bound must not
// be parsed, which is only observable if truncation happens. (The hostile-shape timing
// test above cannot show this - the x/net bump already fixed the coalescing cost, so it
// would pass either way.)
func TestVerificationHTMLIsTruncatedAtTheCap(t *testing.T) {
	// Padding past the cap, then the link. Only the tail carries a usable link.
	padding := strings.Repeat("a</p>", maxVerificationHTMLBytes/5+64)
	msg := Message{HTML: padding + `<a href="https://target.example/verify?token=beyond">go</a>`, Text: "verify"}
	if _, err := ExtractVerification(msg, `.*`); err == nil {
		t.Fatal("a link beyond the byte cap must not be extracted")
	}

	// The same body with the link INSIDE the cap is found, so the bound is what changed.
	short := strings.Repeat("a</p>", 8) + `<a href="https://target.example/verify?token=inside">go</a>`
	got, err := ExtractVerification(Message{HTML: short, Text: "verify"}, `.*`)
	if err != nil {
		t.Fatalf("inside-cap extraction failed: %v", err)
	}
	if !strings.Contains(got.Link, "token=inside") {
		t.Fatalf("link = %q", got.Link)
	}
}

func TestExtractVerificationOTPIgnoresCopyrightFooterYear(t *testing.T) {
	msg := verificationMessage(
		"Your verification code is 483920.\n© 2026 Secure Example Inc. All rights reserved.",
		`<html><body><p>Your verification code is <b>483920</b>.</p><footer>Copyright (c) 2026 Secure Example Inc.</footer></body></html>`,
	)
	v, err := ExtractVerification(msg, "")
	if err != nil {
		t.Fatalf("ExtractVerification failed on footer copyright year: %v", err)
	}
	if v.Kind != VerificationKindOTP || v.Value != "483920" {
		t.Fatalf("got %+v, want OTP 483920", v)
	}
}

func TestExtractVerificationDisambiguatesVerificationLinkFromStaticHostLinks(t *testing.T) {
	// GD-20: multiple distinct matched links are ALWAYS ambiguous — the
	// extractor no longer guesses the action link over static nav links.
	htmlBody := `<html><body>
		<a href="https://secure.example.com/">Home</a>
		<p>Click below to verify your email:</p>
		<a href="https://secure.example.com/verify?token=abc123">Confirm Email</a>
		<footer><a href="https://secure.example.com/privacy">Privacy Policy</a> | <a href="https://secure.example.com/terms">Terms</a></footer>
	</body></html>`
	msg := verificationMessage("", htmlBody)
	if _, err := ExtractVerification(msg, `https://secure\.example\.com(?:/[^\s"'<>]*)?`); !errors.Is(err, ErrAmbiguousVerification) {
		t.Fatalf("err = %v, want ErrAmbiguousVerification (no link guessing, GD-20)", err)
	}
}
