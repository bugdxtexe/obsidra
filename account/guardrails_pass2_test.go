package account

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"testing"
	"time"
)

// GD-20: more than one distinct matched link is always ambiguous — no
// static-vs-action guessing.
func TestVerifyTwoDistinctLinksAlwaysAmbiguous(t *testing.T) {
	msg := verificationMessage(
		"home https://secure.example.com/ verify https://secure.example.com/verify?token=abc123",
		"",
	)
	_, err := ExtractVerification(msg, `https://secure\.example\.com(?:/[^\s"'<>]*)?`)
	if !errors.Is(err, ErrAmbiguousVerification) {
		t.Fatalf("err = %v, want ErrAmbiguousVerification (no guessing)", err)
	}
}

// GD-20: an OTP needs keyword proximity; a bare number is not a code.
func TestVerifyOTPRequiresKeywordProximity(t *testing.T) {
	msg := verificationMessage("your reference 778899 was filed", "")
	msg.Subject = "Hello there" // neutral: no OTP keyword in subject context
	if _, err := ExtractVerification(msg, ""); !errors.Is(err, ErrNoVerification) {
		t.Fatalf("err = %v, want ErrNoVerification for bare number without keyword", err)
	}
	msg2 := verificationMessage("your verification code is 778899", "")
	v, err := ExtractVerification(msg2, "")
	if err != nil || v.Value != "778899" {
		t.Fatalf("keyword-proximate OTP: v=%+v err=%v", v, err)
	}
}

// GD-21: Reveal invokes the audit hook with the account id (no secrets).
func TestVaultRevealAuditHook(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)
	var revealed []string
	v.SetRevealHook(func(id string) { revealed = append(revealed, id) })
	if _, err := v.Reveal("acct-1"); err != nil {
		t.Fatal(err)
	}
	if len(revealed) != 1 || revealed[0] != "acct-1" {
		t.Fatalf("reveal hook calls = %v, want [acct-1]", revealed)
	}
	if _, err := v.Reveal("missing"); err == nil {
		t.Fatal("reveal of missing account must fail")
	}
	if len(revealed) != 1 {
		t.Fatalf("failed reveal must not fire hook: %v", revealed)
	}
}

// GD-21: an empty-owner Save must not clobber an active lease.
func TestVaultEmptyOwnerSavePreservesLease(t *testing.T) {
	v, _ := newTempVault(t)
	saveSample(t, v)
	if _, err := v.Acquire("acct-1", "owner-a", time.Hour); err != nil {
		t.Fatal(err)
	}
	rec := sampleAccount() // LeaseOwner empty
	rec.Role = "seller"
	if err := v.Save(rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := v.Reveal("acct-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.LeaseOwner != "owner-a" {
		t.Fatalf("empty-owner Save clobbered lease: LeaseOwner=%q", got.LeaseOwner)
	}
	if got.Role != "seller" {
		t.Fatalf("record update not applied: %+v", got)
	}
}

// GD-21: the IMAP TLS clone clears InsecureSkipVerify inherited from a
// caller-supplied HTTP transport.
func TestIMAPCloneClearsInsecureSkipVerify(t *testing.T) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	m, ok := NewIMAP(Config{IMAPTLS: true, IMAPHost: "imap.example.com", IMAPUser: "u", IMAPPassword: "p"}, &http.Client{Transport: tr}).(*imapMailbox)
	if !ok {
		t.Fatal("NewIMAP did not return *imapMailbox")
	}
	if m.tlsCfg == nil || m.tlsCfg.InsecureSkipVerify {
		t.Fatalf("cloned TLS config must clear InsecureSkipVerify: %+v", m.tlsCfg)
	}
}

// GD-21: mail.tm base must be https (loopback http allowed for tests).
func TestMailTMBaseHTTPSOnly(t *testing.T) {
	mb := NewMailTM(Config{MailTMBase: "http://mail.evil.example"}, nil).(*mailTM)
	if mb.baseErr == nil {
		t.Fatal("non-loopback http mail.tm base must be rejected")
	}
	ok := NewMailTM(Config{MailTMBase: "http://127.0.0.1:8080"}, nil).(*mailTM)
	if ok.baseErr != nil {
		t.Fatalf("loopback http base must be allowed: %v", ok.baseErr)
	}
	_ = context.Background()
}
