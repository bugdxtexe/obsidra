package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMailboxesCRUDNeverLeaksPasswordsAndPreservesOnEdit(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}
	mux := http.NewServeMux()
	s.registerMailboxRoutes(mux)

	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingMailProfiles)
	})

	createBody := `{
		"id": "peakcode-zoho",
		"name": "PeakCode Zoho Pro",
		"kind": "corporate",
		"email": "info@peakcodesolutions.com",
		"plus_aliases": true,
		"imap_host": "imappro.zoho.com",
		"imap_port": 993,
		"imap_password": "SUPER_SECRET_MAIL_PW",
		"smtp_host": "smtppro.zoho.com",
		"smtp_port": 465,
		"smtp_tls_mode": "ssl",
		"proxy_url": "socks5h://puser:PROXY_SECRET@proxy.example:1080"
	}`
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/mailboxes", strings.NewReader(createBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/mailboxes status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "SUPER_SECRET_MAIL_PW") || strings.Contains(rec.Body.String(), "PROXY_SECRET") {
		t.Fatalf("POST response leaked secret: %s", rec.Body.String())
	}

	// Update without resending password -> existing password must stay intact
	updBody := `{
		"id": "peakcode-zoho",
		"name": "PeakCode Solutions (Zoho Pro)",
		"kind": "corporate",
		"email": "info@peakcodesolutions.com",
		"plus_aliases": true,
		"imap_host": "imappro.zoho.com",
		"imap_port": 993,
		"smtp_host": "smtppro.zoho.com",
		"smtp_port": 465,
		"smtp_tls_mode": "ssl"
	}`
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/mailboxes", strings.NewReader(updBody)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	var pub MailProfilePublic
	if err := json.Unmarshal(rec2.Body.Bytes(), &pub); err != nil {
		t.Fatal(err)
	}
	if !pub.HasIMAPPassword || !pub.HasSMTPPassword || pub.Domain != "peakcodesolutions.com" {
		t.Fatalf("unexpected public mailbox after edit: %+v", pub)
	}

	// Verify list never leaks secrets
	listRec := httptest.NewRecorder()
	mux.ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, "/api/mailboxes", nil))
	if listRec.Code != http.StatusOK || strings.Contains(listRec.Body.String(), "SUPER_SECRET_MAIL_PW") {
		t.Fatalf("GET /api/mailboxes status=%d leaked=%v", listRec.Code, strings.Contains(listRec.Body.String(), "SUPER_SECRET_MAIL_PW"))
	}
}

func TestMintPlusAliasAndHeaderInjectionGuard(t *testing.T) {
	alias := mintPlusAlias("info@peakcodesolutions.com", "biz_userA")
	if !strings.HasPrefix(alias, "info+biz-usera-") || !strings.HasSuffix(alias, "@peakcodesolutions.com") {
		t.Fatalf("unexpected plus alias: %q", alias)
	}
	raw := string(buildRFC5322Message("info@peakcodesolutions.com", "target@example.com", MailSendRequest{
		Subject: "Hello\r\nBcc: evil@attacker.test",
		Body:    "test body",
	}))
	if strings.Contains(raw, "\r\nBcc:") {
		t.Fatalf("header injection not stripped: %q", raw)
	}
}

// Regression: the operator had configured the test-email IMAP inbox but
// obsidra_mail reads only mail_profiles_v1 and reported configured=false
// (Gablewrick r6, task 117, 20:39:29). When mail_profiles_v1 has never been
// written, the startup seed bridges the same IMAP mailbox into one enabled
// MailProfile; once the key exists nothing is seeded again.
func TestSeedMailProfileFromTestEmailBridgesConfigStores(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}
	keys := []string{settingMailProfiles, settingTestEmailIMAPHost, settingTestEmailIMAPPort, settingTestEmailIMAPUser, settingTestEmailIMAPPassword, settingTestEmailIMAPTLS}
	clean := func() {
		for _, k := range keys {
			_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
		}
	}
	clean()
	t.Cleanup(clean)

	// No test-email IMAP settings: nothing is seeded and mail_profiles_v1 stays absent.
	s.seedMailProfileFromTestEmail()
	if list, _ := s.loadMailProfiles(); len(list) != 0 {
		t.Fatalf("no test-email settings must seed nothing, got %d profile(s)", len(list))
	}
	if _, ok, _ := f.pg.GetSetting(settingMailProfiles); ok {
		t.Fatal("mail_profiles_v1 must stay absent when nothing was seeded")
	}

	// Operator configured the test-email IMAP inbox only.
	_ = f.pg.SetSetting(settingTestEmailIMAPHost, "imap.gmail.com")
	_ = f.pg.SetSetting(settingTestEmailIMAPPort, "993")
	_ = f.pg.SetSetting(settingTestEmailIMAPUser, "researcher@example.com")
	_ = f.pg.SetSetting(settingTestEmailIMAPPassword, "app-pass-123")
	_ = f.pg.SetSetting(settingTestEmailIMAPTLS, "true")

	s.seedMailProfileFromTestEmail()
	list, err := s.loadMailProfiles()
	if err != nil || len(list) != 1 {
		t.Fatalf("want 1 seeded profile, got %d (err=%v)", len(list), err)
	}
	p := list[0]
	if !p.Enabled || p.Email != "researcher@example.com" || p.IMAPHost != "imap.gmail.com" || p.IMAPPort != 993 ||
		p.IMAPUser != "researcher@example.com" || p.IMAPPassword != "app-pass-123" || !p.IMAPTLS || !p.PlusAliases {
		t.Fatalf("seeded profile mismatch: %+v", p)
	}
	if p.SMTPHost != "" {
		t.Fatalf("SMTP was not configured in test-email settings and must not be invented: %+v", p)
	}

	// The public API now lists the mailbox (obsidra_mail list_mailboxes takes the
	// non-empty branch and reports the profile instead of configured=false).
	mux := http.NewServeMux()
	s.registerMailboxRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/mailboxes", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "researcher@example.com") || strings.Contains(rec.Body.String(), "app-pass-123") {
		t.Fatalf("GET /api/mailboxes after seed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// One-shot: a later test-email change does not overwrite the stored profile.
	_ = f.pg.SetSetting(settingTestEmailIMAPUser, "other@example.com")
	s.seedMailProfileFromTestEmail()
	if list, _ := s.loadMailProfiles(); len(list) != 1 || list[0].Email != "researcher@example.com" {
		t.Fatalf("existing mail_profiles_v1 must not be reseeded: %+v", list)
	}

	// Operator deletes the profile (store becomes []): a restart must not resurrect it.
	if err := s.saveMailProfiles([]MailProfile{}); err != nil {
		t.Fatal(err)
	}
	s.seedMailProfileFromTestEmail()
	if list, _ := s.loadMailProfiles(); len(list) != 0 {
		t.Fatalf("deleted profile was resurrected: %+v", list)
	}
}
