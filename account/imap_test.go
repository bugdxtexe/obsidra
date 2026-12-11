package account

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Fake IMAP server fixture harness.
//
// The fake speaks real IMAP4rev1 over TLS: it parses atoms, quoted strings
// and synchronised literals, emits protocol-shaped responses and records
// every command line verbatim. Nothing is mocked at the Go type level; the
// adapter under test runs a real client against the wire protocol.
// ---------------------------------------------------------------------------

const (
	imapUser  = "agent@imap.fixture"
	imapOther = "other@imap.fixture"
	// imapAlias is a plus-alias of the account address. Exact recipient
	// selection must never match it against imapUser.
	imapAlias = "agent+verify@imap.fixture"
)

// fakeIMAPMessage is one stored message. internalDate is the wire-format
// INTERNALDATE the server reports; raw is the full RFC 822 message.
type fakeIMAPMessage struct {
	uid          uint32
	internalDate string
	raw          string
}

// fakeIMAP is a minimal stateful IMAP4rev1 server over TLS.
type fakeIMAP struct {
	t  *testing.T
	ln net.Listener

	mu            sync.Mutex
	user          string
	password      string
	authRefusal   string // when set, LOGIN is refused with this NO text
	selectAfter   int    // when > 0, the Nth SELECT/EXAMINE is refused...
	selectRefusal string // ...with this NO text
	uidValidity   uint32
	messages      []fakeIMAPMessage
	searchDupe    bool          // return every UID twice, modelling duplicate delivery
	tearOnFetch   bool          // close the connection mid-FETCH literal
	loginDelay    time.Duration // delay before answering LOGIN, modelling provider latency
	closeLoginAt  int           // when > 0, close the transport on that LOGIN attempt without replying

	onSelect func(n int) // invoked with the running SELECT/EXAMINE count

	cmds    []string
	logins  int
	selects int
	conns   int
}

func (s *fakeIMAP) setLoginDelay(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loginDelay = d
}

func (s *fakeIMAP) setCloseLoginAt(attempt int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLoginAt = attempt
}

// fakeIMAPCertDer is the shared fixture certificate (GD-21: production no
// longer inherits InsecureSkipVerify, so tests trust this cert via RootCAs
// instead of skipping verification).
var (
	fakeIMAPCertMu  sync.Mutex
	fakeIMAPCertDER []byte
	fakeIMAPCertCfg *tls.Config
)

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	fakeIMAPCertMu.Lock()
	defer fakeIMAPCertMu.Unlock()
	if fakeIMAPCertCfg != nil {
		return fakeIMAPCertCfg
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fakeimap.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	fakeIMAPCertDER = der
	fakeIMAPCertCfg = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	return fakeIMAPCertCfg
}

func startFakeIMAP(t *testing.T) *fakeIMAP {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", selfSignedTLSConfig(t))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &fakeIMAP{
		t:           t,
		ln:          ln,
		user:        imapUser,
		password:    passwordCanary,
		uidValidity: 1001,
	}
	go s.acceptLoop()
	t.Cleanup(func() { s.ln.Close() })
	return s
}

func (s *fakeIMAP) addr() (string, int) {
	a := s.ln.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}

func (s *fakeIMAP) connCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

func (s *fakeIMAP) commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.cmds...)
}

// commandsLike counts recorded command lines containing every fragment.
func (s *fakeIMAP) commandsLike(fragments ...string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.cmds {
		ok := true
		for _, f := range fragments {
			if !strings.Contains(c, f) {
				ok = false
				break
			}
		}
		if ok {
			n++
		}
	}
	return n
}

func (s *fakeIMAP) setMailbox(uidValidity uint32, msgs []fakeIMAPMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uidValidity = uidValidity
	s.messages = msgs
}

func (s *fakeIMAP) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns++
		s.mu.Unlock()
		go s.serve(conn)
	}
}

// splitIMAPArgs splits a command line into atoms and quoted strings.
func splitIMAPArgs(s string) []string {
	var out []string
	for i := 0; i < len(s); {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '"' {
			j := i + 1
			var sb strings.Builder
			for j < len(s) && s[j] != '"' {
				if s[j] == '\\' && j+1 < len(s) {
					j++
				}
				sb.WriteByte(s[j])
				j++
			}
			out = append(out, sb.String())
			i = j + 1
			continue
		}
		j := i
		for j < len(s) && s[j] != ' ' {
			j++
		}
		out = append(out, s[i:j])
		i = j
	}
	return out
}

// readCommand reads one command, honouring synchronised literals ({n} at end
// of line: the server issues a continuation request, then reads n bytes).
// It returns the parsed tokens and the raw command text for the record.
func (s *fakeIMAP) readCommand(br *bufio.Reader, bw *bufio.Writer) ([]string, string, error) {
	var raw strings.Builder
	var tokens []string
	for {
		seg, err := br.ReadString('\n')
		if err != nil {
			return nil, "", err
		}
		raw.WriteString(seg)
		seg = strings.TrimRight(seg, "\r\n")
		litLen := -1
		if strings.HasSuffix(seg, "}") {
			if i := strings.LastIndex(seg, "{"); i >= 0 {
				if n, err := strconv.Atoi(strings.TrimSuffix(seg[i+1:len(seg)-1], "+")); err == nil {
					litLen = n
					seg = strings.TrimRight(seg[:i], " ")
				}
			}
		}
		tokens = append(tokens, splitIMAPArgs(seg)...)
		if litLen < 0 {
			return tokens, raw.String(), nil
		}
		if _, err := bw.WriteString("+ OK send literal\r\n"); err != nil {
			return nil, "", err
		}
		if err := bw.Flush(); err != nil {
			return nil, "", err
		}
		lit := make([]byte, litLen)
		if _, err := io.ReadFull(br, lit); err != nil {
			return nil, "", err
		}
		raw.WriteString("<literal>")
		tokens = append(tokens, string(lit))
	}
}

func (s *fakeIMAP) serve(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	bw := bufio.NewWriter(conn)
	w := func(format string, args ...any) {
		fmt.Fprintf(bw, format+"\r\n", args...)
		bw.Flush()
	}
	w("* OK fakeimap IMAP4rev1 Service Ready")
	for {
		tokens, rawLine, err := s.readCommand(br, bw)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.cmds = append(s.cmds, strings.TrimRight(rawLine, "\r\n"))
		s.mu.Unlock()
		if len(tokens) < 2 {
			w("%s BAD empty command", tokens[0])
			continue
		}
		tag, name := tokens[0], strings.ToUpper(tokens[1])
		switch name {
		case "CAPABILITY":
			w("* CAPABILITY IMAP4rev1 UIDPLUS")
			w("%s OK CAPABILITY completed", tag)
		case "NOOP":
			w("%s OK NOOP completed", tag)
		case "LOGIN":
			s.mu.Lock()
			refusal := s.authRefusal
			delay := s.loginDelay
			closeAt := s.closeLoginAt
			s.logins++
			attempt := s.logins
			s.mu.Unlock()
			if closeAt > 0 && attempt == closeAt {
				return // transport close before any reply
			}
			if delay > 0 {
				time.Sleep(delay)
			}
			switch {
			case len(tokens) < 4:
				w("%s BAD LOGIN needs username and password", tag)
			case refusal != "":
				w("%s NO %s", tag, refusal)
			case tokens[2] == s.user && tokens[3] == s.password:
				w("%s OK LOGIN completed", tag)
			default:
				w("%s NO [AUTHENTICATIONFAILED] invalid credentials", tag)
			}
		case "SELECT", "EXAMINE":
			s.mu.Lock()
			s.selects++
			n := s.selects
			hook := s.onSelect
			refuseAfter := s.selectAfter
			refusal := s.selectRefusal
			s.mu.Unlock()
			if hook != nil {
				hook(n)
			}
			s.mu.Lock()
			validity := s.uidValidity
			msgs := append([]fakeIMAPMessage(nil), s.messages...)
			s.mu.Unlock()
			if refuseAfter > 0 && n >= refuseAfter && refusal != "" {
				w("%s NO %s", tag, refusal)
				continue
			}
			var nextUID uint32 = 1
			for _, m := range msgs {
				if m.uid >= nextUID {
					nextUID = m.uid + 1
				}
			}
			w("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)")
			w("* %d EXISTS", len(msgs))
			w("* 0 RECENT")
			w("* OK [UNSEEN 1] first unseen")
			w("* OK [UIDVALIDITY %d] UIDs valid", validity)
			w("* OK [UIDNEXT %d] next UID", nextUID)
			w("%s OK [READ-ONLY] %s completed", tag, name)
		case "UID":
			if len(tokens) < 3 {
				w("%s BAD UID needs a subcommand", tag)
				continue
			}
			switch strings.ToUpper(tokens[2]) {
			case "SEARCH":
				s.mu.Lock()
				msgs := append([]fakeIMAPMessage(nil), s.messages...)
				dupe := s.searchDupe
				s.mu.Unlock()
				var uids []string
				for _, m := range msgs {
					uids = append(uids, strconv.FormatUint(uint64(m.uid), 10))
				}
				if dupe {
					uids = append(uids, uids...)
				}
				joined := ""
				if len(uids) > 0 {
					joined = " " + strings.Join(uids, " ")
				}
				w("* SEARCH%s", joined)
				w("%s OK SEARCH completed", tag)
			case "FETCH":
				if s.tearOnFetch {
					// Tear the connection down mid-literal: the client
					// must observe a hard read error.
					bw.WriteString("* 1 FETCH (UID 7 INTERNALDATE \"18-Nov-2026 10:07:00 +0000\" BODY[] {500}\r\nshort")
					bw.Flush()
					return
				}
				if len(tokens) < 4 {
					w("%s BAD FETCH needs a set", tag)
					continue
				}
				s.mu.Lock()
				msgs := append([]fakeIMAPMessage(nil), s.messages...)
				s.mu.Unlock()
				seq := 0
				for _, want := range strings.Split(tokens[3], ",") {
					wantUID, err := strconv.ParseUint(strings.TrimSpace(want), 10, 32)
					if err != nil {
						continue
					}
					for _, m := range msgs {
						seq++
						if m.uid == uint32(wantUID) {
							fmt.Fprintf(bw, "* %d FETCH (UID %d INTERNALDATE \"%s\" BODY[] {%d}\r\n",
								seq, m.uid, m.internalDate, len(m.raw))
							bw.WriteString(m.raw)
							bw.WriteString(")\r\n")
							break
						}
					}
				}
				bw.Flush()
				w("%s OK FETCH completed", tag)
			default:
				w("%s BAD unsupported UID subcommand", tag)
			}
		case "LOGOUT":
			w("* BYE logging out")
			w("%s OK LOGOUT completed", tag)
			return
		default:
			w("%s BAD unsupported command", tag)
		}
	}
}

// ---------------------------------------------------------------------------
// Fixture builders
// ---------------------------------------------------------------------------

// insecureIMAPClient is the test seam: the adapter draws TLS settings from
// the HTTP client's transport. GD-21: it now trusts the shared fixture CA
// via RootCAs (verification ON) instead of InsecureSkipVerify, which the
// production clone deliberately clears.
func insecureIMAPClient() *http.Client {
	der := func() []byte {
		fakeIMAPCertMu.Lock()
		defer fakeIMAPCertMu.Unlock()
		return fakeIMAPCertDER
	}()
	pool := x509.NewCertPool()
	if cert, err := x509.ParseCertificate(der); err == nil {
		pool.AddCert(cert)
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

func imapTestConfig(s *fakeIMAP) Config {
	host, port := s.addr()
	return Config{
		Provider:     "imap",
		IMAPHost:     host,
		IMAPPort:     port,
		IMAPUser:     imapUser,
		IMAPPassword: passwordCanary,
		IMAPTLS:      true,
	}
}

func imapDate(t time.Time) string {
	return t.Format("02-Jan-2006 15:04:05 -0700")
}

func buildRFC822(to, from, subject, extraHeaders, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", subject)
	b.WriteString("Message-ID: <m1@fakeimap>\r\n")
	b.WriteString(extraHeaders)
	b.WriteString("\r\n")
	b.WriteString(body)
	return b.String()
}

func plainTextMsg(to, subject, body string) string {
	return buildRFC822(to, "noreply@obsidra.test", subject,
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n", body)
}

var (
	imapOldDate   = time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	imapSinceDate = time.Date(2026, 11, 18, 10, 5, 0, 0, time.UTC)
	imapFreshDate = time.Date(2026, 11, 18, 10, 9, 0, 0, time.UTC)
)

func imapPollAccount() Account {
	return Account{ID: "acct-imap", Host: "example.com", Role: "buyer", Email: imapUser, Password: "site-PW-marker-zz9"}
}

func checkResultSurfaces(res CheckResult) []string {
	out := []string{res.Detail, fmt.Sprintf("%v", res), fmt.Sprintf("%+v", res)}
	if j, err := json.Marshal(res); err == nil {
		out = append(out, string(j))
	}
	return out
}

// ---------------------------------------------------------------------------
// TLS requirement
// ---------------------------------------------------------------------------

func TestIMAPRequiresTLS(t *testing.T) {
	s := startFakeIMAP(t)
	cfg := imapTestConfig(s)
	cfg.IMAPTLS = false
	mb := NewIMAP(cfg, insecureIMAPClient())

	if _, err := mb.CreateInbox(context.Background(), imapPollAccount()); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("CreateInbox without TLS: want TLS-required error, got %v", err)
	} else {
		assertNoSecrets(t, errorSurfaces(err)...)
	}
	if _, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{Timeout: 50 * time.Millisecond}); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("Poll without TLS: want TLS-required error, got %v", err)
	}
	res, err := mb.EmailCheck(context.Background())
	if err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("EmailCheck without TLS: want TLS-required error, got %v (result %+v)", err, res)
	}
	// The password must never be offered to a plaintext endpoint: the
	// adapter refuses before dialling.
	if n := s.connCount(); n != 0 {
		t.Fatalf("plaintext refusal dialled the server %d time(s)", n)
	}
}

func TestIMAPConfigValidation(t *testing.T) {
	s := startFakeIMAP(t)
	base := imapTestConfig(s)
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"missing host", func(c *Config) { c.IMAPHost = "" }, "host"},
		{"missing user", func(c *Config) { c.IMAPUser = "" }, "user"},
		{"missing password", func(c *Config) { c.IMAPPassword = "" }, "password"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
			mb := NewIMAP(cfg, insecureIMAPClient())
			if _, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{Timeout: 50 * time.Millisecond}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Poll: want %q config error, got %v", tc.want, err)
			}
			if _, err := mb.EmailCheck(context.Background()); err == nil {
				t.Fatalf("EmailCheck: want config error")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// CreateInbox
// ---------------------------------------------------------------------------

func TestIMAPCreateInbox(t *testing.T) {
	s := startFakeIMAP(t)
	s.setMailbox(1001, nil)
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	acct := imapPollAccount()
	out, err := mb.CreateInbox(context.Background(), acct)
	if err != nil {
		t.Fatalf("CreateInbox: %v", err)
	}
	if out.Provider != "imap" {
		t.Fatalf("Provider = %q, want imap", out.Provider)
	}
	if out.ProviderAccountID != imapUser {
		t.Fatalf("ProviderAccountID = %q, want %q", out.ProviderAccountID, imapUser)
	}
	if out.Email != imapUser {
		t.Fatalf("Email = %q, want preserved %q", out.Email, imapUser)
	}
	if out.Password != "site-PW-marker-zz9" {
		t.Fatalf("Password was rewritten to %q; it must stay the target-site password", out.Password)
	}
	if out.ProviderToken != "" {
		t.Fatalf("ProviderToken = %q; IMAP issues no token", out.ProviderToken)
	}
	if out.ID == "" {
		t.Fatal("ID was not generated")
	}
	// The provider round trip must really have happened over TLS.
	if s.commandsLike("LOGIN") == 0 {
		t.Fatal("server saw no LOGIN command")
	}
	if s.commandsLike("EXAMINE", "INBOX")+s.commandsLike("SELECT", "INBOX") == 0 {
		t.Fatal("server saw no SELECT/EXAMINE of INBOX")
	}
	assertNoSecrets(t, fmt.Sprintf("%v %#v %s", out, out, ""))
	if j, err := json.Marshal(out); err != nil {
		t.Fatalf("marshal: %v", err)
	} else {
		assertNoSecrets(t, string(j))
	}
}

// ---------------------------------------------------------------------------
// Poll: selection semantics
// ---------------------------------------------------------------------------

func TestIMAPPollSelectsExactRecipient(t *testing.T) {
	s := startFakeIMAP(t)
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 5, internalDate: imapDate(imapFreshDate), raw: plainTextMsg(imapOther, "Verify your account", "confirm at https://example.com/confirm?c=5")},
		{uid: 6, internalDate: imapDate(imapFreshDate), raw: plainTextMsg(imapUser, "Verify your account", "confirm at https://example.com/confirm?c=6")},
	})
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	msg, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{
		SubjectContains: "Verify",
		Since:           imapSinceDate,
		Timeout:         2 * time.Second,
		PollInterval:    25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if msg.ID != "1001/6" {
		t.Fatalf("ID = %q, want the exact-recipient message 1001/6", msg.ID)
	}
	if !strings.Contains(msg.Text, "c=6") {
		t.Fatalf("Text = %q, want the c=6 body", msg.Text)
	}
	if len(msg.To) != 1 || msg.To[0] != imapUser {
		t.Fatalf("To = %v", msg.To)
	}
	// The other-recipient message must never even be fetched.
	if n := s.commandsLike("UID FETCH 5 "); n != 0 {
		t.Fatalf("other-recipient message was fetched %d time(s)", n)
	}
	// Fetches must not mark messages read.
	if s.commandsLike("UID FETCH", "BODY.PEEK[]") == 0 {
		t.Fatal("fetch did not request BODY.PEEK[]")
	}
}

func TestIMAPPollRejectsPlusAlias(t *testing.T) {
	s := startFakeIMAP(t)
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 6, internalDate: imapDate(imapFreshDate), raw: plainTextMsg(imapAlias, "Verify your account", "confirm at https://example.com/confirm?c=6")},
	})
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	_, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{
		SubjectContains: "Verify",
		Since:           imapSinceDate,
		Timeout:         300 * time.Millisecond,
		PollInterval:    25 * time.Millisecond,
	})
	if !errors.Is(err, ErrPollTimeout) {
		t.Fatalf("alias-only mailbox: want ErrPollTimeout, got %v", err)
	}
}

func TestIMAPPollDefaultsToAccountEmail(t *testing.T) {
	s := startFakeIMAP(t)
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 2, internalDate: imapDate(imapFreshDate), raw: plainTextMsg(imapOther, "Verify your account", "confirm at https://example.com/confirm?c=2")},
		{uid: 3, internalDate: imapDate(imapFreshDate), raw: plainTextMsg(imapUser, "Verify your account", "confirm at https://example.com/confirm?c=3")},
	})
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())
	acct := imapPollAccount()

	// Explicit To picks that recipient exactly...
	msg, err := mb.Poll(context.Background(), acct, MatchRule{
		To: imapOther, SubjectContains: "Verify", Since: imapSinceDate,
		Timeout: 2 * time.Second, PollInterval: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll explicit To: %v", err)
	}
	if msg.ID != "1001/2" {
		t.Fatalf("ID = %q, want 1001/2", msg.ID)
	}
	// ...and an unset To defaults to the account's own address.
	acct2 := imapPollAccount()
	acct2.Email = imapOther
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 9, internalDate: imapDate(imapFreshDate), raw: plainTextMsg(imapOther, "Verify your account", "confirm at https://example.com/confirm?c=9")},
	})
	msg, err = mb.Poll(context.Background(), acct2, MatchRule{
		SubjectContains: "Verify", Since: imapSinceDate,
		Timeout: 2 * time.Second, PollInterval: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll default To: %v", err)
	}
	if msg.ID != "1001/9" {
		t.Fatalf("ID = %q, want 1001/9", msg.ID)
	}
}

func TestIMAPPollSubjectAndSinceFilters(t *testing.T) {
	s := startFakeIMAP(t)
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 1, internalDate: imapDate(imapOldDate), raw: plainTextMsg(imapUser, "Verify your account", "confirm at https://example.com/confirm?c=1")},
		{uid: 2, internalDate: imapDate(imapFreshDate), raw: plainTextMsg(imapUser, "Your receipt", "see https://example.com/r")},
		{uid: 3, internalDate: imapDate(imapFreshDate), raw: plainTextMsg(imapUser, "Verify your account", "confirm at https://example.com/confirm?c=3")},
	})
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	msg, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{
		SubjectContains: "Verify",
		Since:           imapSinceDate,
		LinkRegex:       `confirm\?c=\d+`,
		Timeout:         2 * time.Second,
		PollInterval:    25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if msg.ID != "1001/3" {
		t.Fatalf("ID = %q, want 1001/3 (only fresh, subject- and link-matching)", msg.ID)
	}
}

// ---------------------------------------------------------------------------
// Poll: UID semantics
// ---------------------------------------------------------------------------

// A UIDVALIDITY change alone must not surface old mail as new: the mailbox
// is recreated server-side, UIDs restart, but the old-dated message still
// fails the Since filter.
func TestIMAPUIDValidityChangeAloneNotNewMail(t *testing.T) {
	s := startFakeIMAP(t)
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 1, internalDate: imapDate(imapOldDate), raw: plainTextMsg(imapUser, "Verify your account", "confirm at https://example.com/old")},
	})
	s.onSelect = func(n int) {
		if n == 2 {
			// Mailbox recreated: same old content under a new UIDVALIDITY
			// generation and a reassigned UID.
			s.setMailbox(2002, []fakeIMAPMessage{
				{uid: 1, internalDate: imapDate(imapOldDate), raw: plainTextMsg(imapUser, "Verify your account", "confirm at https://example.com/old")},
			})
		}
	}
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	_, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{
		SubjectContains: "Verify",
		Since:           imapSinceDate,
		Timeout:         400 * time.Millisecond,
		PollInterval:    25 * time.Millisecond,
	})
	if !errors.Is(err, ErrPollTimeout) {
		t.Fatalf("UIDVALIDITY change alone: want ErrPollTimeout, got %v", err)
	}
	if s.commandsLike("EXAMINE", "INBOX")+s.commandsLike("SELECT", "INBOX") < 2 {
		t.Fatal("expected the poll to re-examine the mailbox across iterations")
	}
}

// After a UIDVALIDITY change, genuinely new mail in the new generation is
// still found: the UID dedup map resets, the old message is re-fetched and
// re-rejected by the Since filter, and only the fresh message is returned.
func TestIMAPUIDValidityChangeRecoversNewMail(t *testing.T) {
	s := startFakeIMAP(t)
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 1, internalDate: imapDate(imapOldDate), raw: plainTextMsg(imapUser, "Verify your account", "confirm at https://example.com/old")},
	})
	s.onSelect = func(n int) {
		if n == 2 {
			s.setMailbox(2002, []fakeIMAPMessage{
				{uid: 1, internalDate: imapDate(imapOldDate), raw: plainTextMsg(imapUser, "Verify your account", "confirm at https://example.com/old")},
				{uid: 2, internalDate: imapDate(imapFreshDate), raw: plainTextMsg(imapUser, "Verify your account", "confirm at https://example.com/fresh")},
			})
		}
	}
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	msg, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{
		SubjectContains: "Verify",
		Since:           imapSinceDate,
		Timeout:         2 * time.Second,
		PollInterval:    25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if msg.ID != "2002/2" {
		t.Fatalf("ID = %q, want the fresh message from the new generation 2002/2", msg.ID)
	}
	if !strings.Contains(msg.Text, "fresh") {
		t.Fatalf("Text = %q", msg.Text)
	}
}

// Duplicate delivery — the same UID appearing repeatedly in SEARCH results,
// within one response and across poll iterations — must be fetched once.
func TestIMAPDuplicateUIDSuppressed(t *testing.T) {
	s := startFakeIMAP(t)
	s.searchDupe = true
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 7, internalDate: imapDate(imapFreshDate), raw: plainTextMsg(imapUser, "Nothing relevant", "no match here")},
	})
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	_, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{
		SubjectContains: "Verify",
		Timeout:         300 * time.Millisecond,
		PollInterval:    25 * time.Millisecond,
	})
	if !errors.Is(err, ErrPollTimeout) {
		t.Fatalf("want ErrPollTimeout, got %v", err)
	}
	if n := s.commandsLike("UID FETCH 7 "); n != 1 {
		t.Fatalf("UID 7 fetched %d times across duplicate SEARCH results and poll iterations; want 1", n)
	}
}

// ---------------------------------------------------------------------------
// Poll: MIME handling
// ---------------------------------------------------------------------------

func TestIMAPPollMultipartAlternative(t *testing.T) {
	body := "--BOUND\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" +
		"Hello agent,\nconfirm at https://example.com/confirm?c=42\r\n" +
		"--BOUND\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n\r\n" +
		"<html><body><a href=3D\"https://example.com/confirm?c=3D42\">Confirm</a></body></html>\r\n" +
		"--BOUND--\r\n"
	raw := buildRFC822(imapUser, "noreply@obsidra.test", "Please verify",
		"MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"BOUND\"\r\n", body)

	s := startFakeIMAP(t)
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 3, internalDate: imapDate(imapFreshDate), raw: raw},
	})
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	msg, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{
		SubjectContains: "verify",
		Since:           imapSinceDate,
		LinkRegex:       `confirm\?c=\d+`,
		Timeout:         2 * time.Second,
		PollInterval:    25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if !strings.Contains(msg.Text, "https://example.com/confirm?c=42") {
		t.Fatalf("Text = %q, want the plain part", msg.Text)
	}
	if !strings.Contains(msg.HTML, `<a href="https://example.com/confirm?c=42">`) {
		t.Fatalf("HTML = %q, want the quoted-printable-decoded html part", msg.HTML)
	}
}

func TestIMAPPollEncodedHeaders(t *testing.T) {
	subjectPlain := "Verify your obsidra account"
	subjectEnc := "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(subjectPlain)) + "?="
	fromEnc := "=?UTF-8?Q?Obsidra_Team?= <noreply@obsidra.test>"
	raw := buildRFC822(imapUser, fromEnc, subjectEnc,
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n", "confirm at https://example.com/confirm?c=7")

	s := startFakeIMAP(t)
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 4, internalDate: imapDate(imapFreshDate), raw: raw},
	})
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	// The subject filter applies to the decoded header, not the wire form.
	msg, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{
		SubjectContains: "obsidra account",
		Since:           imapSinceDate,
		Timeout:         2 * time.Second,
		PollInterval:    25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if msg.Subject != subjectPlain {
		t.Fatalf("Subject = %q, want decoded %q", msg.Subject, subjectPlain)
	}
	if msg.From != "noreply@obsidra.test" {
		t.Fatalf("From = %q", msg.From)
	}
}

func TestIMAPPollHTMLToText(t *testing.T) {
	htmlBody := `<html><body><p>Welcome</p><p>Click https://example.com/verify?token=abc123 to continue</p></body></html>`
	raw := buildRFC822(imapUser, "noreply@obsidra.test", "Verify your account",
		"MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n",
		base64.StdEncoding.EncodeToString([]byte(htmlBody)))

	s := startFakeIMAP(t)
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 8, internalDate: imapDate(imapFreshDate), raw: raw},
	})
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	// HTML-only mail: the link regex must match against extracted text.
	msg, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{
		SubjectContains: "Verify",
		Since:           imapSinceDate,
		LinkRegex:       `https://example\.com/verify\?token=\w+`,
		Timeout:         2 * time.Second,
		PollInterval:    25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if !strings.Contains(msg.Text, "https://example.com/verify?token=abc123") {
		t.Fatalf("Text = %q, want extracted text containing the link", msg.Text)
	}
	if !strings.Contains(msg.HTML, "<p>") {
		t.Fatalf("HTML = %q, want the raw html", msg.HTML)
	}
}

// Hostile MIME: a multipart part declaring a boundary parameter that is
// empty, plus nesting far beyond the traversal limit. Both messages must be
// skipped safely — no panic, no hang, no leaked credentials.
func TestIMAPPollHostileMIMEIsSkippedSafely(t *testing.T) {
	noBoundary := buildRFC822(imapUser, "noreply@obsidra.test", "Verify your account",
		"MIME-Version: 1.0\r\nContent-Type: multipart/mixed\r\n", "no boundary markers anywhere")

	// Self-nesting multipart, 64 levels deep.
	deep := "still going"
	for i := 63; i >= 0; i-- {
		deep = fmt.Sprintf("--lv%d\r\nContent-Type: multipart/mixed; boundary=\"lv%d\"\r\n\r\n%s\r\n--lv%d--\r\n", i, i+1, deep, i)
	}
	deepMsg := buildRFC822(imapUser, "noreply@obsidra.test", "Verify your account",
		"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"lv0\"\r\n", deep)

	s := startFakeIMAP(t)
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 1, internalDate: imapDate(imapFreshDate), raw: noBoundary},
		{uid: 2, internalDate: imapDate(imapFreshDate), raw: deepMsg},
	})
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	_, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{
		SubjectContains: "Verify",
		Since:           imapSinceDate,
		Timeout:         300 * time.Millisecond,
		PollInterval:    25 * time.Millisecond,
	})
	if !errors.Is(err, ErrPollTimeout) {
		t.Fatalf("hostile MIME: want ErrPollTimeout, got %v", err)
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

// ---------------------------------------------------------------------------
// Poll: timeout and cancellation
// ---------------------------------------------------------------------------

func TestIMAPPollTimesOutWithoutMatch(t *testing.T) {
	s := startFakeIMAP(t)
	s.setMailbox(1001, nil)
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	start := time.Now()
	_, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{
		Timeout:      300 * time.Millisecond,
		PollInterval: 25 * time.Millisecond,
	})
	if !errors.Is(err, ErrPollTimeout) {
		t.Fatalf("want ErrPollTimeout, got %v", err)
	}
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Fatalf("returned after %s, before the poll timeout", elapsed)
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

func TestIMAPPollContextCancellation(t *testing.T) {
	s := startFakeIMAP(t)
	s.setMailbox(1001, nil)
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(80*time.Millisecond, cancel)
	start := time.Now()
	_, err := mb.Poll(ctx, imapPollAccount(), MatchRule{
		Timeout:      30 * time.Second,
		PollInterval: 25 * time.Millisecond,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("cancellation took %s; the poll must unblock promptly", elapsed)
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

// A server that dies mid-FETCH must surface a clean, scrubbed error — not a
// hang and not a panic.
func TestIMAPPollConnectionTornMidFetch(t *testing.T) {
	s := startFakeIMAP(t)
	s.tearOnFetch = true
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 7, internalDate: imapDate(imapFreshDate), raw: plainTextMsg(imapUser, "Verify your account", "confirm at https://example.com/confirm?c=7")},
	})
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	_, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{
		SubjectContains: "Verify",
		Since:           imapSinceDate,
		Timeout:         2 * time.Second,
		PollInterval:    25 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("want an error when the connection is torn mid-FETCH")
	}
	if errors.Is(err, ErrPollTimeout) {
		t.Fatalf("want a transport error, got poll timeout: %v", err)
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

// ---------------------------------------------------------------------------
// EmailCheck
// ---------------------------------------------------------------------------

func TestIMAPEmailCheck(t *testing.T) {
	s := startFakeIMAP(t)
	s.setMailbox(1001, []fakeIMAPMessage{
		{uid: 1, internalDate: imapDate(imapFreshDate), raw: plainTextMsg(imapUser, "old", "body")},
	})
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	res, err := mb.EmailCheck(context.Background())
	if err != nil {
		t.Fatalf("EmailCheck: %v", err)
	}
	if !res.OK {
		t.Fatalf("OK = false, Detail = %q", res.Detail)
	}
	if res.Provider != "imap" {
		t.Fatalf("Provider = %q", res.Provider)
	}
	if !strings.Contains(res.Detail, imapUser) {
		t.Fatalf("Detail = %q, want it to name the proven login", res.Detail)
	}
	assertNoSecrets(t, checkResultSurfaces(res)...)
}

// The server refusing auth while echoing the submitted password is the
// auth-error leak probe: CheckResult.Detail must carry no credentials.
func TestIMAPEmailCheckAuthFailureDoesNotLeakPassword(t *testing.T) {
	s := startFakeIMAP(t)
	s.authRefusal = "[AUTHENTICATIONFAILED] rejected password " + passwordCanary + " for " + imapUser
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	res, err := mb.EmailCheck(context.Background())
	if err != nil {
		t.Fatalf("EmailCheck: local error %v", err)
	}
	if res.OK {
		t.Fatal("OK = true against a refusing server")
	}
	if res.Detail == "" {
		t.Fatal("Detail is empty; the failure must be reported")
	}
	assertNoSecrets(t, checkResultSurfaces(res)...)
	// A refused password is not a transient failure: retrying it would only burn the
	// account's login allowance, so exactly one connection is made.
	if got := s.connCount(); got != 1 {
		t.Fatalf("connections = %d for a refused password, want 1 (no retry)", got)
	}
}

// ---------------------------------------------------------------------------
// Leak probes
// ---------------------------------------------------------------------------

func TestIMAPAuthErrorDoesNotLeakPassword(t *testing.T) {
	s := startFakeIMAP(t)
	s.authRefusal = "[AUTHENTICATIONFAILED] rejected password " + passwordCanary + " for " + imapUser
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	if _, err := mb.CreateInbox(context.Background(), imapPollAccount()); err == nil {
		t.Fatal("CreateInbox: want auth error")
	} else {
		assertNoSecrets(t, errorSurfaces(err)...)
	}
	if _, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{Timeout: 50 * time.Millisecond}); err == nil {
		t.Fatal("Poll: want auth error")
	} else {
		assertNoSecrets(t, errorSurfaces(err)...)
	}
}

// A post-auth command failure whose server text echoes the password must be
// scrubbed the same way.
func TestIMAPCommandErrorDoesNotLeakPassword(t *testing.T) {
	s := startFakeIMAP(t)
	s.selectAfter = 1
	s.selectRefusal = "cannot open mailbox, password was " + passwordCanary
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())

	_, err := mb.Poll(context.Background(), imapPollAccount(), MatchRule{Timeout: 50 * time.Millisecond})
	if err == nil {
		t.Fatal("Poll: want SELECT failure")
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

// The panic path: an internal panic carrying a credential-shaped payload is
// converted into a scrubbed error, never propagated as-is.
func TestIMAPPanicPathDoesNotLeakPassword(t *testing.T) {
	mb, ok := NewIMAP(imapTestConfig(startFakeIMAP(t)), insecureIMAPClient()).(*imapMailbox)
	if !ok {
		t.Fatal("NewIMAP did not return the imapMailbox implementation")
	}
	err := mb.protect("probe", func() error {
		panic("boom while holding " + passwordCanary)
	})
	if err == nil {
		t.Fatal("protect swallowed the failure")
	}
	if !strings.Contains(err.Error(), "recovered panic") {
		t.Fatalf("error = %q, want a recovered-panic report", err)
	}
	assertNoSecrets(t, errorSurfaces(err)...)
}

// The mailbox value itself must be safe to print and serialise.
func TestIMAPMailboxValueDoesNotLeakPassword(t *testing.T) {
	mb := NewIMAP(imapTestConfig(startFakeIMAP(t)), insecureIMAPClient())
	surfaces := []string{
		fmt.Sprintf("%v", mb),
		fmt.Sprintf("%+v", mb),
		fmt.Sprintf("%#v", mb),
	}
	if j, err := json.Marshal(mb); err == nil {
		surfaces = append(surfaces, string(j))
	}
	assertNoSecrets(t, surfaces...)
}

// withIMAPBudgets compresses the adapter's budgets for a test and restores them after.
func withIMAPBudgets(command, login time.Duration, attempts int) func() {
	prevCommand, prevLogin, prevAttempts := imapCommandTimeout, imapLoginTimeout, imapConnectAttempts
	imapCommandTimeout, imapLoginTimeout, imapConnectAttempts = command, login, attempts
	return func() {
		imapCommandTimeout, imapLoginTimeout, imapConnectAttempts = prevCommand, prevLogin, prevAttempts
	}
}

// LOGIN is the slowest step against a real provider (measured 4.9s to 19.4s against
// Gmail). Holding it to the ordinary per-command budget turns a healthy but slow login into
// what looks like a dropped connection, because go-imap reports an expired command deadline
// as errClosed. A slow login must therefore still succeed.
func TestIMAPEmailCheckSurvivesALoginSlowerThanTheCommandBudget(t *testing.T) {
	s := startFakeIMAP(t)
	s.setLoginDelay(150 * time.Millisecond)
	defer withIMAPBudgets(40*time.Millisecond, 2*time.Second, 2)()

	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())
	res, err := mb.EmailCheck(context.Background())
	if err != nil {
		t.Fatalf("email check: %v", err)
	}
	if !res.OK {
		t.Fatalf("a login slower than the command budget must succeed, got ok=false detail=%q", res.Detail)
	}
}

// A provider that drops the transport during LOGIN is transient in practice; one retry
// turns a flaky verification into a success. Authentication rejections must not be retried:
// TestIMAPEmailCheckAuthFailureDoesNotLeakPassword pins that.
func TestIMAPEmailCheckRetriesATransportCloseDuringLogin(t *testing.T) {
	s := startFakeIMAP(t)
	s.setCloseLoginAt(1)
	defer withIMAPBudgets(2*time.Second, 2*time.Second, 2)()

	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())
	res, err := mb.EmailCheck(context.Background())
	if err != nil {
		t.Fatalf("email check: %v", err)
	}
	if !res.OK {
		t.Fatalf("EmailCheck did not recover from a transport close during login: %q", res.Detail)
	}
	if got := s.connCount(); got != 2 {
		t.Fatalf("connections = %d, want 2 (one failed attempt, one retry)", got)
	}
}

// A poll's deadline must bound the whole attempt, LOGIN included. go-imap enforces its own
// socket timeout and ignores ctx, so a 30s verification poll against a slow provider could
// spend the 60s login budget twice (the retry) — measured live as a 2m0s verify.
func TestIMAPEmailCheckHonoursTheContextDeadlineDuringLogin(t *testing.T) {
	s := startFakeIMAP(t)
	s.setLoginDelay(600 * time.Millisecond)
	defer withIMAPBudgets(2*time.Second, 10*time.Second, 2)()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	mb := NewIMAP(imapTestConfig(s), insecureIMAPClient())
	_, _ = mb.EmailCheck(ctx)
	took := time.Since(start)
	if took > 500*time.Millisecond {
		t.Fatalf("EmailCheck ran %s under a 150ms deadline with a 600ms login; LOGIN must honour the deadline", took)
	}
	if got := s.connCount(); got != 1 {
		t.Fatalf("connections = %d, want 1: an expired deadline must not trigger the retry", got)
	}
}
