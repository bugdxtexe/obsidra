package account

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/textproto"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	imap "github.com/emersion/go-imap"
	imapclient "github.com/emersion/go-imap/client"
	"golang.org/x/net/html"
)

// This file adapts a pre-existing IMAP account to the Mailbox contract for
// verification-mail polling. The protocol work is delegated to
// github.com/emersion/go-imap; the adapter stays thin: it enforces TLS,
// applies UID/UIDVALIDITY semantics, parses MIME safely and scrubs the
// configured password out of every surface a server can influence.
//
// Threat notes:
//   - Plaintext password authentication is never performed. There is no
//     unsafe opt-out flag: cfg.IMAPTLS=false makes every operation fail
//     before any connection is attempted.
//   - IMAP NO/BAD response text is server-controlled and can echo the
//     submitted password; every server-derived error passes through scrubText.
//   - The go-imap client logs wire-level anomalies to os.Stderr by default;
//     that log is discarded because the same echo applies there.
//   - Hostile MIME must not crash the process: traversal is depth- and
//     part-count-bounded, bodies are size-capped, and panics anywhere in the
//     poll path are converted into scrubbed errors.

const (
	// defaultIMAPPort is the implicit-TLS (imaps) port, the only mode this
	// adapter supports.
	defaultIMAPPort = 993
	// imapDialTimeout bounds TCP connect when the injected HTTP transport
	// does not provide its own dialer.
	imapDialTimeout = 10 * time.Second
	// (per-command and login budgets live below as variables; see imapCommandTimeout)
	// maxIMAPMessageBytes caps one fetched message and one decoded MIME leaf.
	maxIMAPMessageBytes = 8 << 20
	// maxIMAPMIMEParts caps the total number of parts walked per message.
	maxIMAPMIMEParts = 100
	// maxIMAPMIMEDepth caps multipart nesting.
	maxIMAPMIMEDepth = 10
)

// Per-command and login budgets. Both are variables so tests can compress them.
var (
	// imapCommandTimeout bounds each IMAP command round trip, including the greeting read.
	imapCommandTimeout = 15 * time.Second
	// imapLoginTimeout bounds the LOGIN command on its own. LOGIN is the slowest step in
	// practice — measured against Gmail it ranged 4.9s to 19.4s — so holding it to the
	// ordinary command budget makes a slow but healthy provider look like a dropped
	// connection: go-imap turns an expired deadline into errClosed ("connection closed").
	imapLoginTimeout = 60 * time.Second
	// imapConnectAttempts bounds connect+login attempts. A transport close during LOGIN is
	// transient in practice, so one retry turns a flaky verification into a success; an
	// authentication rejection is never retried.
	imapConnectAttempts = 2
)

// imapMailbox is the IMAP Mailbox implementation. It is unexported and its
// fields are unexported so JSON serialization is empty by default; String
// and GoString are redacted so a stray print cannot leak the password.
type imapMailbox struct {
	host        string
	port        int
	user        string
	password    string
	tlsRequired bool
	tlsCfg      *tls.Config
	dialCtx     func(ctx context.Context, network, addr string) (net.Conn, error)
	cfgErr      error // deferred constructor validation failure
}

// NewIMAP returns a Mailbox backed by the configured IMAP account. TLS is
// mandatory: cfg.IMAPTLS must be true and implicit TLS (imaps) is used.
//
// The HTTP client is used only as a source of dial and TLS options: when its
// transport is an *http.Transport, TLSClientConfig and DialContext are
// honored (tests use this to trust a fixture CA). It performs no HTTP. A nil
// client selects secure defaults: system roots, TLS 1.2 minimum.
func NewIMAP(cfg Config, client *http.Client) Mailbox {
	m := &imapMailbox{
		host:        cfg.IMAPHost,
		port:        cfg.IMAPPort,
		user:        cfg.IMAPUser,
		password:    cfg.IMAPPassword,
		tlsRequired: cfg.IMAPTLS,
		tlsCfg:      &tls.Config{ServerName: cfg.IMAPHost, MinVersion: tls.VersionTLS12},
	}
	if client != nil {
		if tr, ok := client.Transport.(*http.Transport); ok && tr != nil {
			if tr.TLSClientConfig != nil {
				m.tlsCfg = tr.TLSClientConfig.Clone()
				// GD-21: never inherit InsecureSkipVerify from a caller HTTP
				// transport (test fixtures set it for httptest CAs) — IMAP
				// credentials must always verify the server certificate.
				m.tlsCfg.InsecureSkipVerify = false
				if m.tlsCfg.ServerName == "" {
					m.tlsCfg.ServerName = cfg.IMAPHost
				}
				if m.tlsCfg.MinVersion == 0 {
					m.tlsCfg.MinVersion = tls.VersionTLS12
				}
			}
			if tr.DialContext != nil {
				m.dialCtx = tr.DialContext
			}
		}
	}
	if m.port == 0 {
		m.port = defaultIMAPPort
	}
	m.cfgErr = m.validate()
	return m
}

// ValidateIMAP reports whether the IMAP mailbox backend has a usable configuration,
// without opening a connection. It exists for callers that switch the provider to IMAP
// *after* the configuration was loaded — the researcher-alias path forces cfg.Provider to
// "imap" for an opted-in task, so a server-side completeness check that only runs when the
// configured provider is already "imap" never sees it. The message names the missing
// setting and never a secret.
func ValidateIMAP(cfg Config) error {
	m := &imapMailbox{
		host:        cfg.IMAPHost,
		port:        cfg.IMAPPort,
		user:        cfg.IMAPUser,
		password:    cfg.IMAPPassword,
		tlsRequired: cfg.IMAPTLS,
	}
	if m.port == 0 {
		m.port = defaultIMAPPort
	}
	return m.validate()
}

// validate checks local configuration without echoing secret values.
func (m *imapMailbox) validate() error {
	switch {
	case !m.tlsRequired:
		return errors.New("account: imap: TLS is required (set OBSIDRA_IMAP_TLS=true); plaintext password authentication is not supported")
	case m.host == "":
		return errors.New("account: imap: IMAP host is not configured (OBSIDRA_IMAP_HOST)")
	case m.user == "":
		return errors.New("account: imap: IMAP user is not configured (OBSIDRA_IMAP_USER)")
	case m.password == "":
		return errors.New("account: imap: IMAP password is not configured (OBSIDRA_IMAP_PASSWORD)")
	}
	return nil
}

func (m *imapMailbox) String() string {
	return fmt.Sprintf("imapMailbox{host:%s port:%d user:%s}", m.host, m.port, m.user)
}

func (m *imapMailbox) GoString() string {
	return fmt.Sprintf("account.imapMailbox{host:%q port:%d user:%q}", m.host, m.port, m.user)
}

// scrubText removes every occurrence of the configured password from s.
func (m *imapMailbox) scrubText(s string) string {
	if m.password != "" {
		s = strings.ReplaceAll(s, m.password, "[redacted]")
	}
	return s
}

// scrubf builds a scrubbed error. Sentinel identity is intentionally not
// preserved: callers return pollDoneErr/ErrPollTimeout forms separately.
func (m *imapMailbox) scrubf(format string, args ...any) error {
	return errors.New(m.scrubText(fmt.Sprintf(format, args...)))
}

// protect runs fn and converts a panic into a scrubbed error: a hostile
// server or a parser bug must never crash the host process, and the panic
// payload must never carry credentials to an operator surface.
func (m *imapMailbox) protect(op string, fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = m.scrubf("account: imap: %s: recovered panic: %v", op, r)
		}
	}()
	return fn()
}

// watchCtx closes the underlying connection when ctx ends, unblocking any
// in-flight command. It closes the transport, never Client.Close — the
// latter is the IMAP CLOSE command (it expunges \Deleted mail) and races
// with in-flight commands. The returned stop function ends the goroutine.
func watchCtx(ctx context.Context, conn net.Conn) (stop func()) {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}

// errIMAPTransient marks a connect or login failure worth retrying: the transport was
// dropped or a command deadline expired. An authentication rejection is never transient.
var errIMAPTransient = errors.New("account: imap: transient transport failure")

// isTransientIMAPError classifies a low-level IMAP failure. go-imap reports an expired
// command deadline and a peer close identically (both end the reader and surface as
// errClosed), so a slow provider looks like a dropped connection; both are retried.
func isTransientIMAPError(err error) bool {
	if err == nil {
		return false
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return true
	}
	msg := err.Error()
	for _, marker := range []string{"connection closed", "i/o timeout", "connection reset", "broken pipe", "unexpected EOF"} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// connect dials and logs in, retrying a transient transport failure once. A provider that
// drops a connection during LOGIN is routine; retrying costs one round trip and turns a
// flaky verification into a success.
func (m *imapMailbox) connect(ctx context.Context) (*imapclient.Client, net.Conn, error) {
	var lastErr error
	for attempt := 1; attempt <= imapConnectAttempts; attempt++ {
		c, conn, err := m.connectOnce(ctx)
		if err == nil {
			return c, conn, nil
		}
		lastErr = err
		if !errors.Is(err, errIMAPTransient) || ctx.Err() != nil {
			break
		}
	}
	return nil, nil, lastErr
}

// connectOnce performs one dial, TLS handshake, greeting read and login. The returned
// client is left with a per-command timeout and a discarded error log; the returned
// connection is the transport to close on teardown or cancellation. Login failures are
// scrubbed: server NO text is attacker prose.
//
// LOGIN runs on its own, larger budget (imapLoginTimeout): it is the slowest step against a
// real provider, and holding it to the ordinary command budget is what produced the
// misleading "connection closed" failures this fix addresses.
func (m *imapMailbox) connectOnce(ctx context.Context) (*imapclient.Client, net.Conn, error) {
	addr := net.JoinHostPort(m.host, strconv.Itoa(m.port))
	var raw net.Conn
	var err error
	if m.dialCtx != nil {
		raw, err = m.dialCtx(ctx, "tcp", addr)
	} else {
		raw, err = (&net.Dialer{Timeout: imapDialTimeout}).DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, nil, m.scrubf("account: imap: dial: %v", err)
	}
	conn := tls.Client(raw, m.tlsCfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, nil, m.scrubf("account: imap: TLS handshake: %v", err)
	}
	// Bound the greeting read; command deadlines are per-command afterwards.
	_ = conn.SetDeadline(time.Now().Add(imapCommandTimeout))
	c, err := imapclient.New(conn)
	_ = conn.SetDeadline(time.Time{})
	if err != nil {
		_ = conn.Close()
		return nil, nil, m.scrubf("account: imap: read greeting: %v", err)
	}
	// Bound LOGIN by the caller's deadline as well as by the login budget. go-imap enforces
	// c.Timeout as a socket deadline and knows nothing about ctx, so without this a poll with a
	// 30s deadline could sit in LOGIN for the full 60s budget twice (retry): measured live as a
	// 2m0s verify that should have given up at 30s.
	loginTimeout := imapLoginTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > 0 && remaining < loginTimeout {
			loginTimeout = remaining
		}
	}
	c.Timeout = loginTimeout
	c.ErrorLog = log.New(io.Discard, "", 0)
	if err := c.Login(m.user, m.password); err != nil {
		_ = conn.Close()
		scrubbed := m.scrubf("account: imap: login failed: %v", err)
		if isTransientIMAPError(err) {
			return nil, nil, fmt.Errorf("%w: %v", errIMAPTransient, scrubbed)
		}
		return nil, nil, scrubbed
	}
	// Everything after login keeps the ordinary per-command budget.
	c.Timeout = imapCommandTimeout
	return c, conn, nil
}

// CreateInbox does not provision anything — a generic IMAP account already
// exists — it proves the configured credentials work with a real
// login/examine/logout round trip and stamps provider identity onto the
// account record. account.Password is left untouched (it is the target-site
// password, not the IMAP one) and ProviderToken stays empty: IMAP has no
// bearer token to persist.
func (m *imapMailbox) CreateInbox(ctx context.Context, account Account) (out Account, err error) {
	defer func() {
		if r := recover(); r != nil {
			out = Account{}
			err = m.scrubf("account: imap: create inbox: recovered panic: %v", r)
		}
	}()
	if m.cfgErr != nil {
		return Account{}, m.cfgErr
	}
	c, conn, err := m.connect(ctx)
	if err != nil {
		return Account{}, err
	}
	stopWatch := watchCtx(ctx, conn)
	defer stopWatch()
	defer func() { _ = c.Logout(); _ = conn.Close() }()
	if _, err := c.Select("INBOX", true); err != nil {
		return Account{}, m.scrubf("account: imap: examine INBOX: %v", err)
	}
	out = account
	if out.ID == "" {
		out.ID = "acct-" + randomToken("0123456789abcdef", 12)
	}
	if out.Email == "" && strings.Contains(m.user, "@") {
		out.Email = m.user
	}
	out.Provider = "imap"
	out.ProviderAccountID = m.user
	return out, nil
}

// Poll logs in once, then loops: EXAMINE INBOX, UID SEARCH, fetch every
// unseen UID newest-first. A UID is fetched at most once per UIDVALIDITY
// generation; when the server presents a new UIDVALIDITY the seen-set
// resets, because UIDs from the old generation are meaningless — but the
// match rule still applies in full, so a UIDVALIDITY change alone never
// surfaces old mail as new. Fetched-but-unmatchable messages are not
// refetched; messages whose MIME cannot be parsed are skipped, not fatal.
// Bodies are fetched with BODY.PEEK[] so polling never marks mail read.
func (m *imapMailbox) Poll(ctx context.Context, account Account, match MatchRule) (msg Message, err error) {
	err = m.protect("poll", func() error {
		msg, err = m.poll(ctx, account, match)
		return err
	})
	return msg, err
}

func (m *imapMailbox) poll(ctx context.Context, account Account, match MatchRule) (Message, error) {
	if m.cfgErr != nil {
		return Message{}, m.cfgErr
	}
	var linkRE *regexp.Regexp
	if match.LinkRegex != "" {
		re, err := regexp.Compile(match.LinkRegex)
		if err != nil {
			return Message{}, fmt.Errorf("account: invalid link regex: %w", err)
		}
		linkRE = re
	}
	timeout := match.Timeout
	if timeout <= 0 {
		timeout = defaultPollTimeout
	}
	interval := match.PollInterval
	if interval <= 0 {
		interval = defaultPollInterval
	}
	to := match.To
	if to == "" {
		to = account.Email
	}

	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	c, conn, err := m.connect(ctx)
	if err != nil {
		return Message{}, err
	}
	stopWatch := watchCtx(ctx, conn)
	defer stopWatch()
	defer func() { _ = c.Logout(); _ = conn.Close() }()

	seen := map[uint32]bool{}
	var validity uint32
	for {
		st, err := c.Select("INBOX", true)
		if err != nil {
			if ctx.Err() != nil {
				return Message{}, pollDoneErr(parent, timeout)
			}
			return Message{}, m.scrubf("account: imap: examine INBOX: %v", err)
		}
		if validity != 0 && st.UidValidity != validity {
			// New UID generation: the old seen-set is meaningless. This
			// reset is not itself a delivery — the match rule decides.
			seen = map[uint32]bool{}
		}
		validity = st.UidValidity

		uids, err := m.searchUIDs(c, match, to)
		if err != nil {
			if ctx.Err() != nil {
				return Message{}, pollDoneErr(parent, timeout)
			}
			return Message{}, m.scrubf("account: imap: search: %v", err)
		}
		slices.Sort(uids)
		for i := len(uids) - 1; i >= 0; i-- {
			uid := uids[i]
			if seen[uid] {
				continue
			}
			seen[uid] = true
			msg, err := m.fetchMessage(c, validity, uid)
			if err != nil {
				var perr *messageParseError
				if errors.As(err, &perr) {
					continue // poison message: skip it, keep polling
				}
				if ctx.Err() != nil {
					return Message{}, pollDoneErr(parent, timeout)
				}
				return Message{}, m.scrubf("account: imap: fetch: %v", err)
			}
			effective := match
			effective.To = to
			if !messageMatches(msg, effective) {
				continue
			}
			if linkRE != nil && !linkRE.MatchString(msg.Text+"\n"+msg.HTML) {
				continue
			}
			return msg, nil
		}
		select {
		case <-ctx.Done():
			return Message{}, pollDoneErr(parent, timeout)
		case <-time.After(interval):
		}
	}
}

// searchUIDs asks the server to narrow the mailbox instead of walking all of it. Without
// this, a poll for a message that is more than a few hundred UIDs back has to download every
// newer message first and loses the race with its own timeout on a large personal mailbox —
// measured against an 8k-message inbox, a one-hour-old message did not match within 15s.
//
// The recipient narrowing differs by delivery contract: mail addressed to the alias is found
// by To:, while a relay that rewrites the recipient (Bugcrowd's forward-bot) leaves the alias
// in the subject. A server that rejects the narrowed search falls back to the unfiltered one,
// so an exotic IMAP implementation stays correct at the cost of speed.
func (m *imapMailbox) searchUIDs(c *imapclient.Client, match MatchRule, to string) ([]uint32, error) {
	criteria := imap.NewSearchCriteria()
	if !match.Since.IsZero() {
		criteria.Since = match.Since
	}
	if match.SubjectCarries != "" {
		criteria.Header.Set("Subject", match.SubjectCarries)
	} else if match.SubjectContains != "" {
		criteria.Header.Set("Subject", match.SubjectContains)
	} else if strings.TrimSpace(to) != "" {
		criteria.Header.Set("To", to)
	}
	uids, err := c.UidSearch(criteria)
	if err != nil {
		return c.UidSearch(imap.NewSearchCriteria())
	}
	return uids, nil
}

// EmailCheck proves the configured IMAP settings end to end: connect, log
// in, examine INBOX, log out. Failures are provider outcomes and land in
// CheckResult.Detail scrubbed; the error return is for local configuration
// problems. No inbox is created or deleted — none can be over IMAP.
func (m *imapMailbox) EmailCheck(ctx context.Context) (res CheckResult, err error) {
	res = CheckResult{Provider: "imap"}
	defer func() {
		if r := recover(); r != nil {
			res.OK = false
			res.Detail = ""
			err = m.scrubf("account: imap: email check: recovered panic: %v", r)
		}
	}()
	if m.cfgErr != nil {
		return res, m.cfgErr
	}
	c, conn, err := m.connect(ctx)
	if err != nil {
		res.Detail = "connect and log in: " + m.scrubText(err.Error())
		return res, nil
	}
	stopWatch := watchCtx(ctx, conn)
	defer stopWatch()
	defer func() { _ = c.Logout(); _ = conn.Close() }()
	st, err := c.Select("INBOX", true)
	if err != nil {
		res.Detail = m.scrubText(fmt.Sprintf("examine INBOX: %v", err))
		return res, nil
	}
	res.OK = true
	res.Detail = fmt.Sprintf("logged in as %s; INBOX holds %d message(s)", m.user, st.Messages)
	return res, nil
}

// messageParseError marks a fetched message whose content cannot be parsed
// or trusted. Poll skips these; they never abort the poll.
type messageParseError struct{ err error }

func (e *messageParseError) Error() string {
	return "account: imap: cannot parse message: " + e.err.Error()
}

func (e *messageParseError) Unwrap() error { return e.err }

// fetchMessage fetches one UID's raw message with BODY.PEEK[] and parses it.
// Message.ID is "<uidvalidity>/<uid>" and Message.Date is the server's
// INTERNALDATE — the received-time truth the Since filter compares against.
func (m *imapMailbox) fetchMessage(c *imapclient.Client, validity, uid uint32) (Message, error) {
	section := &imap.BodySectionName{Peek: true}
	items := []imap.FetchItem{imap.FetchUid, imap.FetchInternalDate, section.FetchItem()}
	set := new(imap.SeqSet)
	set.AddNum(uid)
	ch := make(chan *imap.Message, 16)
	done := make(chan error, 1)
	go func() { done <- c.UidFetch(set, items, ch) }()
	var first *imap.Message
	for msg := range ch {
		if first == nil {
			first = msg
		}
	}
	if err := <-done; err != nil {
		return Message{}, err
	}
	if first == nil {
		return Message{}, errors.New("server returned no message for the UID")
	}
	body := first.GetBody(section)
	if body == nil {
		for _, lit := range first.Body {
			body = lit
			break
		}
	}
	if body == nil {
		return Message{}, errors.New("server returned no message body")
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxIMAPMessageBytes+1))
	if err != nil {
		return Message{}, fmt.Errorf("cannot read body: %v", err)
	}
	if len(raw) > maxIMAPMessageBytes {
		return Message{}, fmt.Errorf("message exceeds %d bytes", maxIMAPMessageBytes)
	}
	msg, err := parseIMAPMessage(raw)
	if err != nil {
		return Message{}, err
	}
	msg.ID = strconv.FormatUint(uint64(validity), 10) + "/" + strconv.FormatUint(uint64(first.Uid), 10)
	msg.Date = first.InternalDate
	return msg, nil
}

// parseIMAPMessage decodes headers (RFC 2047 encoded words) and walks the
// MIME tree into text and HTML accumulators. A malformed To header fails
// closed: exact recipient selection cannot be spoofed by a broken header.
func parseIMAPMessage(raw []byte) (Message, error) {
	mr, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return Message{}, &messageParseError{err: err}
	}
	dec := &mime.WordDecoder{}
	subject, _ := dec.DecodeHeader(mr.Header.Get("Subject"))
	from := ""
	if al, err := mail.ParseAddressList(mr.Header.Get("From")); err == nil && len(al) > 0 {
		from = al[0].Address
	}
	var to []string
	if rawTo := mr.Header.Get("To"); rawTo != "" {
		al, err := mail.ParseAddressList(rawTo)
		if err != nil {
			return Message{}, &messageParseError{err: fmt.Errorf("malformed To header: %v", err)}
		}
		for _, a := range al {
			to = append(to, a.Address)
		}
	}
	acc := &mimeAccumulator{}
	if err := collectMIMEParts(textproto.MIMEHeader(mr.Header), mr.Body, 0, acc); err != nil {
		return Message{}, &messageParseError{err: err}
	}
	msg := Message{
		To:      to,
		From:    from,
		Subject: subject,
		Text:    strings.Join(acc.texts, "\n"),
		HTML:    strings.Join(acc.htmls, "\n"),
	}
	if msg.Text == "" && msg.HTML != "" {
		msg.Text = htmlToText(msg.HTML)
	}
	return msg, nil
}

type mimeAccumulator struct {
	texts []string
	htmls []string
	parts int
}

// collectMIMEParts walks the MIME tree, bounded in depth, part count and
// leaf size. Only text/plain and text/html leaves are retained; every other
// leaf is ignored. Quoted-printable leaves nested in a multipart arrive
// already decoded by mime/multipart; base64 and top-level quoted-printable
// are decoded here.
func collectMIMEParts(header textproto.MIMEHeader, body io.Reader, depth int, acc *mimeAccumulator) error {
	if depth > maxIMAPMIMEDepth {
		return fmt.Errorf("MIME nesting deeper than %d", maxIMAPMIMEDepth)
	}
	mediaType := "text/plain"
	var params map[string]string
	if ct := header.Get("Content-Type"); ct != "" {
		mt, p, err := mime.ParseMediaType(ct)
		if err != nil {
			return fmt.Errorf("cannot parse content type: %v", err)
		}
		mediaType, params = strings.ToLower(mt), p
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return errors.New("multipart part without boundary")
		}
		pr := multipart.NewReader(body, boundary)
		for {
			if acc.parts >= maxIMAPMIMEParts {
				return fmt.Errorf("more than %d MIME parts", maxIMAPMIMEParts)
			}
			acc.parts++
			part, err := pr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return fmt.Errorf("cannot walk multipart: %v", err)
			}
			if err := collectMIMEParts(part.Header, part, depth+1, acc); err != nil {
				return err
			}
		}
		return nil
	}
	switch mediaType {
	case "text/plain", "text/html":
		raw, err := readLeafBody(header, body)
		if err != nil {
			return err
		}
		if mediaType == "text/plain" {
			acc.texts = append(acc.texts, raw)
		} else {
			acc.htmls = append(acc.htmls, raw)
		}
	}
	return nil
}

func readLeafBody(header textproto.MIMEHeader, body io.Reader) (string, error) {
	var r io.Reader = body
	switch strings.ToLower(strings.TrimSpace(header.Get("Content-Transfer-Encoding"))) {
	case "base64":
		r = base64.NewDecoder(base64.StdEncoding, r)
	case "quoted-printable":
		r = quotedprintable.NewReader(r)
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxIMAPMessageBytes+1))
	if err != nil {
		return "", fmt.Errorf("cannot read MIME part: %v", err)
	}
	if len(raw) > maxIMAPMessageBytes {
		return "", fmt.Errorf("MIME part exceeds %d bytes", maxIMAPMessageBytes)
	}
	return string(raw), nil
}

// htmlToText extracts a search surface from HTML-only mail: text nodes with
// block-level line breaks, whitespace collapsed, script/style/head skipped.
func htmlToText(s string) string {
	// Same bound as the verification parser: the body is attacker-written and
	// html.Parse is quadratic on the text-coalescing shape.
	if len(s) > maxVerificationHTMLBytes {
		s = s[:maxVerificationHTMLBytes]
	}
	doc, err := html.Parse(strings.NewReader(s))
	if err != nil {
		return s
	}
	var b strings.Builder
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "script", "style", "head":
				return
			}
		}
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
		if n.Type == html.ElementNode {
			switch n.Data {
			case "p", "br", "div", "li", "tr", "table", "ul", "ol",
				"h1", "h2", "h3", "h4", "h5", "h6", "section", "article":
				b.WriteString("\n")
			}
		}
	}
	walk(doc)
	return strings.Join(strings.Fields(b.String()), " ")
}
