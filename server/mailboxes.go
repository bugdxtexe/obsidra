package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/account"
	"obsidra/runctx"

	"golang.org/x/net/proxy"
)

const (
	settingMailProfiles  = "mail_profiles_v1"
	obsidraMailToolName  = "obsidra_mail"
	maxSendsPerTaskGuard = 10
)

// MailProfile configures one full IMAP + SMTP mailbox (for example a corporate
// custom-domain mailbox like Zoho Pro for B2B signups that reject Gmail/mail.tm).
// Stored sealed in Postgres settings under settingMailProfiles; passwords are
// never serialized in API responses (see MailProfilePublic).
type MailProfile struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"` // corporate | personal | hackerone | custom
	Email       string `json:"email"`
	PlusAliases bool   `json:"plus_aliases"`
	Enabled     bool   `json:"enabled"`

	IMAPHost     string `json:"imap_host,omitempty"`
	IMAPPort     int    `json:"imap_port,omitempty"`
	IMAPUser     string `json:"imap_user,omitempty"`
	IMAPPassword string `json:"imap_password,omitempty"`
	IMAPTLS      bool   `json:"imap_tls"`

	SMTPHost     string `json:"smtp_host,omitempty"`
	SMTPPort     int    `json:"smtp_port,omitempty"`
	SMTPUser     string `json:"smtp_user,omitempty"`
	SMTPPassword string `json:"smtp_password,omitempty"`
	SMTPTLSMode  string `json:"smtp_tls_mode,omitempty"` // ssl (465) | starttls (587)

	ProxyURL string `json:"proxy_url,omitempty"` // optional socks5(h):// or http:// proxy
	Notes    string `json:"notes,omitempty"`
}

// MailProfilePublic is the redacted API view returned by GET/POST /api/mailboxes.
type MailProfilePublic struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	Email           string `json:"email"`
	Domain          string `json:"domain"`
	PlusAliases     bool   `json:"plus_aliases"`
	Enabled         bool   `json:"enabled"`
	IMAPHost        string `json:"imap_host,omitempty"`
	IMAPPort        int    `json:"imap_port,omitempty"`
	IMAPUser        string `json:"imap_user,omitempty"`
	IMAPTLS         bool   `json:"imap_tls"`
	HasIMAPPassword bool   `json:"has_imap_password"`
	SMTPHost        string `json:"smtp_host,omitempty"`
	SMTPPort        int    `json:"smtp_port,omitempty"`
	SMTPUser        string `json:"smtp_user,omitempty"`
	SMTPTLSMode     string `json:"smtp_tls_mode,omitempty"`
	HasSMTPPassword bool   `json:"has_smtp_password"`
	HasProxy        bool   `json:"has_proxy"`
	ProxyRedacted   string `json:"proxy_redacted,omitempty"`
	Notes           string `json:"notes,omitempty"`
}

func (p MailProfile) Public() MailProfilePublic {
	domain := ""
	if at := strings.LastIndex(p.Email, "@"); at >= 0 {
		domain = strings.ToLower(strings.TrimSpace(p.Email[at+1:]))
	}
	redactedProxy := ""
	if strings.TrimSpace(p.ProxyURL) != "" {
		if u, err := url.Parse(strings.TrimSpace(p.ProxyURL)); err == nil {
			redactedProxy = u.Redacted()
		}
	}
	return MailProfilePublic{
		ID:              p.ID,
		Name:            p.Name,
		Kind:            p.Kind,
		Email:           p.Email,
		Domain:          domain,
		PlusAliases:     p.PlusAliases,
		Enabled:         p.Enabled,
		IMAPHost:        p.IMAPHost,
		IMAPPort:        p.IMAPPort,
		IMAPUser:        p.IMAPUser,
		IMAPTLS:         p.IMAPTLS,
		HasIMAPPassword: strings.TrimSpace(p.IMAPPassword) != "",
		SMTPHost:        p.SMTPHost,
		SMTPPort:        p.SMTPPort,
		SMTPUser:        p.SMTPUser,
		SMTPTLSMode:     p.SMTPTLSMode,
		HasSMTPPassword: strings.TrimSpace(p.SMTPPassword) != "",
		HasProxy:        strings.TrimSpace(p.ProxyURL) != "",
		ProxyRedacted:   redactedProxy,
		Notes:           p.Notes,
	}
}

var (
	mailProfilesMu  sync.Mutex
	mailSendCountMu sync.Mutex
	mailSendCounts  = map[int64]int{}
	reMailSlug      = regexp.MustCompile(`[^a-z0-9-]+`)
)

func sanitizeMailboxID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = reMailSlug.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 40 {
		s = strings.Trim(s[:40], "-")
	}
	return s
}

func normalizeMailProfile(p *MailProfile) error {
	p.Name = strings.TrimSpace(p.Name)
	p.Email = strings.TrimSpace(p.Email)
	if p.Email == "" {
		return errors.New("email is required")
	}
	if _, err := mail.ParseAddress(p.Email); err != nil {
		return fmt.Errorf("invalid email %q: %w", p.Email, err)
	}
	if p.Name == "" {
		p.Name = p.Email
	}
	if p.ID == "" {
		if at := strings.LastIndex(p.Email, "@"); at >= 0 {
			p.ID = sanitizeMailboxID(strings.Split(p.Email[at+1:], ".")[0])
		}
	}
	p.ID = sanitizeMailboxID(p.ID)
	if p.ID == "" {
		p.ID = sanitizeMailboxID(p.Name)
	}
	switch strings.ToLower(strings.TrimSpace(p.Kind)) {
	case "corporate", "personal", "hackerone", "custom":
		p.Kind = strings.ToLower(strings.TrimSpace(p.Kind))
	default:
		p.Kind = "corporate"
	}
	p.IMAPHost = strings.TrimSpace(p.IMAPHost)
	p.IMAPUser = strings.TrimSpace(p.IMAPUser)
	if p.IMAPHost != "" {
		if p.IMAPPort <= 0 {
			p.IMAPPort = 993
		}
		if p.IMAPUser == "" {
			p.IMAPUser = p.Email
		}
	}
	p.SMTPHost = strings.TrimSpace(p.SMTPHost)
	p.SMTPUser = strings.TrimSpace(p.SMTPUser)
	if p.SMTPHost != "" {
		if p.SMTPPort <= 0 {
			p.SMTPPort = 465
		}
		if p.SMTPUser == "" {
			p.SMTPUser = p.Email
		}
		mode := strings.ToLower(strings.TrimSpace(p.SMTPTLSMode))
		if mode != "ssl" && mode != "starttls" {
			if p.SMTPPort == 587 {
				mode = "starttls"
			} else {
				mode = "ssl"
			}
		}
		p.SMTPTLSMode = mode
	}
	if p.IMAPPassword == "" && p.SMTPPassword != "" && p.IMAPHost != "" {
		p.IMAPPassword = p.SMTPPassword
	}
	if p.SMTPPassword == "" && p.IMAPPassword != "" && p.SMTPHost != "" {
		p.SMTPPassword = p.IMAPPassword
	}
	p.ProxyURL = strings.TrimSpace(p.ProxyURL)
	if p.ProxyURL != "" {
		u, err := url.Parse(p.ProxyURL)
		if err != nil || (u.Scheme != "socks5" && u.Scheme != "socks5h" && u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("proxy_url must be socks5://, socks5h://, http://, or https://")
		}
	}
	return nil
}

func (s *Server) loadMailProfiles() ([]MailProfile, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	raw, ok, err := s.m.pg.GetSetting(settingMailProfiles)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return nil, err
	}
	var list []MailProfile
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Server) saveMailProfiles(list []MailProfile) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("database unavailable")
	}
	sort.Slice(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return s.m.pg.SetSetting(settingMailProfiles, string(b))
}

func (s *Server) findMailProfile(id string) (*MailProfile, error) {
	id = sanitizeMailboxID(id)
	list, err := s.loadMailProfiles()
	if err != nil {
		return nil, err
	}
	if id == "" && len(list) == 1 && list[0].Enabled {
		cp := list[0]
		return &cp, nil
	}
	for i := range list {
		if list[i].ID == id || strings.EqualFold(list[i].Email, id) {
			cp := list[i]
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("mailbox %q not found", id)
}

// --- Proxy-aware Dialer (Direct, SOCKS5/5h, HTTP CONNECT) -------------------

func dialMailNetwork(ctx context.Context, proxyURL, addr string) (net.Conn, error) {
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy_url: %w", err)
	}
	switch u.Scheme {
	case "socks5", "socks5h":
		baseDialer := &net.Dialer{Timeout: 12 * time.Second}
		dialer, err := proxy.FromURL(u, baseDialer)
		if err != nil {
			return nil, fmt.Errorf("socks5 dialer: %w", err)
		}
		if cd, ok := dialer.(proxy.ContextDialer); ok {
			return cd.DialContext(ctx, "tcp", addr)
		}
		return dialer.Dial("tcp", addr)
	case "http", "https":
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", u.Host)
		if err != nil {
			return nil, fmt.Errorf("dial http proxy %s: %w", u.Host, err)
		}
		if u.Scheme == "https" {
			tlsConn := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("http proxy tls: %w", err)
			}
			conn = tlsConn
		}
		var hdr strings.Builder
		hdr.WriteString("CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n")
		if u.User != nil {
			pw, _ := u.User.Password()
			cred := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pw))
			hdr.WriteString("Proxy-Authorization: Basic " + cred + "\r\n")
		}
		hdr.WriteString("\r\n")
		if _, err := io.WriteString(conn, hdr.String()); err != nil {
			_ = conn.Close()
			return nil, err
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("http proxy CONNECT response: %w", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			return nil, fmt.Errorf("http proxy CONNECT rejected: %s", resp.Status)
		}
		return conn, nil
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
}

func mailboxHTTPClientForIMAP(p MailProfile) *http.Client {
	if strings.TrimSpace(p.ProxyURL) == "" {
		return nil
	}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _ string, addr string) (net.Conn, error) {
				return dialMailNetwork(ctx, p.ProxyURL, addr)
			},
			TLSClientConfig: &tls.Config{
				ServerName: p.IMAPHost,
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

func mailboxToAccountConfig(p MailProfile) account.Config {
	port := p.IMAPPort
	if port <= 0 {
		port = 993
	}
	return account.Config{
		Provider:     "imap",
		IMAPHost:     p.IMAPHost,
		IMAPPort:     port,
		IMAPUser:     p.IMAPUser,
		IMAPPassword: p.IMAPPassword,
		IMAPTLS:      true,
	}
}

// --- SMTP Send + Live Verification ------------------------------------------

type MailSendRequest struct {
	To        string `json:"to"`
	Subject   string `json:"subject"`
	Body      string `json:"body"`
	HTML      string `json:"html,omitempty"`
	ReplyTo   string `json:"reply_to,omitempty"`
	InReplyTo string `json:"in_reply_to,omitempty"`
	FromAlias string `json:"from_alias,omitempty"`
}

func cleanHeaderValue(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func buildRFC5322Message(fromAddr, toAddr string, req MailSendRequest) []byte {
	var b strings.Builder
	b.WriteString("From: " + cleanHeaderValue(fromAddr) + "\r\n")
	b.WriteString("To: " + cleanHeaderValue(toAddr) + "\r\n")
	b.WriteString("Subject: " + cleanHeaderValue(req.Subject) + "\r\n")
	b.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	if rt := cleanHeaderValue(req.ReplyTo); rt != "" {
		b.WriteString("Reply-To: " + rt + "\r\n")
	}
	if irt := cleanHeaderValue(req.InReplyTo); irt != "" {
		b.WriteString("In-Reply-To: " + irt + "\r\n")
	}
	if strings.TrimSpace(req.HTML) != "" {
		b.WriteString("Content-Type: text/html; charset=UTF-8\r\n\r\n")
		b.WriteString(req.HTML)
	} else {
		b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n\r\n")
		b.WriteString(req.Body)
	}
	return []byte(b.String())
}

func dialAuthenticatedSMTP(ctx context.Context, p MailProfile) (*smtp.Client, error) {
	if strings.TrimSpace(p.SMTPHost) == "" {
		return nil, errors.New("SMTP host is not configured on this mailbox")
	}
	port := p.SMTPPort
	if port <= 0 {
		port = 465
	}
	addr := net.JoinHostPort(p.SMTPHost, strconv.Itoa(port))
	rawConn, err := dialMailNetwork(ctx, p.ProxyURL, addr)
	if err != nil {
		return nil, fmt.Errorf("smtp dial %s: %w", addr, err)
	}
	tlsCfg := &tls.Config{ServerName: p.SMTPHost, MinVersion: tls.VersionTLS12}

	var client *smtp.Client
	if strings.EqualFold(p.SMTPTLSMode, "starttls") || port == 587 {
		client, err = smtp.NewClient(rawConn, p.SMTPHost)
		if err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("smtp greeting: %w", err)
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			_ = client.Close()
			return nil, fmt.Errorf("smtp STARTTLS: %w", err)
		}
	} else {
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("smtp TLS handshake: %w", err)
		}
		client, err = smtp.NewClient(tlsConn, p.SMTPHost)
		if err != nil {
			_ = tlsConn.Close()
			return nil, fmt.Errorf("smtp greeting: %w", err)
		}
	}

	user := p.SMTPUser
	if user == "" {
		user = p.Email
	}
	if p.SMTPPassword != "" {
		if err := client.Auth(smtp.PlainAuth("", user, p.SMTPPassword, p.SMTPHost)); err != nil {
			_ = client.Close()
			return nil, fmt.Errorf("smtp auth failed: %w", err)
		}
	}
	return client, nil
}

func SendViaMailProfile(ctx context.Context, p MailProfile, req MailSendRequest) error {
	toParsed, err := mail.ParseAddress(strings.TrimSpace(req.To))
	if err != nil || toParsed.Address == "" {
		return errors.New("valid 'to' email address is required")
	}
	if strings.TrimSpace(req.Subject) == "" {
		return errors.New("subject is required")
	}
	if strings.TrimSpace(req.Body) == "" && strings.TrimSpace(req.HTML) == "" {
		return errors.New("body or html is required")
	}
	fromAddr := p.Email
	if alias := strings.TrimSpace(req.FromAlias); alias != "" {
		if parsed, perr := mail.ParseAddress(alias); perr == nil && strings.Contains(parsed.Address, "@") {
			fromAddr = parsed.Address
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	client, err := dialAuthenticatedSMTP(cctx, p)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.Mail(fromAddr); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	if err := client.Rcpt(toParsed.Address); err != nil {
		return fmt.Errorf("smtp RCPT TO: %w", err)
	}
	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	if _, err := wc.Write(buildRFC5322Message(fromAddr, toParsed.Address, req)); err != nil {
		_ = wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp commit: %w", err)
	}
	_ = client.Quit()
	return nil
}

func TestMailProfileConnectivity(ctx context.Context, p MailProfile) map[string]any {
	res := map[string]any{"id": p.ID, "email": p.Email, "imap_ok": false, "smtp_ok": false}
	if p.IMAPHost != "" {
		cctx, cancel := context.WithTimeout(ctx, 18*time.Second)
		mb := account.NewIMAP(mailboxToAccountConfig(p), mailboxHTTPClientForIMAP(p))
		chk, err := mb.EmailCheck(cctx)
		cancel()
		if err == nil && chk.OK {
			res["imap_ok"] = true
			res["imap_detail"] = chk.Detail
		} else {
			errMsg := chk.Detail
			if err != nil {
				errMsg = err.Error()
			}
			res["imap_error"] = errMsg
		}
	} else {
		res["imap_detail"] = "not configured"
	}
	if p.SMTPHost != "" {
		cctx, cancel := context.WithTimeout(ctx, 18*time.Second)
		client, err := dialAuthenticatedSMTP(cctx, p)
		cancel()
		if err == nil {
			_ = client.Quit()
			res["smtp_ok"] = true
			res["smtp_detail"] = fmt.Sprintf("%s:%d (%s) authenticated", p.SMTPHost, p.SMTPPort, p.SMTPTLSMode)
		} else {
			res["smtp_error"] = err.Error()
		}
	} else {
		res["smtp_detail"] = "not configured"
	}
	imapReady := p.IMAPHost == "" || res["imap_ok"] == true
	smtpReady := p.SMTPHost == "" || res["smtp_ok"] == true
	res["ok"] = imapReady && smtpReady && (p.IMAPHost != "" || p.SMTPHost != "")
	return res
}

func mintPlusAlias(baseEmail, label string) string {
	at := strings.LastIndex(baseEmail, "@")
	if at <= 0 {
		return baseEmail
	}
	local := baseEmail[:at]
	domain := baseEmail[at+1:]
	if plus := strings.IndexByte(local, '+'); plus >= 0 {
		local = local[:plus]
	}
	tag := sanitizeMailboxID(label)
	var rb [3]byte
	_, _ = rand.Read(rb[:])
	suffix := hex.EncodeToString(rb[:])
	if tag != "" {
		if len(tag) > 16 {
			tag = tag[:16]
		}
		return fmt.Sprintf("%s+%s-%s@%s", local, tag, suffix, domain)
	}
	return fmt.Sprintf("%s+obs-%s@%s", local, suffix, domain)
}

// --- HTTP Handlers ----------------------------------------------------------

func (s *Server) registerMailboxRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/mailboxes", s.listMailboxesHandler)
	mux.HandleFunc("POST /api/mailboxes", s.upsertMailboxHandler)
	mux.HandleFunc("DELETE /api/mailboxes/{id}", s.deleteMailboxHandler)
	mux.HandleFunc("POST /api/mailboxes/{id}/test", s.testMailboxHandler)
	mux.HandleFunc("POST /api/mailboxes/{id}/poll", s.pollMailboxHandler)
	mux.HandleFunc("POST /api/mailboxes/{id}/send", s.sendMailboxHandler)
}

func (s *Server) listMailboxesHandler(w http.ResponseWriter, _ *http.Request) {
	list, err := s.loadMailProfiles()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	pub := make([]MailProfilePublic, 0, len(list))
	for _, p := range list {
		pub = append(pub, p.Public())
	}
	writeJSON(w, 200, map[string]any{"mailboxes": pub})
}

func (s *Server) upsertMailboxHandler(w http.ResponseWriter, r *http.Request) {
	var in MailProfile
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	in.Enabled = true
	mailProfilesMu.Lock()
	defer mailProfilesMu.Unlock()
	list, err := s.loadMailProfiles()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Preserve existing passwords / proxy when omitted during edit.
	targetID := sanitizeMailboxID(in.ID)
	if targetID != "" {
		for _, prev := range list {
			if prev.ID == targetID {
				if in.IMAPPassword == "" {
					in.IMAPPassword = prev.IMAPPassword
				}
				if in.SMTPPassword == "" {
					in.SMTPPassword = prev.SMTPPassword
				}
				break
			}
		}
	}
	if err := normalizeMailProfile(&in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	replaced := false
	for i := range list {
		if list[i].ID == in.ID {
			if in.IMAPPassword == "" {
				in.IMAPPassword = list[i].IMAPPassword
			}
			if in.SMTPPassword == "" {
				in.SMTPPassword = list[i].SMTPPassword
			}
			list[i] = in
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, in)
	}
	if err := s.saveMailProfiles(list); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, in.Public())
}

func (s *Server) deleteMailboxHandler(w http.ResponseWriter, r *http.Request) {
	id := sanitizeMailboxID(r.PathValue("id"))
	mailProfilesMu.Lock()
	defer mailProfilesMu.Unlock()
	list, err := s.loadMailProfiles()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	next := make([]MailProfile, 0, len(list))
	found := false
	for _, p := range list {
		if p.ID == id {
			found = true
			continue
		}
		next = append(next, p)
	}
	if !found {
		writeErr(w, 404, "mailbox not found")
		return
	}
	if err := s.saveMailProfiles(next); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) testMailboxHandler(w http.ResponseWriter, r *http.Request) {
	p, err := s.findMailProfile(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, TestMailProfileConnectivity(r.Context(), *p))
}

func (s *Server) pollMailboxHandler(w http.ResponseWriter, r *http.Request) {
	p, err := s.findMailProfile(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	var req struct {
		To              string `json:"to"`
		FromDomain      string `json:"from_domain"`
		SubjectContains string `json:"subject_contains"`
		SinceMinutes    int    `json:"since_minutes"`
		TimeoutSec      int    `json:"timeout_sec"`
		OTPRegex        string `json:"otp_regex"`
		LinkRegex       string `json:"link_regex"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
	out, perr := pollMailProfile(r.Context(), *p, req.To, req.FromDomain, req.SubjectContains, req.SinceMinutes, req.TimeoutSec, req.OTPRegex, req.LinkRegex)
	if perr != nil {
		writeErr(w, 502, perr.Error())
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) sendMailboxHandler(w http.ResponseWriter, r *http.Request) {
	p, err := s.findMailProfile(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	var req MailSendRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 128<<10)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	if err := SendViaMailProfile(r.Context(), *p, req); err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "mailbox_id": p.ID, "to": req.To, "subject": req.Subject})
}

func pollMailProfile(ctx context.Context, p MailProfile, to, fromDomain, subjectContains string, sinceMin, timeoutSec int, otpRegex, linkRegex string) (map[string]any, error) {
	if strings.TrimSpace(p.IMAPHost) == "" {
		return nil, errors.New("IMAP is not configured on this mailbox")
	}
	if sinceMin <= 0 {
		sinceMin = 15
	}
	if timeoutSec <= 0 {
		timeoutSec = 25
	}
	if timeoutSec > 90 {
		timeoutSec = 90
	}
	mb := account.NewIMAP(mailboxToAccountConfig(p), mailboxHTTPClientForIMAP(p))
	rule := account.MatchRule{
		To:           strings.TrimSpace(to),
		FromDomain:   strings.TrimSpace(fromDomain),
		Since:        time.Now().Add(-time.Duration(sinceMin) * time.Minute),
		Timeout:      time.Duration(timeoutSec) * time.Second,
		PollInterval: 2500 * time.Millisecond,
	}
	if sc := strings.TrimSpace(subjectContains); sc != "" {
		rule.SubjectCarries = sc
	}
	msg, err := mb.Poll(ctx, account.Account{}, rule)
	if err != nil {
		return nil, err
	}
	ver, _ := account.ExtractVerificationSelected(msg, linkRegex, otpRegex)
	textExcerpt := msg.Text
	if len(textExcerpt) > 3000 {
		textExcerpt = textExcerpt[:3000] + "..."
	}
	return map[string]any{
		"ok":                 true,
		"mailbox_id":         p.ID,
		"from":               msg.From,
		"to":                 msg.To,
		"subject":            msg.Subject,
		"date":               msg.Date.UTC().Format(time.RFC3339),
		"verification_kind":  ver.Kind,
		"verification_value": ver.Value,
		"text":               textExcerpt,
	}, nil
}

// --- Agent Tool: obsidra_mail -----------------------------------------------

func (s *Server) toolObsidraMail() actool.CoreTool {
	return wrTool(obsidraMailToolName,
		"Multi-mailbox corporate & testing email tool (IMAP receive + SMTP send + corporate +tag alias minting). Use this when a B2B target rejects Gmail/mail.tm disposable domains (e.g. pick a configured corporate mailbox like peakcodesolutions.com), to mint two distinct corporate +tag addresses for 2-account BOLA/IDOR testing, to poll verification OTPs/links via fast server-side IMAP search, or to send an authenticated SMTP email (e.g. reply-to-ticket, invite reply, or inbound-email parser testing).",
		objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"list_mailboxes", "mint_alias", "poll", "send"},
				"description": "list_mailboxes: see configured corporate/custom mailboxes; mint_alias: generate a unique +tag email address on a mailbox; poll: wait for a matching verification/OTP email via IMAP; send: send an outbound email via SMTP",
			},
			"mailbox_id":       strParam("mailbox id from list_mailboxes (optional if only one mailbox is configured)"),
			"label":            strParam("for mint_alias: short label (e.g. userA, userB, biz-signup)"),
			"to":               strParam("for poll: optional recipient filter; for send: destination email address"),
			"from_domain":      strParam("for poll: optional sender domain filter"),
			"subject_contains": strParam("for poll: server-side IMAP subject filter"),
			"since_minutes":    map[string]any{"type": "integer", "description": "for poll: look back this many minutes (default 15)"},
			"timeout_sec":      map[string]any{"type": "integer", "description": "for poll: max seconds to wait (default 25, max 90)"},
			"subject":          strParam("for send: email subject"),
			"body":             strParam("for send: plain-text email body"),
			"reply_to":         strParam("for send: optional Reply-To header"),
			"from_alias":       strParam("for send: optional +tag alias on the mailbox domain"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action          string `json:"action"`
				MailboxID       string `json:"mailbox_id"`
				Label           string `json:"label"`
				To              string `json:"to"`
				FromDomain      string `json:"from_domain"`
				SubjectContains string `json:"subject_contains"`
				SinceMinutes    int    `json:"since_minutes"`
				TimeoutSec      int    `json:"timeout_sec"`
				Subject         string `json:"subject"`
				Body            string `json:"body"`
				ReplyTo         string `json:"reply_to"`
				FromAlias       string `json:"from_alias"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid input: %v", err)), nil
			}
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "list_mailboxes":
				list, err := s.loadMailProfiles()
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				pub := make([]MailProfilePublic, 0, len(list))
				for _, p := range list {
					if p.Enabled {
						pub = append(pub, p.Public())
					}
				}
				if len(pub) == 0 {
					// The tool advertised corporate mailboxes while zero profiles were
					// configured, so agents spent 159 list_mailboxes calls seeing [].
					// Say plainly that none are configured and what to use instead.
					b, _ := json.Marshal(map[string]any{
						"mailboxes":  []any{},
						"configured": false,
						"hint":       "No mailbox profiles are configured. Use obsidra_test_account for disposable test email, or ask the operator to configure Settings → Mailboxes before calling obsidra_mail.",
					})
					return actool.Text(string(b)), nil
				}
				b, _ := json.Marshal(map[string]any{"mailboxes": pub})
				return actool.Text(string(b)), nil

			case "mint_alias":
				p, err := s.findMailProfile(a.MailboxID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				addr := p.Email
				if p.PlusAliases {
					addr = mintPlusAlias(p.Email, a.Label)
				}
				b, _ := json.Marshal(map[string]any{"mailbox_id": p.ID, "email": addr, "plus_alias_used": p.PlusAliases})
				return actool.Text(string(b)), nil

			case "poll":
				p, err := s.findMailProfile(a.MailboxID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out, err := pollMailProfile(ctx, *p, a.To, a.FromDomain, a.SubjectContains, a.SinceMinutes, a.TimeoutSec, "", "")
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				b, _ := json.Marshal(out)
				return actool.Text(string(b)), nil

			case "send":
				p, err := s.findMailProfile(a.MailboxID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				tid := runctx.From(ctx).TaskID
				if tid > 0 {
					mailSendCountMu.Lock()
					if mailSendCounts[tid] >= maxSendsPerTaskGuard {
						mailSendCountMu.Unlock()
						return actool.Errorf(fmt.Sprintf("rate limit reached: max %d outbound SMTP emails per task", maxSendsPerTaskGuard)), nil
					}
					mailSendCounts[tid]++
					mailSendCountMu.Unlock()
				}
				if err := SendViaMailProfile(ctx, *p, MailSendRequest{
					To:        a.To,
					Subject:   a.Subject,
					Body:      a.Body,
					ReplyTo:   a.ReplyTo,
					FromAlias: a.FromAlias,
				}); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				b, _ := json.Marshal(map[string]any{"ok": true, "mailbox_id": p.ID, "from": p.Email, "to": a.To, "subject": a.Subject})
				return actool.Text(string(b)), nil

			default:
				return actool.Errorf("action must be one of list_mailboxes, mint_alias, poll, send"), nil
			}
		})
}

func (s *Server) seedObsidraMailTool() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.seedMailProfileFromTestEmail()
	tool := s.toolObsidraMail()
	schema, _ := json.Marshal(tool.InputSchema())
	agents := json.RawMessage(`["auto","worker","planner","triager","pentest","mobile_pentest"]`)
	if err := s.m.pg.SeedTool(tool.Name(), tool.Description(), schema, agents); err != nil {
		log.Printf("[mail] seed %s failed: %v", obsidraMailToolName, err)
		return
	}
	const flag = "obsidra_mail_tool_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v != "true" {
		for _, k := range []string{"auto", "worker", "planner", "triager", "pentest", mobilePentestAgentKey} {
			_ = s.m.pg.AddAgentToToolBinding(k, []string{obsidraMailToolName})
		}
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// seedMailProfileFromTestEmail bridges the two email configuration stores. The
// operator may have configured the test-email IMAP inbox (used by
// obsidra_test_account to read verification mail) while obsidra_mail reads only
// mail_profiles_v1 and therefore reported configured=false. When
// mail_profiles_v1 has never been written, seed one enabled MailProfile from
// the test-email IMAP settings so the same mailbox is usable through
// obsidra_mail too. The key's existence is the one-shot marker: once written
// (even as [] after the operator deleted the profile) nothing is seeded again.
func (s *Server) seedMailProfileFromTestEmail() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if _, ok, err := s.m.pg.GetSetting(settingMailProfiles); err != nil || ok {
		return
	}
	read := func(key string) string {
		v, _, _ := s.m.pg.GetSetting(key)
		return strings.TrimSpace(v)
	}
	host := read(settingTestEmailIMAPHost)
	user := read(settingTestEmailIMAPUser)
	pass := read(settingTestEmailIMAPPassword)
	if host == "" || user == "" || pass == "" {
		return
	}
	if _, err := mail.ParseAddress(user); err != nil {
		return
	}
	port := 993
	if n, err := strconv.Atoi(read(settingTestEmailIMAPPort)); err == nil && n > 0 && n < 65536 {
		port = n
	}
	tls := !strings.EqualFold(read(settingTestEmailIMAPTLS), "false") && read(settingTestEmailIMAPTLS) != "0"
	p := MailProfile{
		Name:         "Test-email IMAP mailbox",
		Kind:         "personal",
		Email:        user,
		PlusAliases:  true,
		Enabled:      true,
		IMAPHost:     host,
		IMAPPort:     port,
		IMAPUser:     user,
		IMAPPassword: pass,
		IMAPTLS:      tls,
		Notes:        "Seeded from the test-email IMAP settings so obsidra_mail can use the same inbox; edit or delete it in Settings \u2192 Mailboxes.",
	}
	if err := normalizeMailProfile(&p); err != nil {
		return
	}
	if err := s.saveMailProfiles([]MailProfile{p}); err != nil {
		log.Printf("[mail] seed profile from test-email settings failed: %v", err)
	}
}
