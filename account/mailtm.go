package account

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"obsidra/requestpolicy"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// defaultMailTMBase is the public mail.tm API endpoint, used when the
	// config does not override it.
	defaultMailTMBase = "https://api.mail.tm"
	// maxMailTMResponseBytes bounds every JSON body read from the provider.
	maxMailTMResponseBytes = 4 << 20

	defaultPollTimeout  = 30 * time.Second
	defaultPollInterval = 2 * time.Second
)

var (
	// ErrPollTimeout is returned (wrapped) by Poll when no message matched
	// within MatchRule.Timeout.
	ErrPollTimeout = errors.New("account: mail poll timed out waiting for a matching message")
	// ErrInboxNotCreated is returned by Poll when the account carries no
	// provider token, i.e. CreateInbox never ran for it.
	ErrInboxNotCreated = errors.New("account: account has no provider token; create the inbox first")
	// ErrNoDomain is returned when the provider offers no active domain and
	// none was configured.
	ErrNoDomain = errors.New("account: mail.tm offered no active domain and none is configured")
)

// ProviderError is a non-2xx mail.tm response other than 429. It carries the
// operation and the status code only — never the response body, which a
// hostile or buggy server could stuff with echoed credentials.
type ProviderError struct {
	Op         string
	StatusCode int
}

func (e *ProviderError) Error() string {
	return fmt.Sprintf("account: mail.tm %s: unexpected status %d", e.Op, e.StatusCode)
}

// RateLimitError is a 429 response. RetryAfter is parsed from the
// Retry-After header when present and is zero otherwise.
type RateLimitError struct {
	Op         string
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("account: mail.tm %s: rate limited (retry after %s)", e.Op, e.RetryAfter)
}

// ErrProviderDecode classifies provider-controlled decode failures without
// retaining time.ParseError or other secret-bearing decoded field values.
var ErrProviderDecode = errors.New("account: mail.tm response was malformed")

// ProtocolError is an undecodable, truncated, oversized or otherwise
// untrustworthy response. It never contains response body content.
type ProtocolError struct {
	Op  string
	Err error
}

func (e *ProtocolError) Error() string {
	return fmt.Sprintf("account: mail.tm %s: %v", e.Op, e.Err)
}

func (e *ProtocolError) Unwrap() error { return e.Err }

// mailTM is the raw-protocol mail.tm adapter.
type mailTM struct {
	base    string // validated absolute base URL, no trailing slash
	baseErr error  // deferred NewMailTM validation failure
	client  *http.Client
	domain  string // configured domain; empty means "ask the provider"
}

// NewMailTM returns a Mailbox speaking the mail.tm HTTP API. cfg.MailTMBase
// overrides the API endpoint (used by tests); empty selects the public
// default. cfg.MailTMDomain pins the inbox domain; empty discovers the first
// active domain from the provider.
//
// The HTTP client is copied and its redirect policy is replaced with
// ErrUseLastResponse: the bearer token must never be forwarded to a redirect
// target, and this adapter performs no navigation of its own. A nil client
// starts from http.DefaultClient.
func NewMailTM(cfg Config, client *http.Client) Mailbox {
	base := cfg.MailTMBase
	if base == "" {
		base = defaultMailTMBase
	}
	u, err := url.Parse(base)
	if err == nil && (u.Scheme != "http" && u.Scheme != "https" || u.Host == "") {
		err = fmt.Errorf("account: mail.tm base URL %q is not an absolute http(s) URL", base)
	}
	// GD-21: https only in production — the base carries the inbox bearer
	// token, so plaintext http is allowed solely for loopback test servers.
	if err == nil && u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		err = fmt.Errorf("account: mail.tm base URL %q must use https (http allowed only on loopback)", base)
	}
	c := http.DefaultClient
	if client != nil {
		c = client
	}
	inner := *c
	inner.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &mailTM{base: strings.TrimRight(base, "/"), baseErr: err, client: &inner, domain: cfg.MailTMDomain}
}

// isLoopbackHost reports whether host is localhost or a loopback IP
// (trailing-dot FQDN forms normalized).
func isLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// CreateInbox provisions a mail.tm account. A caller-supplied Email or
// Password is used as-is; either one left empty is generated. The returned
// record carries the provider account ID and bearer token so the caller can
// persist them through Vault.Save.
func (m *mailTM) CreateInbox(ctx context.Context, account Account) (Account, error) {
	if m.baseErr != nil {
		return Account{}, m.baseErr
	}
	domain := m.domain
	if domain == "" {
		var dom domainsResponse
		if err := m.doJSON(ctx, "list domains", "GET", "/domains", "", nil, &dom); err != nil {
			return Account{}, err
		}
		for _, d := range dom.Members {
			if d.IsActive && d.Domain != "" {
				domain = d.Domain
				break
			}
		}
		if domain == "" {
			return Account{}, ErrNoDomain
		}
	}
	address := account.Email
	if address == "" {
		address = GenerateHumanEmailLocal() + "@" + domain
	}
	password := account.Password
	if password == "" {
		password = randomToken("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 24)
	}

	var created accountResponse
	if err := m.doJSON(ctx, "create account", "POST", "/accounts", "",
		map[string]string{"address": address, "password": password}, &created); err != nil {
		return Account{}, err
	}
	if created.ID == "" {
		return Account{}, &ProtocolError{Op: "create account", Err: errors.New("response is missing the account id")}
	}

	var token tokenResponse
	if err := m.doJSON(ctx, "token login", "POST", "/token", "",
		map[string]string{"address": address, "password": password}, &token); err != nil {
		return Account{}, err
	}
	if token.Token == "" {
		return Account{}, &ProtocolError{Op: "token login", Err: errors.New("response is missing the token")}
	}

	out := account
	if out.ID == "" {
		out.ID = "acct-" + randomToken("0123456789abcdef", 12)
	}
	out.Email = address
	out.Password = password
	out.Provider = "mailtm"
	out.ProviderAccountID = created.ID
	out.ProviderToken = token.Token
	return out, nil
}

// Poll lists the inbox until a message satisfies every set filter, then
// fetches and returns that message. Only messages addressed exactly to the
// match recipient (default: the account's own address), dated no older than
// match.Since, whose subject contains match.SubjectContains and whose body
// matches match.LinkRegex qualify. A 429 is treated as transient polling
// noise; any other protocol or provider failure aborts the poll. The poll
// ends with ErrPollTimeout at the match deadline or with the context error
// on caller cancellation.
func (m *mailTM) Poll(ctx context.Context, account Account, match MatchRule) (Message, error) {
	if m.baseErr != nil {
		return Message{}, m.baseErr
	}
	if account.ProviderToken == "" {
		return Message{}, ErrInboxNotCreated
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
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	// rejected remembers IDs whose fetched body failed the link filter;
	// their content is immutable, so duplicate deliveries are never
	// refetched.
	rejected := map[string]bool{}
	for {
		wait := interval
		summaries, err := m.listMessages(ctx, account.ProviderToken)
		if err != nil {
			var rl *RateLimitError
			switch {
			case errors.As(err, &rl):
				// Transient: honor the server delay without weakening the poll deadline.
				if rl.RetryAfter > wait {
					wait = rl.RetryAfter
				}
			case ctx.Err() != nil:
				return Message{}, pollDoneErr(parent, timeout)
			default:
				return Message{}, err
			}
		} else {
			for _, s := range selectCandidates(summaries, to, match.SubjectContains, match.Since) {
				if rejected[s.ID] {
					continue
				}
				msg, err := m.getMessage(ctx, account.ProviderToken, s.ID)
				if err != nil {
					var rl *RateLimitError
					if errors.As(err, &rl) {
						if rl.RetryAfter > wait {
							wait = rl.RetryAfter
						}
						break // transient: retry after the larger requested delay
					}
					if ctx.Err() != nil {
						return Message{}, pollDoneErr(parent, timeout)
					}
					return Message{}, err
				}
				// Re-validate against the authoritative full message, not
				// the list summary.
				effective := match
				effective.To = to
				if !messageMatches(msg, effective) ||
					(linkRE != nil && !linkRE.MatchString(msg.Text+"\n"+msg.HTML)) {
					rejected[s.ID] = true
					continue
				}
				return msg, nil
			}
		}
		select {
		case <-ctx.Done():
			return Message{}, pollDoneErr(parent, timeout)
		case <-time.After(wait):
		}
	}
}

// pollDoneErr distinguishes the poll's own deadline from caller
// cancellation: the parent context is only done when the caller's context
// ended (explicit cancel or the caller's own deadline).
func pollDoneErr(parent context.Context, timeout time.Duration) error {
	if parent.Err() != nil {
		return fmt.Errorf("account: mail poll canceled: %w", parent.Err())
	}
	return fmt.Errorf("%w after %s", ErrPollTimeout, timeout)
}

// EmailCheck provisions a disposable inbox and deletes it again, proving the
// provider is reachable and credentials work end to end. The generated
// credentials live only in local variables and are dropped when the call
// returns; the CheckResult names the inbox by provider ID only.
func (m *mailTM) EmailCheck(ctx context.Context) (CheckResult, error) {
	res := CheckResult{Provider: "mailtm"}
	if m.baseErr != nil {
		return res, m.baseErr
	}
	created, err := m.CreateInbox(ctx, Account{})
	if err != nil {
		res.Detail = "create self-test inbox: " + err.Error()
		return res, nil
	}
	// Cleanup runs even when the caller's context is already done.
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := m.deleteAccount(dctx, created.ProviderToken, created.ProviderAccountID); err != nil {
		res.Detail = "delete self-test inbox: " + err.Error()
		return res, nil
	}
	res.OK = true
	res.Detail = "created and deleted disposable inbox " + created.ProviderAccountID
	return res, nil
}

// ---------------------------------------------------------------------------
// Raw protocol layer
// ---------------------------------------------------------------------------

// mailTMDomain is one entry of the /domains collection.
type mailTMDomain struct {
	ID       string `json:"id"`
	Domain   string `json:"domain"`
	IsActive bool   `json:"isActive"`
}

type domainsResponse struct {
	Members []mailTMDomain
}

// UnmarshalJSON accepts both real shapes: the JSON-LD hydra envelope served for
// Accept: application/ld+json, and the bare array mail.tm returns for
// Accept: application/json (the header this adapter sends).
func (d *domainsResponse) UnmarshalJSON(raw []byte) error {
	members, err := decodeMemberList[mailTMDomain](raw)
	if err != nil {
		return err
	}
	d.Members = members
	return nil
}

type accountResponse struct {
	ID      string `json:"id"`
	Address string `json:"address"`
}

type tokenResponse struct {
	ID    string `json:"id"`
	Token string `json:"token"`
}

type addressJSON struct {
	Address string `json:"address"`
}

type messageSummary struct {
	ID        string        `json:"id"`
	From      addressJSON   `json:"from"`
	To        []addressJSON `json:"to"`
	Subject   string        `json:"subject"`
	CreatedAt time.Time     `json:"createdAt"`
}

type messagesResponse struct {
	Members []messageSummary
}

// UnmarshalJSON accepts both real shapes (see domainsResponse).
func (m *messagesResponse) UnmarshalJSON(raw []byte) error {
	members, err := decodeMemberList[messageSummary](raw)
	if err != nil {
		return err
	}
	m.Members = members
	return nil
}

// decodeMemberList decodes a mail.tm collection from either the JSON-LD
// envelope ({"hydra:member":[...]}) or the bare array returned for
// Accept: application/json. The provider serves both depending on the header.
func decodeMemberList[T any](raw []byte) ([]T, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var items []T
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, err
		}
		return items, nil
	}
	var envelope struct {
		Members []T `json:"hydra:member"`
	}
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return nil, err
	}
	return envelope.Members, nil
}

type messageFull struct {
	messageSummary
	Text string   `json:"text"`
	HTML []string `json:"html"`
}

func (f messageFull) toMessage() Message {
	to := make([]string, 0, len(f.To))
	for _, a := range f.To {
		to = append(to, a.Address)
	}
	return Message{
		ID:      f.ID,
		To:      to,
		From:    f.From.Address,
		Subject: f.Subject,
		Date:    f.CreatedAt,
		Text:    f.Text,
		HTML:    strings.Join(f.HTML, "\n"),
	}
}

func (m *mailTM) listMessages(ctx context.Context, token string) ([]messageSummary, error) {
	var mr messagesResponse
	if err := m.doJSON(ctx, "list messages", "GET", "/messages?page=1", token, nil, &mr); err != nil {
		return nil, err
	}
	return mr.Members, nil
}

func (m *mailTM) getMessage(ctx context.Context, token, id string) (Message, error) {
	var mf messageFull
	if err := m.doJSON(ctx, "get message", "GET", "/messages/"+url.PathEscape(id), token, nil, &mf); err != nil {
		return Message{}, err
	}
	return mf.toMessage(), nil
}

func (m *mailTM) deleteAccount(ctx context.Context, token, id string) error {
	return m.doJSON(ctx, "delete account", "DELETE", "/accounts/"+url.PathEscape(id), token, nil, nil)
}

// doJSON performs one bounded JSON round trip. The bearer token is attached
// only to calls against the configured mail.tm base, only when non-empty.
// Non-2xx responses become typed errors without their bodies; success bodies
// are size-capped and decoded strictly enough to fail closed on truncation.
func (m *mailTM) doJSON(ctx context.Context, op, method, path, token string, reqBody any, out any) error {
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("account: mail.tm %s: cannot encode request: %w", op, err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, m.base+path, body)
	if err != nil {
		return fmt.Errorf("account: mail.tm %s: cannot build request: %w", op, err)
	}
	requestpolicy.ApplyAssessmentUserAgent(req, "")
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return &ProtocolError{Op: op, Err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return &RateLimitError{Op: op, RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"))}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// Drain a bounded prefix so the connection can be reused; the body
		// is never inspected or copied into the error.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return &ProviderError{Op: op, StatusCode: resp.StatusCode}
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxMailTMResponseBytes+1))
	if err != nil {
		return &ProtocolError{Op: op, Err: err}
	}
	if len(raw) > maxMailTMResponseBytes {
		return &ProtocolError{Op: op, Err: fmt.Errorf("response too large (over %d bytes)", maxMailTMResponseBytes)}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return &ProtocolError{Op: op, Err: io.ErrUnexpectedEOF}
		}
		return &ProtocolError{Op: op, Err: ErrProviderDecode}
	}
	return nil
}

func parseRetryAfter(v string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

// selectCandidates filters list summaries by the cheap criteria (exact
// recipient, subject, freshness), dedupes by message ID and returns the
// survivors newest first.
func selectCandidates(summaries []messageSummary, to, subjectContains string, since time.Time) []messageSummary {
	seen := map[string]bool{}
	var out []messageSummary
	for _, s := range summaries {
		if seen[s.ID] {
			continue
		}
		seen[s.ID] = true
		if !summaryMatches(s, to, subjectContains, since) {
			continue
		}
		out = append(out, s)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].CreatedAt.After(out[j-1].CreatedAt); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func summaryMatches(s messageSummary, to, subjectContains string, since time.Time) bool {
	if !since.IsZero() && s.CreatedAt.Before(since) {
		return false
	}
	if subjectContains != "" && !strings.Contains(s.Subject, subjectContains) {
		return false
	}
	return recipientMatches(addressesOf(s.To), to)
}

func messageMatches(m Message, rule MatchRule) bool {
	if !rule.Since.IsZero() && m.Date.Before(rule.Since) {
		return false
	}
	if rule.SubjectContains != "" && !strings.Contains(m.Subject, rule.SubjectContains) {
		return false
	}
	if rule.SubjectCarries != "" && !strings.Contains(strings.ToLower(m.Subject), strings.ToLower(rule.SubjectCarries)) {
		return false
	}
	if rule.FromDomain != "" && !senderDomainMatches(m.From, rule.FromDomain) {
		return false
	}
	return recipientMatches(m.To, rule.To)
}

// senderDomainMatches reports whether the sender address ends with @domain. A relay
// forwards mail while claiming the relay's own domain, so this pins the match to the
// relay instead of trusting a string the target could echo.
func senderDomainMatches(from, domain string) bool {
	from = strings.ToLower(strings.TrimSpace(from))
	domain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(domain), "@"))
	at := strings.LastIndex(from, "@")
	return at >= 0 && at < len(from)-1 && strings.TrimSuffix(from[at+1:], ">") == domain
}

// recipientMatches is an exact, case-insensitive address comparison — never
// a substring match, so aliases like user+tag@ cannot impersonate user@.
func recipientMatches(addrs []string, to string) bool {
	if to == "" {
		return true
	}
	for _, a := range addrs {
		if strings.EqualFold(strings.TrimSpace(a), to) {
			return true
		}
	}
	return false
}

func addressesOf(in []addressJSON) []string {
	out := make([]string, 0, len(in))
	for _, a := range in {
		out = append(out, a.Address)
	}
	return out
}

// randomToken returns a cryptographically random n-character string drawn
// from alphabet. It exists for generated addresses and passwords.
func randomToken(alphabet string, n int) string {
	var b strings.Builder
	b.Grow(n)
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand failing is unrecoverable for credential generation.
		panic(fmt.Sprintf("account: cannot generate random credentials: %v", err))
	}
	for _, c := range buf {
		b.WriteByte(alphabet[int(c)%len(alphabet)])
	}
	return b.String()
}
