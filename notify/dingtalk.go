package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// dingTalkChannel implements the DingTalk custom robot.
//
// Platform traits (which drove the implementation choices here):
//   - One robot is limited to 20 messages/minute and over-sending is silently dropped
//     (HTTP may still answer 200), so rate limiting has to happen on the client, see
//     DefaultRatePerMin.
//   - Security settings are one of three: signature / custom keyword / IP allowlist.
//     Signing is the only option that does not depend on message content, so only signing
//     is supported (a bare webhook with none of the three also works).
//   - Both success and failure return HTTP 200 and are told apart by errcode in the body
//     -- not checking errcode records a failed delivery as successful.
type dingTalkChannel struct{}

func (dingTalkChannel) Kind() string { return KindDingTalk }

func (dingTalkChannel) DefaultRatePerMin() int { return 20 }

// The DingTalk webhook URL carries the access_token and is itself a credential, so it is
// masked as a whole.
func (dingTalkChannel) SecretKeys() []string { return []string{"webhook", "secret"} }

// The destination is the DingTalk webhook URL itself; changing the address must be
// accompanied by a fresh statement about the signature secret for the new address.
func (dingTalkChannel) DestinationKeys() []string { return []string{"webhook"} }

func (dingTalkChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("Webhook URL is required")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("invalid Webhook URL: %w", err)
	}
	return nil
}

// Send delivers one message. With a back-link and a single item it uses ActionCard (with
// a button), otherwise markdown.
func (c dingTalkChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	hook := cfgString(cfg, "webhook")
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	endpoint, err := dingTalkSignedURL(hook, cfgString(cfg, "secret"), time.Now())
	if err != nil {
		return 0, Permanent(err)
	}

	// Chat surface: drop code and mask secrets unconditionally (safetext.go).
	m = sanitizeMessage(m, channelSecrets(cfg, c), true)
	title := markdownTitle(m)
	// DingTalk markdown has no documented byte limit, but a protective one is still
	// applied so an abnormally bloated evidence field cannot blow up the request.
	text, kept := markdownBody(m, 20000)

	var payload any
	if !m.Batch && len(m.Items) == 1 && m.Items[0].DetailURL != "" {
		payload = map[string]any{
			"msgtype": "actionCard",
			"actionCard": map[string]any{
				"title":          title,
				"text":           text,
				"btnOrientation": "0",
				"singleTitle":    "View details",
				"singleURL":      m.Items[0].DetailURL,
			},
		}
	} else {
		payload = map[string]any{
			"msgtype":  "markdown",
			"markdown": map[string]any{"title": title, "text": text},
		}
	}

	raw, err := doJSON(ctx, "POST", endpoint, nil, payload)
	if err != nil {
		return 0, err
	}
	// DingTalk hides business errors inside a 200 response.
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("failed to parse the DingTalk response: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		// 301000 is a signature failure and 310000 a keyword mismatch -- both are
		// configuration errors, so a retry will not heal them.
		return 0, Permanent(fmt.Errorf("DingTalk returned error %d: %s", res.ErrCode, res.ErrMsg))
	}
	return kept, nil
}

// dingTalkSignedURL appends the timestamp and sign parameters to a webhook following the
// official signing rules.
//
// Rule: the string to sign is timestamp + "\n" + secret, the HMAC-SHA256 **key is also
// the secret**, and the result is base64-encoded then URL-encoded. timestamp is in
// milliseconds. An empty secret returns the URL untouched, to support robots without
// signing enabled.
func dingTalkSignedURL(hook, secret string, now time.Time) (string, error) {
	if secret == "" {
		return hook, nil
	}
	ts := strconv.FormatInt(now.UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "\n" + secret))
	sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	u, err := url.Parse(hook)
	if err != nil {
		// Do not propagate err: url.Parse's error text contains the full address
		// (including the access_token).
		return "", fmt.Errorf("failed to parse the Webhook URL: %s", redactRequestTarget(hook))
	}
	q := u.Query()
	q.Set("timestamp", ts)
	q.Set("sign", sign)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// validateHTTPURL checks that the address is usable, that the scheme is supported, and
// that a literal IP target is not internal.
//
// Two details matter:
//
//  1. **Error messages must be redacted**. url.Parse itself returns a *url.Error whose
//     Error() carries the **full original address**, and in these vendors' case the
//     address embeds a credential (DingTalk access_token, WeCom key, Telegram bot token,
//     Feishu hook id). This used to `return err` directly, so a "bad address format" error
//     leaked the credential into the test endpoint's 400 response, the last_error stored
//     for every delivery, the server log and the delivery history API.
//
//  2. **A literal IP is judged internal right away**, while hostnames are left for the
//     dial phase (blockInternalDial is the point where it finally takes effect and also
//     covers DNS rebinding). Doing it here means the person saving the configuration gets
//     the hint immediately instead of waiting for the first failed delivery.
//
// Restricting schemes is defensive: file:///gopher:// and friends make http.Client behave
// unexpectedly (they are already blocked by the scheme check, but there is no reason to
// leave that surface open).
func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("cannot parse the address (%s)", redactRequestTarget(raw))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("only http/https is supported, got %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("missing host name")
	}
	// IN-19: a non-loopback http URL carrying credentials would send them in
	// cleartext. (Loopback http is the local-dev/self-hosted case and stays
	// allowed; the dial guard still applies on top.)
	if strings.EqualFold(u.Scheme, "http") && !isLoopbackHost(u.Hostname()) && urlHasCredentials(u) {
		return fmt.Errorf("https is required: this address carries credentials and sending them over cleartext http to a non-loopback host would expose them")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		if blocked, env := blockedDialIP(ip); blocked {
			if env == AllowPrivateTargetsEnv {
				return fmt.Errorf("refusing to deliver to a private-network address %s (if delivering to an internal service is really intended, set %s=1)", ip, AllowPrivateTargetsEnv)
			}
			return fmt.Errorf("refusing to deliver to a loopback/link-local address %s (if delivering to a local service is really intended, set %s=1)", ip, AllowLocalTargetsEnv)
		}
	}
	return nil
}
