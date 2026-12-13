package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// weComMarkdownLimit is the hard cap on a WeCom group robot's markdown content (bytes,
// not characters). It is the tightest limit of all six channels and the main reason
// TruncateBytes exists.
const weComMarkdownLimit = 4096

// weComChannel implements the WeCom group robot.
//
// Platform traits:
//   - Authentication is the key in the URL only, with no signing support -- so the webhook
//     address itself is the whole credential.
//   - markdown content is capped at 4096 **bytes** and an over-long message is rejected
//     outright (not truncated). Chinese is 3 bytes per character, which leaves roughly a
//     thousand characters of body, so the client must truncate.
//   - Rate limited to 20 messages/minute, again handled by client-side rate limiting.
type weComChannel struct{}

func (weComChannel) Kind() string { return KindWeCom }

func (weComChannel) DefaultRatePerMin() int { return 20 }

// WeCom has a single credential, the key in the webhook URL, and no signing support --
// the whole address is the credential, so no other field needs masking.
func (weComChannel) SecretKeys() []string { return []string{"webhook"} }

// WeCom has only the webhook field, which is both destination and credential, so there is
// no "credential left over after changing the address" to speak of.
func (weComChannel) DestinationKeys() []string { return []string{"webhook"} }

func (weComChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("Webhook URL is required")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("invalid Webhook URL: %w", err)
	}
	return nil
}

func (c weComChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	// Chat surface: drop code and mask secrets unconditionally (safetext.go).
	m = sanitizeMessage(m, channelSecrets(cfg, c), true)
	// A digest batch can be long (50 items x one line each + prefix) and 4096 bytes is
	// easily exceeded. Truncating here rather than letting the platform complain: a
	// rejection loses the entire batch, while truncation at least delivers the first
	// items.
	content, kept := markdownBody(m, weComMarkdownLimit)
	payload := map[string]any{
		"msgtype":  "markdown",
		"markdown": map[string]any{"content": content},
	}
	raw, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload)
	if err != nil {
		return 0, err
	}
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("failed to parse the WeCom response: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		// 45009 is "API call frequency exceeded" -- the platform's rate-limit window
		// rolls, so backing off and retrying does work, hence explicitly retryable.
		// Reaching this means the client rate_per_min is configured too aggressively;
		// the retry is only a backstop, the real fix is lowering this channel's rate
		// limit.
		if res.ErrCode == 45009 {
			return 0, fmt.Errorf("WeCom rate limited %d: %s", res.ErrCode, res.ErrMsg)
		}
		// 93000 is an invalid webhook key -- a permanent failure, a retry will not heal it.
		return 0, Permanent(fmt.Errorf("WeCom returned error %d: %s", res.ErrCode, res.ErrMsg))
	}
	return kept, nil
}
