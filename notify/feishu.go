package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// feishuChannel implements the Feishu (including Lark) custom robot using interactive
// cards.
//
// Platform traits:
//   - The signing algorithm is **different** from DingTalk's and is very easy to get
//     wrong, see the feishuSign comment.
//   - Like DingTalk it hides business errors inside an HTTP 200 body (code != 0).
//   - The card header supports colour templates, so the severity can drive the colour and
//     the reader sees how serious a message is at a glance in the message list.
type feishuChannel struct{}

func (feishuChannel) Kind() string { return KindFeishu }

// A Feishu custom robot allows about 5 requests/second, i.e. 100 per minute.
func (feishuChannel) DefaultRatePerMin() int { return 100 }

// The final segment of the webhook URL is the bot's unique identifier and is a credential.
func (feishuChannel) SecretKeys() []string { return []string{"webhook", "secret"} }

// Likewise: changing the webhook address must be accompanied by a fresh statement about
// the signature secret for the new address.
func (feishuChannel) DestinationKeys() []string { return []string{"webhook"} }

func (feishuChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("Webhook URL is required")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("invalid Webhook URL: %w", err)
	}
	return nil
}

func (c feishuChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	// Chat surface: drop code and mask secrets unconditionally (safetext.go).
	m = sanitizeMessage(m, channelSecrets(cfg, c), true)
	card, kept := feishuCard(m)
	payload := map[string]any{
		"msg_type": "interactive",
		"card":     card,
	}
	// The signing parameters sit at the same level as the message and only appear when a
	// secret is configured.
	if secret := cfgString(cfg, "secret"); secret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		payload["timestamp"] = ts
		payload["sign"] = feishuSign(ts, secret)
	}
	raw, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload)
	if err != nil {
		return 0, err
	}
	var res struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		// Some versions of the Feishu hook use this set of field names; support both.
		StatusCode    int    `json:"StatusCode"`
		StatusMessage string `json:"StatusMessage"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("failed to parse the Feishu response: %w (%s)", err, snippet(raw))
	}
	if res.Code != 0 {
		return 0, Permanent(fmt.Errorf("Feishu returned error %d: %s", res.Code, res.Msg))
	}
	if res.StatusCode != 0 {
		return 0, Permanent(fmt.Errorf("Feishu returned error %d: %s", res.StatusCode, res.StatusMessage))
	}
	return kept, nil
}

// feishuSign computes the signature following Feishu's official rules.
//
// This is a particular trap: the official sample is
//
//	hmac.new(string_to_sign.encode(), digestmod=sha256)
//
// i.e. **key = timestamp + "\n" + secret, message empty**, not the intuitive
// "key=secret, message=stringToSign" -- which is exactly DingTalk's algorithm. The two
// algorithms are mirror images, and copying the other vendor's implementation always
// fails signature validation (reported as 19021).
func feishuSign(timestamp, secret string) string {
	stringToSign := timestamp + "\n" + secret
	mac := hmac.New(sha256.New, []byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// feishuSeverityTemplate maps a severity to a card header colour template.
// Unknown severities use grey -- not blue, to avoid confusion with low.
func feishuSeverityTemplate(severity string) string {
	switch severity {
	case "critical":
		return "red"
	case "high":
		return "orange"
	case "medium":
		return "yellow"
	case "low":
		return "blue"
	default:
		return "grey"
	}
}

// feishuMaxCardBytes is a conservative cap on card content. Feishu limits card size and
// rejects the whole message when it is exceeded; this value sits clearly below the
// official limit and also accounts for the JSON wrapper overhead.
const feishuMaxCardBytes = 24000

// feishuCard builds the interactive card and returns it along with the **number of items
// actually written**. kept is used the same way as markdownBody's: only items that really
// made it into the card may be marked delivered.
func feishuCard(m Message) (map[string]any, int) {
	elements := []any{}
	kept := 0
	if m.Batch {
		// Pack whole items first, then build the header: the header has to say "the
		// remaining N continue in the next message", and N must come from how many items
		// actually fit.
		kept = packItemCount(m.Items, feishuMaxCardBytes, markdownReservedBytes, "", byteSize, func(it Item, idx int) string {
			return feishuBatchLine(it, idx+1)
		})
		items := m.Items[:kept]
		elements = append(elements, feishuMarkdownDiv(markdownBatchIntro(m, items, len(m.Items))))
		for i, it := range items {
			elements = append(elements, feishuMarkdownDiv(feishuBatchLine(it, i+1)))
		}
		if m.HomeURL != "" {
			elements = append(elements, feishuButton("View all in the platform", m.HomeURL))
		}
	} else if len(m.Items) > 0 {
		kept = 1
		it := m.Items[0]
		elements = append(elements, feishuMarkdownDiv(feishuItemLines(it)))
		if it.DetailURL != "" {
			elements = append(elements, feishuButton("View details", it.DetailURL))
		}
	}

	card := map[string]any{
		"config":   map[string]any{"wide_screen_mode": true},
		"header":   map[string]any{"title": map[string]any{"tag": "plain_text", "content": markdownTitle(m)}},
		"elements": elements,
	}
	if len(m.Items) > 0 {
		card["header"].(map[string]any)["template"] = feishuSeverityTemplate(m.Items[0].Severity)
	}
	return card, kept
}

func feishuMarkdownDiv(content string) map[string]any {
	return map[string]any{"tag": "div", "text": map[string]any{"tag": "lark_md", "content": content}}
}

func feishuButton(label, url string) map[string]any {
	return map[string]any{
		"tag": "action",
		"actions": []any{map[string]any{
			"tag":  "button",
			"text": map[string]any{"tag": "lark_md", "content": label},
			"url":  url,
			"type": "primary",
		}},
	}
}

// feishuItemLines renders the lark_md body for a single finding.
//
// lark_md is the same family as markdown and also parses links and emphasis, so every
// externally supplied field goes through markdownText (flatten plus escape) -- otherwise a
// single finding title could become a clickable external link inside Feishu.
func feishuItemLines(it Item) string {
	out := fmt.Sprintf("**%s**", withBadge(it.Severity, markdownText(it.Title(), 0), "%s · %s"))
	if it.IsProgram() {
		for _, line := range programBody(it) {
			out += "\n" + markdownText(line, 0)
		}
		// The back-link is the card's button; the platform page has no button, so it is a link
		// in the text.
		if label, link := programPageLink(it); link != "" {
			out += fmt.Sprintf("\n[%s](%s)", markdownEscape(label), link)
		}
		return out
	}
	if it.IsStatusChange() {
		out += fmt.Sprintf("\n**Status change**: %s -> %s",
			markdownText(StatusLabel(it.FromStatus), 0), markdownText(StatusLabel(it.ToStatus), 0))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		out += fmt.Sprintf("\n**Type**: %s", markdownText(it.VulnClass, 0))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		out += fmt.Sprintf("\n**Assets**: %s", markdownText(a, 0))
	}
	if it.Summary != "" {
		if s := markdownText(it.Summary, maxSummaryRunes); s != "" {
			out += fmt.Sprintf("\n**Summary**: %s", s)
		}
	}
	return out
}

// feishuBatchLine renders one entry in a digest card.
func feishuBatchLine(it Item, index int) string {
	line := fmt.Sprintf("**%d. %s**", index, withBadge(it.Severity, markdownText(it.Title(), 0), "%s · %s"))
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		line += " - " + markdownText(a, 0)
	}
	return line
}
