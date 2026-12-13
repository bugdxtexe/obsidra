package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"text/template"
	"time"
)

// webhookChannel is the generic webhook adapter: user-defined URL, method, headers and JSON
// template. Its existence means this feature does not need a separate implementation for
// Slack / Mattermost / Discord / in-house systems -- all of those can be covered by one
// configurable template.
type webhookChannel struct{}

func (webhookChannel) Kind() string { return KindWebhook }

// A generic webhook has no official limit, so 0 means no default rate limit; the user
// configures one according to what the peer can take.
func (webhookChannel) DefaultRatePerMin() int { return 0 }

// Mask url and headers: the target address itself often carries a token and custom headers
// usually hold authentication credentials, and both appear in API responses, so both must
// be blocked.
// The cost is that editing one header requires refilling the whole header set (a masked
// value is interpreted as "keep the stored value") -- a deliberate trade-off: type it once
// more rather than echo credentials to the browser.
func (webhookChannel) SecretKeys() []string { return []string{"url", "headers"} }

// The destination is url. Changing url must be accompanied by a fresh statement about
// headers -- otherwise the original Authorization header would be sent verbatim to the new
// address, which is the main masking-bypass path.
func (webhookChannel) DestinationKeys() []string { return []string{"url"} }

// webhookDefaultTemplate is the fallback request body when no template is filled in: a
// straightforward JSON structure that covers the vast majority of "take one JSON blob and
// store it" in-house receivers.
const webhookDefaultTemplate = `{
  "title": {{json .Title}},
  "batch": {{.Batch}},
  "count": {{.Count}},
  "items": [
{{- range $i, $it := .Items}}
{{- if $i}},{{end}}
{{- if $it.IsProgram}}
    {
      "kind": {{json $it.Kind}},
      "name": {{json $it.Name}},
      "severity": {{json $it.Severity}},
      "summary": {{json $it.Summary}},
      "program": {{json $it.Program}},
      "platform": {{json $it.Platform}},
      "program_url": {{json $it.ProgramURL}},
      "detail_url": {{json $it.DetailURL}}
    }
{{- else}}
    {
      "finding_id": {{$it.FindingID}},
      "name": {{json $it.Name}},
      "vulnclass": {{json $it.VulnClass}},
      "severity": {{json $it.Severity}},
      "summary": {{json $it.Summary}},
      "assets": {{json $it.Assets}},
      "detail_url": {{json $it.DetailURL}}
    }
{{- end}}
{{- end}}
  ]
}`

// webhookTemplateData is the context exposed to user templates.
type webhookTemplateData struct {
	Title   string
	Batch   bool
	Count   int
	Items   []webhookItem
	HomeURL string
	// SentAt is the time of this delivery (RFC3339), for the receiver to record.
	SentAt string
}

type webhookItem struct {
	FindingID     int64
	Name          string
	VulnClass     string
	Severity      string
	SeverityLabel string
	Summary       string
	Assets        []string
	DetailURL     string
	FromStatus    string
	ToStatus      string
	// StatusLabel is the human-readable description of the status change, such as
	// "Pending -> Fixed"; empty when this is not a status change.
	StatusLabel string
	// Kind is the event kind. The rest describe a bounty program alert, where Name and
	// Summary already hold the headline and asset lines; IsProgram lets a template branch
	// without comparing kinds, because the context deliberately has no methods.
	Kind       string
	IsProgram  bool
	Program    string
	Platform   string
	ProgramURL string
}

func (webhookChannel) Validate(cfg map[string]any) error {
	raw := cfgString(cfg, "url")
	if raw == "" {
		return errors.New("target URL is required")
	}
	if err := validateHTTPURL(raw); err != nil {
		return fmt.Errorf("invalid target URL: %w", err)
	}
	// IN-19: custom headers on a generic webhook are where credentials live
	// (Authorization, X-Api-Key, …). Over cleartext http to a non-loopback
	// host they would be exposed, so any configured header requires https.
	if headers := cfgMap(cfg, "headers"); len(headers) > 0 {
		if err := requireHTTPSForNonLoopback(raw, "webhook with custom headers"); err != nil {
			return err
		}
	}
	if m := strings.ToUpper(cfgString(cfg, "method")); m != "" && m != http.MethodGet && m != http.MethodPost && m != http.MethodPut && m != http.MethodPatch {
		return fmt.Errorf("unsupported method %s (allowed: GET/POST/PUT/PATCH)", m)
	}
	if tpl := cfgString(cfg, "body_template"); tpl != "" {
		if _, err := parseWebhookTemplate(tpl); err != nil {
			return fmt.Errorf("request body template syntax error: %w", err)
		}
	}
	return nil
}

func (c webhookChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	method := strings.ToUpper(cfgString(cfg, "method"))
	if method == "" {
		method = http.MethodPost
	}

	// GET carries no request body: squeezing the content into the query string is beyond
	// what a template can express and does not match GET semantics, so GET only suits
	// receivers of the "a hit triggers a hook" kind.
	var payload any
	if method != http.MethodGet {
		// Mask-only: the receiver is the operator's own service and code
		// evidence in the summary is legitimate payload; credentials still
		// never leave (safetext.go).
		m = sanitizeMessage(m, channelSecrets(cfg, c), false)
		body, err := renderWebhookBody(cfgString(cfg, "body_template"), m)
		if err != nil {
			return 0, Permanent(err)
		}
		// The template renders JSON in string form; converting it to json.RawMessage sends
		// it verbatim and avoids a second round of escaping wrapping the user's carefully
		// built structure inside a JSON string.
		if !json.Valid([]byte(body)) {
			return 0, Permanent(errors.New("the request body template did not render to valid JSON"))
		}
		payload = json.RawMessage(body)
	}

	headers := cfgMap(cfg, "headers")
	if ct := cfgString(cfg, "content_type"); ct != "" {
		// Overriding is allowed, but applied after headers so explicit configuration wins.
		if headers == nil {
			headers = map[string]string{}
		}
		headers["Content-Type"] = ct
	}
	if _, err := doJSON(ctx, method, cfgString(cfg, "url"), headers, payload); err != nil {
		return 0, err
	}
	// A generic webhook does not truncate the body (the receiver is the user's own service
	// and the size is up to body_template), so the whole batch counts as delivered.
	return len(m.Items), nil
}

// renderWebhookBody renders the request body with the user template (or the default one).
func renderWebhookBody(tpl string, m Message) (string, error) {
	if strings.TrimSpace(tpl) == "" {
		tpl = webhookDefaultTemplate
	}
	t, err := parseWebhookTemplate(tpl)
	if err != nil {
		return "", fmt.Errorf("request body template syntax error: %w", err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, newWebhookTemplateData(m)); err != nil {
		return "", fmt.Errorf("failed to render the request body template: %w", err)
	}
	return buf.String(), nil
}

// parseWebhookTemplate parses the template.
//
// missingkey=zero makes a missing map key render as a zero value instead of an error -- but
// the context in this file is a struct, so the main effect is that ranging over an empty
// .Items does not fail. What really needs guarding is .Items being nil.
func parseWebhookTemplate(tpl string) (*template.Template, error) {
	return template.New("body").Funcs(webhookTemplateFuncs).Option("missingkey=zero").Parse(tpl)
}

// webhookTemplateFuncs are the helper functions exposed to templates.
var webhookTemplateFuncs = template.FuncMap{
	// json serialises any value as JSON.
	//
	// This function is not a nicety but a necessity: without it a user could only write
	// {{.Title}} and interpolate directly, and any quote or newline in a finding title
	// would stop the whole request body from being valid JSON -- the receiver would reject
	// it, and the error would say "JSON parse failure", giving no hint that the cause is a
	// quote inside a title.
	"json": func(v any) (string, error) {
		raw, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	},
	// jsons embeds a JSON fragment inside another JSON string value (one level of string
	// escaping).
	"jsons": func(v any) (string, error) {
		raw, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		quoted, err := json.Marshal(string(raw))
		if err != nil {
			return "", err
		}
		// Drop the surrounding quotes: the caller decides whether quotes are wanted.
		return string(quoted[1 : len(quoted)-1]), nil
	},
}

func newWebhookTemplateData(m Message) webhookTemplateData {
	d := webhookTemplateData{
		Title:   markdownTitle(m),
		Batch:   m.Batch,
		Count:   len(m.Items),
		HomeURL: m.HomeURL,
		SentAt:  time.Now().Format(time.RFC3339),
		Items:   make([]webhookItem, 0, len(m.Items)),
	}
	for _, it := range m.Items {
		wi := webhookItem{
			FindingID:     it.FindingID,
			Name:          it.Name,
			VulnClass:     it.VulnClass,
			Severity:      it.Severity,
			SeverityLabel: SeverityLabel(it.Severity),
			Summary:       it.Summary,
			Assets:        append([]string{}, it.Assets...),
			DetailURL:     it.DetailURL,
			FromStatus:    it.FromStatus,
			ToStatus:      it.ToStatus,
			Kind:          it.Kind,
			IsProgram:     it.IsProgram(),
			Program:       it.Program,
			Platform:      it.Platform,
			ProgramURL:    it.ProgramURL,
		}
		if it.IsStatusChange() {
			wi.StatusLabel = StatusLabel(it.FromStatus) + " -> " + StatusLabel(it.ToStatus)
		}
		d.Items = append(d.Items, wi)
	}
	return d
}
