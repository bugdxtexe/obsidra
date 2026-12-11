package scannerparse

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// tagList accepts both nuclei tag encodings: a JSON list of strings and
// the comma-separated string nuclei usually emits.
type tagList []string

func (t *tagList) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*t = nil
		return nil
	}
	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		*t = arr
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		if strings.TrimSpace(s) == "" {
			*t = nil
			return nil
		}
		parts := strings.Split(s, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		*t = out
		return nil
	}
	return fmt.Errorf("tags: neither string nor list")
}

type nucleiInfo struct {
	Name        string  `json:"name"`
	Severity    string  `json:"severity"`
	Description string  `json:"description"`
	Tags        tagList `json:"tags"`
}

type nucleiLine struct {
	TemplateID  string     `json:"template-id"`
	Host        string     `json:"host"`
	MatchedAt   string     `json:"matched-at"`
	URL         string     `json:"url"`
	CurlCommand string     `json:"curl-command"`
	Info        nucleiInfo `json:"info"`
}

// ParseNucleiJSONL parses nuclei's JSON-lines output (one object per
// line). Blank lines are skipped, and a malformed line is skipped too;
// an error is returned only when every non-blank line failed to parse.
func ParseNucleiJSONL(data []byte) ([]Finding, error) {
	findings, _, err := ParseNucleiJSONLReport(data)
	return findings, err
}

// ParseNucleiJSONLReport is ParseNucleiJSONL plus the count of malformed
// lines that were skipped (TR-22): a partially corrupt nuclei file must
// surface how much evidence was dropped instead of looking complete.
func ParseNucleiJSONLReport(data []byte) ([]Finding, int, error) {
	var findings []Finding
	var firstErr error
	nonBlank := 0
	skipped := 0
	for i, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		nonBlank++
		var entry nucleiLine
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			skipped++
			if firstErr == nil {
				firstErr = fmt.Errorf("nuclei line %d: %w", i+1, err)
			}
			continue
		}
		findings = append(findings, nucleiFinding(entry))
	}
	if nonBlank > 0 && len(findings) == 0 && firstErr != nil {
		return nil, skipped, firstErr
	}
	return findings, skipped, nil
}

// curlAuthorizationRe matches an Authorization header (optionally quoted or
// Bearer/Basic-prefixed) inside a recorded curl command (TR-22 evidence).
var curlAuthorizationRe = regexp.MustCompile(`(?i)(authorization\s*:\s*)(?:bearer|basic|token)?\s*[^\s"']+`)

// redactCurlCommand strips credential values from a nuclei curl-command
// before it is stored as finding evidence.
func redactCurlCommand(cmd string) string {
	return curlAuthorizationRe.ReplaceAllString(cmd, "${1}[REDACTED]")
}

func nucleiFinding(e nucleiLine) Finding {
	location := e.MatchedAt
	if location == "" {
		location = e.URL
	}
	host, port := splitHostPort(e.Host)
	if location != "" {
		if u, err := url.Parse(location); err == nil {
			if host == "" {
				host = u.Hostname()
			}
			if port == 0 {
				if p := u.Port(); p != "" {
					port, _ = strconv.Atoi(p)
				} else if u.Scheme == "https" {
					port = 443
				} else if u.Scheme == "http" {
					port = 80
				}
			}
		}
	}
	title := e.Info.Name
	if title == "" {
		title = e.TemplateID
	}
	return Finding{
		Source:      "nuclei",
		RuleID:      e.TemplateID,
		Title:       title,
		Severity:    normalizeSeverity(e.Info.Severity),
		Description: e.Info.Description,
		URL:         location,
		Host:        host,
		Port:        port,
		Evidence:    redactCurlCommand(e.CurlCommand),
		Tags:        []string(e.Info.Tags),
	}
}
