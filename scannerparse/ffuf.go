package scannerparse

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ffuf JSON output (`ffuf -of json`): {"command": "...", "results": [
// {"status":200,"length":1234,"words":10,"lines":3,"content-type":"text/html; charset=UTF-8",
//  "duration":123,"resultfile":"","url":"https://example.com/admin","host":"example.com",
//  "position":42,"error":""}, ...]}

type ffufOutput struct {
	Command string `json:"command"`
	Results []struct {
		Status      int    `json:"status"`
		Length      int64  `json:"length"`
		Words       int64  `json:"words"`
		Lines       int64  `json:"lines"`
		ContentType string `json:"content-type"`
		URL         string `json:"url"`
		Host        string `json:"host"`
		Position    int    `json:"position"`
		RedirectLoc string `json:"redirectlocation"`
		Error       string `json:"error"`
	} `json:"results"`
}

// ParseFFUFJSON converts ffuf JSON results into Findings (one per result).
// Fuzzing hits are discovery evidence, so severity stays info unless the
// status is an error class worth a second look (low).
func ParseFFUFJSON(data []byte) ([]Finding, error) {
	var out ffufOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("parse ffuf json: %w", err)
	}
	if out.Results == nil {
		return nil, fmt.Errorf("parse ffuf json: missing \"results\" array")
	}
	findings := make([]Finding, 0, len(out.Results))
	for _, r := range out.Results {
		if strings.TrimSpace(r.URL) == "" {
			continue
		}
		sev := "info"
		if r.Status >= 400 {
			sev = "low"
		}
		host := r.Host
		port := 0
		if h, p := splitHostPort(host); h != "" {
			host, port = h, p
		}
		if u, err := url.Parse(r.URL); err == nil {
			if host == "" {
				host = u.Hostname()
			}
			if port == 0 {
				port = portFromURL(u)
			}
		}
		ev := fmt.Sprintf("status=%d len=%d words=%d lines=%d", r.Status, r.Length, r.Words, r.Lines)
		if r.ContentType != "" {
			ev += " ct=" + r.ContentType
		}
		if r.RedirectLoc != "" {
			ev += " redirect=" + r.RedirectLoc
		}
		findings = append(findings, Finding{

			Source:      "ffuf",
			RuleID:      fmt.Sprintf("ffuf-%d", r.Status),
			Title:       fmt.Sprintf("FFUF %d %s", r.Status, r.URL),
			Severity:    sev,
			Description: "ffuf discovered endpoint",
			URL:         r.URL,
			Host:        host,
			Port:        port,
			Evidence:    ev,
			Tags:        []string{"ffuf"},
		})
	}
	return findings, nil
}

// portFromURL returns the explicit URL port or the scheme default (443/80).
func portFromURL(u *url.URL) int {
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			return n
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return 443
	case "http":
		return 80
	}
	return 0
}

// ParseSubfinderText reads subfinder's plain output (one hostname per line),
// de-duplicated in first-seen order. Lines without a dot (error banners,
// blank lines) are skipped.
func ParseSubfinderText(data string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(data, "\n") {
		host := strings.ToLower(strings.TrimSpace(line))
		if host == "" || strings.HasPrefix(host, "#") || !strings.Contains(host, ".") {
			continue
		}
		if seen[host] {
			continue
		}
		seen[host] = true
		out = append(out, host)
	}
	return out
}
