package scannerparse

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string    `json:"id"`
	Name                 string    `json:"name"`
	ShortDescription     sarifText `json:"shortDescription"`
	FullDescription      sarifText `json:"fullDescription"`
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties struct {
		Tags     []string `json:"tags"`
		Severity string   `json:"severity"`
	} `json:"properties"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifPhysical struct {
	ArtifactLocation struct {
		URI string `json:"uri"`
	} `json:"artifactLocation"`
	Region struct {
		StartLine   int `json:"startLine"`
		StartColumn int `json:"startColumn"`
	} `json:"region"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifLog struct {
	Runs []sarifRun `json:"runs"`
}

// ParseSARIF parses SARIF 2.1.0: level maps to severity, with the rule's
// defaultConfiguration as fallback.
func ParseSARIF(data []byte) ([]Finding, error) {
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		return nil, fmt.Errorf("sarif: %w", err)
	}
	var findings []Finding
	for _, run := range log.Runs {
		source := strings.TrimSpace(run.Tool.Driver.Name)
		if source == "" {
			source = "sarif"
		}
		rules := map[string]*sarifRule{}
		for i := range run.Tool.Driver.Rules {
			r := &run.Tool.Driver.Rules[i]
			if r.ID != "" {
				rules[r.ID] = r
			}
			if r.Name != "" {
				if _, exists := rules[r.Name]; !exists {
					rules[r.Name] = r
				}
			}
		}
		for _, result := range run.Results {
			// TR-22: level "none" is an explicit non-finding; drop it.
			level := strings.ToLower(strings.TrimSpace(result.Level))
			if level == "" {
				if rule := rules[result.RuleID]; rule != nil {
					level = strings.ToLower(strings.TrimSpace(rule.DefaultConfiguration.Level))
				}
			}
			if level == "none" {
				continue
			}
			findings = append(findings, sarifFinding(result, rules[result.RuleID], source))
		}
	}
	return findings, nil
}

func sarifFinding(result sarifResult, rule *sarifRule, source string) Finding {
	ruleID := result.RuleID
	if ruleID == "" && rule != nil {
		ruleID = rule.ID
	}
	level := result.Level
	if level == "" && rule != nil {
		level = rule.DefaultConfiguration.Level
	}
	severity := sarifSeverity(level)
	if level == "" && rule != nil && rule.Properties.Severity != "" {
		severity = normalizeSeverity(rule.Properties.Severity)
	}

	title := ruleID
	var tags []string
	if rule != nil {
		switch {
		case rule.ShortDescription.Text != "":
			title = rule.ShortDescription.Text
		case rule.FullDescription.Text != "":
			title = rule.FullDescription.Text
		case rule.Name != "":
			title = rule.Name
		}
		tags = rule.Properties.Tags
	}

	loc := ""
	for _, l := range result.Locations {
		uri := l.PhysicalLocation.ArtifactLocation.URI
		if uri == "" {
			continue
		}
		loc = uri
		if l.PhysicalLocation.Region.StartLine > 0 {
			loc += ":" + strconv.Itoa(l.PhysicalLocation.Region.StartLine)
			if l.PhysicalLocation.Region.StartColumn > 0 {
				loc += ":" + strconv.Itoa(l.PhysicalLocation.Region.StartColumn)
			}
		}
		break
	}

	evidence := result.Message.Text
	if evidence == "" {
		evidence = loc
	}
	return Finding{
		Source:      source,
		RuleID:      ruleID,
		Title:       title,
		Severity:    severity,
		Description: result.Message.Text,
		URL:         loc,
		Evidence:    evidence,
		Tags:        tags,
	}
}

func sarifSeverity(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "note":
		return "low"
	case "none", "":
		// TR-22: a missing level defaults to info, never medium. (Results
		// explicitly at "none" are filtered before this point.)
		return "info"
	default:
		return "unknown"
	}
}
