package scannerparse

import (
	"encoding/xml"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type nmapRun struct {
	XMLName xml.Name   `xml:"nmaprun"`
	Hosts   []nmapHost `xml:"host"`
}

type nmapHost struct {
	Addresses   []nmapAddress  `xml:"address"`
	Hostnames   []nmapHostname `xml:"hostnames>hostname"`
	Ports       []nmapPort     `xml:"ports>port"`
	HostScripts []nmapScript   `xml:"hostscript>script"`
}

type nmapAddress struct {
	Addr string `xml:"addr,attr"`
	Type string `xml:"addrtype,attr"`
}

type nmapHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type nmapPort struct {
	Protocol string       `xml:"protocol,attr"`
	PortID   string       `xml:"portid,attr"`
	State    nmapState    `xml:"state"`
	Service  nmapService  `xml:"service"`
	Scripts  []nmapScript `xml:"script"`
}

type nmapState struct {
	State string `xml:"state,attr"`
}

type nmapService struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr"`
	Version string `xml:"version,attr"`
	Extra   string `xml:"extrainfo,attr"`
}

type nmapScript struct {
	ID     string `xml:"id,attr"`
	Output string `xml:"output,attr"`
}

// ParseNmapXML parses `nmap -oX` output. One Asset is emitted per open
// port (a host with no ports yields a single port-0 asset). Scripts
// whose id contains "vuln" (case-insensitive), on ports or on the host,
// become Findings: a CVSS score in the script output sets the severity,
// otherwise output containing "VULNERABLE" is at least medium, output
// mentioning a CVE is low, and anything else is unknown.
func ParseNmapXML(data []byte) ([]Asset, []Finding, error) {
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, nil, fmt.Errorf("nmap: %w", err)
	}
	var assets []Asset
	var findings []Finding
	for _, host := range run.Hosts {
		addr := nmapHostAddress(host)
		var hostnames []string
		for _, hn := range host.Hostnames {
			if hn.Name != "" {
				hostnames = append(hostnames, hn.Name)
			}
		}
		if addr == "" && len(hostnames) > 0 {
			addr = hostnames[0]
		}
		for _, port := range host.Ports {
			portNum, _ := strconv.Atoi(port.PortID)
			state := strings.ToLower(strings.TrimSpace(port.State.State))
			if state == "" || state == "open" {
				product := strings.TrimSpace(port.Service.Product)
				if extra := strings.TrimSpace(port.Service.Extra); extra != "" {
					if product != "" {
						product += " " + extra
					} else {
						product = extra
					}
				}
				assets = append(assets, Asset{
					Host:      addr,
					Port:      portNum,
					Protocol:  port.Protocol,
					Service:   port.Service.Name,
					Product:   product,
					Version:   port.Service.Version,
					Hostnames: hostnames,
				})
			}
			for _, script := range port.Scripts {
				if f, ok := nmapVulnFinding(script, addr, portNum); ok {
					findings = append(findings, f)
				}
			}
		}
		if len(host.Ports) == 0 && addr != "" {
			assets = append(assets, Asset{Host: addr, Hostnames: hostnames})
		}
		for _, script := range host.HostScripts {
			if f, ok := nmapVulnFinding(script, addr, 0); ok {
				findings = append(findings, f)
			}
		}
	}
	return assets, findings, nil
}

func nmapHostAddress(h nmapHost) string {
	for _, want := range []string{"ipv4", "ipv6"} {
		for _, a := range h.Addresses {
			if strings.EqualFold(a.Type, want) && a.Addr != "" {
				return a.Addr
			}
		}
	}
	for _, a := range h.Addresses {
		if a.Addr != "" {
			return a.Addr
		}
	}
	return ""
}

func nmapVulnFinding(script nmapScript, host string, port int) (Finding, bool) {
	if !strings.Contains(strings.ToLower(script.ID), "vuln") {
		return Finding{}, false
	}
	output := strings.TrimSpace(script.Output)
	return Finding{
		Source:      "nmap",
		RuleID:      script.ID,
		Title:       script.ID,
		Severity:    nmapSeverity(output),
		Description: output,
		Host:        host,
		Port:        port,
		Evidence:    output,
		Tags:        extractCVEs(output),
	}, true
}

// cvssScoreRe matches the score following a CVSS label, e.g. "CVSS: 7.5",
// "CVSS score: 7.5" or "CVSSv3: 9.8". The optional v2/v3 suffix is consumed
// first so its digit is not mistaken for the score.
var cvssScoreRe = regexp.MustCompile(`(?i)cvss(?:\s*v[23])?[^0-9\n]{0,20}([0-9]+(?:\.[0-9]+)?)`)

func parseCVSSScore(text string) (float64, bool) {
	m := cvssScoreRe.FindStringSubmatch(text)
	if m == nil {
		return 0, false
	}
	score, err := strconv.ParseFloat(m[1], 64)
	if err != nil || score < 0 || score > 10 {
		return 0, false
	}
	return score, true
}

func nmapSeverity(output string) string {
	if score, ok := parseCVSSScore(output); ok {
		return severityFromCVSS(score)
	}
	if strings.Contains(strings.ToUpper(output), "VULNERABLE") {
		return "medium"
	}
	if len(extractCVEs(output)) > 0 {
		return "low"
	}
	return "unknown"
}
