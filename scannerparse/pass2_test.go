package scannerparse

import (
	"strings"
	"testing"
)

// TR-22: skipped nuclei lines must be surfaced, not swallowed silently.
func TestNucleiSkippedLinesSurfaced(t *testing.T) {
	data := []byte(strings.Join([]string{
		`{"template-id":"t1","host":"a.example","info":{"name":"One","severity":"high"}}`,
		`{bad json`,
		`{"template-id":"t2","host":"b.example","info":{"name":"Two","severity":"low"}}`,
		`{also bad`,
		``,
	}, "\n"))
	findings, skipped, err := ParseNucleiJSONLReport(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("findings=%d, want 2", len(findings))
	}
	if skipped != 2 {
		t.Fatalf("skipped=%d, want 2", skipped)
	}
}

// TR-22: nuclei curl evidence must not embed Authorization credentials.
func TestNucleiCurlEvidenceRedactsAuthorization(t *testing.T) {
	data := []byte(`{"template-id":"t1","host":"a.example","matched-at":"https://a.example/x","curl-command":"curl -H \"Authorization: Bearer SUPERSECRETTOKEN\" https://a.example/x","info":{"name":"One","severity":"high"}}`)
	findings, err := ParseNucleiJSONL(data)
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings=%d err=%v", len(findings), err)
	}
	if strings.Contains(findings[0].Evidence, "SUPERSECRETTOKEN") {
		t.Fatalf("evidence leaks Authorization secret: %q", findings[0].Evidence)
	}
	if !strings.Contains(findings[0].Evidence, "REDACTED") {
		t.Fatalf("evidence should carry a redaction marker: %q", findings[0].Evidence)
	}
}

// TR-22: SARIF results with level "none" are not findings, and a missing
// level defaults to info — not medium.
func TestSARIFNoneIgnoredAndDefaultInfo(t *testing.T) {
	data := []byte(`{"runs":[{"tool":{"driver":{"name":"x","rules":[
		{"id":"r1","defaultConfiguration":{"level":"none"}},
		{"id":"r2"}]}},
		"results":[
			{"ruleId":"r1","level":"none","message":{"text":"informational only"}},
			{"ruleId":"r2","message":{"text":"no level anywhere"}}
		]}]}`)
	findings, err := ParseSARIF(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings=%d, want 1 (level none ignored): %+v", len(findings), findings)
	}
	if findings[0].Severity != "info" {
		t.Fatalf("missing level severity=%q, want info", findings[0].Severity)
	}
}

// TR-22: a port with no state element is not "open", and vuln scripts on
// non-open ports must not become findings.
func TestNmapMissingStateNotOpenAndVulnGating(t *testing.T) {
	data := []byte(`<nmaprun>
<host>
<address addr="192.0.2.1" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
<port protocol="tcp" portid="443"><service name="https"/><script id="vuln-cve2021" output="VULNERABLE CVE-2021-1234"/></port>
<port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/><script id="vuln-ssh" output="VULNERABLE"/></port>
<port protocol="tcp" portid="8080"><state state="open"/><service name="http"/><script id="vuln-open" output="VULNERABLE CVE-2024-9999 CVSS: 9.8"/></port>
</ports>
</host>
</nmaprun>`)
	assets, findings, err := ParseNmapXML(data)
	if err != nil {
		t.Fatal(err)
	}
	ports := map[int]bool{}
	for _, a := range assets {
		ports[a.Port] = true
	}
	if !ports[80] || !ports[8080] {
		t.Fatalf("open ports missing from assets: %+v", assets)
	}
	if ports[443] || ports[22] {
		t.Fatalf("stateless/closed port reported as asset: %+v", assets)
	}
	if len(findings) != 1 || findings[0].RuleID != "vuln-open" {
		t.Fatalf("findings=%+v, want only the open-port vuln script", findings)
	}
}
