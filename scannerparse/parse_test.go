package scannerparse

import (
	"strings"
	"testing"
)

func TestParseNmapXML(t *testing.T) {
	data := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.94">
  <host>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <hostnames><hostname name="example.com" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx" version="1.24.0" extrainfo="Ubuntu"/>
        <script id="http-vuln-cve2021-41773" output="VULNERABLE:&#10;Apache HTTP Server path traversal&#10;CVE-2021-41773&#10;  CVSS: 7.5"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.49"/>
        <script id="http-title" output="Site Title: Example"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed" reason="reset"/>
        <service name="ssh"/>
      </port>
    </ports>
  </host>
  <host>
    <address addr="192.0.2.11" addrtype="ipv4"/>
    <hostnames><hostname name="db.example.com" type="user"/></hostnames>
    <hostscript>
      <script id="smb-vuln-ms17-010" output="VULNERABLE:&#10;Remote Code Execution vulnerability in Microsoft SMBv1&#10;CVE-2017-0144"/>
    </hostscript>
  </host>
</nmaprun>`)

	assets, findings, err := ParseNmapXML(data)
	if err != nil {
		t.Fatalf("ParseNmapXML: %v", err)
	}
	// 443 + 80 open on host 1, port-0 asset for portless host 2; closed 22 skipped.
	if len(assets) != 3 {
		t.Fatalf("assets = %d, want 3: %+v", len(assets), assets)
	}
	a := assets[0]
	if a.Host != "192.0.2.10" || a.Port != 443 || a.Protocol != "tcp" || a.Service != "https" ||
		a.Product != "nginx Ubuntu" || a.Version != "1.24.0" ||
		len(a.Hostnames) != 1 || a.Hostnames[0] != "example.com" {
		t.Errorf("asset[0] = %+v", a)
	}
	if assets[1].Port != 80 || assets[1].Service != "http" || assets[1].Product != "Apache httpd" || assets[1].Version != "2.4.49" {
		t.Errorf("asset[1] = %+v", assets[1])
	}
	if assets[2].Host != "192.0.2.11" || assets[2].Port != 0 {
		t.Errorf("asset[2] = %+v", assets[2])
	}

	// http-vuln-* (CVSS 7.5 -> high) and hostscript vuln (VULNERABLE, no CVSS -> medium);
	// the non-vuln http-title script is ignored.
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Source != "nmap" || f.RuleID != "http-vuln-cve2021-41773" || f.Severity != "high" ||
		f.Host != "192.0.2.10" || f.Port != 443 || len(f.Tags) != 1 || f.Tags[0] != "CVE-2021-41773" ||
		!strings.Contains(f.Evidence, "VULNERABLE") {
		t.Errorf("finding[0] = %+v", f)
	}
	f = findings[1]
	if f.Source != "nmap" || f.RuleID != "smb-vuln-ms17-010" || f.Severity != "medium" ||
		f.Host != "192.0.2.11" || f.Port != 0 || len(f.Tags) != 1 || f.Tags[0] != "CVE-2017-0144" {
		t.Errorf("finding[1] = %+v", f)
	}
}

func TestParseNmapXMLInvalid(t *testing.T) {
	if _, _, err := ParseNmapXML([]byte("<nmaprun><host>")); err == nil {
		t.Fatal("want error for truncated XML")
	}
}

func TestParseNucleiJSONL(t *testing.T) {
	data := []byte(strings.Join([]string{
		`{"template-id":"cve-2021-41773","info":{"name":"Apache Path Traversal","severity":"critical","description":"RCE via traversal","tags":"cve,apache,kev"},"matched-at":"https://example.com/cgi-bin/.%2e/%2e%2e/%2e%2e/x","host":"example.com","curl-command":"curl -sk https://example.com/x"}`,
		``,
		`{not json`,
		`{"template-id":"xss-reflected","info":{"name":"Reflected XSS","severity":"high","description":"q param reflected","tags":["xss","web"]},"matched-at":"https://example.com:8443/search?q=x","host":"example.com:8443","curl-command":"curl -sk https://example.com:8443/search"}`,
	}, "\n"))

	findings, err := ParseNucleiJSONL(data)
	if err != nil {
		t.Fatalf("ParseNucleiJSONL: %v (bad lines should be skipped)", err)
	}
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Source != "nuclei" || f.RuleID != "cve-2021-41773" || f.Title != "Apache Path Traversal" ||
		f.Severity != "critical" || f.Description != "RCE via traversal" ||
		f.URL != "https://example.com/cgi-bin/.%2e/%2e%2e/%2e%2e/x" ||
		f.Host != "example.com" || f.Port != 443 ||
		f.Evidence != "curl -sk https://example.com/x" ||
		len(f.Tags) != 3 || f.Tags[0] != "cve" || f.Tags[2] != "kev" {
		t.Errorf("finding[0] = %+v", f)
	}
	f = findings[1]
	if f.RuleID != "xss-reflected" || f.Severity != "high" || f.Host != "example.com" || f.Port != 8443 ||
		len(f.Tags) != 2 || f.Tags[0] != "xss" {
		t.Errorf("finding[1] = %+v", f)
	}
}

func TestParseNucleiJSONLAllBad(t *testing.T) {
	if _, err := ParseNucleiJSONL([]byte("{bad\n\n{also bad")); err == nil {
		t.Fatal("want error when all non-blank lines fail")
	}
	findings, err := ParseNucleiJSONL([]byte("\n  \n"))
	if err != nil || len(findings) != 0 {
		t.Fatalf("blank input: findings=%v err=%v, want empty/nil", findings, err)
	}
}

func TestParseSARIF(t *testing.T) {
	data := []byte(`{
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {"name": "semgrep", "rules": [
      {"id": "RULE001", "shortDescription": {"text": "Hardcoded password"}},
      {"id": "RULE002", "name": "weak-crypto", "defaultConfiguration": {"level": "note"},
       "properties": {"tags": ["crypto"]}}
    ]}},
    "results": [
      {"ruleId": "RULE001", "level": "error", "message": {"text": "password literal found"},
       "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/login.go"}, "region": {"startLine": 42, "startColumn": 7}}}]},
      {"ruleId": "RULE002", "message": {"text": "md5 used"},
       "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/hash.go"}, "region": {"startLine": 3}}}]},
      {"ruleId": "RULE999", "level": "warning", "message": {"text": "unknown rule hit"}}
    ]
  }]
}`)

	findings, err := ParseSARIF(data)
	if err != nil {
		t.Fatalf("ParseSARIF: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("findings = %d, want 3: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Source != "semgrep" || f.RuleID != "RULE001" || f.Title != "Hardcoded password" ||
		f.Severity != "high" || f.Description != "password literal found" ||
		f.URL != "src/login.go:42:7" {
		t.Errorf("finding[0] = %+v", f)
	}
	// No result level: rule defaultConfiguration note -> low; title falls back to rule name.
	f = findings[1]
	if f.Title != "weak-crypto" || f.Severity != "low" || f.URL != "src/hash.go:3" ||
		len(f.Tags) != 1 || f.Tags[0] != "crypto" {
		t.Errorf("finding[1] = %+v", f)
	}
	// Unknown rule: title = ruleId, warning -> medium, no location.
	f = findings[2]
	if f.Title != "RULE999" || f.Severity != "medium" || f.URL != "" {
		t.Errorf("finding[2] = %+v", f)
	}
}

func TestParseSARIFInvalid(t *testing.T) {
	if _, err := ParseSARIF([]byte("{nope")); err == nil {
		t.Fatal("want error for invalid JSON")
	}
}

func findDep(t *testing.T, deps []PackageDep, ecosystem, name string) PackageDep {
	t.Helper()
	for _, d := range deps {
		if d.Ecosystem == ecosystem && d.Name == name {
			return d
		}
	}
	t.Fatalf("dep %s/%s not in %+v", ecosystem, name, deps)
	return PackageDep{}
}

func TestParseLockfiles(t *testing.T) {
	files := map[string]string{
		"requirements.txt": "# pinned deps\nrequests==2.31.0\nflask>=3.0\nDjango\nnumpy[extra]==1.26.0; python_version > \"3.8\"\n-r other.txt\n",
		"package-lock.json": `{"name":"app","lockfileVersion":3,` +
			`"packages":{"":{"name":"app","version":"1.0.0"},` +
			`"node_modules/lodash":{"version":"4.17.21"},` +
			`"node_modules/@scope/pkg":{"version":"1.0.0"},` +
			`"node_modules/lodash/node_modules/debug":{"version":"2.6.9"}},` +
			`"dependencies":{"should-not-appear":{"version":"9.9.9"}}}`,
		"go.mod":               "module example.com/app\n\ngo 1.26\n\nrequire github.com/foo/bar v1.2.3\n\nrequire (\n\tgithub.com/baz/qux v2.0.0 // indirect\n\tgithub.com/pkg/errors v0.9.1\n)\n",
		"go.sum":               "github.com/foo/bar v1.2.3 h1:abc=\ngithub.com/foo/bar v1.2.3/go.mod h1:def=\ngithub.com/baz/qux v2.0.0 h1:ghi=\n",
		"Cargo.lock":           "# This file is automatically generated\nversion = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.219\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"anyhow\"\nversion = \"1.0.86\"\n",
		"README.md":            "ignored\n",
		"sub/requirements.txt": "httpx==0.27.0\n",
	}
	deps := ParseLockfiles(files)

	// requirements.txt: ==, >=, bare, extras+marker; option lines skipped.
	if d := findDep(t, deps, "pypi", "requests"); d.Version != "2.31.0" || d.Source != "requirements.txt" {
		t.Errorf("requests = %+v", d)
	}
	if d := findDep(t, deps, "pypi", "flask"); d.Version != "3.0" {
		t.Errorf("flask = %+v", d)
	}
	if d := findDep(t, deps, "pypi", "Django"); d.Version != "" {
		t.Errorf("Django = %+v", d)
	}
	if d := findDep(t, deps, "pypi", "numpy"); d.Version != "1.26.0" {
		t.Errorf("numpy = %+v", d)
	}
	if d := findDep(t, deps, "pypi", "httpx"); d.Source != "sub/requirements.txt" {
		t.Errorf("httpx (nested path key) = %+v", d)
	}

	// package-lock v3 packages (incl. scoped + nested), dependencies ignored.
	if d := findDep(t, deps, "npm", "lodash"); d.Version != "4.17.21" {
		t.Errorf("lodash = %+v", d)
	}
	if d := findDep(t, deps, "npm", "@scope/pkg"); d.Version != "1.0.0" {
		t.Errorf("@scope/pkg = %+v", d)
	}
	if d := findDep(t, deps, "npm", "debug"); d.Version != "2.6.9" {
		t.Errorf("nested debug = %+v", d)
	}
	for _, d := range deps {
		if d.Name == "should-not-appear" {
			t.Errorf("packages should take precedence over dependencies fallback: %+v", d)
		}
	}

	// go.mod: module line plus single and block requires.
	if d := findDep(t, deps, "go", "example.com/app"); d.Version != "" || d.Source != "go.mod" {
		t.Errorf("module line = %+v", d)
	}
	if d := findDep(t, deps, "go", "github.com/foo/bar"); d.Version != "v1.2.3" {
		t.Errorf("github.com/foo/bar = %+v", d)
	}
	if d := findDep(t, deps, "go", "github.com/baz/qux"); d.Version != "v2.0.0" {
		t.Errorf("github.com/baz/qux = %+v", d)
	}
	if d := findDep(t, deps, "go", "github.com/pkg/errors"); d.Version != "v0.9.1" {
		t.Errorf("github.com/pkg/errors = %+v", d)
	}

	// go.sum: duplicate module@version (plain + /go.mod hash lines) deduped to 2.
	goSum := 0
	for _, d := range deps {
		if d.Source == "go.sum" {
			goSum++
		}
	}
	if goSum != 2 {
		t.Errorf("go.sum deps = %d, want 2 (deduped): %+v", goSum, deps)
	}

	// Cargo.lock packages.
	if d := findDep(t, deps, "cargo", "serde"); d.Version != "1.0.219" {
		t.Errorf("serde = %+v", d)
	}
	if d := findDep(t, deps, "cargo", "anyhow"); d.Version != "1.0.86" {
		t.Errorf("anyhow = %+v", d)
	}

	// Total: 5 pypi (incl nested httpx) + 3 npm + 4 go.mod + 2 go.sum + 2 cargo = 16.
	if len(deps) != 16 {
		t.Errorf("total deps = %d, want 16: %+v", len(deps), deps)
	}
}

func TestParsePackageLockDependenciesFallback(t *testing.T) {
	files := map[string]string{
		"package-lock.json": `{"lockfileVersion":1,"dependencies":{` +
			`"express":{"version":"4.18.2","dependencies":{"debug":{"version":"2.6.9"}}},` +
			`"lodash":{"version":"4.17.21"}}}`,
	}
	deps := ParseLockfiles(files)
	if len(deps) != 3 {
		t.Fatalf("deps = %d, want 3: %+v", len(deps), deps)
	}
	if d := findDep(t, deps, "npm", "express"); d.Version != "4.18.2" {
		t.Errorf("express = %+v", d)
	}
	if d := findDep(t, deps, "npm", "debug"); d.Version != "2.6.9" {
		t.Errorf("nested debug = %+v", d)
	}
}
