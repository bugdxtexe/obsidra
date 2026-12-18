package db

import "testing"

// AF-05 regression: short abbreviations in the intent-class signal list must match whole
// tokens, never the tail of an ordinary word ("source" -> command-injection, "operator" ->
// account-takeover). The planner writes free-form summaries and often omits vuln_class, so
// these derived classes drive the frontier's expected-value prior.
func TestIntentClassSignalsRespectTokenBoundaries(t *testing.T) {
	cases := []struct{ summary, want string }{
		// Reported false positives: benign recon must stay unknown.
		{"Inspect the source maps and JS bundles for API endpoints", ""},
		{"Map the operator console routes", ""},
		{"Review the code generator and report generator endpoints", ""},
		{"Check the resource hints and workforce commerce pages", ""},
		{"Look at the selfish shelfing calculator", ""},

		// Intended abbreviations still derive their class when they stand as their own token.
		{"Test for RCE in the upload handler", "command-injection"},
		{"Look for ATO via the password reset flow", "account-takeover"},
		{"Probe LFI in the download endpoint", "path-traversal"},
		{"Verify the SSRF through the URL fetcher", "ssrf"},
		{"Check XSS in the comment body", "xss"},
		{"Test SQLi in the search parameter", "sqli"},
		{"Verify the JWT signature handling", "jwt-weakness"},
		{"Check CSRF on the email change form", "csrf"},
		{"Confirm SSTI in the template renderer", "ssti"},
		{"Verify XXE in the XML parser", "xxe"},
		{"Review CORS on the API origin", "cors"},
		{"Check for TOCTOU in the redemption flow", "race-condition"},
		{"Look for request smuggling via CL.TE desync", "request-smuggling"},
		{"Check privesc through the admin role", "privilege-escalation"},
		{"Test the avatar file upload for a webshell", "file-upload"},
		{"Probe mass assignment on the profile update JSON body", "mass-assignment"},
		{"Check for remote code execution in the importer", "command-injection"},
		{"Search for SQL injection in the product search parameter", "sqli"},
	}
	for _, c := range cases {
		if got := IntentClassFromSummary(c.summary); got != c.want {
			t.Errorf("IntentClassFromSummary(%q) = %q, want %q", c.summary, got, c.want)
		}
	}
}
