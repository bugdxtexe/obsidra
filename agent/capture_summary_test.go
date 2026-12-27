package agent

import "testing"

func TestToolResultSummaryUnwrapsUntrustedFenceAndErrorPayload(t *testing.T) {
	fencedErr := "<UNTRUSTED_TARGET_DATA source=\"browser_session\" risk=\"low\">\n" +
		"{\"action\":\"navigate\",\"error\":\"the engine could not load the page\"}\n" +
		"</UNTRUSTED_TARGET_DATA>"
	if got := toolResultSummary(fencedErr, true, 200); got != "the engine could not load the page" {
		t.Fatalf("fenced error summary = %q", got)
	}
	fencedOK := "<UNTRUSTED_TARGET_DATA source=\"traffic_get\" risk=\"low\">\n" +
		"first body line\nsecond body line\n</UNTRUSTED_TARGET_DATA>"
	if got := toolResultSummary(fencedOK, false, 200); got != "first body line" {
		t.Fatalf("fenced success summary = %q", got)
	}
}

func TestToolResultSummarySkipsMarkdownErrorHeading(t *testing.T) {
	out := "### Error\nTypeError: Failed to fetch\n    at https://target.example/app.js:1:2"
	if got := toolResultSummary(out, true, 200); got != "TypeError: Failed to fetch" {
		t.Fatalf("markdown error summary = %q", got)
	}
	if got := toolResultSummary("### Error\n\n### Error\nreal reason", true, 200); got != "real reason" {
		t.Fatalf("repeated heading summary = %q", got)
	}
}

func TestToolResultSummaryPrefersJSONErrorField(t *testing.T) {
	out := `{"action":"open","error":"the browser engine launch failed"}`
	if got := toolResultSummary(out, true, 200); got != "the browser engine launch failed" {
		t.Fatalf("json error summary = %q", got)
	}
	if got := toolResultSummary("plain result\nmore", false, 200); got != "plain result" {
		t.Fatalf("plain summary = %q", got)
	}
}
