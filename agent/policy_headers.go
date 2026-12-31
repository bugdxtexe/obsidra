package agent

import (
	"sort"
	"strings"
)

// policyHeadersGuidance tells the agent the exact researcher-identification
// headers resolved from the task's program policy. Without this block workers
// see only the raw policy text ("HackerOne: <your_handle>") and may invent a
// placeholder such as "h1_researcher" instead of the configured handle.
func policyHeadersGuidance(headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	keys := make([]string, 0, len(headers))
	for k, v := range headers {
		if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("\n\n### Program researcher header rule\n\nEvery request to an in-scope host must carry these exact headers:\n")
	for _, k := range keys {
		b.WriteString("- `")
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(headers[k])
		b.WriteString("`\n")
	}
	b.WriteString("\nThe recording proxy injects these exact values when missing and replaces placeholder values on tasks using the researcher alias. Use these exact values in `http_request` headers and shell probes; never invent placeholders such as `h1_researcher` or `researcher`.")
	return b.String()
}
