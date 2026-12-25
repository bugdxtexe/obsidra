package requestpolicy

import (
	"net/http"
	"os"
	"strings"
)

const DefaultAssessmentUserAgent string = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

func ResolveAssessmentUserAgent(explicit string) string {
	if explicit = strings.TrimSpace(explicit); explicit != "" {
		return explicit
	}
	if userAgent, ok := os.LookupEnv("OBSIDRA_HTTP_USER_AGENT"); ok {
		return userAgent
	}
	return DefaultAssessmentUserAgent
}

// goDefaultUserAgentPrefix is the identity net/http writes when the caller sets no
// User-Agent of its own.
const goDefaultUserAgentPrefix = "go-http-client/"

// toolUserAgentPrefixes are the default identities of the HTTP clients and automation
// libraries agents actually invoke (the runtime image ships curl, wget, ffuf, nuclei,
// katana, sqlmap, dalfox, httpx; worker scripts use python/requests and Go clients). A
// target-facing request carrying one of these advertises the tooling, so it is replaced
// by the assessment identity — an explicit browser identity or a deliberate custom UA
// is still preserved, because "the header exists" cannot tell a chosen identity from a
// client default for every library in the world.
var toolUserAgentPrefixes = []string{
	"curl/", "libcurl", "wget/", "python-requests/", "python-urllib/", "python-urllib3/",
	"aiohttp/", "httpx/", "requests/", "go-http-client/", "okhttp/", "java/",
	"httpclient/", "apache-httpclient", "libwww-perl/", "lwp-trivial/", "ruby", "php/",
	"axios/", "node-fetch/", "undici", "got/", "reqwest/", "hackney/", "faraday/",
	"mechanize/", "scrapy/", "colly/",
	"ffuf", "nuclei", "katana", "sqlmap", "dalfox", "gobuster", "dirb", "nikto",
	"masscan", "nmap", "zgrab", "amass", "subfinder", "httprobe", "whatweb", "wpscan",
	"joomscan", "arjun", "feroxbuster", "dirsearch", "gospider", "hakrawler", "xray",
	"wfuzz", "burp", "zap",
}

// scannerUserAgentMarkers are the fingerprint strings the shipped scanners and
// automation libraries ACTUALLY put on the wire. They are matched as substrings
// anywhere in the value, because several of these clients do not start their
// User-Agent with their own name: ffuf sends "Fuzz Faster U Fool v2.1.0-dev",
// httpx sends "httpx - Open-source project (github.com/projectdiscovery/httpx)",
// and Nuclei sends "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)".
// A prefix-only check misses them, which is how a live ffuf User-Agent reached a target.
var scannerUserAgentMarkers = []string{
	// Scanner / fuzzer identities as emitted, not as named.
	"fuzz faster u fool", "ffuf", "dirsearch",
	"nuclei", "open-source project (github.com/projectdiscovery",
	"projectdiscovery", "katana", "httpx", "subfinder", "naabu", "dnsx", "interactsh",
	"sqlmap", "dalfox", "gobuster", "feroxbuster", "dirbuster", "wfuzz", "nikto",
	"whatweb", "wpscan", "joomscan", "arjun", "masscan", "zgrab", "amass", "nmap",
	"nmap scripting engine", "gospider", "hakrawler", "xray", "jaeles", "commix",
	"wpseku", "wafw00f", "sslscan", "testssl", "burp", "zaproxy", "owasp zap",
	// Automation / headless / library tells.
	"headless", "phantomjs", "playwright", "puppeteer", "selenium", "webdriver",
	"electron/", "slimerjs", "casperjs", "htmlunit", "jsdom", "axios", "node-fetch",
	"undici", "okhttp", "apache-httpclient", "go-http-client", "python-requests",
	"python-urllib", "python-httpx", "aiohttp", "reqwest", "colly", "scrapy",
	"libwww-perl", "lwp-trivial", "mechanize",
	// Package managers and CLIs advertise themselves verbatim: a recorded exchange
	// carried "pip/25.0.1" to a target. These never appear in a browser identity, so
	// matching them cannot misclassify real traffic.
	"pip/", "npm/", "yarn/", "pnpm/", "cargo/", "gem/", "composer/", "git/",
	"aws-cli/", "aws-sdk-", "boto3/", "botocore/",
	"google-api-go-client/", "google-api-python-client/", "azure-sdk-",
	"grpc-go/", "grpc-java/", "grpc-python/", "postmanruntime/", "insomnia/",
	"guzzlehttp/", "guzzle/", "powershell/", "windowspowershell/",
	// Platform self-identification.
	"obsidra", "egressgw", "ws-probe", "rl-probe", "rl-burst",
}

// IsScannerUserAgent reports whether value carries a scanner/automation fingerprint.
func IsScannerUserAgent(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	if lower == "" {
		return false
	}
	for _, marker := range scannerUserAgentMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// IsToolUserAgent reports whether value is a known client/library/headless/scanner
// identity rather than an ordinary browser identity.
func IsToolUserAgent(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	if lower == "" {
		return false // explicit blank is preserved: it hides the UA, it does not name a tool
	}
	for _, prefix := range toolUserAgentPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return IsScannerUserAgent(lower)
}

// SanitizeOptions selects optional outbound-header cleanup beyond the
// platform's own leak headers.
type SanitizeOptions struct {
	// StripForwardingHeaders removes Forwarded and X-Forwarded-* headers.
	// The zero value preserves them: forwarding headers are legitimate
	// host-header, cache-poisoning and access-control probes sent by the
	// researcher, not platform identity leaks. Enable this only when a caller
	// explicitly wants agent-supplied forwarding chains dropped.
	StripForwardingHeaders bool
}

// SanitizeOutboundHeaders scrubs automation/scanner tells from a target-facing
// HTTP request right before it leaves the recording proxy:
//   - replaces missing, library-default, HeadlessChrome, or platform-named UAs
//     with replacementUA (or DefaultAssessmentUserAgent when empty);
//   - rewrites HeadlessChrome client hints in Sec-Ch-Ua* to Google Chrome;
//   - removes proxy/platform leak headers (Via, Proxy-Connection, X-Obsidra-*).
//
// Forwarded and X-Forwarded-* are preserved by default because they are
// legitimate probe inputs. Set OBSIDRA_STRIP_FORWARDING_HEADERS=1 (or call
// SanitizeOutboundHeadersWithOptions) for an explicit opt-out.
func SanitizeOutboundHeaders(req *http.Request, replacementUA string) {
	SanitizeOutboundHeadersWithOptions(req, replacementUA, SanitizeOptions{
		StripForwardingHeaders: envFlag("OBSIDRA_STRIP_FORWARDING_HEADERS"),
	})
}

// SanitizeOutboundHeadersWithOptions is SanitizeOutboundHeaders with explicit
// control over optional forwarding-header stripping.
func SanitizeOutboundHeadersWithOptions(req *http.Request, replacementUA string, opts SanitizeOptions) {
	if req == nil {
		return
	}
	ApplyAssessmentUserAgent(req, replacementUA)
	for name, values := range req.Header {
		low := strings.ToLower(name)
		// GD-23: strip platform/proxy leak headers — Via, Proxy-Connection,
		// X-Obsidra-* and the dashless XObsidra* spellings. Forwarded and
		// X-Forwarded-* are only removed on an explicit opt-out (below): they
		// are valid probe inputs and the platform does not add them.
		if low == "via" || low == "proxy-connection" || low == "x-obsidra" ||
			strings.HasPrefix(low, "x-obsidra-") || strings.HasPrefix(low, "xobsidra") ||
			(opts.StripForwardingHeaders && (low == "forwarded" || strings.HasPrefix(low, "x-forwarded-"))) {
			req.Header.Del(name)
			continue
		}
		if low == "sec-ch-ua" || low == "sec-ch-ua-full-version-list" {
			changed := false
			updated := make([]string, len(values))
			for i, v := range values {
				if strings.Contains(strings.ToLower(v), "headlesschrome") {
					v = replaceCaseInsensitive(v, "HeadlessChrome", "Google Chrome")
					changed = true
				}
				updated[i] = v
			}
			if changed {
				req.Header[name] = updated
			}
		}
	}
}

func envFlag(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func replaceCaseInsensitive(s, oldSub, newSub string) string {
	lowS := strings.ToLower(s)
	lowOld := strings.ToLower(oldSub)
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for {
		idx := strings.Index(lowS[i:], lowOld)
		if idx < 0 {
			b.WriteString(s[i:])
			return b.String()
		}
		b.WriteString(s[i : i+idx])
		b.WriteString(newSub)
		i += idx + len(oldSub)
	}
}

func ApplyAssessmentUserAgent(req *http.Request, explicit string) {
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	replacement := ResolveAssessmentUserAgent(explicit)
	// GD-23: sanitize EVERY UA-valued key. Header maps built by hand can carry
	// the canonical key plus non-canonical duplicates ("user-agent",
	// "X-User-Agent"); the old loop returned after the first User-Agent entry
	// and left the duplicates carrying the tool fingerprint to the target.
	sawCanonical := false
	for name, values := range req.Header {
		low := strings.ToLower(name)
		if low == "user-agent" {
			sawCanonical = true
		}
		if !strings.Contains(low, "user-agent") {
			continue
		}
		for i, v := range values {
			if IsToolUserAgent(v) {
				values[i] = replacement
			}
		}
		req.Header[name] = values
	}
	if !sawCanonical {
		req.Header.Set("User-Agent", replacement)
	}
}
