package account

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/idna"
)

// This file extracts a verification artifact (one link or one OTP code) from
// an already-fetched, already-parsed Message. It is a pure function of the
// message content: it performs no network I/O, executes no HTML and writes
// no logs, so a hostile message cannot trigger navigation, code execution or
// value leakage through this layer.
//
// Threat notes:
//   - The configured linkRegex is the hostname allowlist. It must describe
//     the COMPLETE verification URL; extraction anchors it (\A ... \z)
//     against every full candidate URL. A pattern found as a substring of a
//     larger URL — a suffix host (secure.example.com.evil.net), a
//     query-embedded copy, a userinfo decoy (secure.example.com@evil.net) —
//     is a cross-host rejection, never a match.
//   - Only http/https absolute URLs without userinfo are candidates.
//     javascript: and data: URLs are discarded before the regex runs.
//   - Internationalized hosts are normalized to punycode (IDNA ToASCII)
//     before matching: a Unicode look-alike becomes an xn-- host and cannot
//     impersonate the ASCII host the operator configured.
//   - Tracking wrappers and redirects are never unwrapped or followed; only
//     the literal URL present in the message is considered.
//   - Anything but exactly one distinct safe candidate is an explicit unsafe
//     result (ErrNoVerification or ErrAmbiguousVerification). The extractor
//     never guesses between candidates.
//   - Errors are fixed sentinel strings: message content, link tokens and
//     OTP values are never copied into them, and nothing here logs.

var (
	// ErrNoVerification is returned when the message carries no usable
	// verification link or code.
	ErrNoVerification = errors.New("account: no usable verification link or code found in the message")
	// ErrAmbiguousVerification is returned when more than one distinct safe
	// candidate exists; guessing could hand an attacker-injected candidate
	// to the caller, so extraction refuses instead.
	ErrAmbiguousVerification = errors.New("account: multiple distinct verification candidates found; refusing to guess")
)

// Verification kinds.
const (
	VerificationKindLink = "link"
	VerificationKindOTP  = "otp"
)

// Verification is the minimal extraction result: the artifact kind, the
// artifact itself (Value, and Link for link results) and the ID of the
// message it came from. It deliberately carries no subject, sender or body
// content.
type Verification struct {
	Kind            string
	Value           string
	Link            string
	SourceMessageID string
}

// candidateURLFinder finds absolute http(s) URLs in flat text. The class
// excludes whitespace, quotes, backticks, backslashes and bracket/paren
// characters so URLs wrapped in markup or markdown are captured cleanly.
var candidateURLFinder = regexp.MustCompile("(?i)\\bhttps?://[^\\s<>\"'\\x60(){}\\[\\]\\\\|^]+")

// otpFinder matches standalone digit runs of 4-8 characters. Word boundaries
// keep it from matching inside longer digit runs or alphanumeric tokens
// (base64 blobs, hex tokens), which carry no word boundary around the digits.
var otpFinder = regexp.MustCompile(`\b[0-9]{4,8}\b`)

// copyrightYearFinder strips copyright year boilerplate (e.g. "© 2026",
// "Copyright (c) 2024-2026") before scanning for OTP codes so footer years do
// not collide with real codes or hallucinate an OTP on link-only messages.
var copyrightYearFinder = regexp.MustCompile(`(?i)(?:©|&copy;|copyright(?:\s*\(c\))?|\(c\))\s*(?:19|20)\d{2}(?:\s*[-–—]\s*(?:19|20)\d{2})?`)

// verificationActionTokenRE matches URL path or query tokens characteristic of
// account confirmation / magic-link URLs as opposed to static navigation links.
var verificationActionTokenRE = regexp.MustCompile(`(?i)(?:verify|confirm|activate|activation|token|code|magic|auth|validate|callback|reset| invitation|invite)`)

// trailingProsePunctuation is stripped from candidate URLs found in prose.
var trailingProsePunctuation = ".,;:!?"

// ExtractVerification returns the single safe verification artifact in msg.
//
// When linkRegex is configured it anchors (\A ... \z) against each candidate
// URL after normalization (scheme and host lowercased, IDNA hosts converted
// to punycode): it must describe the full expected URL, host included. With
// exactly one distinct matching link, the result is a link Verification.
// Otherwise — no configured regex or no matching link — OTP codes are
// extracted conservatively: standalone 4-8 digit runs outside URLs, and the
// result is an otp Verification only when exactly one distinct value exists.
// Links are preferred over OTPs when both are present.
func ExtractVerification(msg Message, linkRegex string) (Verification, error) {
	return ExtractVerificationSelected(msg, linkRegex, "")
}

// ExtractVerificationSelected is ExtractVerification with an optional one-time-code
// selector. A real verification mail also carries order/reference numbers, so
// ambiguity between two distinct codes is common; otpRegex filters candidates
// before the ambiguity check instead of forcing the caller to guess.
func ExtractVerificationSelected(msg Message, linkRegex, otpRegex string) (Verification, error) {
	// One bounded parse for both selectors - the body is attacker-written.
	surfaces := parseVerificationHTML(msg.HTML)
	var otpRE *regexp.Regexp
	if strings.TrimSpace(otpRegex) != "" {
		re, err := regexp.Compile(`\A(?:` + otpRegex + `)\z`)
		if err != nil {
			return Verification{}, fmt.Errorf("account: invalid otp regex: %w", err)
		}
		otpRE = re
	}
	if linkRegex != "" {
		allow, err := regexp.Compile(`\A(?:` + linkRegex + `)\z`)
		if err != nil {
			return Verification{}, fmt.Errorf("account: invalid link regex: %w", err)
		}
		link, err := safeLinkCandidate(msg, surfaces, allow)
		if err != nil {
			return Verification{}, err
		}
		if link != "" {
			return Verification{Kind: VerificationKindLink, Value: link, Link: link, SourceMessageID: msg.ID}, nil
		}
	}
	code, err := safeOTPCandidate(msg, surfaces, otpRE)
	if err != nil {
		return Verification{}, err
	}
	if code != "" {
		return Verification{Kind: VerificationKindOTP, Value: code, SourceMessageID: msg.ID}, nil
	}
	return Verification{}, ErrNoVerification
}

// safeLinkCandidate returns the single distinct normalized candidate URL
// matching allow, "" when there is none, and ErrAmbiguousVerification when
// two or more distinct candidates match and cannot be disambiguated between
// a single verification-action link and static site navigation links.
func safeLinkCandidate(msg Message, surfaces htmlSurfaces, allow *regexp.Regexp) (string, error) {
	var ordered []string
	distinct := map[string]struct{}{}
	for _, raw := range candidateURLs(msg, surfaces) {
		norm, ok := normalizeCandidateURL(raw)
		if !ok || !allow.MatchString(norm) {
			continue
		}
		if _, dup := distinct[norm]; dup {
			continue
		}
		distinct[norm] = struct{}{}
		ordered = append(ordered, norm)
	}
	if len(ordered) == 0 {
		return "", nil
	}
	if len(ordered) == 1 {
		return ordered[0], nil
	}
	// GD-20: more than one distinct matched link is ALWAYS ambiguous. The
	// former static-vs-action heuristic guessed which link was the
	// verification one — exactly the guess an attacker-injected candidate
	// exploits. IsVerificationActionURL remains exported for callers that
	// classify a single already-selected link; extraction never guesses.
	return "", ErrAmbiguousVerification
}

// IsVerificationActionURL reports whether a normalized URL carries path or query
// structure characteristic of a verification/confirmation link rather than static
// homepage/footer navigation (/, /privacy, /terms, /unsubscribe, /login).
func IsVerificationActionURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	lowerPath := strings.ToLower(strings.Trim(u.Path, "/"))
	switch lowerPath {
	case "", "privacy", "privacy-policy", "terms", "terms-of-service", "tos", "help", "support", "about", "contact", "unsubscribe", "preferences":
		if u.RawQuery == "" {
			return false
		}
	}
	if strings.Contains(lowerPath, "unsubscribe") {
		return false
	}
	if verificationActionTokenRE.MatchString(u.Path) || verificationActionTokenRE.MatchString(u.RawQuery) {
		return true
	}
	return u.RawQuery != "" && len(u.RawQuery) >= 12
}

// candidateURLs collects raw URL strings from the plain-text body and from
// the HTML body (anchor href attribute values and text-node content, with
// script/style/head subtrees skipped). Candidates are trimmed of trailing
// prose punctuation; validation happens later, in normalizeCandidateURL.
func candidateURLs(msg Message, surfaces htmlSurfaces) []string {
	var out []string
	out = append(out, candidateURLFinder.FindAllString(msg.Text, -1)...)
	if msg.HTML != "" {
		out = append(out, surfaces.hrefs...)
		out = append(out, candidateURLFinder.FindAllString(surfaces.text, -1)...)
	}
	trimmed := out[:0]
	for _, c := range out {
		c = strings.TrimRight(c, trailingProsePunctuation)
		if c != "" {
			trimmed = append(trimmed, c)
		}
	}
	return trimmed
}

// normalizeCandidateURL validates and canonicalizes one raw candidate. Only
// absolute http/https URLs with a non-empty host and no userinfo pass. The
// host is lowercased and converted to punycode when needed, so the allowlist
// regex always sees the ASCII form an operator can write down.
func normalizeCandidateURL(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if u.User != nil {
		return "", false
	}
	host := u.Hostname()
	if host == "" {
		return "", false
	}
	ascii, err := idna.ToASCII(strings.ToLower(host))
	if err != nil || ascii == "" {
		return "", false
	}
	if strings.Contains(ascii, ":") {
		ascii = "[" + ascii + "]"
	}
	if p := u.Port(); p != "" {
		ascii += ":" + p
	}
	u.Scheme = scheme
	u.Host = ascii
	return u.String(), true
}

// maxVerificationHTMLBytes bounds the HTML handed to the parser. The body is written
// by the TARGET: bounded only by transport size (4 MiB for mail.tm, 8 MiB for IMAP),
// a crafted body makes html.Parse quadratic in text-node coalescing - the review
// measured 29 s for one 4 MiB parse of the `a</x>` shape, while every other shape
// stayed under 0.1 s at 1 MiB. A verification mail is a few KiB; the rest is not
// needed to find a link or a code.
const maxVerificationHTMLBytes = 256 << 10

// htmlSurfaces is one parsed body, shared by both selectors so a message costs ONE
// parse rather than two.
type htmlSurfaces struct {
	hrefs []string
	text  string
}

// parseVerificationHTML parses the body once, bounded by maxVerificationHTMLBytes.
func parseVerificationHTML(htmlBody string) htmlSurfaces {
	if len(htmlBody) > maxVerificationHTMLBytes {
		htmlBody = htmlBody[:maxVerificationHTMLBytes]
	}
	hrefs, text := htmlLinkSurfaces(htmlBody)
	return htmlSurfaces{hrefs: hrefs, text: text}
}

// htmlLinkSurfaces parses an HTML body once and returns every href attribute
// value plus the concatenated visible text nodes. script/style/head subtrees
// contribute nothing. A body the parser cannot handle is demoted to plain
// text, which can only shrink the candidate set (fail closed).
func htmlLinkSurfaces(htmlBody string) (hrefs []string, text string) {
	doc, err := html.Parse(strings.NewReader(htmlBody))
	if err != nil {
		return nil, htmlBody
	}
	var nodes []string
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "script", "style", "head":
				return
			}
			for _, a := range n.Attr {
				if a.Key == "href" && a.Val != "" {
					hrefs = append(hrefs, a.Val)
				}
			}
		}
		if n.Type == html.TextNode {
			nodes = append(nodes, n.Data)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return hrefs, strings.Join(nodes, "\n")
}

// otpKeywordRE marks prose that makes a nearby digit run a one-time code
// (GD-20): a bare number with no such keyword nearby (reference/order ids,
// phone fragments) is not a candidate.
var otpKeywordRE = regexp.MustCompile(`(?i)\b(?:code|codes|otp|passcode|verification|verify|confirm|one[- ]time|login|pin)\b`)

const otpKeywordWindow = 64

// otpNearKeyword reports whether a keyword occurs within ±otpKeywordWindow
// bytes of the match at [start,end) in text.
func otpNearKeyword(text string, start, end int) bool {
	lo := start - otpKeywordWindow
	if lo < 0 {
		lo = 0
	}
	hi := end + otpKeywordWindow
	if hi > len(text) {
		hi = len(text)
	}
	return otpKeywordRE.MatchString(text[lo:hi])
}

// safeOTPCandidate returns the single distinct OTP-like digit run in the
// message, "" when there is none, and ErrAmbiguousVerification when two or
// more distinct values exist. URLs are stripped from the scanned surfaces
// first: a numeric token inside a link is part of the link, never a code.
// GD-20: a candidate must sit near OTP keyword prose (the subject counts as
// context for body surfaces, so "Your verification code" + bare digits in
// the body still extracts, while a footer reference number alone does not).
func safeOTPCandidate(msg Message, parsed htmlSurfaces, allow *regexp.Regexp) (string, error) {
	surfaces := []string{msg.Subject, msg.Text}
	if msg.HTML != "" {
		surfaces = append(surfaces, parsed.text)
	}
	subjectStripped := copyrightYearFinder.ReplaceAllString(candidateURLFinder.ReplaceAllString(msg.Subject, " "), " ")
	subjectHasKeyword := otpKeywordRE.MatchString(subjectStripped)
	var found string
	distinct := map[string]struct{}{}
	for _, surface := range surfaces {
		stripped := copyrightYearFinder.ReplaceAllString(candidateURLFinder.ReplaceAllString(surface, " "), " ")
		// Context window may look into the subject line for body matches.
		contextText := stripped
		offset := 0
		if surface != msg.Subject {
			contextText = subjectStripped + "\n" + stripped
			offset = len(subjectStripped) + 1
		}
		for _, loc := range otpFinder.FindAllStringIndex(stripped, -1) {
			m := stripped[loc[0]:loc[1]]
			// A keyword anywhere in the subject declares the mail a
			// verification-code mail for body surfaces; the subject surface
			// itself still needs local proximity.
			if !otpNearKeyword(contextText, loc[0]+offset, loc[1]+offset) && !(surface != msg.Subject && subjectHasKeyword) {
				continue
			}
			if allow != nil && !allow.MatchString(m) {
				continue
			}
			if _, dup := distinct[m]; dup {
				continue
			}
			distinct[m] = struct{}{}
			if len(distinct) > 1 {
				return "", ErrAmbiguousVerification
			}
			found = m
		}
	}
	return found, nil
}
