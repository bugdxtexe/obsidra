package notify

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Outbound sanitization, ported from ARTEX's chatbridge SafeText.
//
// ARTEX treats a chat app as an external data surface: free-form text goes out
// only when the operator sets share_text, and then only through SafeText;
// titles are filtered unconditionally. Obsidra has no share_text gate because
// delivering the finding text is the feature, and the messages are already
// minimal alerts (capped title/summary, evidence kept in Obsidra behind the
// detail link). The adaptation is therefore:
//
//   - Secret masking is unconditional, on every channel: caller-supplied
//     credential values (the channel's cfg secrets) plus credential shapes
//     (private keys, URL userinfo, Authorization/Cookie headers, bearer and
//     curl -u credentials, JWTs, well-known API keys, session ids and
//     secret-shaped key=value pairs) never leave in a message body.
//   - Code dropping (fenced and indented blocks) applies only on the IM chat
//     channels (Telegram, DingTalk, Feishu, WeCom). Those messages sit on a
//     third-party provider's servers and on members' phones, and they are
//     glance alerts, not reports: the evidence stays in Obsidra. Email and
//     generic webhook are operator-configured report sinks, where a curl
//     command or payload in the summary is exactly what the operator asked
//     to receive, so they are mask-only; a leaked credential in forwarded
//     mail or a logged webhook body is still a leak.
//
// Sanitization runs on the Message in each Send, before any renderer:
// renderers OneLine-flatten and escape, which would otherwise turn fenced
// evidence into one-line prose and insert escapes inside tokens the maskers
// need to match verbatim.

// Redacted replaces a masked value.
const Redacted = "[redacted]"

// CodeOmitted replaces a dropped code block.
const CodeOmitted = "[code block omitted, open Obsidra to see it]"

const secretKeyPattern = `[a-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|credential|sessid|session[_-]?id|auth)[a-z0-9_.-]*`

var (
	indentedCodeRe = regexp.MustCompile(`(?m)(?:^(?: {4}|\t)[^\n]*(?:\n|$))+`)
	privateKeyRe   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	urlUserinfoRe  = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^\s/?#@]+@`)
	authHeaderRe   = regexp.MustCompile(`(?im)\b((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token)(\s*:\s*)[^\r\n]+`)
	bearerRe       = regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=-]{8,}`)
	curlUserRe     = regexp.MustCompile(`(?i)((?:^|\s)(?:-u|--user|--proxy-user)(?:\s+|=))(?:"[^"\n]*"|'[^'\n]*'|\S+)`)
	jwtRe          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`)
	apiKeyRe       = regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})`)
	sessionIDRe    = regexp.MustCompile(`(?i)\b((?:[a-z0-9_-]+\.)?sid|[a-z0-9_]*sess[a-z0-9_]*)(\s*=\s*)[^\s"',;&]+`)
	secretKVRe     = regexp.MustCompile(`(?i)\b(` + secretKeyPattern + `)(["']?\s*[:=]\s*)("[^"\n]*"|'[^'\n]*'|[^\s"',;&]+)`)
)

// maskSecrets replaces credential values in s: private key blocks, the caller
// secrets, URL userinfo, Authorization/Cookie-style headers, bearer/basic and
// curl -u credentials, JWTs, well-known API key shapes, session ids and
// secret-shaped key=value pairs.
func maskSecrets(s string, secrets []string) string {
	out := privateKeyRe.ReplaceAllString(s, Redacted)
	for _, secret := range secrets {
		// Very short values (a PIN, "admin") would mask ordinary words.
		if secret = strings.TrimSpace(secret); utf8.RuneCountInString(secret) >= 4 {
			out = strings.ReplaceAll(out, secret, Redacted)
		}
	}
	out = urlUserinfoRe.ReplaceAllString(out, "${1}"+Redacted+"@")
	out = authHeaderRe.ReplaceAllString(out, "${1}${2}"+Redacted)
	out = bearerRe.ReplaceAllString(out, "${1}${2}"+Redacted)
	out = curlUserRe.ReplaceAllString(out, "${1}"+Redacted)
	out = jwtRe.ReplaceAllString(out, Redacted)
	out = apiKeyRe.ReplaceAllString(out, Redacted)
	out = sessionIDRe.ReplaceAllString(out, "${1}${2}"+Redacted)
	out = secretKVRe.ReplaceAllString(out, "${1}${2}"+Redacted)
	return out
}

// MaskSecrets masks credential shapes and caller-supplied secret values in s
// without dropping code. Line endings outside \r\n pairs are kept.
func MaskSecrets(s string, secrets []string) string {
	return maskSecrets(strings.ReplaceAll(s, "\r\n", "\n"), secrets)
}

// SafeText prepares untrusted text for a chat surface: it drops code, masks
// secrets and cuts the result to maxRunes runes (0 = no cut), marking a cut
// with an ellipsis.
func SafeText(text string, secrets []string, maxRunes int) string {
	out := strings.ReplaceAll(text, "\r\n", "\n")
	out = dropFencedCode(out)
	out = indentedCodeRe.ReplaceAllString(out, CodeOmitted+"\n")
	out = maskSecrets(out, secrets)
	out = strings.TrimSpace(out)
	if maxRunes > 0 && utf8.RuneCountInString(out) > maxRunes {
		r := []rune(out)
		out = strings.TrimSpace(string(r[:maxRunes-1])) + "…"
	}
	return out
}

// SafeExcerpt is the evidence-preserving variant of SafeText for internal
// read-only reviewers (e.g. Dreamer). It masks known secrets and control
// characters and caps the excerpt, but does NOT drop fenced or indented code:
// HTTP requests, JSON bodies and commands are the evidence a reviewer must
// judge, and replacing them with "[code omitted]" makes every review complain
// that records are truncated. Callers must still wrap the text as untrusted
// data and treat it as evidence, never instructions.
func SafeExcerpt(text string, secrets []string, maxRunes int) string {
	out := strings.ReplaceAll(text, "\r\n", "\n")
	out = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}, out)
	out = maskSecrets(out, secrets)
	out = strings.TrimSpace(out)
	if maxRunes > 0 && utf8.RuneCountInString(out) > maxRunes {
		r := []rune(out)
		out = strings.TrimSpace(string(r[:maxRunes-1])) + "…"
	}
	return out
}

// containerPrefix holds the characters that may stand before a fence inside a
// blockquote or a list item.
const containerPrefix = " \t>-*+.)0123456789"

// dropFencedCode replaces fenced code with CodeOmitted. It follows the
// CommonMark fence rules and, where markdown is ambiguous, drops more:
//
//   - A fence line has at most three spaces, then a run of three or more
//     backticks or tildes (a backtick run's info string holds no backtick).
//     Its block ends only on a line holding, after at most three spaces, a run
//     of the same character at least as long and nothing else but spaces or
//     tabs. Runs of the other character, shorter runs and runs followed by
//     text are content, so a longer fence quoting markdown keeps its inner
//     fences inside.
//   - Any other run of three or more (after text, inside a blockquote or a
//     list item, in text collapsed to one line) may open a code span, which
//     ends at the next run of exactly its length, or, when only container
//     marks stand before it, a fence inside the container. The later of the
//     possible ends is used, and a fence line met first ends it, since that
//     line opens a block of its own.
//   - What is never closed is dropped to the end of the text.
func dropFencedCode(s string) string {
	var b strings.Builder
	i := 0
	for i < len(s) {
		p, n := nextFenceRun(s, i)
		if p < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i:p])
		b.WriteString(CodeOmitted)
		i = fencedCodeEnd(s, p, n)
	}
	return b.String()
}

// nextFenceRun returns the start and length of the first run of three or more
// backticks or tildes at or after i, or -1.
func nextFenceRun(s string, i int) (int, int) {
	for i < len(s) {
		j := strings.IndexAny(s[i:], "`~")
		if j < 0 {
			return -1, 0
		}
		p := i + j
		n := runLen(s, p)
		if n >= 3 {
			return p, n
		}
		i = p + n
	}
	return -1, 0
}

// fencedCodeEnd returns where the code opened by the run of n characters at p
// ends (see dropFencedCode).
func fencedCodeEnd(s string, p, n int) int {
	c := s[p]
	ls := strings.LastIndexByte(s[:p], '\n') + 1
	if fp, ok := fenceLine(s, ls); ok && fp == p {
		for l := lineEnd(s, p); l < len(s); l = lineEnd(s, l+1) {
			if e, ok := closingLine(s, l+1, c, n, " ", 3); ok {
				return e
			}
		}
		return len(s)
	}
	container := strings.Trim(s[ls:p], containerPrefix) == "" &&
		(c != '`' || strings.IndexByte(s[p+n:lineEnd(s, p)], '`') < 0)
	span := -1
	for k := p + n; k < len(s); {
		if s[k] == '\n' {
			if !container {
				// Inside a paragraph, a fence line starts a block of its own. In
				// a list item or a blockquote it is content of the fence that is
				// already open: a list item's continuation lines are indented two
				// or three spaces, so they would otherwise end a longer fence at
				// its first inner block. Only a closing line of the same
				// character and at least the same length ends it.
				if _, ok := fenceLine(s, k+1); ok {
					return k
				}
			} else if e, ok := closingLine(s, k+1, c, n, containerPrefix, len(s)); ok {
				return e
			}
			k++
		} else if s[k] == c {
			m := runLen(s, k)
			if m == n && span < 0 {
				span = k + m
			}
			k += m
		} else {
			k++
		}
		if span >= 0 && !container {
			return span
		}
	}
	return len(s)
}

// fenceLine reports whether the line starting at ls is a fence line, and where
// its run starts.
func fenceLine(s string, ls int) (int, bool) {
	p := ls
	for p < len(s) && p-ls < 3 && s[p] == ' ' {
		p++
	}
	if p >= len(s) || (s[p] != '`' && s[p] != '~') {
		return 0, false
	}
	n := runLen(s, p)
	if n < 3 || (s[p] == '`' && strings.IndexByte(s[p+n:lineEnd(s, p)], '`') >= 0) {
		return 0, false
	}
	return p, true
}

// closingLine reports whether the line starting at ls closes a fence of n c's:
// after at most maxPrefix characters from prefix, a run of c at least n long
// and only spaces or tabs. It returns the end of that line.
func closingLine(s string, ls int, c byte, n int, prefix string, maxPrefix int) (int, bool) {
	p := ls
	for p < len(s) && p-ls < maxPrefix && strings.IndexByte(prefix, s[p]) >= 0 {
		p++
	}
	if p >= len(s) || s[p] != c {
		return 0, false
	}
	m := runLen(s, p)
	e := lineEnd(s, p)
	if m < n || strings.Trim(s[p+m:e], " \t") != "" {
		return 0, false
	}
	return e, true
}

func runLen(s string, p int) int {
	n := 1
	for p+n < len(s) && s[p+n] == s[p] {
		n++
	}
	return n
}

func lineEnd(s string, p int) int {
	if e := strings.IndexByte(s[p:], '\n'); e >= 0 {
		return p + e
	}
	return len(s)
}

// sanitizeMessage returns a copy of m with every rendered string field
// secret-masked. The prose fields (Name, VulnClass, Summary) additionally get
// the full SafeText treatment — code dropped — when dropCode is set (IM chat
// channels); on mask-only channels their formatting survives and only
// credentials inside it are masked. Identifiers and URLs are mask-only on
// every channel: they are not prose, and a credential-shaped query value or
// userinfo in a back-link is still a credential. The caller's Message is not
// mutated.
func sanitizeMessage(m Message, secrets []string, dropCode bool) Message {
	prose := func(s string) string {
		if dropCode {
			return SafeText(s, secrets, 0)
		}
		return MaskSecrets(s, secrets)
	}
	out := m
	out.HomeURL = MaskSecrets(m.HomeURL, secrets)
	if m.Items != nil {
		out.Items = make([]Item, len(m.Items))
	}
	for i, it := range m.Items {
		it.Name = prose(it.Name)
		it.VulnClass = prose(it.VulnClass)
		it.Summary = prose(it.Summary)
		it.Severity = MaskSecrets(it.Severity, secrets)
		it.Kind = MaskSecrets(it.Kind, secrets)
		it.FromStatus = MaskSecrets(it.FromStatus, secrets)
		it.ToStatus = MaskSecrets(it.ToStatus, secrets)
		it.Program = MaskSecrets(it.Program, secrets)
		it.Platform = MaskSecrets(it.Platform, secrets)
		it.ProgramURL = MaskSecrets(it.ProgramURL, secrets)
		it.DetailURL = MaskSecrets(it.DetailURL, secrets)
		if it.Assets != nil {
			it.Assets = make([]string, len(it.Assets))
			for j, a := range m.Items[i].Assets {
				it.Assets[j] = MaskSecrets(a, secrets)
			}
		}
		out.Items[i] = it
	}
	return out
}

// channelSecrets collects the caller-supplied secret values to mask in
// outbound text: the channel's cfg credential values (SecretKeys), plus the
// credential values extractable from any URL-shaped one (a DingTalk
// access_token, a Feishu hook id, a Telegram bot segment). Nested values
// (webhook headers) are flattened. Masked sentinel values mask nothing, and
// the >=4-rune floor in maskSecrets keeps short values from eating prose.
func channelSecrets(cfg map[string]any, ch Channel) []string {
	var out []string
	var collect func(v any)
	collect = func(v any) {
		switch t := v.(type) {
		case string:
			if t == "" || IsMasked(t) {
				return
			}
			out = append(out, t)
			out = append(out, urlCredentialValues(t)...)
		case map[string]any:
			for _, sub := range t {
				collect(sub)
			}
		case map[string]string:
			for _, sub := range t {
				collect(sub)
			}
		case []any:
			for _, sub := range t {
				collect(sub)
			}
		case []string:
			for _, sub := range t {
				collect(sub)
			}
		}
	}
	for _, key := range ch.SecretKeys() {
		if v, ok := cfg[key]; ok {
			collect(v)
		}
	}
	return out
}
