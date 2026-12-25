package jsanalysis

import (
	"bytes"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	maxReferenceLength = 2048
	maxCandidates      = 1000
	evidenceWindow     = 256
	evidencePrefix     = 64
	maxParamsPerObject = 32
)

// Reference kinds returned by classifyReference.
const (
	refAbsolute       = "absolute"
	refSchemeRelative = "scheme-relative"
	refPath           = "path"
	refRelative       = "relative"
)

var (
	urlSchemePattern    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`)
	relativePathPattern = regexp.MustCompile(`^[A-Za-z0-9_.@~-]+(/[A-Za-z0-9_.@~-]+)*$`)
	httpSchemes         = []string{"http://", "https://", "ws://", "wss://"}

	methodCallPattern     = regexp.MustCompile(`(?:[A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*$`)
	xhrOpenPattern        = regexp.MustCompile(`\.open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']\s*,\s*$`)
	methodOptionPattern   = regexp.MustCompile(`\b(?:method|type)\s*:\s*["']([A-Za-z]+)["']`)
	paramsOptionPattern   = regexp.MustCompile(`\b(?:params|data|body)\s*:\s*(?:JSON\.stringify\s*\(\s*)?\{([^{}]*)\}`)
	baseURLAssignPattern  = regexp.MustCompile(`(?:(?:const|let|var)\s+([A-Za-z_$][\w$]{1,40})\s*=\s*|baseURL\s*:\s*)["'](https?://[^"'\s]{4,200}|/[A-Za-z0-9_./-]{1,120})["']`)
	templateInterpPattern = regexp.MustCompile(`\$\{([^}]{1,80})\}`)
)

var validMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true,
}

type stringLiteral struct {
	value string
	line  int
	start int // byte offset of the opening quote
	end   int // byte offset just past the closing quote
}

// regexCanStartAt reports whether the slash at i begins a regex literal rather
// than a division. A regex can follow an operator, an opening bracket, a comma, a
// colon or the start of the text; after an identifier, a number or a closing
// bracket the slash divides. This is the standard lexical heuristic, and it errs
// toward "regex" only where a division cannot legally appear.
func regexCanStartAt(body []byte, i int) bool {
	if i+1 < len(body) && (body[i+1] == '/' || body[i+1] == '*') {
		// "//" and "/*" are comment openers, never regex literals.
		return false
	}
	j := i - 1
	for j >= 0 {
		switch body[j] {
		case ' ', '\t', '\r', '\n':
			j--
			continue
		case '(', '[', '{', ',', ';', ':', '=', '!', '&', '|', '?', '+', '-', '*', '%', '~', '^', '<', '>':
			return true
		}
		break
	}
	if j < 0 {
		return true // start of the body
	}
	// A keyword can be followed by a regex: `return /^x/` divides nothing.
	if isIdentifierByte(body[j]) {
		end := j + 1
		for j >= 0 && isIdentifierByte(body[j]) {
			j--
		}
		switch string(body[j+1 : end]) {
		case "return", "typeof", "case", "in", "of", "delete", "void",
			"instanceof", "do", "else", "yield", "await", "new", "throw":
			return true
		}
	}
	return false
}

// isIdentifierByte reports whether b can be part of an identifier.
func isIdentifierByte(b byte) bool {
	return b == '_' || b == '$' ||
		(b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// skipRegexLiteral returns the index just past the regex literal starting at i,
// honouring escapes and character classes so a '/' inside [...] does not end it.
// An unterminated regex returns i+1, so a malformed body cannot loop.
func skipRegexLiteral(body []byte, i int) int {
	inClass := false
	for j := i + 1; j < len(body); j++ {
		switch body[j] {
		case '\\':
			j++ // skip the escaped byte
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '\n':
			return j // a regex cannot span a line: resynchronise
		case '/':
			if !inClass {
				return j + 1
			}
		}
	}
	return i + 1
}

// scanStringLiterals walks the body as JavaScript text and returns string
// literals outside comments, with the 1-based line of each opening quote.
// Template literals are returned whole; interpolation is not interpreted.
func scanStringLiterals(body []byte) []stringLiteral {
	const (
		stateCode = iota
		stateLineComment
		stateBlockComment
		stateString
	)
	var out []stringLiteral
	state := stateCode
	var quote byte
	literalStart, literalLine := 0, 1
	line := 1
	for i := 0; i < len(body); {
		c := body[i]
		switch state {
		case stateCode:
			switch {
			case c == '\n':
				line++
				i++
			case c == '/' && i+1 < len(body) && body[i+1] == '/':
				// Comment branches must precede the regex-literal branch:
				// otherwise `// "https://..."` is read as an empty regex and
				// the quoted URL inside the comment is emitted as a candidate.
				state = stateLineComment
				i += 2
			case c == '/' && i+1 < len(body) && body[i+1] == '*':
				state = stateBlockComment
				i += 2
			case c == '/' && regexCanStartAt(body, i):
				// A regex literal, not a comment or a division: skip it whole.
				//
				// Without this, `/^https?:\/\//` (the axios isAbsoluteURL shape,
				// present in most production bundles) ended in two characters that
				// look like a line comment, so in a minified one-line bundle the
				// scanner swallowed every endpoint after it - silently, with the
				// record still reporting "analyzed".
				i = skipRegexLiteral(body, i)
			case c == '"' || c == '\'' || c == '`':
				state = stateString
				quote = c
				literalStart, literalLine = i, line
				i++
			default:
				i++
			}
		case stateLineComment:
			if c == '\n' {
				state = stateCode
				line++
			}
			i++
		case stateBlockComment:
			if c == '\n' {
				line++
			}
			if c == '*' && i+1 < len(body) && body[i+1] == '/' {
				state = stateCode
				i += 2
				continue
			}
			i++
		case stateString:
			switch {
			case c == '\\' && i+1 < len(body):
				i += 2
			case c == '\n' && quote != '`':
				// Unterminated single- or double-quoted string; resynchronize.
				state = stateCode
				line++
				i++
			case c == '\n':
				line++
				i++
			case c == quote:
				value := unescapeJSString(body[literalStart+1 : i])
				if len(value) <= maxReferenceLength {
					out = append(out, stringLiteral{value: value, line: literalLine, start: literalStart, end: i + 1})
				}
				state = stateCode
				i++
			default:
				i++
			}
		}
	}
	return out
}

// unescapeJSString decodes the common JavaScript escape sequences. Unknown
// escapes keep their second character, matching JavaScript semantics closely
// enough for reference extraction.
func unescapeJSString(raw []byte) string {
	var out strings.Builder
	for i := 0; i < len(raw); {
		c := raw[i]
		if c != '\\' || i+1 >= len(raw) {
			out.WriteByte(c)
			i++
			continue
		}
		next := raw[i+1]
		i += 2
		switch next {
		case 'n':
			out.WriteByte('\n')
		case 't':
			out.WriteByte('\t')
		case 'r':
			out.WriteByte('\r')
		case 'b':
			out.WriteByte('\b')
		case 'f':
			out.WriteByte('\f')
		case '0':
			out.WriteByte(0)
		case 'u':
			if i+4 <= len(raw) {
				if code, err := strconv.ParseUint(string(raw[i:i+4]), 16, 32); err == nil {
					out.WriteRune(rune(code))
					i += 4
				}
			}
		case 'x':
			if i+2 <= len(raw) {
				if code, err := strconv.ParseUint(string(raw[i:i+2]), 16, 32); err == nil {
					out.WriteRune(rune(code))
					i += 2
				}
			}
		default:
			out.WriteByte(next)
		}
	}
	return out.String()
}

// classifyReference decides whether a string literal looks like an endpoint
// reference. Scheme-bearing values other than http(s)/ws(s) (webpack://,
// data:, javascript: and friends) are not endpoint references.
func classifyReference(value string) string {
	value = strings.TrimSpace(value)
	if len(value) < 2 || len(value) > maxReferenceLength {
		return ""
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c <= ' ' || c >= 0x7f {
			return ""
		}
		switch c {
		case '"', '<', '>', '{', '}', '(', ')', '[', ']', '\\', '|', '^':
			return ""
		}
	}
	if scheme := urlSchemePattern.FindString(value); scheme != "" {
		for _, prefix := range httpSchemes {
			if strings.HasPrefix(value, prefix) {
				return refAbsolute
			}
		}
		return ""
	}
	if strings.HasPrefix(value, "//") {
		return refSchemeRelative
	}
	if strings.HasPrefix(value, "/") || strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") {
		return refPath
	}
	if strings.Contains(value, "/") && relativePathPattern.MatchString(value) {
		return refRelative
	}
	return ""
}

// referenceResolver resolves references against Options.BaseURL. An absent or
// unparseable base keeps references unchanged.
type referenceResolver struct {
	base *url.URL
}

func newReferenceResolver(baseRaw string) (referenceResolver, bool) {
	baseRaw = strings.TrimSpace(baseRaw)
	if baseRaw == "" {
		return referenceResolver{}, true
	}
	base, err := url.Parse(baseRaw)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return referenceResolver{}, false
	}
	return referenceResolver{base: base}, true
}

// resolve returns the resolved reference and its host, if known.
func (r referenceResolver) resolve(ref, kind string) (string, string) {
	switch kind {
	case refAbsolute:
		if parsed, err := url.Parse(ref); err == nil {
			return parsed.String(), parsed.Hostname()
		}
		return ref, ""
	case refSchemeRelative:
		if r.base != nil {
			if parsed, err := url.Parse(r.base.Scheme + ":" + ref); err == nil {
				return parsed.String(), parsed.Hostname()
			}
		}
		if parsed, err := url.Parse(ref); err == nil {
			return ref, parsed.Hostname()
		}
		return ref, ""
	default:
		if r.base == nil {
			return ref, ""
		}
		resolved, err := r.base.Parse(ref)
		if err != nil || resolved.Host == "" {
			return ref, ""
		}
		return resolved.String(), resolved.Hostname()
	}
}

// hostFilter keeps candidates whose host is allowed. An empty host (no
// evidence) is always allowed.
type hostFilter struct{ entries map[string]struct{} }

func newHostFilter(hosts []string) *hostFilter {
	entries := map[string]struct{}{}
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host != "" {
			entries[host] = struct{}{}
		}
	}
	if len(entries) == 0 {
		return nil
	}
	return &hostFilter{entries: entries}
}

func (f *hostFilter) allows(host string) bool {
	if f == nil || host == "" {
		return true
	}
	host = strings.ToLower(host)
	if _, ok := f.entries[host]; ok {
		return true
	}
	for entry := range f.entries {
		if strings.HasSuffix(host, "."+entry) {
			return true
		}
	}
	return false
}

type extractionOutput struct {
	candidates []Candidate
	warnings   []string
	degraded   bool
	// redactedSecrets counts credential values removed from candidate URLs and
	// parameters before they could reach a public surface.
	redactedSecrets int
}

// extractBaseURLBindings recovers local API base-URL constants (e.g.
// `const API_BASE = "https://api.example.com/v2"` or `baseURL: "/api/v1"`) so
// template literals like `${API_BASE}/orders/${id}` resolve cleanly.
func extractBaseURLBindings(body []byte) (map[string]string, string) {
	bindings := map[string]string{}
	defaultBase := ""
	for _, m := range baseURLAssignPattern.FindAllSubmatch(body, 40) {
		val := strings.TrimRight(string(m[2]), "/")
		if val == "" {
			continue
		}
		name := string(m[1])
		if name != "" {
			bindings[name] = val
		} else if defaultBase == "" {
			defaultBase = val
		}
	}
	return bindings, defaultBase
}

// normalizeTemplateLiteral turns JS template strings like
// `${API_BASE}/v2/orders/${orderId}/refund` into concrete path/URL templates
// (`/v2/orders/{orderId}/refund` or `https://api.example/v2/orders/{orderId}/refund`).
func normalizeTemplateLiteral(raw string, bindings map[string]string) string {
	if !strings.Contains(raw, "${") {
		// Decode escaped slashes sometimes embedded in JSON/inline scripts.
		if strings.Contains(raw, `\/`) {
			raw = strings.ReplaceAll(raw, `\/`, `/`)
		}
		if strings.Contains(raw, `\u002f`) || strings.Contains(raw, `\u002F`) {
			raw = strings.NewReplacer(`\u002f`, `/`, `\u002F`, `/`).Replace(raw)
		}
		return raw
	}
	out := templateInterpPattern.ReplaceAllStringFunc(raw, func(expr string) string {
		inner := strings.TrimSpace(expr[2 : len(expr)-1])
		if resolved, ok := bindings[inner]; ok {
			return resolved
		}
		// Collapse dynamic variable segments into safe placeholder names.
		clean := strings.TrimSpace(inner)
		if idx := strings.LastIndexByte(clean, '.'); idx >= 0 && idx+1 < len(clean) {
			clean = clean[idx+1:]
		}
		clean = strings.TrimFunc(clean, func(r rune) bool {
			return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_')
		})
		if clean == "" || len(clean) > 24 {
			clean = "param"
		}
		return ":" + clean
	})
	return out
}

// extractCandidates finds endpoint-shaped string literals and recovers the
// HTTP verb and parameters only where the surrounding call site evidences
// them. Duplicate (URL, method) pairs merge; candidates appear in order of
// first appearance.
// candidateTier ranks a resolved host for cap prioritization (TR-15):
// same-host first, then same-parent-domain, then everything else the filter
// allowed. First-appearance order used to let third-party junk at the top of
// a 16MiB bundle crowd first-party routes out of the candidate cap.
func candidateTier(host, fileHost string) int {
	host = strings.ToLower(strings.TrimSpace(host))
	fileHost = strings.ToLower(strings.TrimSpace(fileHost))
	if host == "" || fileHost == "" || host == fileHost {
		return 0
	}
	if strings.HasSuffix(host, "."+fileHost) || strings.HasSuffix(fileHost, "."+host) {
		return 1
	}
	parent := func(h string) string {
		parts := strings.Split(h, ".")
		if len(parts) < 2 {
			return h
		}
		return strings.Join(parts[len(parts)-2:], ".")
	}
	if parent(host) == parent(fileHost) {
		return 1
	}
	return 2
}

func extractCandidates(body []byte, fileURL string, resolver referenceResolver, filter *hostFilter) extractionOutput {
	var out extractionOutput
	bindings, _ := extractBaseURLBindings(body)
	literals := scanStringLiterals(body)
	fileHost := ""
	if u, err := url.Parse(fileURL); err == nil {
		fileHost = u.Hostname()
	}
	// Collect well past the output cap (bounded), then prioritize by tier
	// and cap (TR-15). seq preserves first-appearance order within a tier.
	type ranked struct {
		cand Candidate
		tier int
		seq  int
	}
	const scanCap = maxCandidates * 8
	var pending []ranked
	byKey := map[string]int{}
	scanCapped := false
	for _, literal := range literals {
		val := normalizeTemplateLiteral(literal.value, bindings)
		kind := classifyReference(val)
		if kind == "" {
			continue
		}
		resolved, host := resolver.resolve(val, kind)
		if !filter.allows(host) {
			continue
		}
		method, params := recoverCallEvidence(body, literal)
		params = append(queryParams(resolved), params...)
		key := resolved + "\x00" + method
		if idx, seen := byKey[key]; seen {
			pending[idx].cand.Params = mergeParams(pending[idx].cand.Params, params)
			continue
		}
		if len(pending) >= scanCap {
			if !scanCapped {
				scanCapped = true
				out.warnings = append(out.warnings, "Endpoint candidates were capped at the analysis limit, so later references were not recorded.")
				out.degraded = true
			}
			continue
		}
		byKey[key] = len(pending)
		// Public output never carries a raw credential (Resolution 3): a secret in
		// the query string or in a recovered literal parameter is replaced here,
		// before the candidate can reach the tool result, the analysis record or an
		// asset. The endpoint shape stays; only the value goes.
		redactedURL, urlRedactions := redactCandidateURL(resolved)
		redactedParams, paramRedactions := redactCandidateParams(dedupParams(params))
		if removed := urlRedactions + paramRedactions; removed > 0 {
			out.redactedSecrets += removed
		}
		pending = append(pending, ranked{
			cand: Candidate{
				URL: redactedURL, Method: method, Params: redactedParams,
				SourceFile: fileURL, Line: literal.line,
			},
			tier: candidateTier(host, fileHost),
			seq:  len(pending),
		})
	}
	// TR-15: prioritize first-party before applying the output cap; stable
	// within a tier by first appearance.
	sort.SliceStable(pending, func(i, j int) bool { return pending[i].tier < pending[j].tier })
	if len(pending) > maxCandidates {
		if !scanCapped {
			out.warnings = append(out.warnings, "Endpoint candidates were capped at the analysis limit, so later references were not recorded.")
			out.degraded = true
		}
		pending = pending[:maxCandidates]
	}
	out.candidates = make([]Candidate, 0, len(pending))
	for _, p := range pending {
		out.candidates = append(out.candidates, p.cand)
	}
	return out
}

// recoverCallEvidence inspects the bytes around one reference literal. The
// HTTP verb comes from an explicit method option first, then from a known
// client helper name or XMLHttpRequest.open immediately before the literal.
// Parameters come from literal-valued params/data/body object entries.
func recoverCallEvidence(body []byte, literal stringLiteral) (string, []map[string]any) {
	preStart := literal.start - evidencePrefix
	if preStart < 0 {
		preStart = 0
	}
	pre := string(body[preStart:literal.start])
	method := ""
	if match := xhrOpenPattern.FindStringSubmatch(pre); match != nil {
		method = strings.ToUpper(match[1])
	} else if match := methodCallPattern.FindStringSubmatch(pre); match != nil {
		method = strings.ToUpper(match[1])
	}
	// Also check method: "POST" appearing immediately BEFORE `url: "/api/..."` in
	// object-style calls like `axios({ method: "POST", url: "/api/orders" })`.
	// Only a literal that is an object property value may borrow the option from
	// its enclosing object, and only from an object that is still open at the
	// literal. This prevents a closed object in an earlier statement from
	// attributing its verb to a later call.
	if method == "" && lastNonSpaceByte([]byte(pre)) == ':' {
		if m := methodOptionFromEnclosingObject([]byte(pre)); m != "" {
			method = m
		}
	}
	postEnd := literal.end + evidenceWindow
	if postEnd > len(body) {
		postEnd = len(body)
	}
	// Evidence stops at the statement boundary so a following call line is
	// never mistaken for this call's options. A newline ends the search only
	// when the expression is not continued (inside an object/array or after a
	// continuation punctuation character); multiline calls keep their options.
	post := callEvidencePost(body, literal.end, postEnd)
	if match := methodOptionPattern.FindStringSubmatch(string(post)); match != nil && validMethods[strings.ToUpper(match[1])] {
		method = strings.ToUpper(match[1])
	}
	var params []map[string]any
	for _, match := range paramsOptionPattern.FindAllStringSubmatch(string(post), 4) {
		params = append(params, parseObjectEntries(match[1])...)
	}
	return method, params
}

// lastNonSpaceByte returns the last non-whitespace byte in b, or 0.
func lastNonSpaceByte(b []byte) byte {
	for i := len(b) - 1; i >= 0; i-- {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			continue
		}
		return b[i]
	}
	return 0
}

// objectStillOpen reports whether the '{' at start is still open at the end of
// s, ignoring braces inside quoted strings.
func objectStillOpen(s []byte) bool {
	depth := 0
	var quote byte
	escaped := false
	for _, c := range s {
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '{':
			depth++
		case '}':
			depth--
			if depth <= 0 {
				return false
			}
		}
	}
	return depth > 0
}

// methodOptionFromEnclosingObject finds a method/type option in the nearest
// object literal that is still open immediately before an object property
// value literal. Closed objects from earlier statements are skipped.
func methodOptionFromEnclosingObject(pre []byte) string {
	idx := len(pre)
	for idx > 0 {
		brace := bytes.LastIndexByte(pre[:idx], '{')
		if brace < 0 {
			return ""
		}
		if objectStillOpen(pre[brace:]) {
			if match := methodOptionPattern.FindStringSubmatch(string(pre[brace:])); match != nil {
				if m := strings.ToUpper(match[1]); validMethods[m] {
					return m
				}
			}
		}
		idx = brace
	}
	return ""
}

// callEvidencePost returns the post-literal bytes that still belong to the
// same call expression. It cuts at a top-level ';' and at a newline that acts
// as an automatic-semicolon-insertion (ASI) statement boundary. Newlines
// inside an object/array opened after the literal, or following continuation
// punctuation, do not cut.
func callEvidencePost(body []byte, start, end int) []byte {
	if start < 0 {
		start = 0
	}
	if end > len(body) {
		end = len(body)
	}
	if end <= start {
		return nil
	}
	src := body[start:end]
	out := make([]byte, 0, len(src))
	depth := 0
	var quote byte
	escaped := false
	prev := byte(0)
	if start > 0 {
		prev = body[start-1]
	}
	for i := 0; i < len(src); i++ {
		c := src[i]
		if quote != 0 {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case ';':
			if depth == 0 {
				return out
			}
		case '\n', '\r':
			if depth == 0 {
				next := nextNonSpaceByte(src, i+1)
				if !continuesExpression(prev, next) {
					return out
				}
			}
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		}
		out = append(out, c)
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			prev = c
		}
	}
	return out
}

func nextNonSpaceByte(b []byte, from int) byte {
	for i := from; i < len(b); i++ {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			continue
		}
		return b[i]
	}
	return 0
}

// continuesExpression reports whether a newline between prev and next is a
// continuation of the same JavaScript expression (no ASI semicolon), not a
// statement boundary.
func continuesExpression(prev, next byte) bool {
	if strings.ContainsRune(`,([{.:?=+-*/%!&|^<~`, rune(prev)) {
		return true
	}
	if strings.ContainsRune(`,.:?=+-*/%!&|^<>)~`, rune(next)) {
		return true
	}
	return false
}

// queryParams recovers parameters carried in the reference's own query
// string, preserving their order.
func queryParams(resolved string) []map[string]any {
	idx := strings.IndexAny(resolved, "?#")
	if idx < 0 {
		return nil
	}
	query := resolved[idx+1:]
	if hash := strings.IndexByte(query, '#'); hash >= 0 {
		query = query[:hash]
	}
	if query == "" {
		return nil
	}
	var out []map[string]any
	for _, pair := range strings.Split(query, "&") {
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		name, value = queryUnescape(name), queryUnescape(value)
		if name == "" {
			continue
		}
		out = append(out, map[string]any{"name": name, "value": value})
	}
	return out
}

func queryUnescape(value string) string {
	if decoded, err := url.QueryUnescape(value); err == nil {
		return decoded
	}
	return value
}

// parseObjectEntries turns a shallow object literal body into name/value
// parameter pairs. Only literal values are evidence; identifiers and calls
// are skipped.
func parseObjectEntries(content string) []map[string]any {
	var out []map[string]any
	for _, entry := range splitObjectEntries(content) {
		if len(out) >= maxParamsPerObject {
			break
		}
		entry = strings.TrimSpace(entry)
		key, value, ok := strings.Cut(entry, ":")
		if !ok {
			continue
		}
		key = strings.Trim(strings.TrimSpace(key), `"'`)
		value = strings.TrimSpace(value)
		if key == "" || !isLiteralValue(value) {
			continue
		}
		out = append(out, map[string]any{"name": key, "value": literalValueText(value)})
	}
	return out
}

func isLiteralValue(value string) bool {
	switch value {
	case "true", "false", "null":
		return true
	}
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
		return true
	}
	_, err := strconv.ParseFloat(value, 64)
	return err == nil
}

func literalValueText(value string) string {
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
		return unescapeJSString([]byte(value[1 : len(value)-1]))
	}
	return value
}

// splitObjectEntries splits a shallow object literal body on commas that are
// outside quotes and brackets.
func splitObjectEntries(content string) []string {
	var out []string
	var current strings.Builder
	depth := 0
	var quote byte
	for i := 0; i < len(content); i++ {
		c := content[i]
		if quote != 0 {
			current.WriteByte(c)
			if c == '\\' && i+1 < len(content) {
				i++
				current.WriteByte(content[i])
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
			current.WriteByte(c)
		case '(', '[', '{':
			depth++
			current.WriteByte(c)
		case ')', ']', '}':
			depth--
			current.WriteByte(c)
		case ',':
			if depth == 0 {
				out = append(out, current.String())
				current.Reset()
			} else {
				current.WriteByte(c)
			}
		default:
			current.WriteByte(c)
		}
	}
	if strings.TrimSpace(current.String()) != "" {
		out = append(out, current.String())
	}
	return out
}

func dedupParams(params []map[string]any) []map[string]any {
	var out []map[string]any
	seen := map[string]bool{}
	for _, param := range params {
		name, _ := param["name"].(string)
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, param)
	}
	return out
}

func mergeParams(existing, incoming []map[string]any) []map[string]any {
	if len(incoming) == 0 {
		return existing
	}
	return dedupParams(append(existing, incoming...))
}
