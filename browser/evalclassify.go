package browser

import (
	"encoding/json"
	"strings"
	"unicode"
)

// EvaluateReadOnlyShape reports whether a browser_evaluate payload is
// provably read-only-shaped JavaScript: it may observe the page (reads,
// queries, mapping over results) but contains no network calls, no DOM or
// storage mutation, no navigation, no code generation, and no scheduled
// callbacks. Anything the token classifier cannot prove read-only is
// sensitive and keeps the human-approval path.
//
// This is a deliberately conservative token heuristic, not a proof: it
// fails closed on any doubt (unknown constructs, unicode escapes, computed
// access on global roots, oversized payloads, unextractable function
// source). False positives cost one human click; false negatives are
// bounded by the exact-request fingerprint binding and auto-approve audit
// logging. Obfuscated payloads (string-built identifiers, bracket access
// with non-literal keys on globals) classify sensitive by construction.
func EvaluateReadOnlyShape(code string) bool {
	sensitive, _ := ClassifyEvaluate(code)
	return !sensitive
}

// ClassifyEvaluate tokenizes JS source and reports whether it contains any
// mutating/network/code-generating construct, with up to 3 human-readable
// reasons. code is the raw function source from the tool arguments.
func ClassifyEvaluate(code string) (bool, []string) {
	if strings.TrimSpace(code) == "" || len(code) > 64*1024 {
		return true, []string{"empty or oversized evaluate payload"}
	}
	if strings.Contains(code, "\\u") {
		return true, []string{"unicode escape in evaluate payload (fail-closed)"}
	}
	toks, ok := tokenizeJS(code)
	if !ok {
		return true, []string{"evaluate payload could not be tokenized"}
	}
	c := &evalClassifier{toks: toks, declared: collectDeclared(toks)}
	c.run()
	if len(c.reasons) > 3 {
		c.reasons = c.reasons[:3]
	}
	return len(c.reasons) > 0, c.reasons
}

type jsToken struct {
	kind string // ident, string, number, punct
	text string
}

func tokenizeJS(src string) ([]jsToken, bool) {
	var toks []jsToken
	i := 0
	for i < len(src) {
		ch := src[i]
		switch {
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
			i++
		case ch == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case ch == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return nil, false
			}
			i += 2 + end + 2
		case ch == '\'' || ch == '"' || ch == '`':
			str, next, ok := scanJQString(src, i)
			if !ok {
				return nil, false
			}
			toks = append(toks, jsToken{kind: "string", text: str})
			i = next
		case ch == '_' || ch == '$' || unicode.IsLetter(rune(ch)):
			j := i + 1
			for j < len(src) && (src[j] == '_' || src[j] == '$' || src[j] >= 0x80 || (unicode.IsLetter(rune(src[j])) || unicode.IsDigit(rune(src[j])))) {
				j++
			}
			toks = append(toks, jsToken{kind: "ident", text: src[i:j]})
			i = j
		case ch >= '0' && ch <= '9':
			j := i + 1
			for j < len(src) && ((unicode.IsLetter(rune(src[j])) || unicode.IsDigit(rune(src[j]))) || src[j] == '.' || src[j] == '_') {
				j++
			}
			toks = append(toks, jsToken{kind: "number", text: src[i:j]})
			i = j
		default:
			// Longest-match punctuation.
			matched := ""
			for _, op := range []string{"===", "!==", "?.", "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "++", "--", "+=", "-=", "*=", "/=", "%=", "**", "?.", "..."} {
				if strings.HasPrefix(src[i:], op) {
					matched = op
					break
				}
			}
			if matched == "" {
				matched = src[i : i+1]
			}
			toks = append(toks, jsToken{kind: "punct", text: matched})
			i += len(matched)
		}
	}
	return toks, true
}

// scanJQString scans a quoted string starting at src[i]; returns its raw
// inner content (template ${} expressions are flattened into the content
// with the delimiters kept as text markers so inner tokens still classify).
func scanJQString(src string, i int) (string, int, bool) {
	quote := src[i]
	var b strings.Builder
	j := i + 1
	for j < len(src) {
		ch := src[j]
		if ch == '\\' {
			if j+1 >= len(src) {
				return "", 0, false
			}
			b.WriteString(src[j : j+2])
			j += 2
			continue
		}
		if quote == '`' && ch == '$' && j+1 < len(src) && src[j+1] == '{' {
			// Flatten ${...} so blocked tokens inside still classify.
			depth := 1
			k := j + 2
			for k < len(src) && depth > 0 {
				switch src[k] {
				case '{':
					depth++
				case '}':
					depth--
				}
				k++
			}
			if depth != 0 {
				return "", 0, false
			}
			b.WriteString(src[j:k])
			j = k
			continue
		}
		if ch == quote {
			return b.String(), j + 1, true
		}
		if ch == '\n' && quote != '`' {
			return "", 0, false
		}
		b.WriteByte(ch)
		j++
	}
	return "", 0, false
}

// collectDeclared gathers locally declared names (const/let/var declarators
// and function/arrow parameters) so writes to genuinely local objects are
// not flagged. Approximation is safe-direction: missing a declaration only
// makes the classifier stricter.
func collectDeclared(toks []jsToken) map[string]bool {
	declared := map[string]bool{"document": true, "window": false} // document pre-seeded differently below
	delete(declared, "document")
	delete(declared, "window")
	for i, t := range toks {
		if t.kind != "ident" {
			continue
		}
		switch t.text {
		case "const", "let", "var":
			// Walk declarator list at depth 0: NAME (= init)? (, NAME ...)*
			depth := 0
			expectName := true
		walkDecl:
			for j := i + 1; j < len(toks); j++ {
				tk := toks[j]
				if tk.kind == "punct" {
					switch tk.text {
					case "(", "[", "{":
						// Destructuring: every ident until } is a declaration.
						if expectName && tk.text == "{" {
							for k := j + 1; k < len(toks) && toks[k].text != "}"; k++ {
								if toks[k].kind == "ident" {
									declared[toks[k].text] = true
								}
							}
						}
						depth++
					case ")", "]", "}":
						depth--
					case ",":
						if depth == 0 {
							expectName = true
							continue
						}
					case ";":
						if depth <= 0 {
							break walkDecl
						}
					}
				}
				if expectName && depth == 0 && tk.kind == "ident" {
					declared[tk.text] = true
					expectName = false
				}
			}
		case "function":
			// function name? (params)
			j := i + 1
			if j < len(toks) && toks[j].kind == "ident" {
				declared[toks[j].text] = true
				j++
			}
			if j < len(toks) && toks[j].text == "(" {
				for k := j + 1; k < len(toks) && toks[k].text != ")"; k++ {
					if toks[k].kind == "ident" {
						declared[toks[k].text] = true
					}
				}
			}
		}
		// Arrow params: (a, b) => or x =>
		if t.text == "(" {
			depth := 0
			for j := i; j < len(toks); j++ {
				switch toks[j].text {
				case "(":
					depth++
				case ")":
					depth--
					if depth == 0 && j+1 < len(toks) && toks[j+1].text == "=>" {
						for k := i + 1; k < j; k++ {
							if toks[k].kind == "ident" {
								declared[toks[k].text] = true
							}
						}
					}
				}
				if depth <= 0 {
					break
				}
			}
		}
		if t.text == "=>" && i > 0 && toks[i-1].kind == "ident" {
			declared[toks[i-1].text] = true
		}
	}
	return declared
}

type evalClassifier struct {
	toks     []jsToken
	declared map[string]bool
	reasons  []string
}

func (c *evalClassifier) flag(reason string) { c.reasons = append(c.reasons, reason) }

// blocked bare identifiers: network, code generation, scheduling.
var evalBlockedIdents = map[string]bool{
	"fetch": true, "XMLHttpRequest": true, "WebSocket": true, "EventSource": true,
	"Worker": true, "SharedWorker": true, "sendBeacon": true,
	"eval": true, "Function": true, "importScripts": true,
	"defineProperty": true, "defineGetter": true, "defineSetter": true,
	"alert": true, "confirm": true, "prompt": true,
	"setTimeout": true, "setInterval": true, "requestAnimationFrame": true,
	"queueMicrotask": true, "open": false,
}

// blocked member names (call or computed access): DOM/storage mutation,
// navigation, dispatch, event registration.
var evalBlockedMembers = map[string]bool{
	"appendChild": true, "insertBefore": true, "insertAdjacentHTML": true,
	"insertAdjacentElement": true, "insertAdjacentText": true,
	"removeChild": true, "replaceChild": true, "remove": true,
	"setAttribute": true, "removeAttribute": true, "toggleAttribute": true,
	"click": true, "submit": true, "dispatchEvent": true, "addEventListener": true,
	"removeEventListener": true, "setItem": true, "removeItem": true, "clear": true,
	"write": true, "writeln": true,
	"postMessage": true, "send": true, "connect": true, "defineProperty": true,
	"defineGetter": true, "defineSetter": true, "importScripts": true,
	"execCommand": true, "requestPointerLock": true, "focus": false,
}

// array mutators blocked unless the receiver root is a declared local.
var evalMutatingMethods = map[string]bool{
	"push": true, "pop": true, "splice": true, "shift": true, "unshift": true,
	"sort": true, "reverse": true, "fill": true, "copyWithin": true,
}

var evalGlobalRoots = map[string]bool{
	"document": true, "window": true, "globalThis": true, "location": true,
	"navigator": true, "localStorage": true, "sessionStorage": true, "history": true,
}

var assignOps = map[string]bool{
	"=": true, "+=": true, "-=": true, "*=": true, "/=": true, "%=": true,
}

func (c *evalClassifier) run() {
	toks := c.toks
	for i, t := range toks {
		if t.kind == "ident" {
			if evalBlockedIdents[t.text] {
				// Bare globals only: a declared local shadowing the name is fine.
				if !c.declared[t.text] {
					c.flag("blocked identifier " + t.text)
				}
			}
			if t.text == "import" && i+1 < len(toks) && toks[i+1].text == "(" {
				c.flag("dynamic import()")
			}
			if t.text == "with" && i+1 < len(toks) && toks[i+1].text == "(" {
				c.flag("with statement hides scope")
			}
			if t.text == "delete" && i+1 < len(toks) && toks[i+1].kind == "ident" {
				c.flag("delete operator")
			}
			if t.text == "cookie" && i > 0 && (toks[i-1].text == "." || toks[i-1].text == "?.") {
				c.flag("cookie access (read or write) hands session material to the caller")
			}
		}
		if t.kind == "punct" && (t.text == "." || t.text == "?.") && i+1 < len(toks) && toks[i+1].kind == "ident" {
			name := toks[i+1].text
			root := c.rootIdent(i)
			if evalBlockedMembers[name] {
				c.flag("blocked member " + name)
			}
			if evalMutatingMethods[name] && !c.declared[root] {
				c.flag("mutating method " + name + " on non-local receiver")
			}
			// assign/replace/open are read patterns on ordinary objects
			// (Object.assign merge, String.replace) but navigation/eval
			// shaped on globals: location.assign, window.open, ...
			if (name == "assign" || name == "replace" || name == "open") && evalGlobalRoots[root] {
				c.flag("blocked global member " + name + " on " + root)
			}
		}
		if t.text == "[" && i+1 < len(toks) {
			c.checkBracket(i)
		}
		if assignOps[t.text] && i > 0 {
			c.checkAssignmentTarget(i)
		}
		if (t.text == "++" || t.text == "--") && i > 0 {
			// Postfix/prefix update on a member expression mutates it.
			if c.isMemberChainEndingAt(i - 1) {
				c.flag("member update " + t.text)
			}
		}
	}
}

// rootIdent walks back over a member chain from the dot at dotIdx and
// returns the root identifier ("" when the chain starts with a non-ident).
func (c *evalClassifier) rootIdent(dotIdx int) string {
	j := dotIdx - 1
	for j >= 0 {
		tk := c.toks[j]
		if tk.kind == "ident" {
			if j == 0 || (c.toks[j-1].text != "." && c.toks[j-1].text != "?." && c.toks[j-1].text != "[") {
				return tk.text
			}
			j--
			continue
		}
		if tk.text == "]" {
			// Skip balanced bracket segment.
			depth := 0
			for ; j >= 0; j-- {
				if c.toks[j].text == "]" {
					depth++
				} else if c.toks[j].text == "[" {
					depth--
					if depth == 0 {
						break
					}
				}
			}
			j--
			continue
		}
		return ""
	}
	return ""
}

func (c *evalClassifier) checkBracket(open int) {
	root := c.rootIdent(open)
	if evalGlobalRoots[root] {
		// Computed access on a global with anything but a plain read-only
		// literal key is unprovable -> sensitive.
		if open+2 < len(c.toks) && c.toks[open+1].kind == "string" && c.toks[open+2].text == "]" {
			key := c.toks[open+1].text
			if evalBlockedMembers[key] || evalBlockedIdents[key] || key == "cookie" {
				c.flag("computed access to blocked key " + key)
				return
			}
			return // literal read-only key on a global: allowed read
		}
		c.flag("computed access on global " + root)
		return
	}
	if open+2 < len(c.toks) && c.toks[open+1].kind == "string" && c.toks[open+2].text == "]" {
		key := c.toks[open+1].text
		if evalBlockedMembers[key] || evalBlockedIdents[key] || key == "cookie" {
			c.flag("computed access to blocked key " + key)
		}
	}
}

// checkAssignmentTarget flags writes (plain or compound) whose target is a
// member chain rooted at a non-local. Writes to declared locals are fine.
func (c *evalClassifier) checkAssignmentTarget(opIdx int) {
	j := opIdx - 1
	if j < 0 {
		return
	}
	// Walk back over member chain: ident (.ident | [ ... ])*
	isMember := false
	for j >= 0 {
		tk := c.toks[j]
		switch {
		case tk.kind == "ident":
			if j-1 >= 0 && (c.toks[j-1].text == "." || c.toks[j-1].text == "?.") {
				isMember = true
				j -= 2
				continue
			}
			j--
			if isMember {
				if !c.declared[tk.text] {
					c.flag("member assignment on " + tk.text)
				}
				return
			}
			return // plain identifier assignment
		case tk.text == "]":
			depth := 0
			for ; j >= 0; j-- {
				if c.toks[j].text == "]" {
					depth++
				} else if c.toks[j].text == "[" {
					depth--
					if depth == 0 {
						break
					}
				}
			}
			isMember = true
			j--
		default:
			return
		}
	}
}

func (c *evalClassifier) isMemberChainEndingAt(idx int) bool {
	if idx < 1 {
		return false
	}
	return c.toks[idx].kind == "ident" && (c.toks[idx-1].text == "." || c.toks[idx-1].text == "?.")
}

// EvaluateArgumentsReadOnly extracts the function source from
// browser_evaluate tool arguments metadata and classifies it. Any shape
// the extractor cannot read is sensitive (fail-closed).
func EvaluateArgumentsReadOnly(metadata json.RawMessage) bool {
	var args struct {
		Function string `json:"function"`
	}
	if len(metadata) == 0 || json.Unmarshal(metadata, &args) != nil || strings.TrimSpace(args.Function) == "" {
		return false
	}
	return EvaluateReadOnlyShape(args.Function)
}
