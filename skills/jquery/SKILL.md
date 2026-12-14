---
name: jquery
category: technologies
aliases: ["jquery"]
description: "jQuery attack surface: HTML-string sinks (html/append/after/before/wrap), selector injection into $(), script-GIF/legacy-CVE gadgets, and version-pinned probes"
depends_on: [mutation-xss, client-side-template-injection]
---

# jQuery

jQuery's attack surface is a short list of sink functions that parse HTML
strings, selector injection into `$()` reaching unexpected parsers, and a
long tail of legacy CVEs on unpatched versions. The skill is sink catalog +
version discipline; the delivery classes (reflected/stored/DOM XSS) own the
finding taxonomy.

## Sink Catalog (HTML-parsing jQuery APIs)

| Sink | Parses HTML? | Injection shape |
|---|---|---|
| `.html(x)` | yes | Full HTML injection when x is attacker-influenced |
| `.append(x)` / `.prepend(x)` / `.after(x)` / `.before(x)` / `.wrap(x)` | yes | Same — any string arg is parsed |
| `.attr("href", x)` / `.attr("src", x)` | no (but lands in URL context) | `javascript:` URLs into attr sinks |
| `$("<div>", {html: x})` | yes (the html option) | Constructor-form sink |
| `$(x)` selector string | yes when it *looks like* HTML (leading `<`) | Selector-injection into HTML parsing |
| `.append(function)` / DOM-node args | no | Safe shapes (nodes/functions bypass parsing) |

## Version Discipline (the legacy-CVE layer)

Fingerprint the version (bundle header comment, `jQuery.fn.jquery` in
console-captured responses, `/?jquery` asset paths) and map:

| Version band | Known gadget | Probe |
|---|---|---|
| < 3.5 | `.html()`-family HTML parsing differences; `jQuery.parseHTML` without `keepScripts` context bugs | mXSS shapes through the parse stack (`mutation-xss`) |
| < 3.0 (2.x) | `jQuery.fn.attr` setter quirks; cross-domain `jQuery.ajax` without CORS sanitation | legacy cross-origin probes |
| 1.x | `$(location.hash)` selector→HTML injection (hash starting `<`); `jQuery.ajax` script-JSONP defaults | hash → `$()` DOM XSS on ancient apps |
| Sizzle selectors any | `$(userInput)` reaching `document.querySelectorAll` errors as oracles | selector error-message leakage |

Legacy bands justify version-gated probing only on the fingerprinted
version — never "maybe it's old" spraying.

## High-Value Tests

### Sink tracing
1. Find the jQuery calls in the page's scripts (bundle grep: `.html(`,
   `.append(`, `$(` with template literals) whose argument traces to user
   input (URL param, stored field, postMessage, hash).
2. Prove the trace with a marker pair: benign marker string rendering, and
   a `<img src=x onerror=MARKER>`-grade payload rendering *executed*
   (alert/DOM proof, not source-level echo).
3. The DOM-variant: `$(location.hash)` / `$(window.location.search)`
   patterns — input you control without any server round-trip.

### Selector injection
- `$()` with a selector string you influence: error oracles
  (`unrecognized expression` disclosing structure) and, on the
  `:contains()`/attribute-selector families, no direct execution — the
  value is the oracle and the occasional old-version parse-to-HTML.
- `$()` argument reaching other parsers (prototype pollution → jQuery
  `extend` gadget chains: pollute → `.html` template payloads — the
  `prototype-pollution` skill owns that chain; jQuery is the sink layer).

### URL-attribute sinks
- `.attr("href", userValue)` / `$(a).attr(...)` landing `javascript:`
  scheme URLs into clickable links: the URL-context family (`scheme
  confusion: `java\0script:`? no — modern browsers handle the null byte;
  test the plain `javascript:` acceptance).

### Legacy delivery
- On fingerprinted old versions: the specific CVE/gadget probe per the
  table above, through your own controlled pages first, target-validated
  with benign markers only.

## Proof Minimum

- Sink trace: the code path (bundle + line) and the input path (request/
  DOM source), with the executed marker capture.
- Selector oracle: the differing error outputs with structure disclosure.
- Version-gated probe: the fingerprinted version + the gadget probe
  result; never claim a CVE without the version pin.

## False Positives / Kill Criteria

- `.html()` over operator-controlled static strings: no injection path.
- jQuery present but no user-input → sink trace after bundle review: the
  library is decoration, not surface.
- Modern 3.5+ with parseHTML keep-scripts semantics correct: the legacy
  gadgets are dead; only the sink traces matter.

## Related Skills

- `mutation-xss` (parser-confusion chains into jQuery sinks)
- `prototype-pollution` (jQuery `extend`/`.html` gadget chains)
- `client-side-template-injection` (sibling client-side sink family)
- `bootstrap` (sibling library; jQuery-dependent surfaces)

## Worked Deep-Dive: The Sink-Trace Method

jQuery sinks hide behind helper functions: the page code says
`renderTooltip(data.bio)` and the helper does `el.html(marked(text))` —
the sink is two layers from the API surface. The trace: (1) grep bundles
for the sink set (`.html(`, `.append(`, `$("<` constructor forms); (2)
walk backwards through minified helper names (the call graph in the
bundle, cross-referenced with source maps when present); (3) at each
candidate, the marker pair decides: benign marker renders (input reaches
the sink), payload marker executes (the sink parses it). The trace
transcript (helper chain) is the finding's mechanism evidence —
"input X reaches .html() via helpers a→b→c".

## Worked Deep-Dive: Version-Gadget Honesty

The legacy gadget table justifies probes only on a fingerprinted old
version — and the fingerprint must come from the *served* bundle, not a
version string in a readme. The honest sequence: fingerprint
(`jQuery.fn.jquery` reachable via a console-capture or the bundle header)
→ pin the band → run the band's gadget probe on your own test page first
(payload known-good) → then the target probe with a benign marker. A
gadget "working" in your test page and failing on the target is a kill
(patched/hardened), not a maybe.
