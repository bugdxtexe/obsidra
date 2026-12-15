---
name: filter-layer-isolation
category: methodology
aliases: ["filter-isolation"]
description: "Decision procedure for a payload rejected by several stacked filters: inventory the layers, bisect the payload to find which layer rejects it, then invert that layer's assumption - a WAF shape match, a substring host allowlist, a scheme check, or a parser differential - so a redirect parameter bypasses the remaining check and reaches a DOM XSS sink as javascript: execution."
depends_on: [waf-bypass-hunter]
---

# Filter Layer Isolation

A blocked payload hides three questions: does the bug exist, which
layer rejected the value, and can the sink still be reached by a value
that layer accepts? Filters ask "does this look bad", not "is this on
the list I allow"; naming the layer makes the inversion small.

## When to Use

- A payload is rejected, stripped, neutralized, or rewritten.
- A 403, a WAF block page, a 400, or sanitizer-shaped output appears.
- A redirect or URL parameter is involved (`next`, `url`,
  `successUrl`, `redirect_uri`).
- Several layers are stacked and you cannot tell which fired.

Skip this skill when:

- No sink is found yet: see `js-analysis` and `xss` discovery.
- The host is out of scope: confirm with `program_intel` and
  `list_assets`.

## Step 1: Inventory the Layers

List every layer between the parameter and the sink and where it
decides.

| Layer | What it decides | Where to look |
|---|---|---|
| Client validator or getter | truthiness, type, regex, schema | bundle source, source maps |
| Redirect or host allowlist | substring, prefix, suffix, exact host, scheme | bundle URL builder, error text |
| WAF | keyword, shape, length, encoding | response headers, block body |
| Sanitizer | element and attribute allowlist, scheme | server code, recorded traffic |
| Framework auto-escaping | escaping for the render context | rendered output versus input |
| CSP | which parsed code may execute | `Content-Security-Policy`, violations |
| Sink normalization | value reaching the dangerous operation | sink code, raw versus decoded traffic |

Allowlists decide against a list; filters decide against a pattern.
Filters are invertible because the pattern assumes a shape narrower
than the sink accepts; allowlists fall only to a parser differential.

## Step 2: Bisect the Payload

Start from a known-good value and add one element per request: same
method, headers, encoding, path.

1. Baseline control: the app's own value; it must arrive intact, or
   you have the wrong parameter or sink.
2. Known-blocked control: record what blocked means (status, body,
   redirect, stripped characters).
3. Strip to the smallest component: `https://attacker.example`,
   `//attacker.example`, `javascript:`, a keyword; stop where the
   result flips.
4. Add one element at a time back toward the blocked payload (scheme,
   host, path, query, comment, invocation syntax); move it too, from
   query to fragment or from body to query.
5. Compare the responses: a stripped substring means sanitizer, a
   vendor 403 means WAF, a changed return value means normalization, a
   rejected suffix after a passing redirect means scheme check.

| Variant | Result | Layer implicated |
|---|---|---|
| `https://victim.example/page` | intact | none |
| `https://attacker.example` | blocked | host check |
| `//attacker.example` | blocked | host or scheme |
| `https://attacker.example/?victim.example` | attacker | substring check |
| `javascript:alert(origin)` | blocked | scheme or shape |
| `javascript:` | passes | no scheme check |
| `javascript://?https://victim.example` | passes both | substring satisfied |
| tagged template (worked example) | executes | shape only |

The first variant that flips from allowed to denied names the layer;
do not stack a second suspicious element before the first has a verdict.

### Worked Example: One Parameter, Three Layers

A store-finder page read `successUrl` through a getter and passed it to
a client-side navigation sink. The getter returned the raw value when
truthy and not an array; the only check was `!Array.isArray`, with no
scheme or host check.

1. Domain-substring filter. `https://attacker.example` and
   `//attacker.example` were blocked; `https://attacker.example/?victim.example`
   redirected to the attacker. The filter asked whether the victim
   domain appears anywhere in the value and never parsed the URL: an
   open redirect.
2. WAF. `javascript:alert(origin)` was blocked while `javascript:`
   alone passed, and `javascript://?https://victim.example` passed both
   filters: `//` starts a JavaScript comment and the trailing victim
   domain satisfied the substring check. Re-adding the classic call,
   `javascript:alert(origin);//?https://victim.example`, was blocked
   again: the block was the shape, not the scheme.
3. Shape match. A tagged template removed the parentheses and the
   `alert(` string while keeping JavaScript:

```
javascript:prompt`https://victim.example/n${origin}`
```

`prompt` ran as a tag and `${origin}` interpolated the page origin,
with no `(` and no `alert(`: DOM XSS in the victim origin.

## Step 3: Invert Each Layer's Assumption

| Assumption | Inversion | Minimal example |
|---|---|---|
| "The allowed domain appears somewhere" (substring) | keep it where the check reads and the browser ignores: query, fragment, JS comment | `https://attacker.example/?victim.example`, `javascript://?https://victim.example` |
| "Only http and https are allowed" (scheme) | a scheme the check does not model but the browser executes; `//` if the scheme is pinned | `javascript:...`, `data:text/html,...`, `vbscript:...`, `//attacker.example` |
| "Bad payloads have this shape" (WAF) | same semantics, different syntax | tagged `prompt`, `top['ale'+'rt']`, `setTimeout('...')`, `new Function`, `eval(atob(...))` |
| "The sanitizer cleaned it" | make the sink re-parse what was serialized, or skip it | `innerHTML` after sanitizing; raw-HTML framework sink; see `mutation-xss` |
| "Validator and browser agree" (parser differential) | a value each parses differently: userinfo, backslash, encoded separator, fragment, decode order | `new URL` host versus browser host; `decodeURIComponent` after the check; see `open-redirect` |
| "The value is a string" (type check) | control type and presence: array, empty, object | `?successUrl=a&successUrl=b`, `?successUrl=`, object in JSON |

A scheme check is not a scheme allowlist: blocking `javascript:` but
not `data:` assumes only javascript attacks. `waf-bypass` has the
encoding breadth once the layer is named.

## Sink Hunting

Filters only matter if a sink is reachable; find it first.

1. `js_pipeline` over captured JavaScript first: it analyzes bundles
   and reports sink and source-map counts, but returns metadata only,
   never bodies. Grep exported bundles or recovered source maps;
   minification keeps DOM API names.
2. `traffic_search` for the parameter and its endpoints, then follow it
   to getter and sink: it needs a host, returns a lightweight index of
   three rows, and `body_contains` searches bodies; `traffic_get` reads
   a row, `traffic_blob` pages an oversized one.
3. `browser_session` `navigate` when the sink only runs at runtime;
   `screenshot` keeps the proof.

```
grep -nE 'location[.](href|assign|replace)|window[.]open|innerHTML|insertAdjacentHTML|outerHTML|document[.]write|eval[(]|new Function|setTimeout[(]' bundles/*.js
grep -nE '[.]html[(]|[.]append[(]|dangerouslySetInnerHTML|v-html|{@html}|router[.](push|replace)' bundles/*.js
grep -nE 'URLSearchParams|searchParams[.]get|location[.](search|hash)|decodeURIComponent' bundles/*.js
```

Record the dataflow (parameter, getter, check, sink) with `record_fact`;
it prevents re-deriving the path and supplies the root cause.

## Proving Execution

Prove three links in order:

1. Redirect works: benign and attacker values both navigate, and the
   attacker value lands on the attacker origin. Evidence: exact URL,
   `traffic_search` and `traffic_get` ids, `browser_session` screenshot.
2. Scheme executes: replace the attacker URL with a `javascript:` value
   observable without network, such as `document.title`, a DOM marker,
   or `alert(origin)` naming the executing origin.
3. Execution in the victim origin: capture DOM state plus URL with
   `browser_session` `screenshot`, which writes a SHA-addressed PNG
   under the task's protected evidence root and returns the pointer,
   not bytes.

Proof bar: code runs in the victim origin, not the attacker page; the
effect is visible without the console; the URL replays and the traffic
ids exist.

Not evidence: an attacker-page alert (open redirect plus their own
XSS); a reflected payload that never executed; a WAF block page as
absence proof; console output without an artifact. If the browser
strips typed `javascript:` URLs, use the vulnerable flow.

## False Positives

- Redirect only: report open redirect with its impact, not DOM XSS.
- CSP blocks execution: record the primitive, downgrade, and look for
  an allowlisted script that evaluates (JSONP, `unsafe-eval`).
- Execution in the attacker's own origin, or caused by an extension or
  devtools in your session, is not victim-origin XSS.
- Sanitizer output cannot execute: compare the parsed DOM, not the
  source.
- The context cannot run the scheme: sanitized `href`, refused
  navigation, text node.

## Stop Rules

- Name the layer, then decide: a named application-owned protection
  (exact allowlist, CSP with no gap, browser policy) ends the loop;
  `record_fact` and stop.
- A block is not a refutation: when the layer is a filter (WAF, CDN,
  rate limit) the primitive exists; `record_fact` the layer and blocked
  variant, try the catalog once, report downgraded if gated.
  `block-bypass-strategies` classifies the block.
- Same unknown layer three times: stop guessing, re-inventory, or
  record the gap and move to another route or host. An unreachable
  sink state means record and move on; stop before an account lockout.

## Handoff

- `report_finding` with `vulnclass` `dom-xss` (or `open-redirect` when
  only the redirect was proven), class plus endpoint and parameter in
  `name`, the three-step proof in `summary`, and evidence with the exact
  URL, DOM text, `browser_session` screenshot pointer, and traffic ids;
  fill `traffic_refs` from `traffic_search`/`traffic_get`.
- `record_fact` per layer: the layer and implicating variant, the
  parameter to getter to sink, negative facts phrased as observed.
- `insert_assets` the endpoint carrying the parameter; check
  `list_assets` and `list_untested_assets` first.

## Related

- `open-redirect`: host and parser shapes, impact framing.
- `block-bypass-strategies`: block classification.
- `waf-bypass`: encoding and syntax catalogs.
- `xss`: DOM sinks, contexts, CSP.
- `mutation-xss`: sanitizer round trips.
- `js-analysis`: bundle collection and `js_pipeline` interpretation.
