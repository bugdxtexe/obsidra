---
name: mutation-xss
category: vulnerabilities
aliases: ["mxss", "mutation_xss", "sanitizer_bypass"]
description: Sanitizer mutation XSS through re-parsing, namespaces, and DOM round trips
depends_on: []
---

# Mutation XSS (mXSS)

Mutation XSS is a sanitizer bypass that happens after the sanitizer has run.
The browser parses the HTML once for sanitization, serializes it, and parses
it again for rendering. A payload that looks inert in the first parse becomes
active in the second. The bug is in the parser, not the filter.

## When This Applies

Use this file when any of these are true:

- User HTML is sanitized with DOMPurify, `sanitize-html`, Bleach, or a custom
  allowlist.
- The sanitized result is assigned to `innerHTML`, `outerHTML`, or a rich-text
  editor.
- A markdown renderer allows inline HTML.
- Content is stored, serialized, and rendered later in a different context.
- The app supports SVG, MathML, or namespaced elements.
- A contenteditable field round-trips HTML through the server.

## Mechanics and Parser Model

HTML parsing is not a pure tree transform. The parser has foreign content
(SVG, MathML), foster parenting, active formatting elements, and special
rules for `<noscript>`, `<template>`, `<style>`, and `<xmp>`. A string that
sanitizes to text can re-parse into an element with an event handler.

The canonical shape:

1. Sanitizer parses input into a DOM.
2. Sanitizer removes dangerous nodes and attributes.
3. Sanitizer serializes the DOM back to a string.
4. App assigns the string to `innerHTML`.
5. Browser parses the string again, with different context, and the payload
   mutates into executable markup.

Namespace confusion is the common trigger. Inside `<math>` or `<svg>`, an
HTML parser treats `<style>`, `<table>`, or `<mglyph>` differently. When the
fragment is serialized and re-parsed in an HTML context, the namespace
changes and the browser creates an element the sanitizer never saw.

The second parse is the bug. A sanitizer that returns a string cannot control
how the application inserts it. `innerHTML` uses the HTML fragment parser;
`insertAdjacentHTML` uses the same; a server-side template may insert the
string into a different context. The sanitizer's guarantee ends at its output,
not at the render.

A test harness should show both stages:

1. The raw input.
2. The sanitized string.
3. The DOM after insertion.
4. The event that fires.

If stages 1 and 3 look the same, the sanitizer did its job. If stage 3 has a
node stage 2 did not, the parser mutated the markup.

Other triggers:

| Trigger | Why it mutates |
| --- | --- |
| `<math>` / `<svg>` | Foreign content parsing rules |
| `<noscript>` | Parsing depends on scripting flag |
| `<template>` | Content is a separate document fragment |
| `<style>` / `<xmp>` | Raw text elements |
| Comment nodes | Serialization can move content |
| Entity decoding | `&lt;` becomes `<` on reparse |

Sanitizer output is not the rendered DOM. DOMPurify returns a string; the
app may store it, template it, or send it through a markdown renderer. Each
step can change the context. A string that is safe in an HTML body may be
unsafe inside an attribute, an SVG, or a `<template>`.

The strongest fix is to render with a framework's text binding or a trusted
types policy, not to sanitize a string and assign `innerHTML`. Report the
sink, not just the sanitizer bypass.

## Target Signals

- DOMPurify or `sanitize-html` in the client bundle.
- `innerHTML` assignments near the render path.
- A rich-text editor that stores HTML.
- SVG or MathML allowed in the sanitizer config.
- A markdown preview that allows raw HTML.
- The sanitized output is stored and rendered on a different page.

## Probes

Use a test post or profile field. Check the DOM after rendering, not just the
sanitized string.

| Probe | Input | Control | What it proves |
| --- | --- | --- | --- |
| MathML mutation | `<math><mtext><table><mglyph><style>` chain | plain math | The payload mutates |
| SVG mutation | `<svg><style><img src=x onerror=...>` | plain svg | Foreign content changes parsing |
| Noscript | `<noscript><p title="</noscript><img src=x onerror=...>">` | plain noscript | The scripting flag changes the tree |
| Template | `<template><img src=x onerror=...></template>` | plain | The fragment is re-parsed |
| Style raw text | `<style><img src=x onerror=...></style>` | plain | Raw text rules |
| Entity round trip | `&lt;img src=x onerror=...&gt;` | literal | Entity decoding on reparse |
| Sanitizer version | check the bundle version | latest | A known mXSS advisory applies |
| Double render | save, reload, render | first render | The second parse activates |

A payload that fires on the first render is ordinary XSS. The mXSS proof
needs the sanitizer to have run and the payload to activate after
serialization or re-render.

Test plan:

1. Identify the sanitizer, version, and config.
2. Submit a benign `<b>` and confirm it survives.
3. Submit a MathML or SVG payload; inspect the sanitized string.
4. Insert the string into the real sink; inspect the DOM.
5. Check the browser console for the handler or the callback.
6. Reload and re-render to test the stored path.

## Payload Variants

```html
<math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(1)>
<math><mtext><table><mglyph><style><img src=x onerror=alert(1)></style></mglyph></table></mtext></math>
<svg><style><img src=x onerror=alert(1)></style></svg>
<svg><p><style><img src=x onerror=alert(1)></style></p></svg>
<noscript><p title="</noscript><img src=x onerror=alert(1)>">
<template><img src=x onerror=alert(1)></template>
<math><mtext><option><style></option><img src=x onerror=alert(1)></style>
```

Encoded and parser variants:

- `&lt;` / `&#60;` for `<`; the sanitizer may decode later.
- Uppercase or mixed-case tags.
- Attribute without quotes: `onerror=alert(1)`.
- Newline or tab inside the tag name.
- A namespace prefix: `<svg:style>`.
- A comment that contains a tag.

## Deployment Matrix

| Stack | Behavior | Practical difference |
| --- | --- | --- |
| DOMPurify | Sanitizes a DOM, serializes | Version matters; mXSS advisories exist |
| `sanitize-html` | String parser | Config and parser version matter |
| Bleach | Python HTML sanitizer | Older versions lack namespace handling |
| Angular | Template sanitizer | Bypass via `bypassSecurityTrustHtml` |
| React | Escapes by default | `dangerouslySetInnerHTML` is the sink |
| Vue | `v-html` | The sanitizer is the developer's choice |
| Browser | HTML parser | Foreign content and reparse rules decide |

## Proof Minimum

A triager accepts this class only with:

1. The exact input and the sanitizer version.
2. The sanitized output: what the server or client produced.
3. The rendered DOM after re-parse, showing the event handler or script.
4. The execution: `alert`, a callback, or a DOM change, in a browser.
5. The render path: first render, reload, or a second page.
6. The victim context: stored for other users or self-only.

An input that survives the sanitizer as text is not proof. The browser must
create an executable node.

## False-Positive Traps

- **The payload is escaped.** The DOM shows text, not an element.
- **The sanitizer version is patched.** A known mXSS payload may be blocked;
  test the current version.
- **The sink is `textContent`.** No HTML parsing, no mXSS.
- **The payload fires before sanitization.** That is ordinary XSS, not mXSS.
- **The browser differs.** Chrome may parse differently from Firefox; report
  the browser and version.
- **CSP blocks inline handlers.** The mutation is real but the execution is
  blocked; the finding is weaker without a bypass.

## Impact Ceiling

This class reaches:

- Script execution in the victim's session.
- Session theft, CSRF token read, or account actions.
- Stored XSS when the content is saved and rendered to others.
- Sanitizer bypass on an admin or support console.

It does not reach the server. The ceiling is the browser context: origin,
cookies, and the victim's role.

Severity depends on the victim and the store. A self-XSS that only fires in
the tester's browser is low; a stored payload rendered to an admin is high.
State the store, the viewer, and the origin.

CSP changes the exploitation, not the bug. A strict policy may block the
inline handler; a nonce or a trusted type may still be reusable. Report the
mutation and the CSP result separately.

## Chains

- **mXSS -> session theft.** Read the session or a token, then use it.
- **mXSS -> admin action.** The victim is an admin; the payload performs a
  privileged request.
- **mXSS -> stored worm.** The payload saves itself to the profile and spreads
  to every viewer.
- **mXSS -> CSP bypass.** A nonce or trusted type is reused; the mutation
  executes under the policy.

## Disclosed Anchors

- CWE-79: Improper Neutralization of Input During Web Page Generation.
- OWASP XSS Prevention Cheat Sheet: output encoding and sanitizer limits.
- DOMPurify security advisories: mXSS fixes by version.
- HTML Standard: foreign content and fragment parsing.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Patched sanitizer.** The payload is removed; the current version handles
  the namespace.
- **Text sink.** The render path uses `textContent`, so nothing parses.
- **CSP.** Inline handlers are blocked; the mutation is inert.
- **Server-side sanitizer.** The server sanitizes again and removes the node.
- **Browser difference.** The payload only works in one engine; state which.
- **Encoding.** The server normalizes the entities before storage.
- **Sanitizer config.** Allowing `svg` or `math` widens the surface; a strict
  allowlist may remove the payload entirely.
- **Double sanitization.** The server sanitizes again on render and removes
  the mutated node.
- **Trusted Types.** The sink requires a typed value; the string is rejected
  before parsing.

## When Not to Use

- The sink is plain text, an attribute value, or a JSON field.
- The sanitizer is current and the payload does not mutate.
- The content is self-only and the program requires cross-user impact.
- The target has no rich-text or HTML-rendering surface.
- The program excludes XSS or client-side testing.
- The sanitizer is current and the payload stays text in every browser.
- The content is never rendered as HTML; the sink is `textContent`.
- The render path uses a framework text binding and no `innerHTML`.
- The sanitizer output is inserted with `textContent`, not parsed.
- The sanitizer version is current and no mXSS advisory applies.

## Detection Engineering

- A sanitizer in the client bundle.
- An `innerHTML` sink.
- A rich-text field that round-trips HTML.
- A MathML or SVG element in the output.
- A payload that changes after a reload.
- A sanitizer version with a known advisory.

## Remediation

- Use a framework text binding, not `innerHTML`.
- Sanitize on the final markup, after all transforms.
- Update the sanitizer and the browser.
- Disallow `svg` and `math` if not needed.
- Add a Trusted Types policy.
- Add a test with a known mXSS payload.

## Tooling and Lab

```html
<math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(1)>
<svg><style><img src=x onerror=alert(1)></style></svg>
```

Use a test page with the target sanitizer and a browser console.

## Case Shapes

- **DOMPurify.** A known mXSS payload bypasses an older version.
- **Markdown.** A raw HTML block is sanitized, then re-parsed.
- **Rich text.** A contenteditable round-trip mutates the markup.
- **SVG.** A namespaced element is re-parsed as HTML.
- **Stored.** A payload fires on the second render.

## Operator Checklist

1. Identify the sanitizer and version.
2. Submit a benign tag; confirm it survives.
3. Submit an mXSS payload.
4. Inspect the sanitized string and the DOM.
5. Check the callback.
6. Stop at one execution.

## Variant Notes

- **DOMPurify.** Version-specific.
- **sanitize-html.** Parser-specific.
- **Angular/React.** Text binding is the control.
- **CSP.** Inline handlers may be blocked.
- **Browser.** Chrome vs Firefox.
- **Double sanitize.** A server-side pass is a control.

## Evidence Details

- The input.
- The sanitized output.
- The DOM after render.
- The execution.
- The sanitizer version.

## Parser Review

- Which sanitizer and version?
- Is it a DOM sanitizer or a string sanitizer?
- Does it allow `svg` or `math`?
- Does the sink use `innerHTML`?
- Is there a second server-side sanitize?
- Is Trusted Types enforced?

## Sanitizer Review

- The sanitizer must run on the final markup.
- A sanitizer that returns a string cannot control the re-parse.
- A namespace change can create a new element.
- A comment can move content.
- A raw-text element can hide a tag.

## Final Checks

- The payload mutates after sanitize.
- The DOM has an executable node.
- The execution fires.
- The sanitizer version is recorded.
- The control stays text.

## Evidence Details

- The input.
- The sanitized output.
- The DOM after render.
- The execution.
- The sanitizer and browser.

## Field Notes

- A sanitizer is not a sink.
- A text binding is the control.
- A namespace is the trigger.
- A second parse is the bug.
- A stored payload is stronger.

## Limits

- One execution is enough.
- One browser is enough if it is the victim's.
- A self-only payload is low.

## Remediation Examples

```js
// Text binding
el.textContent = data;
```

```js
// Trusted Types
const policy = trustedTypes.createPolicy("app", { createHTML: s => s });
```

## Lab Notes

Use a local page with the target sanitizer. Submit a benign tag, then an mXSS
payload; inspect the DOM.

## Final Checklist

- Text binding.
- Final-markup sanitize.
- Current sanitizer.
- No `svg`/`math` if unneeded.
- Trusted Types.

- A text binding is the control.
- A final-markup sanitize is the control.
- A current sanitizer is the control.
- A Trusted Types policy is the control.
- A server-side sanitize is a control.
- A text binding is the control.
- A Trusted Types policy is the control.
- A server-side sanitize is a control.
- A text binding is the control.
- A Trusted Types policy is the control.
- A server-side sanitize is a control.
- A strict CSP is a control.
- A text binding is the control.
- A Trusted Types policy is the control.
- A text binding is the control.
- A Trusted Types policy is the control.
