---
name: tailwind
category: technologies
aliases: ["tailwind", "tailwindcss"]
description: "Tailwind attack surface: class injection into class-building code, arbitrary-value and safelist gaps, and utility-class-based CSS injection chains"
depends_on: [client-side-template-injection, mutation-xss]
---

# Tailwind

Tailwind's risk concentrates where class lists are built from dynamic
values: server or client code composing `class="..."` from user input, and
class-safelists generating utilities from untrusted names. The
payoff chain is narrow but real — class injection into `dangerouslySetInnerHTML`/{@html}
contexts (attribute escape), `href`/`data-*` escape through arbitrary-value
utilities, and DOM-clobbering-ish interactions via generated attribute
selectors.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| Class-list construction | `class=${userInput}`, template-literal class maps | Injected classes change rendering of trusted markup |
| Arbitrary values | `[...]` JIT syntax | Class names carrying payload syntax into parsers |
| Safelists | build-time generated classes from data | Untrusted names generating utilities (build input) |
| class:svelte / :class (Vue) bindings | framework class directives | The same injection in framework form |
| Exposed utility CSS | the shipped stylesheet | Fixed utility set — harmless by itself |

## High-Value Tests

### Class injection into raw-HTML sinks
- Where user input lands in a `class` attribute AND the page renders the
  *element* through a raw-HTML sink (`{@html}`, `v-html`,
  `dangerouslySetInnerHTML`): the marker pair — can the injected class
  string break out of the attribute (`"` escaping) or inject new elements
  through the class-composition path? Escaped correctly, the injection
  stays cosmetic; prove the escape boundary before claiming XSS.

### Arbitrary-value payloads
- Tailwind's `[foo]` arbitrary values inside class names reach the CSS
  parser as custom properties/selector values: where class names are
  reflected raw into a `style` block (rare — only when sites render
  user-named classes into inline `<style>`), the CSS-injection chain
  applies (`css-injection`-family discipline).

### Safelist and build input
- Safelists derived from user data (CMS categories, user tags becoming
  class safelist entries): the build pipeline executing with untrusted
  input — test with class-name-shaped payloads (`a[href^="javascript"`)
  reaching build logs/output. This surface exists only when the build is
  user-influenced (a design-tool/sandbox product); otherwise the safelist
  is operator-controlled and dead.

### Cosmetic-but-reportable class injection
- User-controlled class names on *trusted* elements (no raw sink, escaping
  correct): rendering manipulation only — layout shifts, hidden overlays
  (`absolute inset-0` covering a button — clickjacking-grade overlay via
  class injection), content masking. Impact ceiling is UI deception;
  report only with a demonstrated deception effect on a sensitive element.

## Proof Minimum

- Escape-boundary proof: the marker pair through the class path (injected
  class rendering vs attribute-breakout failing).
- Overlay deception: before/after captures of the sensitive element with
  the injected classes applied.
- Build input: the payload class name in build output — with the build
  pipeline being user-influenced as the stated precondition.

## False Positives / Kill Criteria

- Class lists fully static or from an enum map: no injection surface.
- Escaping intact at the attribute boundary: cosmetic-only; the deception
  demo decides reportability, else kill.
- Safelists operator-controlled: the build-input surface is absent.

## Related Skills

- `mutation-xss` (parser-confusion delivery into class attributes)
- `client-side-template-injection` (the sink family)
- `clickjacking` (overlay deception impact framing)
- `jquery` / `bootstrap` (sibling client-library surfaces)

## Worked Deep-Dive: The Escape-Boundary Proof

Class injection claims die on escaping more often than they land. The
proof ladder, each rung a captured pair: (1) marker class renders
(`class="marker-x"` visible in DOM — input reaches the attribute); (2)
quote-break attempt (`a" b="c`) — if the attribute stays intact
(inspect the DOM: the injected quote did not open a new attribute), the
boundary holds; (3) only when (2) breaks does the XSS chain start, and
then the sink context decides (attribute injection into a raw-HTML
parent = `mutation-xss` territory). Report (1)-only findings as
rendering manipulation (the overlay-deception shape), never as XSS.

## Worked Deep-Dive: The Overlay-Deception Impact

The honest impact for escaped class injection: injected utilities
(`fixed inset-0 z-50 bg-white/90`) over a sensitive element (a login
form, a payment button) creating a fake surface. The proof: two
screenshots — the element without your classes and with them — plus the
user-influence path (which field, which page). Impact ceiling is UI
deception/clickjacking-adjacent; state it as such, and only on
sensitive-element overlays.

## Testing Methodology

1. **Class-source inventory**: find every class attribute built from
   variables (template literals, class-map objects, framework bindings);
   for each, the variable's origin (enum vs user data).
2. **Sink-context classification**: static parent (escaped attribute) vs
   raw-HTML parent (`{@html}`/`v-html`/`innerHTML`) — the context decides
   the exploit class.
3. **The ladder**: marker class renders → quote-break attempt → executed
   marker (only if (2) breaks). Stop and reclassify at each rung.
4. **Deception demo** for escaped-only cases: sensitive-element overlay
   before/after captures.

## Recording

Class-injection findings bind: the class-composition code path (bundle
line), the input path, and the rung reached (render/breakout/execution)
with the DOM captures. Safelist findings bind the build-input evidence.
Deception findings bind the screenshot pair + the sensitive element's
role.
