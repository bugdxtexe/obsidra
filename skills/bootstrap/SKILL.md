---
name: bootstrap
category: technologies
aliases: ["bootstrap", "bootstrap-5"]
description: "Bootstrap attack surface: data-attribute XSS into tooltip/popover HTML, modal selector injection, and jQuery-era plugin surfaces on legacy versions"
depends_on: [client-side-template-injection, jquery]
---

# Bootstrap

Bootstrap's scripting surface is small: plugins that render user-influenced
content as HTML (tooltip, popover, modal, toast) and data-attribute paths
that feed plugin options. The findings concentrate on `data-*`-driven HTML
sinks and legacy jQuery-Bootstrap combinations.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| Tooltip/popover `html: true` | plugin options + `data-html="true"` | `title`/`content` rendered raw |
| Data-attribute options | `data-*` on elements | Attribute values become plugin config (incl. the html flag and selectors) |
| Modal `href`/target | `data-bs-target`, `href="#selector"` | Selector injection into `querySelector` |
| Toast/alert rendering | dynamic dismiss/content | Text-vs-HTML rendering differences |
| Legacy (3.x/4.x + jQuery) | `.data()` plugin API | The jQuery-era gadgets |

## High-Value Tests

### Tooltip/popover HTML sink
- Find tooltip/popover triggers whose `title`/`data-bs-original-title`/
  `data-bs-content` is user-influenced (stored profile fields, dynamic
  labels). Default rendering is text-safe; `data-html="true"` (or the JS
  `html: true` option) switches the sink — the marker pair proves which:
  submit `<img src=x onerror=MARKER>`-grade content and observe raw render
  vs literal text.
- The configuration path: plugin init code reading `data-*` options —
  can attacker-controlled *attributes* enable `html` for their own content?
  (DOM-write paths: any code path copying user text into attributes that
  the plugin reads as options.)

### Selector injection
- Modal/tab/collapse targets (`data-bs-target="#id"`, `href="#selector"`)
  with user-influenced values: the selector reaches `querySelector` —
  error oracles (invalid selector messages), and on legacy versions
  jQuery-Sizzle parsing differences. No direct execution; value is oracle
  + the rare old-version parse gadget.

### Legacy jQuery-Bootstrap
- Version band check (bundle: bootstrap.js header, `data()` API shapes):
  3.x/4.x with jQuery — the plugin API (`$().tooltip({...})`) accepting
  option objects whose *sources* trace to user data: option-object
  injection (the `html` option arriving via data/attributes, deeper
  injection into `template` strings — the template option is an HTML
  string sink).

### Alert/Toast dynamic content
- Dynamically created alerts/toasts with user text: check the render path
  (textContent = safe; innerHTML/template = sink) with the marker pair.

## Proof Minimum

- HTML sink: the raw-rendered marker capture + the enabling config
  (`data-html` attribute or JS option) + the user-influence path.
- Selector oracle: the error-output pair.
- Legacy gadget: the version fingerprint + the option-source trace +
  executed marker.

## False Positives / Kill Criteria

- Text rendering confirmed (marker literal): the sink is safe; kill.
- Plugin targets/static attributes only: no user-influence path.
- Modern Bootstrap without the jQuery API: the legacy layer is absent.

## Related Skills

- `client-side-template-injection` (the sink family)
- `jquery` (the legacy-plugin substrate)
- `tailwind` (sibling utility/library surface)
- `mutation-xss` (parser interactions on legacy stacks)

## Worked Deep-Dive: The data-Attribute Configuration Path

Bootstrap plugins read options from `data-*` attributes — including the
`html` flag that switches tooltip/popover content into raw rendering. The
attack shape appears when user-influenced data lands in attributes:
a CMS field that renders as `data-bs-title="..."` on a tooltip trigger,
combined with any code path (server template, client DOM-writer) that
also copies user data into `data-bs-html`. The pair to prove: your field
content rendering as *text* with html off (control), and as *executed
marker* when the html flag is enabled by the same data path. The finding
is the configuration channel (user data reaching plugin options), not
just the sink.

## Worked Deep-Dive: Legacy jQuery-API Option Injection

On 3.x/4.x stacks, plugin init via `$().tooltip({...})` accepts option
objects — and option objects built from user data (`data()`) inject the
`template` option (an HTML string rendered raw) and `html`. The chain:
any `.data()` write of user-controlled objects that later feed plugin
init. Trace: grep for `tooltip(`/`popover(` init calls whose options come
from variables; the marker pair executes only when both the option
injection and the raw render hold.

## Testing Methodology

1. **Sink inventory**: locate every tooltip/popover/modal/toast trigger
   (data attributes in pages, plugin init calls in bundles); for each,
   the content source (static, dynamic-but-internal, user-influenced).
2. **Config-channel check**: for user-influenced content, trace the
   *options* path (data attributes + init objects): does user data reach
   the html flag or template string?
3. **Marker pairs**: text-render control, raw-render payload, executed
   marker — the three-rung ladder per sink.
4. **Legacy layer** only on a fingerprinted 3.x/4.x band: the
   jQuery-API option-injection trace.

## Recording

Each sink finding binds: the trigger element (page + locator), the
config channel evidence (attribute or init call), the marker pair
captures. Legacy findings bind the version fingerprint + the option
trace. All through the recording proxy where HTTP-level; DOM captures
for execution proofs.
