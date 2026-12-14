---
name: svelte
category: technologies
aliases: ["svelte", "sveltekit"]
description: "SvelteKit attack surface: {@html} XSS, load-function data leakage, form actions, and route guards split between client and server"
depends_on: [client-side-template-injection, auth-bypass, api-security]
---

# Svelte

Svelte/SvelteKit's server surface is the `load` functions and form actions
of `+page.server.js`/`+layout.server.js`; the client surface is whatever
lands in `{@html}`. The findings: unescaped HTML sinks, load functions
composing more state than the page renders (the payload leak family), form
actions without per-action authorization, and guards that only run on the
client leg.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| `{@html}` | template sinks | Unescaped HTML injection = stored/reflected XSS when data is attacker-influenced |
| `load` functions | `+page(.server).js` returns | Server-composed state shipped with the page |
| Form actions | `+page.server.js` `actions` | POST handlers with their own (often missing) authz |
| Route guards | `+layout.js` guards, hooks (`handle`) | Client-only guards bypassed by direct API/form hits |
| Endpoints | SvelteKit `+server.js` routes | Full endpoints: headers, auth code, per-route |
| Hooks | `hooks.server.js` | Request middleware: header/session trust shapes |

## Reconnaissance

1. Fingerprint: SvelteKit asset paths (`/_app/`), hydration globals, the
   `__data.json` per-route payload (SvelteKit's equivalent of the Nuxt
   payload).
2. Sink inventory: rendered pages reflecting stored fields (bio, names,
   content) — the `{@html}` candidates; verify the escaping differential
   with a marker pair (escaped `{{` vs literal) before claiming the sink.
3. Action/endpoint discovery: form `action` attributes name the actions;
   `use:enhance` JS calls confirm them; `+server.js` routes appear in the
   frontend fetch calls.

## High-Value Tests

### `{@html}` XSS
- Find reflected/stored fields rendered into `{@html}` (the marker
  differential above): submit `<img src=x onerror=MARKER>`-grade payload
  shapes — the classic sink is a rich-text/markdown field rendered raw.
- The data path decides the class: reflected (same-request field),
  stored (persists for other viewers — your second account as the viewer
  for the proof), DOM-constructed (client code building HTML from URL
  state).

### load data leakage
- Per-route `__data.json` (and the HTML-embedded state): fields the page
  conditionally hides (other-user rows on list pages, internal statuses).
- Two-account payload differential: user-scoped state composed regardless
  of the rendering path.

### Form action authorization
- Every action POSTed directly, unauthenticated and with each role's
  account: actions are endpoints — the page guard does not protect them.
  The classic: `default` actions handling create/update with no `locals.user`
  check.
- Id-bearing actions with foreign ids (the BOLA battery per
  `chain-building` idor), and cross-action confusion (action A's
  validator applied to action B's fields).

### Guard split
- Client-side guards (`+layout.js` `load` redirecting): direct
  `__data.json`/action hits skip them — the guard capture vs the direct
  data/action response is the pair.
- `hooks.server.js` trust: session/identity derived from headers the client
  controls (spoofed `x-user-*` shapes reaching `locals` — the header-trust
  bypass family).

## Proof Minimum

- XSS: payload execution marker (screenshot/DOM capture) + the sink
  location + the data path (write request for stored).
- Payload leak: `__data.json` body with the hidden fields + rendered page
  control.
- Action bypass: direct POST accepted + the guarded page capture.
- Header trust: the spoofed-header request accepted where the control
  (without the header) denies.

## False Positives / Kill Criteria

- `{@html}` over operator-controlled static content (no attacker input
  path): not a sink in practice.
- `__data.json` fields all rendered or user-own: no leak.
- Actions all checking `locals.user`: the server is right; the client
  guards were cosmetic — kill.

## Related Skills

- `client-side-template-injection` (the sink family)
- `auth-bypass` (guard split)
- `api-security` (endpoint discipline)
- `nuxt` (sibling SSR payload-leak patterns)

## Worked Deep-Dive: The Sink Trace on a Real Component

A profile page renders `bio` through `{@html}` because the CMS sends
rich text. The trace: (1) locate the render in the built bundle or source
(`{@html(` grep); (2) follow the data path back — `load` fetch → API
`user.bio` field → the write endpoint (profile update? admin-only?); (3)
the write path decides the class: self-write only (self-XSS unless a
second viewer sees it), other-viewer write (stored XSS — prove with your
second account viewing the payload), or admin/ CMS-only write (the sink
exists but the input is trusted — kill unless the CMS itself accepts
user input); (4) the payload family per sink context: plain HTML (img/
onerror), mXSS carriers if the sanitizer runs before `{@html}`
(`mutation-xss` for the parser-confusion payload shapes).

## Worked Deep-Dive: The Action Census

Every `+page.server.js` action is a POST endpoint with the page's route as
the URL and the action name in the body. The census: enumerate actions
from the frontend (`action="?/name"` attributes and `use:enhance` calls),
then fire each: unauthenticated, with each role, and with foreign ids in
the fields. The three failure rows the census finds: no-auth actions
(the mount guard was the only protection), id-bearing actions without
ownership checks (the BOLA row), and cross-action validator confusion
(action A accepting action B's field set — the mass-assignment row).

## Evidence and Recording

XSS: the executed marker + the write request + the viewer request. Payload
leaks: `__data.json` body + rendered control. Action findings: the direct
POST + the guarded-page capture. All through the recording proxy.
