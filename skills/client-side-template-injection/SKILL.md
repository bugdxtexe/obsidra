---
name: client-side-template-injection
category: vulnerabilities
aliases: ["csti", "client_template_injection", "angular_expression_injection"]
description: Client-side template injection in Angular, Vue, React, and DOM template engines
depends_on: []
---

# Client-Side Template Injection

Client-side template injection (CSTI) is expression injection in the browser.
The server may escape the payload correctly; the client template engine then
parses it as an expression and executes it. It is the client-side sibling of
SSTI and a direct path to XSS when the sandbox is weak.

## When This Applies

Use this file when any of these are true:

- The app uses AngularJS 1.x, Angular 2+, Vue 2/3, Svelte, or a client-side
  template engine.
- User input is rendered with `innerHTML`, `v-html`, `dangerouslySetInnerHTML`,
  or `$compile`.
- A server-rendered page includes a client template with user data.
- The app uses a template string with `{{ }}` or `${ }` delimiters.
- A markdown or rich-text renderer allows HTML that the client compiles.
- The frontend uses a micro-frontend or a widget that evaluates templates.

## Mechanics and Parser Model

The server sends HTML; the client compiles it. A payload that is inert in the
HTML becomes an expression when the client compiles the subtree.

AngularJS 1.x:

```html
<div ng-app>{{7*7}}</div>
```

Vue:

```html
<div id="app">{{7*7}}</div>
```

React does not compile strings as templates, but
`dangerouslySetInnerHTML` inserts HTML; the XSS is in the inserted markup, not
in a template expression. Svelte compiles at build time, not in the browser.

The dangerous pattern is a runtime compile of user-controlled HTML:

- AngularJS `$compile(userHtml)(scope)`.
- Angular `bypassSecurityTrustHtml` plus a dynamic component.
- Vue `v-html` plus a template compiler in the runtime build.
- A micro-frontend that loads a remote template.

Sandbox history matters. AngularJS 1.x had a sandbox; it was removed in 1.6
and bypasses were published for earlier versions. Modern Angular has no
expression sandbox; it relies on template type checking and escaping.

Framework internals:

- AngularJS 1.x compiles directives when it sees `ng-app`. The compiler walks
  the DOM, evaluates `{{ }}`, and links scopes. `$compile(userHtml)(scope)`
  is the dangerous API.
- Angular 2+ compiles templates at build time (AOT) or JIT; user HTML is not
  compiled by default. `bypassSecurityTrustHtml` bypasses the sanitizer, and
  a dynamic component can compile a template.
- Vue 2 has a runtime compiler in the full build; `v-html` inserts HTML but
  does not compile it. A runtime template string or a custom component can
  compile user content.
- Vue 3 separates the runtime and the compiler; `v-html` is HTML only.
- React escapes JSX text; `dangerouslySetInnerHTML` inserts HTML and bypasses
  escaping.
- Svelte compiles at build time; user templates are unusual.

Sandbox history:

- AngularJS 1.2-1.5 had an expression sandbox; bypasses were published and
  the sandbox was removed in 1.6.
- Modern Angular has no expression sandbox; security relies on template
  escaping and AOT.
- Vue has no sandbox; `v-html` and runtime compilation are the risks.

Where CSTI hides:

- A display name, bio, or comment rendered in a legacy AngularJS view.
- A CMS block that stores HTML and compiles it at runtime.
- A notification template with a user variable.
- A support widget that loads a remote template.
- A markdown preview with a runtime compiler.
- A micro-frontend slot that renders partner HTML.

The common thread is a runtime compile of content a user can write. A static
build with escaped bindings is not the target.

Server vs client: the server may HTML-escape `<` and `>` and still leave
`{{ }}` intact. That is enough for CSTI, because the client compiles text,
not tags. A test that only checks for `<script>` misses the class. Test the
braces and the framework directives separately.

## Target Signals

- `ng-app`, `ng-bind`, `v-html`, `v-text`, `{{`, or `[[` in the page.
- The AngularJS version is in the bundle; 1.x is EOL.
- A `template`, `html`, `content`, or `widget` parameter is rendered.
- The server returns HTML that includes the payload unescaped.
- A rich-text or markdown preview compiles the content.
- The app uses a runtime Vue build (`vue.esm-browser.js`).

## Probes

Use a test page and a benign expression. Check the DOM, not just the response.

| Probe | Input | Control | What it proves |
| --- | --- | --- | --- |
| Arithmetic | `{{7*7}}` | `7*7` text | The expression is compiled |
| Angular attr | `<div ng-bind="7*7"></div>` | plain text | Angular compiles the attribute |
| Vue | `{{7*7}}` in a Vue root | plain text | Vue compiles the interpolation |
| Constructor | `{{constructor.constructor('alert(1)')()}}` | arithmetic | The sandbox is absent or bypassable |
| Angular bypass | `{{$eval.constructor('alert(1)')()}}` | arithmetic | AngularJS expression reaches Function |
| Vue bypass | `{{_c.constructor('alert(1)')()}}` | arithmetic | Vue render context reaches Function |
| DOM sink | `innerHTML` with the payload | textContent | The sink compiles |
| Remote template | a template URL | local template | The app loads a remote template |
| Stored path | save the payload, reload | reflected | The payload persists |
| Attribute context | `ng-bind` with a payload | text binding | The attribute is compiled |

A response that contains `{{7*7}}` as text is not proof. The DOM must show
`49` or the script must execute.

Test plan:

1. Identify the framework and version from the bundle.
2. Send `{{7*7}}` in each user-controlled field.
3. Inspect the DOM, not the response body.
4. Try the constructor payload for that framework.
5. Test a stored path and a reflected path.
6. Stop at the first execution.

## Payload Variants

```html
{{7*7}}
{{constructor.constructor('alert(1)')()}}
{{$eval.constructor('alert(1)')()}}
{{$on.constructor('alert(1)')()}}
<div ng-app>{{7*7}}</div>
<div ng-bind="7*7"></div>
<div ng-init="x=7*7">{{x}}</div>
{{_c.constructor('alert(1)')()}}
{{this.constructor.constructor('alert(1)')()}}
```

Vue and Angular:

```html
<div id="app">{{7*7}}</div>
<div v-html="'<img src=x onerror=alert(1)>'"></div>
<div [innerHTML]="html"></div>
```

Encoded and parser variants:

- HTML entity encoding for `{` and `}`.
- A template inside an attribute.
- A nested template: `{{ '{{7*7}}' }}`.
- A delimiter change in Vue: `[[7*7]]`.
- A payload split across two interpolations.

## Sandbox Bypass Notes

AngularJS 1.x payloads evolved with the sandbox:

- `{{constructor.constructor('alert(1)')()}}` works when `constructor` is
  reachable.
- `{{$eval.constructor('alert(1)')()}}` reaches `Function` through `$eval`.
- `{{$on.constructor('alert(1)')()}}` uses the event scope.
- `{{toString.constructor.prototype.toString=toString.constructor.prototype.call;['a','alert(1)'].sort(toString.constructor);}}`
  is a published bypass shape.

Vue:

- `{{_c.constructor('alert(1)')()}}` reaches the render context in some
  versions.
- `{{this.constructor.constructor('alert(1)')()}}` is a variant.

These payloads are version-dependent. Test the version; do not assume the
latest bypass works.

## Deployment Matrix

| Framework | Compiles user HTML | Sandbox | Practical difference |
| --- | --- | --- | --- |
| AngularJS 1.x | Yes, with `$compile` | Removed in 1.6 | EOL; many bypasses |
| Angular 2+ | No runtime compile by default | No sandbox | `bypassSecurityTrustHtml` is the sink |
| Vue 2 runtime | Yes, with the compiler build | No sandbox | `v-html` plus runtime compiler |
| Vue 3 | Runtime compiler optional | No sandbox | `v-html` is HTML, not a template |
| React | No template compile | N/A | `dangerouslySetInnerHTML` |
| Svelte | Build-time compile | N/A | Runtime user templates are unusual |

## Proof Minimum

A triager accepts this class only with:

1. The exact input and the render path.
2. A control input that stays text.
3. The DOM showing the evaluation (`49`) or the script execution.
4. The framework and version.
5. The sink: `$compile`, `v-html`, `dangerouslySetInnerHTML`, or a template
   parameter.
6. The victim context: stored or reflected, and who views it.

An arithmetic result is the first proof; code execution is the ceiling.

Report the framework, version, and sink. A `{{7*7}}` that renders `49` is a
CSTI finding even if no script executes; the impact is the expression
context.

## False-Positive Traps

- **The server escaped it.** The HTML shows `&#123;`; the client never
  compiles it.
- **The template is static.** A build-time template with user data is not
  CSTI.
- **React escapes.** `{userInput}` in JSX is text, not a template.
- **Vue 3 `v-html` is not a template.** It inserts HTML; the XSS is in the
  HTML, not an expression.
- **The framework is not loaded.** A `{{7*7}}` on a page without Angular is
  text.
- **CSP blocks the script.** The evaluation may happen but the execution is
  blocked.

## Impact Ceiling

This class reaches:

- XSS in the victim's session.
- Access to the framework's scope and services.
- Token or data theft from the page.
- A stored payload that runs for every viewer.
- A micro-frontend compromise.

It does not reach the server. The ceiling is the browser origin and the
victim's role.

Severity depends on the store and the victim. A reflected payload in your own
session is low; a stored payload rendered to an admin is high; a payload in
a shared widget is a worm. State the store and the viewer.

Data at risk: session cookies (if not HttpOnly), CSRF tokens, API tokens in
memory, user PII on the page, and any action the victim can perform. A CSTI
in an admin console is often account takeover.

## Chains

- **CSTI -> session theft.** Read a token, then use it.
- **CSTI -> admin action.** The victim is an admin; the payload performs a
  privileged request.
- **Stored CSTI -> worm.** The payload saves itself and spreads.
- **CSTI -> CSP bypass.** A nonce or a trusted type is reused.
- **Micro-frontend -> supply chain.** A remote template is compromised.

## Disclosed Anchors

- CWE-79: Improper Neutralization of Input During Web Page Generation.
- CWE-1336: Improper Neutralization of Special Elements Used in a Template
  Engine.
- OWASP XSS Prevention Cheat Sheet: client-side templates.
- AngularJS security guide: expression sandbox removal and EOL.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Server escaping.** The braces are encoded; the client sees text.
- **No runtime compiler.** Vue/React builds do not compile strings.
- **CSP.** Inline script is blocked; the expression is inert.
- **Trusted Types.** The sink requires a typed value; the string is rejected.
- **Framework version.** AngularJS 1.6+ removed the sandbox but still escapes
  bindings.
- **Sanitizer.** DOMPurify removes the template before compile.
- **AOT build.** Angular 2+ with AOT does not compile user HTML.
- **`textContent`.** The value is inserted as text; no compile.
- **Runtime-only build.** Vue 3 without the compiler; the delimiters stay
  text.
- **CSP.** A strict policy blocks the execution; the expression may still
  evaluate without script.
- **Hydration mismatch.** The server renders text, but the client does not
  hydrate the field; the payload stays inert.
- **Sanitizer on the client.** A client-side sanitizer removes the template
  before the compile.

## Server-Side Rendering Notes

SSR adds a second render. A value may be escaped in the server HTML and then
hydrated on the client; the hydration path can compile it. Test both the
initial HTML and the hydrated DOM.

A framework that uses `innerHTML` for hydration and a runtime compiler is a
CSTI surface even when the server escapes the value. The browser is the final
parser.

## Data Flow Notes

Trace the value from the request to the compile call. A payload that is
escaped in the response may be decoded and compiled in the browser by a
different route. Check the client-side router and the SSR hydration path; a
value can be escaped on the server and compiled on the client.

## When Not to Use

- The framework does not compile user HTML at runtime.
- The value is rendered with a text binding.
- The server escapes the delimiters and the client does not decode them.
- The program excludes XSS or client-side testing.
- The only page is a static build with no user content.

## Case Shapes

- **AngularJS profile.** A legacy app renders a display name with
  `$compile`. The name field accepts `{{constructor.constructor(...)()}}`.
- **Vue comment.** A comment field is rendered with `v-html` in the full
  build. The payload is HTML, not a template; the XSS is in the HTML.
- **Angular dynamic component.** A CMS stores an HTML template and compiles
  it with `bypassSecurityTrustHtml`. The template is attacker-controlled.
- **Micro-frontend.** A shell loads a remote template from a partner. The
  partner template can access the shell's context.
- **Markdown preview.** A preview compiles `{{ }}` in a Vue runtime build.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| Escapes `{` | Use an attribute directive | `ng-bind` |
| Removes `constructor` | Use `$eval` or `$on` | AngularJS |
| Sanitizes HTML | Use a template expression, not a tag | CSTI, not XSS |
| CSP inline block | Use a nonce or a trusted type | Depends on policy |
| Disables `$compile` | Use a directive with a user template | A different sink |
| Vue `v-html` | Use a runtime template string | Compiler build |

## Tooling and Lab Setup

```bash
# AngularJS 1.x test page
python -m http.server 8000
# index.html: <div ng-app>{{7*7}}</div>
# plus the AngularJS 1.8 bundle

# Vue runtime compiler
# <div id="app">{{7*7}}</div>
# plus vue.esm-browser.js
```

Use a browser with the console open. Check `document.body.innerHTML` and the
computed DOM; a response body is not enough.

## Detection Engineering

- A request that contains `{{`, `}}`, `ng-`, or `v-html`.
- A page that compiles a template from a user field.
- A CSP report for an inline script in a template.
- A DOM mutation that inserts a script or an event handler.
- A stored content field that contains template delimiters.
- A CSP violation for an inline script in a compiled template.
- A DOM insert that creates a script or an event handler from user content.
- A request with `{{` or `ng-` followed by a DOM execution.
- A stored content field that changes after a template compile.

## Remediation Details

- Render user data with text bindings, not `innerHTML`/`v-html`.
- Remove AngularJS 1.x; it is EOL and the sandbox is gone.
- Use AOT in Angular; avoid `bypassSecurityTrustHtml` for user content.
- Use a runtime Vue build only if you need it; prefer the runtime-only build.
- Treat remote templates as code; sign and pin them.
- Enforce Trusted Types and a strict CSP.
- Add a regression test with `{{7*7}}` and the constructor payload.

## Remediation

- Do not compile user HTML at runtime.
- Render user data with text bindings, not `innerHTML`/`v-html`.
- Remove AngularJS 1.x; it is EOL.
- Use a sanitizer that understands the framework's templates.
- Enforce Trusted Types and a strict CSP.
- Treat remote templates as code; sign and pin them.

## Operator Checklist

1. Identify the framework and version.
2. Send `{{7*7}}`; check the DOM for `49`.
3. Try the framework's constructor payload.
4. Check the sink: `$compile`, `v-html`, `dangerouslySetInnerHTML`.
5. Test stored and reflected paths separately.
6. Record the framework, sink, and execution evidence.
7. Test the stored path and the victim role.
8. Stop at the first execution; do not spray payloads.
9. Check the SSR HTML and the hydrated DOM separately.
10. Record the framework, version, sink, and store.
