---
name: cookie-tossing
category: vulnerabilities
aliases: ["cookie_shadowing", "session_fixation_cookie", "cookie_scope"]
description: Cookie shadowing, tossing, and fixation across subdomains and paths
depends_on: []
---

# Cookie Tossing

Cookie tossing is writing a cookie from a less-trusted origin that shadows or
fixes a cookie on a more-trusted origin. The browser sends both cookies;
the server picks one. If the attacker can set a cookie for a parent domain
from a sibling subdomain, the session boundary is weaker than it looks.

## When This Applies

Use this file when any of these are true:

- The application uses cookies scoped to a parent domain such as
  `.example.com`.
- Multiple subdomains share the parent; one is less trusted or takeover-prone.
- A subdomain has an XSS, a user-content page, or a separate application.
- The session cookie has no `__Host-` prefix.
- A login flow accepts a session identifier before authentication.
- The app runs on a shared hosting domain (`*.example.io`, `*.app.com`).

## Mechanics and Parser Model

A cookie has a name, a value, a domain, a path, and flags. The browser stores
and sends cookies by domain and path:

```http
Set-Cookie: session=attacker; Domain=.example.com; Path=/; Secure
```

Two cookies with the same name but different paths or domains can coexist.
The server may read the first, the last, the most specific, or concatenate.
Cookie tossing relies on that ambiguity.

Shapes:

1. **Subdomain shadow.** `evil.example.com` sets `session=attacker` for
   `.example.com`. The app on `app.example.com` reads it.
2. **Path shadow.** The app reads `session` at `/` but an attacker page at
   `/app/` sets a more specific cookie.
3. **Fixation.** The attacker sets a known session ID before login; the server
   adopts it instead of rotating.
4. **Overwrite.** A sibling subdomain writes the same cookie name with a
   different value, replacing the victim's session.
5. **Jar confusion.** Multiple `Set-Cookie` headers with the same name; the
   framework picks a different one than the WAF or the cache.

`__Host-` prefix prevents domain scoping: a `__Host-` cookie must be Secure,
Path=/, and have no Domain. `__Secure-` requires Secure but allows Domain.

Cookie ordering is implementation-defined. RFC 6265 says the server should
not rely on order, but browsers send longer paths first and older cookies
before newer ones. A server that reads the first or last cookie can be
shadowed by a cookie with a different path or creation time.

Browser differences:

- Chrome and Firefox order by path length, then creation time.
- Safari has historically differed on domain cookies.
- A cookie with `Domain=.example.com` is sent to every subdomain.
- A host-only cookie is sent only to the exact host.
- `SameSite` controls cross-site sending, not same-site sibling writes.

The server's choice is the bug. If it reads the first cookie, the attacker
needs the browser to order theirs first. If it reads the last, the attacker
needs the opposite. If it concatenates, both values reach the parser. Test the
order with two harmless values before using a session ID.

## Target Signals

- Session cookies have `Domain=.example.com`.
- A sibling subdomain serves user content or a separate app.
- The cookie name is not `__Host-` prefixed.
- The login response does not rotate the session ID.
- The app accepts a session cookie from the query or a body parameter.
- Multiple cookies with the same name appear in a request.
- A subdomain takeover is possible on the same parent.

## Probes

Use two test accounts and a sibling origin you control or are authorized to
test.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| Sibling set | `evil.example.com` sets `session=known` for `.example.com` | app subdomain sets it | The parent domain accepts the cookie |
| Shadow | set a second cookie with a different path | one cookie | The server picks the attacker value |
| Fixation | set a session ID before login | fresh login | The server adopts the pre-set ID |
| Overwrite | sibling sets the same name | app sets it | The victim session is replaced |
| Prefix bypass | try to set `__Host-session` from a subdomain | plain `session` | The browser rejects the scoped write |
| SameSite | cross-site request with and without `SameSite` | same-site | The cookie is sent cross-site |
| Subdomain takeover | claim a dangling subdomain | live subdomain | The parent scope is attacker-controlled |

Do not test this on a production user. Use test accounts and a test
subdomain; a cookie write is state-changing.

Test plan:

1. Confirm the session cookie's Domain and Path attributes.
2. From a sibling test subdomain, set the same name for the parent domain.
3. Load the app and inspect which value the server used.
4. Test a path-scoped duplicate.
5. Test pre-login fixation: set an ID, log in, compare.
6. Stop at the first server-side use of the attacker value.

## Payload Variants

```http
Set-Cookie: session=attacker; Domain=.example.com; Path=/; Secure
Set-Cookie: session=attacker; Domain=.example.com; Path=/app
Set-Cookie: session=attacker; Domain=example.com; Path=/
Set-Cookie: __Host-session=attacker; Path=/; Secure
```

JavaScript from a sibling origin:

```javascript
document.cookie = "session=attacker; Domain=.example.com; Path=/; Secure";
```

Path shadow:

```text
app.example.com/ sets session=victim
evil.example.com/app/ sets session=attacker for Path=/app
```

Fixation flow:

```text
1. Attacker obtains a session ID from the app (pre-auth).
2. Attacker sets it on the victim via a sibling subdomain.
3. Victim logs in; the server keeps the same ID.
4. Attacker uses the known ID.
```

## Deployment Matrix

| Stack | Cookie behavior | Practical difference |
| --- | --- | --- |
| Express `cookie-session` | `domain` option | Default is host-only; explicit domain widens |
| Django | `SESSION_COOKIE_DOMAIN` | Parent domain is common for SSO |
| Rails | `session_store` domain | Parent domain and `same_site` config |
| Spring Session | `CookieSerializer` | Domain and `useBase64Encoding` |
| PHP | `session.cookie_domain` | Parent domain is common |
| Nginx / CDN | Cookie rewriting | Edge may normalize or duplicate |
| Browser | RFC 6265 bis | `__Host-` and `SameSite` enforcement |

## Proof Minimum

A triager accepts this class only with:

1. The attacker origin and the exact cookie write.
2. A control request from the trusted origin.
3. The request that shows the server used the attacker cookie: a session
   belonging to the attacker, or the victim's session replaced.
4. For fixation, the pre-login ID and the post-login ID; they must match.
5. For takeover, the dangling subdomain and the cookie scope.
6. The browser and version, since cookie ordering differs.

A cookie set by a sibling is not a finding unless the server acts on it.

## False-Positive Traps

- **Host-only cookie.** A cookie without `Domain` cannot be set by a sibling.
- **`__Host-` prefix.** The browser rejects a domain-scoped `__Host-` cookie.
- **The server rotates on login.** Fixation fails; the new ID is unrelated.
- **The server ignores duplicates.** It reads the first cookie, which is the
  legitimate one.
- **The sibling is trusted.** A cookie from a trusted internal subdomain may
  be by design; the finding is the trust boundary.
- **SameSite blocks the request.** A cross-site write may not be sent; the
  attack needs a same-site context.

## Impact Ceiling

This class reaches:

- Session fixation and account takeover.
- Session overwrite or denial of service.
- Cross-subdomain privilege confusion when the cookie carries a role.
- Cache or WAF disagreement on which cookie is authoritative.

It does not reach code execution. The ceiling is session integrity; an
attacker who can write the parent cookie and knows the value can fixate a
session.

Severity depends on the write primitive. A sibling subdomain the attacker
controls is high; a path shadow that only causes a logout is low. Prove the
account takeover or the privilege change, not just the duplicate cookie.

## Chains

- **Subdomain takeover -> cookie toss -> ATO.** A dangling subdomain sets the
  parent cookie; the victim logs in; the attacker uses the fixed session.
- **XSS on a sibling -> cookie toss.** The XSS writes the parent cookie
  without needing a takeover.
- **Path shadow -> CSRF.** A more specific cookie changes the CSRF token the
  server reads.
- **Cookie overwrite -> logout/DoS.** Replace the session with an invalid
  value for a targeted user.

## Disclosed Anchors

- CWE-384: Session Fixation.
- CWE-565: Reliance on Cookies without Validation and Integrity Checking.
- CWE-1275: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute.
- RFC 6265 bis: cookie prefixes and domain scoping.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Host-only cookies.** The app never sets a parent domain; siblings cannot
  write.
- **`__Host-` prefix.** The browser enforces host-only scope.
- **Rotation.** The session ID changes at login; fixation fails.
- **First-cookie wins.** The server reads the legitimate cookie; duplicates
  are ignored.
- **SameSite=Strict.** A cross-site write is not sent on the next request.
- **Edge normalization.** The CDN strips or rewrites duplicate cookies.
- **Cookie name prefix.** The framework reads only a `__Host-` cookie and
  ignores the tossed one.
- **Session store validation.** The server checks the session ID against the
  store and rejects an unknown value.
- **Cookie parser strictness.** Some frameworks reject duplicate cookies
  entirely; the request fails instead of choosing.

## When Not to Use

- All cookies are host-only and no sibling subdomain exists.
- The app uses `__Host-` cookies and rotates on login.
- The only shared domain is a public static site with no session.
- The program excludes session or cookie testing.
- The test would require a real user's browser session.
- The sibling subdomain is a static site with no cookie write.
- The app sets `__Host-` and rotates the session at login.
- The parent domain is not shared with any untrusted or takeover-prone
  subdomain.
- Every subdomain is inside the same trust boundary and no takeover exists.
- The cookie value is integrity-protected, so a tossed value is detected.
- The application binds the session to the login origin and rejects a cookie
  set before authentication.

## Detection Engineering

- A session cookie with `Domain=.example.com`.
- A sibling subdomain setting the cookie.
- Duplicate cookies with different paths.
- A login that does not rotate the session ID.
- A cookie set before authentication.
- A `__Host-` cookie that is missing.

## Remediation

- Use `__Host-` cookies and host-only scope.
- Rotate the session ID at login.
- Reject duplicate cookies; pick the server-side session value.
- Bind the session to the login origin.
- Set `SameSite=Lax` or `Strict`.
- Add a test with a sibling cookie.

## Tooling and Lab

```http
Set-Cookie: session=attacker; Domain=.example.com; Path=/; Secure
```

Use a test parent domain and two subdomains.

## Case Shapes

- **Subdomain takeover.** A dangling subdomain sets the parent cookie.
- **Path shadow.** A more specific path cookie changes the token.
- **Fixation.** A pre-login ID is kept after login.
- **Overwrite.** A sibling replaces the victim's session.
- **CORS.** A cross-site request sends the cookie.

## Operator Checklist

1. Check the cookie Domain and Path.
2. Set a duplicate from a sibling.
3. Load the app; see which value is used.
4. Test pre-login fixation.
5. Record the cookie and the session.
6. Stop at one proof.

## Variant Notes

- **Host-only.** A cookie without Domain cannot be set by a sibling.
- **`__Host-`.** The browser enforces host-only.
- **Rotation.** The session ID changes at login.
- **First-cookie.** The server may read the legitimate one.
- **SameSite.** A cross-site write may not be sent.

## Evidence Details

- The attacker origin and the cookie.
- The request that used it.
- The control request.
- The session ID before and after.
- The browser and version.

## Cookie Review

- Is the session cookie host-only or parent-domain?
- Is it `__Host-` prefixed?
- Is the session rotated at login?
- Are duplicates rejected?
- Is SameSite set?
- Is the session bound to the origin?

## Attack Variants

- Sibling subdomain set.
- Path shadow.
- Pre-login fixation.
- Session overwrite.
- Cross-site send.
- Subdomain takeover.

## Evidence Details

- The attacker origin and the cookie.
- The request that used it.
- The control request.
- The session ID before and after.
- The browser and version.

## Final Checks

- The cookie is host-only.
- The session rotates.
- The duplicate is rejected.
- SameSite is set.
- The origin is bound.
- The sibling is trusted.
- The takeover is not possible.

## Browser Notes

- Cookies are ordered by path length, then creation time.
- `__Host-` requires Secure, Path=/, and no Domain.
- `SameSite` controls cross-site sending, not sibling writes.
- A duplicate cookie may be sent twice.
- A path cookie is sent to the more specific path first.

## Server Notes

- Read the session from the store, not the first cookie.
- Rotate the ID at login.
- Bind the session to the login origin.
- Reject a cookie set before auth.
- Use a single cookie name with a `__Host-` prefix.

## Lab Notes

Use a parent domain with two subdomains. Set the cookie from one and load the
other. Check the server-side session, not the UI.

## Final Checks

- The cookie scope is host-only.
- The session rotates.
- The duplicate is rejected.
- The sibling is not trusted.
- The origin is bound.

- The cookie is host-only.
- The session rotates at login.
- The duplicate is rejected.
- The sibling is not trusted.
- SameSite is set.
- The origin is bound.
- The takeover is not possible.

- A `__Host-` cookie is the control.
- A session store lookup is the control.
- A rotated ID is the control.
- A strict SameSite is the control.
- A trusted sibling is the control.
- A bound origin is the control.
- A single cookie name is the control.

- A duplicate cookie is rejected.
- A session store lookup is the control.
- A rotated ID is the control.
- A strict SameSite is the control.
- A bound origin is the control.
- A duplicate is rejected.
- A rotated ID is the control.
- A bound origin is the control.
- A bound origin is the control.
