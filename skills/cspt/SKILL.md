---
name: cspt
category: vulnerabilities
description: Use when an SPA/hybrid app's client router appears to place a URL-bar value (path segment, query, or hash) into a fetch/API call, or when traversed backend paths are suspected from a browser-constructed request. Do NOT use for server-side file read/traversal with no client router (path-traversal-lfi-rfi), DOM-clobbering/postMessage XSS with no URL-to-fetch flow (xss), bundle API discovery with no candidate flow yet (spa-api class), or any proof without an owned, uncontaminated victim profile.
depends_on: []
---

# Client-Side Path Traversal (CSPT)

URL-bar → router-decode → fetch/API plumbing: a framework accessor
decodes (sometimes twice, sometimes case-sensitively), the developer
concatenates the result into a request path, and the victim's browser
requests a traversed backend path with the victim's credentials.
Almost every major SPA framework ships an auto-decoding primitive;
the class is not framework-fixable — decoded values are legitimate
and the sink sees one string — so the fix is per-developer
re-encoding at concatenation. Fingerprint the primitive first, test
its exact decode behaviour, prove a named sink effect. Traversal
alone is not a finding.

Fidelity: core procedure = JD/XSSDoctor Ep168 research (podcast
transcript `dDURWRV12Sg`); authoritative per-framework decode tables
and labs live in the external paper, not the transcript — consult
them, then still probe live. Obsidra execution material `[synthesis]`
marks connective steps added for this deployment; the P16 HTTP probes
and browser-authoritative rule are carried from
`path-traversal-lfi-rfi`. Handoffs: this skill owns
construction/traversal proof only — XSS-sink execution → `xss`,
server file-read endings → `path-traversal-lfi-rfi`/`ssrf`,
secondary-context oracle standards → `secondary-context-mapper`.

## Gate zero — before step 1

- [ ] **Written scope:** SPA host/routes in programme policy.
- [ ] **Owned accounts only**, on both attacker and victim sides.
- [ ] **Clean victim profile:** victim-action proofs run only in your
  own browser profiles, and a profile previously logged into the
  target is **not** a clean victim profile — a contaminated "guest"
  is self-impact, and self-traversal proves construction only.
  Label it as such or stop. In Obsidra: a fresh
  `profile_slot` (e.g. `unauth`, then the victim slot) whose identity
  you have audited (Step 6) — never a slot reused from earlier
  authenticated work on the target.
- [ ] **Secondary tests:** credentialed subresource requests only
  from your owned session against in-scope backends; never scan
  out-of-scope hosts discovered mid-traversal.
- [ ] Cannot confirm scope, ownership, or victim-profile isolation →
  stop; never instrument other users' browsers.

## When NOT to use

- Server-side traversal/file-read, no client router → `path-traversal-lfi-rfi`.
- DOM clobbering/postMessage/`dangerouslySetInnerHTML`-only XSS, no
  URL→fetch flow → `xss` (CSPT feeds sinks; it does not own their proof).
- Proxied route to a different auth context, no decoding accessor →
  `secondary-context-mapper` (owns that shape; its blind-oracle
  standards are reused in Step 5).
- Query→host ending in a redirect → `open-redirect` (payload depth stays there).
- No candidate flow yet → bundle API discovery first; this skill
  starts from a named source→sink flow.

## Procedure

### Step 1 — Map sources and route shapes

Enumerate dynamic path segments, query params and hash values that
reach JS. Start from the **path**, not the query: custom segments
land in path positions with less developer scrutiny, and the most
impactful CSPTs in the source research were path-sourced. Note route
shape per flow: dynamic (`:param`) vs **splat (`*`)** — splat-parsed
values are priority, because off-label `.*` capture is where
code-parses-a-value-from-the-rest flows hide.

### Step 2 — Fingerprint the primitive in code

For each source→sink flow, name the accessor/builder actually used,
from bundle/source — never guess: React `useParams`; Next client
`useParams` vs server `await params`; Ember `urlForFindRecord`-family
builders; custom wrappers. Decode behaviour belongs to the primitive;
never port one framework's table to another (Next client ≠ server).
Pin framework/router/accessor versions from the target bundle at use
time; re-verify per engagement — decode tables drift (React
reintroduced double-decode after a "fix").

### Step 3 — Decode probe matrix (live probe mandatory)

Per flow, send the matrix below in **both hex cases** and read the
sink-side value at the `fetch` breakpoint / network capture — a
decoded value observed at the sink, not a 200 status. Include
triple-encoding where the backend normalises.

| Probe | Lowercase hex | Uppercase hex | What it tests |
|---|---|---|---|
| `%2F` | `%2f` | `%2F` | Single decode → separator |
| `%252F` | `%252f` | `%252F` | Double decode (React Router replaces only uppercase `%2F`) |
| `%5C` | `%5c` | `%5C` | Backslash separator survival |
| `%2e%2e` | `%2e%2e` | `%2E%2E` | Dot-segment traversal |
| Triple-encoded (`%25252F` family) | both cases | both cases | Backend-normalisation survival (Step 5) |

**Opposite-hex-case retest (mandatory):** any negative result is
retested in the opposite hex case before acceptance — lowercase
`%252f` silently fails where uppercase `%252F` double-decodes.
Never conclude "not vulnerable" from one case or one encoding.

Carried Obsidra probes (P16, `path-traversal-lfi-rfi`) — the HTTP
half proves the server accepts the normalised path; the browser half
proves a victim's browser can be made to request it. Both belong in
the finding:

```bash
# replay the request the client builds after resolving the parameter
curl -sS --path-as-is "$TARGET/api/files/../admin/settings" -H "Cookie: $SESSION" -o /tmp/p16.a -w 'a=%{http_code}\n'
curl -sS --path-as-is "$TARGET/api/files/%2e%2e/admin/settings" -H "Cookie: $SESSION" -o /tmp/p16.b -w 'b=%{http_code}\n'
# the browser path is authoritative: verify in the browser with the real route, then compare the API result
```

### Step 4 — Select shape from the primitive

- **Client CSPT:** a client accessor auto-decodes (React/Vue/Angular
  family) — the victim's browser constructs the traversed request.
- **Secondary-context:** the *server* accessor decodes (Next
  `await params`, SvelteKit hybrid) — including Next/SolidStart where
  client CSPT is dead. A dead client shape is a pivot, not a closed flow.
- **Query→host injection:** a query value reaches the fetch-string
  start — run the host-position list (`//`, `@`, `\`, tab
  normalisations) there.

### Step 5 — Blind oracle (secondary shapes) + wrapped-sink audit

Blind oracle: valid value vs valid/`%2e%2e`-spliced-valid pair
(spoken test family `/settings/<user>/%2f..%2f<user>`); the spliced
request normalising instead of erroring (e.g. no 500-family error
where invalid values 500) evidences server-side traversal. Follow
`secondary-context-mapper` oracle discipline; a bare 200 is not an oracle.

Wrapped-sink audit before concluding: interpolation-without-encoding
framework builders (`urlForFindRecord` specimen), raw-`fetch`
tab-stripping/normalisation behaviour, and backend decode/
normalisation survival — `%2F` still splitting paths server-side is
a strong signal, and means triple-encoding enters the matrix for
React-family flows. Clean raw `fetch` ≠ closed flow.

### Step 6 — Verify in a real browser (Obsidra execution) `[synthesis]`

The browser path is authoritative; the constructed request must be
observed in a browser, not inferred from curl. Verified tool names
in this deployment (`server/browser_tools.go`, `agent/tools*.go`):

1. `browser_session` `open` with a dedicated `profile_slot`
   (`account-a` / `account-b` / `unauth` — distinct isolated
   cookie/storage jars per slot), then `audit_identity` to prove
   which identity the lease holds. The victim slot must audit as the
   intended owned victim — or as unauthenticated where the flow is
   pre-auth — before any victim-action proof; a slot that audits as
   a previously-used authenticated profile is the contaminated-guest
   failure from Gate zero.
2. `browser_session` `navigate` to the real route carrying the probe
   URL (both hex cases per Step 3), then read the constructed
   request: `browser_snapshot`/`browser_evaluate` for rendered state
   and fetch-argument inspection, and `traffic_search` →
   `traffic_get(id)` for the exact browser-built exchange.
3. Negative control in the same session: the plain valid value
   (Step 5 pair) so the traversal verdict rests on a differential,
   not a single response.
4. `browser_session` `screenshot` (+ `checkpoint`/`har` as needed)
   for evidence; record the flow map, decode matrix and verdicts
   with `record_fact`.

### Step 7 — Prove a named sink effect, owned accounts only

Traversal alone is not a finding. Name the effect — credentialed
unwanted request/CSRF, XSS-sink execution, secondary read, cache
effect — and capture it as script + video in attacker/victim
language with preconditions explicit. Reported chain shape
`[reported, via frontend-backend-parity]`: path-normalisation →
proxy bypass → admin panel (Gmail CSPT pattern, Report #256901120
as recorded there) — cite the pattern, then prove your own instance
end-to-end. Sink proof hands off per title (`xss`,
`path-traversal-lfi-rfi`, `ssrf`); bind the control, browser-built
traversal and read-back traffic to the finding (`bind_finding_traffic`)
before `report_finding`.

## Worked example (Ep168 lab shape)

Vanilla React lab, `useParams` → fetch: `%252F` (uppercase)
double-decodes to `/` and traverses the constructed request;
`%252f` (lowercase) does not decode at all — traced live to a
case-sensitive `%2F` replace in React Router's `matchPath` family.
Fidelity: lab-demonstrated + source-traced, not shown on a named
production target; the durable lesson is procedural — fingerprint
the primitive, send both hex cases, read the sink-side value, and
retest every negative in the opposite case — not the table row.

## Anti-patterns

- Lowercase-only or single-case testing; query-only testing.
- Payloading before fingerprinting the primitive; porting one
  framework's decode table to another (Next client ≠ server).
- "Not vulnerable" from one case/encoding, or from a bare 200 with
  no sink-side observation.
- Contaminated victim profile (previously logged into the target) —
  self-impact dressed as victim proof.
- Treating dead client-CSPT on Next/SolidStart as a dead flow
  instead of pivoting to secondary-context testing.
- Shipping frozen episode-era decode tables as constants; shipping
  unwritten AI lab/report drafts unrevised — published tables
  outrank memory, then still probe live.

## Output spec

Persist per flow:

1. **Flow map** — source → accessor → sink per route, primitive and
   route shape (`:param`/`*`) named, versions pinned.
2. **Decode matrix** — encoding × hex-case → sink-side value observed.
3. **Shape verdicts** — client / secondary / host-injection / dead,
   with reasons; opposite-case retest recorded for every negative.
4. **Browser verification** — `browser_session` profile/slot +
   `audit_identity` result, navigate target, constructed-request
   traffic id, valid-value control.
5. **Sink proof** — owned-account PoC script + video, attacker/
   victim language, preconditions explicit; or an honest negative
   (construction-only, labelled as such when no clean victim
   profile exists).

Creativity lives in labbing novel accessor/wrapper shapes found in
the wild (minimal repro, interrogate framework source) — "do weird
stuff to the parameters" — with every departure from this procedure
logged and inside Gate zero.
