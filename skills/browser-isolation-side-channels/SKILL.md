---
name: browser-isolation-side-channels
category: vulnerabilities
aliases: ["site-isolation-bypass", "cross-origin-observability", "xs-leaks", "frame-counting"]
description: Use when cross-origin frames, resources, caches, or timing are observable and the browser's site isolation does not prevent an attacker page from learning victim state - XS-Leaks, frame counting, cache probing, and error-based oracles
depends_on: [cors-misconfiguration, cache-poisoning]
---

# Browser Isolation Side Channels

Same-origin policy stops content *access*; it does not stop *observation*. A
page you control can still measure whether another origin framed, fetched, or
cached something — and through those measurements infer a victim's state
(logged in? which item in their cart? did their search return results?) on
applications whose isolation assumptions stop at SOP. These are XS-Leaks:
small, composable oracles that turn cross-origin behavior into victim data.

## Observable Channels

| Channel | Primitive | What it leaks |
|---|---|---|
| Frame counting / frame size | number and dimensions of iframes in a cross-origin page after load | Login state, A/B variant, list length (result counts) |
| Resource timing / performance API | `performance.getEntriesByName` cross-origin (limited), overall duration | Whether a resource came from cache vs network; existence of a URL |
| Cache probing | load a resource in a victim context, then time your own fetch | Visited/logged-in-dependent resources cached per user |
| Error events | `onerror`/`onload` on cross-origin subresources | Existence of a URL, sometimes authorization state (404 vs 401 as error-vs-success loading of `<img>`/`<script>`) |
| `window.open` + reference access | opener/cross-frame handle (window.name, length, closed) | State of an opened cross-origin window: closed, number of frames, redirect target |
| History/indexed navigation | `history.length` after navigation, `window.open` about:blank handles | Multi-step flows: did the victim pass step N |
| Scroll/selection/covert | CSS `:target`, scrollbars, text selection across origins in older engines | Mostly historical; test per engine |
| COOP/COEP absence | no cross-origin-opener policy | Window-reference oracles stay alive on modern browsers |

## Discovery Signals

| # | Signal | Where to Find | Why Vulnerable |
|---|---|---|---|
| 1 | User-state-dependent resources (avatars, `/account/exists`) | HTML of the authenticated vs anonymous page | A cacheable per-user resource is a probe target |
| 2 | No `Cross-Origin-Opener-Policy`/`Cross-Origin-Embedder-Policy` headers | response headers | Window-reference and embedding oracles available |
| 3 | Login-gated content served as subresources | `<img>`/`<script src>` to authed paths | onerror/onload becomes an auth oracle |
| 4 | Search/result counts change framing | paginated result pages | Frame-count oracle for query results |
| 5 | No frame-ancestors/X-Frame-Options on state pages | headers | Full embeddability for measuring |

## Probes

| Probe | Target | Control | What it proves |
| --- | --- | --- | --- |
| Frame count | attacker page embeds target page; count frames logged-in vs logged-out (two of your accounts) | same account logged out | Login-state oracle with distinct counts |
| Resource cache probe | victim context loads per-user resource; attacker then fetches it and times | resource not loaded in victim context | Cached-vs-network timing delta distinguishes states |
| Load/error oracle | embed authed URL as `<img>`; observe error-vs-load per state | same URL anonymous | Authorization state readable from load outcome |
| Window handle | `w = window.open(target)`; read `w.closed`, `w.length`, `w.name` after flow states | flow state A vs B | Multi-step state oracle via opener handle |
| History length | navigate your own controlled opener through the target flow; read history.length | direct entry | Step-completion oracle |
| Redirect landing | `window.open` a flow URL; poll `w.location.href` (works only on same-site landing or with COOP absent quirks) | non-redirecting URL | Post-flow destination leak |

All probes use two accounts you control as the "states"; the victim model is
the third party who visits your attacker page while in one of those states —
proved by the two-account differential, never by targeting real users.

## Methodology

1. **Enumerate state-dependent responses**: diff authenticated/anonymous and
   state-A/state-B captures for the same URLs (your two accounts). Any
   difference that is observable cross-origin (resource existence, frame
   structure, timing, cacheability) is a candidate oracle.
2. **Check the isolation headers** on those responses: `COOP`, `COEP`,
   `frame-ancestors`, `Vary` correctness on cached per-user resources.
3. **Build the oracle** on your attacker page (hosted on any origin you
   control in scope) and measure across the two states until the separation
   is deterministic: each measurement class (count, timing, event) needs its
   own control run.
4. **Quantify the leak**: how many distinguishable states, how many
   measurements for confidence. A binary oracle over an account-existence
   check is enumeration-grade (worth reporting at scale implications); a
   fuzzy timing oracle needs a statistical presentation (N runs, separation
   margin).
5. **Chain upward**: most XS-Leaks are amplifiers — account-existence
   enumeration feeds `broken-authentication` (user enumeration reporting),
   result-count oracles leak query content (search-history inference).

## Deep Dive: Cache-Probe Discipline

The classic cache oracle: (1) the attacker page evicts/de-busts a per-user
resource URL (cache-buster param), (2) a victim visit causes the target app to
load the resource (only happens in state X), (3) the attacker fetches the same
URL and times it — fast means cached means state X. Modern browsers partition
caches by site (double-keyed), which kills naive cross-site probes: verify the
partition boundary first by testing the oracle between two origins you
control. Where partitions defeat the probe, move to subresource load events
and frame counts, which are not cache-dependent.

## Proof Minimum

- The two-state differential on accounts you control (the oracle's
  separation), with the measurement transcript (counts/timings/events).
- The attacker-page source as the artifact showing the observation technique.
- The header/behavior absence that permits it (no COOP, embeddable page,
  cacheable per-user resource).
- Honest state-count statement: what the oracle distinguishes, and what it
  cannot.

## Impact Ceiling

Cross-user state inference: login status, account existence, query/result
content, workflow step. Rarely direct data disclosure alone — the severity
comes from enumeration at scale (user enumeration, search-history inference)
or as the amplifier of another finding.

## Chains

Per `chain-building` (info-disclosure / business-logic): existence oracle
→ user enumeration → `broken-authentication` reporting; result-count oracle →
query inference; COOP-absent handle → full XS-Leak suites on modern engines.

## False Positives

- Timing differences explained by network jitter: require statistical
  separation (repeat runs, bimodal distribution) before claiming the oracle.
- Cache probes defeated by partitioning: the technique failing is expected —
  the finding disappears unless another channel replaces it.
- Oracles that only distinguish states of your own accounts with no victim
  path (attacker page cannot induce the victim into the measured context).

## Related Skills

- `cors-misconfiguration` (when the leak stops being a side channel and
  becomes direct read)
- `cache-poisoning` (shared-cache interactions with the same resources)
- `clickjacking` (embeddability as its own finding)
- `broken-authentication` (enumeration payoff)
