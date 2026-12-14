---
name: phoenix
category: technologies
aliases: ["phoenix", "phoenix-liveview", "elixir-phoenix"]
description: "Phoenix attack surface: LiveView event authorization, channel topics, CSRF token scoping, Ecto query composition, and route-scope trust"
depends_on: [api-security, business-logic]
---

# Phoenix

Phoenix (Elixir) exposes two real-time surfaces beyond REST: LiveViews
(stateful server-rendered components driven by client events) and Channels
(WebSocket topics with per-topic authorization). The findings: event
handlers trusting client state, channel joins on guessable topics, CSRF
token scope mistakes, and Ecto queries composed from client-shaped input.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| LiveView events | `handle_event/3` callbacks | Every event is an RPC: authorization per-event, often only on mount |
| LiveView mount params | `handle_params/3` | URL params as state; scoping assumptions |
| Channels | `topic` subscriptions via socket | `handle_in` per-topic authz; guessable topic names leak streams |
| CSRF | `Plug.CSRFProtection` per-route | Token-to-session binding; live forms |
| Ecto | query composition in contexts | `where` clauses from client input (fragment injection) |
| Route scopes | `scope "/" ... pipe_through` | Scope/pipe attachment mistakes (guard-family) |

## Reconnaissance

1. Fingerprint: Phoenix response shapes, `x-request-id` UUIDs,
   LiveView client JS (`data-phx-*` attributes in HTML), the websocket
   upgrade path (`/live/websocket`, `/socket/websocket`).
2. LiveView surface: forms and interactive components in pages
   (`phx-click`, `phx-submit` attributes) — each names an event; the
   LiveView's mount route is the authorization context.
3. Channel surface: websocket traffic in the recording proxy (joins name
   topics), frontend JS channel subscriptions.

## High-Value Tests

### LiveView event authorization
- Each `phx-*` event is directly invocable: mount the LiveView as
  low-privilege/no session, then fire the event payload it expects
  (observed from normal traffic). The classic: authorization checked in
  `mount` (page guard) but events like `"delete"` / `"promote"` handling
  without re-checking.
- Client-trusted state: events whose payloads carry ids/roles the server
  uses without re-derivation (`handle_event("transfer", %{"to" => id})` —
  the second-account differential on every id-bearing event).
- `handle_params` rescoping: URL parameter changes (sort/filter/page ids)
  re-querying without the original scope — cross-account rows in
  LiveView-rendered lists.

### Channel topic authorization
- Join the socket (with your authenticated session token — the socket
  params carry it), then attempt topic joins: `room:1` style guessable
  topics (join second-account topics); topics scoped by room id are the
  classic BOLA surface.
- `handle_in` events on legitimately-joined topics: privileged events
  without per-event authz (same shape as LiveView events, over WS).
- Presence/track payloads leaking session/user data on topics you
  shouldn't be in.

### CSRF scope
- Token binding: CSRF token accepted across sessions (capture token from
  session A, use with session B — the binding is per-session by default;
  bugs arise in custom session/cookie handling).
- Live forms: LiveView's own token flow; state-changing direct POSTs
  against the non-LiveView fallback routes with stale tokens.

### Ecto composition
- Search/filter params reaching `where` fragments: `fragment` usage with
  string interpolation (the SQL-injection escape; parameterized queries
  are the norm — fragment misuse is the exception to hunt).
- Order/pagination params: `order_by` with interpolated direction/field
  names (error oracles naming columns; ordering as a data-shape oracle).

## Proof Minimum

- Event bypass: the low-privilege event fired + the effect (state change
  on your second account's data) + the mount-guard capture.
- Channel BOLA: joined foreign topic + the event/payload effect.
- CSRF binding: cross-session token acceptance pair.
- Fragment injection: the SQL error/behavior differential with control.

## False Positives / Kill Criteria

- Events all re-checking authz: the LiveView layer is disciplined; kill.
- Topic joins denied on foreign topics: the channel layer holds.
- Parameterized Ecto everywhere (error shapes confirm): no fragment
  surface.

## Related Skills

- `api-security` (REST side)
- `bola-systematic-enumeration` (topic/id differentials)
- `business-logic` (event-handler trust reasoning)
- `graphql`-style per-resolver authz comparisons

## Worked Deep-Dive: The LiveView Event Census

LiveView events are POST-shaped RPCs on the LiveView socket — invisible to
a plain HTTP proxy unless you drive the client (browser automation or the
platform's traffic recording of the websocket upgrade). The census on a
page with `phx-click`/`phx-submit` attributes:

1. Mount the LiveView with the lowest-privilege session you hold (or
   anonymous when it renders).
2. For each observed event name: fire it with the payload shape observed
   from normal traffic, targeting your second account's objects.
3. The failure rows: events that mutate without re-authorization (mount
   guarded, event handler not), events whose payload ids are trusted
   (second-account differential), and `handle_params` re-scoping
   (URL-param change pulls foreign rows into the rendered list).

## Worked Deep-Dive: Channel Topic Grammar

Topics are `prefix:id` strings joined over the socket: the grammar
(`room:12`, `user:34:notifications`) names the authorization surface.
The enumeration shape: join with your authenticated socket, then attempt
adjacent topics (your ids ±1, second-account ids, and the topic families
from the frontend JS). The classic joins that succeed without a
per-topic check: presence topics, notification topics of other users,
and room topics in apps where "knowing the id" is the only gate.

## Evidence and Recording

LiveView proofs: the event payload + the state effect (the DOM/state
read-back showing the mutation) — browser-automation transcripts or the
websocket frames from the recording proxy. Channel proofs: the join
frame + the first data frames from the foreign topic. CSRF-binding proofs:
the cross-session token pair. Ecto fragment findings: the SQL error
differential.
