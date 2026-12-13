# Obsidra capture (browser extension)

Sends requests you captured in your own browser to Obsidra as evidence. This is for the
sessions the recording proxy cannot reach: a logged-in production app, a mobile API, or a
client that pins certificates.

Nothing here ever replays a request. Obsidra validates the bytes, stores them under a
content hash, marks them as imported so no reader mistakes them for platform-observed
traffic, and anchors them in the task's exploration graph.

The extension has two capture modes sharing one configuration (Obsidra URL and access
token in `storage.local`) and one privacy posture:

| Mode | Where | How it captures |
| --- | --- | --- |
| DevTools panel | DevTools → "Obsidra" tab | You pick one request the Network panel already captured, then Import. |
| Continuous capture | Toolbar popup → Start capture | `chrome.debugger` Network domain on the active tab; text pairs are queued and POSTed in batches. No DevTools needed. |

## Install

1. Open `chrome://extensions` (or the equivalent page in Brave, Edge or any Chromium build).
2. Turn on Developer mode.
3. Choose "Load unpacked" and select this `web/extension` directory.

## Setting up (both modes)

Paste your Obsidra URL (for example `https://obsidra.example`) and an access token, then
press "Save settings". The token is stored in this browser profile's extension storage,
so use a browser profile you are comfortable keeping a token in. The URL must be
`https://` — plain `http://` is refused except for a localhost instance — because the
access token is sent to it as a Bearer token. Press "Load" to fetch the task list and
pick the task the capture belongs to.

## DevTools panel mode

Open DevTools on any page, pick the "Obsidra" tab, choose a task, click a captured
request and press "Import selected request". Each import is one
`POST /api/traffic/import` with `create_intent: true`, so a worker is queued to test
that endpoint (this requires traffic capture to be enabled on the Obsidra instance).

## Continuous capture mode (popup)

1. Open the page you are about to use, then click the Obsidra toolbar icon.
2. Set the Obsidra URL, access token and task (Load tasks), and press
   **Start capture**. Start saves the settings shown first.
3. Log in and use the app normally. The toolbar badge shows `REC`, and the popup shows
   live counters: ingested, queued, failed, skipped.
4. Press **Stop** when done — Stop flushes the queue first. **Flush now** POSTs the
   pending batch without stopping.

How it works: the background service worker attaches the `chrome.debugger` protocol to
the active tab, enables only its Network domain, and pairs each request with its
response. Text exchanges are sanitized (below), queued in memory in batches of 10, and
POSTed one by one to `POST /api/traffic/import` with the same body shape as the panel
except `create_intent: false`. Continuous capture therefore records evidence plus a
provenance hint per unique exchange in the task graph — deduplicated server-side by
content hash — but never queues an exploration intent per request. One tab at a time:
Start attaches to whichever tab is active when you press it, and stays on that tab even
if you switch away.

Capture limits: at most 500 unfinished requests tracked in memory (oldest evicted);
binary response MIME types (`image/`, `font/`, `audio/`, `video/`,
`application/octet-stream`) and base64-encoded bodies are skipped; text bodies are
truncated at 256 KiB (marked `... [truncated by extension]`) after token stripping, so
stripping still sees parseable JSON. Non-`http(s)` URLs and URLs with embedded
credentials are skipped and counted under "skipped" in the popup.

Failure behaviour: a server `400` rejects one exchange — it is counted as failed and
dropped so it cannot poison the batch. Network errors, `401`/`403`/`404`/`409`/`5xx`
requeue the remainder (capped at 200) and stop the flush; fix the token, task or server
and press **Flush now**. The queue is in-memory only: a browser restart, or the worker
dying with entries unsent, drops them. Counters survive worker restarts via
`storage.session`; queued bodies never touch storage.

## Privacy posture (both modes)

Cookie, Set-Cookie, Authorization, X-Api-Key, X-Auth-Token and Proxy-Authorization are
removed by default, from both the request and the response side. Those two modes share
the implementation in `lib.js` (`withoutIdentityHeaders`, `sanitizeExchange`), so they
cannot drift apart.

`token` / `access_token` parameters (any case) are likewise stripped by default — from
the URL query and from JSON or form-encoded bodies. In the panel that covers the
request URL and body. Continuous capture additionally strips the **response** body: an
unattended capture's likeliest secret leak is a login response carrying an access
token, whereas the panel is a deliberate one-off pick. Tick the matching "Include …"
checkbox only when the evidence needs the authenticated form — in the popup those
opt-ins persist in `storage.local` and apply to everything captured until you untick
them. Remember that Obsidra stores what you send, and anything you include is stored
verbatim.

## Permissions

- `storage` — the Obsidra URL, token, task and opt-ins (panel and popup share the keys).
- `debugger` — continuous capture only: attach to the active tab and enable the Network
  domain. The extension enables no other protocol domain and never evaluates JavaScript
  in the page.
- Host permissions `http://*/*`, `https://*/*` — unchanged from the panel-only extension:
  the Obsidra URL is whatever instance you run, and the extension only ever calls the
  URL you set yourself. There is deliberately no `tabs` permission: continuous capture
  uses `chrome.tabs.query` only for the active tab's id, never its URL or history.

## Risks

- **Visible automation.** Chrome shows an "extension is debugging this browser" banner
  while continuous capture runs; sites can also detect debugger attachment. Some sites
  behave differently (or refuse) under it.
- **Capture stops abruptly.** Opening DevTools on the captured tab detaches the
  debugger (only one debugger per tab), as do closing the tab or navigating to a
  protected page (`chrome://`, the Web Store, …). The popup reports the detach reason;
  already-queued entries are kept and flushed on **Flush now**.
- **Secrets at rest and in flight (opt-ins).** The access token is plaintext in this
  browser profile's storage, and ticking an Include box sends live cookies/tokens to
  your Obsidra instance, where they are stored as evidence. Use a throwaway profile
  and a scoped token; untick the boxes when the authenticated form is not needed.
- **Graph noise.** Every unique continuous capture adds a hint node to the task graph,
  even when the exchange itself is mundane. Pick the task deliberately and stop the
  capture when the browsing session is done.
- **Truncation is not compression.** Bodies over 256 KiB are cut (with a marker), and
  the server still enforces its own 512 KiB body ceiling — a truncated body is evidence
  of the prefix only, never of the whole payload.

## Limits enforced server side

URL 8192 bytes, method tokens, 200 headers and 64 KiB per header block, 512 KiB per body,
status 100 to 599. Anything outside that is refused with a message in the panel/popup
instead of being truncated silently (the extension's own 256 KiB continuous-capture cap
applies first).
