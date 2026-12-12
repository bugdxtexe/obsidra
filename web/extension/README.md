# Obsidra capture (DevTools extension)

Sends a request you captured in your own browser to Obsidra as evidence. This is for the
sessions the recording proxy cannot reach: a logged-in production app, a mobile API, or a
client that pins certificates.

The request is never replayed. Obsidra validates the bytes, stores them under a
content hash, marks them as imported so no reader mistakes them for platform-observed
traffic, and can queue one exploration intent so a worker tests the endpoint.

## Install

1. Open `chrome://extensions` (or the equivalent page in Brave, Edge or any Chromium build).
2. Turn on Developer mode.
3. Choose "Load unpacked" and select this `web/extension` directory.
4. Open DevTools on any page, pick the "Obsidra" tab.
5. Paste your Obsidra URL (for example `https://obsidra.example`) and an access token,
   then press "Save settings". The token is stored in this browser profile's extension
   storage, so use a browser profile you are comfortable keeping a token in. The URL must
   be `https://` — plain `http://` is refused except for a localhost instance — because
   the access token is sent to it as a Bearer token.
6. Press "Load" to fetch the task list, pick the task the capture belongs to, then click a
   captured request and press "Import selected request".

## What it sends

`POST /api/traffic/import` with the task id, the method, URL, headers and body of the
request, and the response status, headers and body when the Network panel captured one.

Cookie, Set-Cookie, Authorization, X-Api-Key, X-Auth-Token and Proxy-Authorization are
removed by default, from both the request and the response side. Tick "Include cookie and
authorization headers" only when the evidence needs the authenticated form, and remember
that Obsidra stores what you send.

`token` / `access_token` parameters (any case) are likewise stripped by default — from the
URL query and from JSON or form-encoded request bodies. Tick "Include token / access_token
URL and body parameters" only when the evidence needs them; that checkbox is the explicit
opt-in.

The extension asks for `http://*/*` and `https://*/*` host permissions because the Obsidra
URL is whatever instance you run; it only ever calls that URL, which you set yourself.

## Limits enforced server side

URL 8192 bytes, method tokens, 200 headers and 64 KiB per header block, 512 KiB per body,
status 100 to 599. Anything outside that is refused with a message in the panel instead of
being truncated silently.
