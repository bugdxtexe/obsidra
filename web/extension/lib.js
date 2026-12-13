// Pure helpers shared by the DevTools panel (panel.js), the popup
// (popup.js), the continuous-capture service worker (background.js, via
// importScripts), and node tests (src/lib/extension-capture.test.mjs) via
// the UMD export below. Loaded by panel.html and popup.html before their
// scripts; also importable under node. Nothing in here touches chrome.* —
// every helper is a pure function of its arguments so the test can pin the
// privacy behaviour of both capture modes.
//
// FE-13: the panel posts captured evidence to the operator's Obsidra base
// with their access token. Two footguns are removed here:
//  - a non-https base would send that token (and the evidence) in cleartext;
//    plain http is allowed only for localhost development instances.
//  - captured requests often carry token/access_token in the URL query or a
//    JSON/form body (the very credential the panel must not leak into the
//    task evidence store); those params are stripped unless the operator
//    explicitly opts in.
//
// Continuous capture (background.js) reuses the same rules through
// sanitizeExchange() below: identity headers are dropped and token params
// stripped before anything is queued for POSTing, unless the operator has
// explicitly ticked the include boxes in the popup.
((root, factory) => {
  const api = factory();
  // biome-ignore lint/style/noCommonJs: UMD export is intentional — this file loads as a classic script in the panel and as CJS in node tests.
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.ObsidraCaptureLib = api;
})(typeof self !== "undefined" ? self : globalThis, () => {
  const TOKEN_PARAM = /^(token|access_token)$/i;

  function isLocalhostHost(hostname) {
    const host = String(hostname || "")
      .toLowerCase()
      .replace(/^\[|\]$/g, "");
    return host === "localhost" || host.endsWith(".localhost") || host === "127.0.0.1" || host === "::1";
  }

  /**
   * Validate the Obsidra base URL. Returns { ok: true, base } with trailing
   * slashes removed, or { ok: false, reason } explaining the refusal.
   * https anywhere; http only on localhost; anything else is blocked.
   */
  function validateBaseUrl(raw) {
    const value = String(raw || "").trim();
    if (!value) return { ok: false, reason: "set the Obsidra URL first" };
    let url;
    try {
      url = new URL(value);
    } catch {
      return { ok: false, reason: `not a valid URL: ${value}` };
    }
    if (url.protocol === "https:") return { ok: true, base: value.replace(/\/+$/, "") };
    if (url.protocol === "http:" && isLocalhostHost(url.hostname)) {
      return { ok: true, base: value.replace(/\/+$/, "") };
    }
    if (url.protocol === "http:") {
      return {
        ok: false,
        reason:
          "refusing plain-http Obsidra URL: the access token would travel unencrypted — use https (http is allowed only for localhost)",
      };
    }
    return { ok: false, reason: `unsupported Obsidra URL scheme: ${url.protocol} (use https)` };
  }

  /** Remove token/access_token query params from a URL string (any case). */
  function stripTokenParams(rawUrl) {
    const value = String(rawUrl || "");
    let url;
    try {
      url = new URL(value);
    } catch {
      return value;
    }
    let changed = false;
    for (const key of [...url.searchParams.keys()]) {
      if (TOKEN_PARAM.test(key)) {
        url.searchParams.delete(key);
        changed = true;
      }
    }
    return changed ? url.toString() : value;
  }

  function stripFromObject(node) {
    if (Array.isArray(node)) return node.map(stripFromObject);
    if (node && typeof node === "object") {
      const out = {};
      for (const [key, val] of Object.entries(node)) {
        if (TOKEN_PARAM.test(key)) continue;
        out[key] = stripFromObject(val);
      }
      return out;
    }
    return node;
  }

  /**
   * Remove token/access_token fields from a request body. JSON bodies are
   * walked recursively; form-urlencoded bodies lose the params; anything
   * else (plain text, binary-ish, empty) is returned unchanged.
   */
  function stripTokenBody(text, contentType) {
    const value = typeof text === "string" ? text : "";
    if (!value) return value;
    const type = String(contentType || "").toLowerCase();

    const isForm = type.includes("application/x-www-form-urlencoded");
    const looksJson = type.includes("json") || /^[[{]/.test(value.trim());
    if (!isForm && looksJson) {
      try {
        return JSON.stringify(stripFromObject(JSON.parse(value)));
      } catch {
        return value;
      }
    }
    if (isForm) {
      const params = new URLSearchParams(value);
      let changed = false;
      for (const key of [...params.keys()]) {
        if (TOKEN_PARAM.test(key)) {
          params.delete(key);
          changed = true;
        }
      }
      return changed ? params.toString() : value;
    }
    return value;
  }

  // --- Continuous capture (background.js) --------------------------------
  //
  // The DevTools panel (panel.js) and the debugger-driven capture loop
  // (background.js) must apply the *same* privacy posture, so the rules live
  // here once. sanitizeExchange() is the single gate a captured exchange
  // passes through before it is POSTed in continuous mode.

  // Headers that carry the operator's own credentials. Dropped from both
  // sides by default: a request Cookie or Authorization header, and a
  // response Set-Cookie, which is a live session token just as much.
  const IDENTITY_HEADERS = [
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
  ];
  const IDENTITY_HEADER_SET = new Set(IDENTITY_HEADERS);

  // Body cap for continuous capture, in JS string length (UTF-16 code
  // units), not bytes. The server's 512 KiB byte cap on
  // POST /api/traffic/import remains the backstop.
  const MAX_BODY_CHARS = 256 * 1024;
  // Unfinished requests kept in memory by the capture loop at once.
  const MAX_TRACKED_REQUESTS = 500;
  // Exchanges per flush batch in continuous mode.
  const CAPTURE_BATCH_SIZE = 10;
  // Server-side per-side header cap (traffic/import.go); sanitize keeps at
  // most this many so one noisy page cannot get every exchange rejected.
  const MAX_HEADERS_PER_SIDE = 200;

  const SKIP_MIME_PREFIXES = ["image/", "font/", "audio/", "video/", "application/octet-stream"];
  const HTTP_TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
  // C0 controls except HTAB, plus DEL — the same set the server rejects in a
  // header value. A value carrying one would fail the whole import, so the
  // sanitizer drops the header instead of losing the exchange.
  // biome-ignore lint/suspicious/noControlCharactersInRegex: matching literal control characters is the point — values carrying them must be dropped, mirroring the server-side rejection.
  const HEADER_CONTROL = /[\x00-\x08\x0a-\x1f\x7f]/;

  /** True for MIME types whose bodies are never captured (images, fonts…). */
  function isSkippableMime(mimeType) {
    const mt = String(mimeType || "")
      .split(";")[0]
      .trim()
      .toLowerCase();
    return SKIP_MIME_PREFIXES.some((prefix) => mt.startsWith(prefix));
  }

  /** Truncate a body string to maxBody chars, marking the cut honestly. */
  function truncateBody(text, maxBody = MAX_BODY_CHARS) {
    const value = typeof text === "string" ? text : "";
    if (value.length <= maxBody) return value;
    return `${value.slice(0, maxBody)}\n... [truncated by extension]`;
  }

  /**
   * Normalize headers from either capture source to an ordered
   * [{ name, value }] list: CDP hands back a plain object (dict), the
   * DevTools panel and the server both use { name, value } records.
   */
  function headersToList(headers) {
    if (Array.isArray(headers)) {
      const out = [];
      for (const h of headers) {
        if (!h || h.name == null) continue;
        out.push({ name: String(h.name), value: String(h.value ?? "") });
      }
      return out;
    }
    if (headers && typeof headers === "object") {
      return Object.entries(headers).map(([name, value]) => ({ name: String(name), value: String(value ?? "") }));
    }
    return [];
  }

  /** Last Content-Type value in a header map or list ("" when absent). */
  function contentTypeOf(headers) {
    let found = "";
    for (const h of headersToList(headers)) {
      if (h.name.toLowerCase() === "content-type") found = h.value;
    }
    return found;
  }

  function isIdentityHeader(name) {
    return IDENTITY_HEADER_SET.has(String(name || "").toLowerCase());
  }

  /**
   * Drop identity headers, preserving the input shape: a map stays a map
   * (panel.js), a list stays a list. Name casing of kept headers is
   * preserved and matching is case-insensitive.
   */
  function withoutIdentityHeaders(headers) {
    if (Array.isArray(headers)) {
      return headersToList(headers).filter((h) => !isIdentityHeader(h.name));
    }
    const out = {};
    for (const [name, value] of Object.entries(headers || {})) {
      if (isIdentityHeader(name)) continue;
      out[name] = value;
    }
    return out;
  }

  // Server-safe header list: no HTTP/2 pseudo-headers, no names outside the
  // HTTP token charset, no control characters in values, identity headers
  // dropped unless explicitly included, capped per side.
  function sanitizeHeaderList(headers, includeIdentity) {
    const out = [];
    for (const h of headersToList(headers)) {
      if (h.name.startsWith(":")) continue;
      if (!HTTP_TOKEN.test(h.name)) continue;
      if (HEADER_CONTROL.test(h.value)) continue;
      if (!includeIdentity && isIdentityHeader(h.name)) continue;
      out.push(h);
      if (out.length >= MAX_HEADERS_PER_SIDE) break;
    }
    return out;
  }

  /**
   * Turn one raw captured exchange into the exact object
   * POST /api/traffic/import expects (traffic.BrowserExchange), applying the
   * panel's privacy posture: identity headers dropped and token/access_token
   * params stripped unless the operator opted in via includeIdentity /
   * includeTokenParams.
   *
   * Raw input accepts the debugger shape ({ method, url, headers, body,
   * status, responseHeaders, responseBody }) and the request-side aliases
   * (requestHeaders/requestBody). Stripping runs before truncation so a
   * JSON body is still parseable when its token fields are removed.
   *
   * Token stripping covers the request URL and body (panel parity) and —
   * for unattended continuous capture only — the response body too: a login
   * response is exactly where an access_token worth leaking shows up.
   * Binary response bodies (skippable MIME) are emptied, status kept.
   *
   * Returns { exchange, reason } — exchange is null (with reason) for
   * anything the server would reject outright: non-http(s) or
   * credential-bearing URLs, invalid methods. A response with a status
   * outside 100–599 is omitted entirely, mirroring the panel sending a
   * request-only import.
   */
  function sanitizeExchange(raw, opts = {}) {
    const includeIdentity = opts.includeIdentity === true;
    const includeTokenParams = opts.includeTokenParams === true;
    const maxBody = typeof opts.maxBody === "number" && opts.maxBody > 0 ? opts.maxBody : MAX_BODY_CHARS;

    const method = String(raw?.method || "");
    if (!HTTP_TOKEN.test(method)) {
      return { exchange: null, reason: `invalid method ${JSON.stringify(method)}` };
    }
    const rawUrl = String(raw?.url || "");
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return { exchange: null, reason: "invalid url" };
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { exchange: null, reason: `unsupported url scheme ${parsed.protocol}` };
    }
    if (parsed.username || parsed.password) {
      return { exchange: null, reason: "url contains credentials" };
    }
    const url = includeTokenParams ? rawUrl : stripTokenParams(rawUrl);

    const requestHeadersRaw = raw.headers ?? raw.requestHeaders;
    const responseHeadersRaw = raw.responseHeaders ?? raw.response_headers;
    const requestContentType = contentTypeOf(requestHeadersRaw);
    const responseContentType = contentTypeOf(responseHeadersRaw);

    let requestBody = "";
    if (typeof raw.body === "string") requestBody = raw.body;
    else if (typeof raw.requestBody === "string") requestBody = raw.requestBody;
    if (!includeTokenParams) requestBody = stripTokenBody(requestBody, requestContentType);

    const exchange = {
      url,
      method,
      headers: sanitizeHeaderList(requestHeadersRaw, includeIdentity),
      body: truncateBody(requestBody, maxBody),
    };

    const status = raw.status;
    if (Number.isInteger(status) && status >= 100 && status <= 599) {
      exchange.status = status;
      exchange.response_headers = sanitizeHeaderList(responseHeadersRaw, includeIdentity);
      let responseBody = "";
      if (typeof raw.responseBody === "string") responseBody = raw.responseBody;
      else if (typeof raw.response_body === "string") responseBody = raw.response_body;
      if (isSkippableMime(responseContentType)) {
        responseBody = "";
      } else {
        if (!includeTokenParams) responseBody = stripTokenBody(responseBody, responseContentType);
        responseBody = truncateBody(responseBody, maxBody);
      }
      exchange.response_body = responseBody;
    }
    return { exchange, reason: "" };
  }

  return {
    isLocalhostHost,
    validateBaseUrl,
    stripTokenParams,
    stripTokenBody,
    IDENTITY_HEADERS,
    MAX_BODY_CHARS,
    MAX_TRACKED_REQUESTS,
    CAPTURE_BATCH_SIZE,
    MAX_HEADERS_PER_SIDE,
    isSkippableMime,
    truncateBody,
    headersToList,
    contentTypeOf,
    isIdentityHeader,
    withoutIdentityHeaders,
    sanitizeExchange,
  };
});
