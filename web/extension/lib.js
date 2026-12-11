// Pure helpers for the DevTools capture panel (panel.js), shared with
// node tests (src/lib/extension-capture.test.mjs) via the UMD export below.
// Loaded by panel.html before panel.js; also importable under node.
//
// FE-13: the panel posts captured evidence to the operator's Obsidra base
// with their access token. Two footguns are removed here:
//  - a non-https base would send that token (and the evidence) in cleartext;
//    plain http is allowed only for localhost development instances.
//  - captured requests often carry token/access_token in the URL query or a
//    JSON/form body (the very credential the panel must not leak into the
//    task evidence store); those params are stripped unless the operator
//    explicitly opts in.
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

  return { isLocalhostHost, validateBaseUrl, stripTokenParams, stripTokenBody };
});
