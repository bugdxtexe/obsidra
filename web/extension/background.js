// Obsidra continuous capture — background service worker.
//
// Port of the ARTEX traffic-capture loop (chrome.debugger Network domain,
// batched text req/resp pairs, REC badge), adapted to Obsidra's ingest
// contract: there is no batch endpoint, so each queued exchange is POSTed
// on its own to POST /api/traffic/import — the same endpoint the DevTools
// panel uses — with create_intent:false (continuous capture records
// evidence and a server-side hint per unique exchange; it must not queue
// an exploration intent per request, and intents additionally require
// traffic recording to be enabled server-side).
//
// Privacy posture is Obsidra's own, shared with the panel via lib.js:
// identity headers are dropped and token/access_token params stripped
// before an exchange ever enters the queue, unless the operator ticked the
// include boxes in the popup (persisted in storage.local). The raw,
// unstripped exchange lives only in this worker's memory between the
// Network events and queueExchange(); storage.session mirrors counters
// only, never bodies or headers.
//
// Only the Network domain is enabled. Nothing here evaluates JavaScript in
// the page, and the queue is deliberately in-memory: a browser restart (or
// worker death with a non-empty queue) drops unsent entries — the
// acceptable failure mode for a manual capture session.

try {
  importScripts("lib.js");
} catch (_) {
  // lib missing from the package: start() refuses with a clear error and
  // no capture happens, rather than capturing without the privacy rules.
}
const lib = typeof self !== "undefined" ? self.ObsidraCaptureLib : null;

const FLUSH_AT = lib ? lib.CAPTURE_BATCH_SIZE : 10;
// JS string length (UTF-16 code units), applied inside sanitizeExchange
// after token stripping. The server's 512 KiB byte cap is the backstop.
const MAX_BODY = lib ? lib.MAX_BODY_CHARS : 256 * 1024;
const MAX_TRACKED = lib ? lib.MAX_TRACKED_REQUESTS : 500;
// Cap for requeued entries after a failed flush, so a dead server cannot
// grow the in-memory queue without bound.
const MAX_QUEUED = 200;
const BADGE_COLOR = "#c2410c";

let session = {
  capturing: false,
  tabId: null,
  queue: [], // sanitized BrowserExchange objects awaiting POST
  requests: new Map(), // debugger requestId -> partial raw request info
  ingested: 0,
  failed: 0,
  skipped: 0,
  lastError: "",
};
let flushing = false;

function setBadge(recording) {
  try {
    chrome.action.setBadgeText({ text: recording ? "REC" : "" });
    if (recording) chrome.action.setBadgeBackgroundColor({ color: BADGE_COLOR });
  } catch (_) {
    // action API unavailable (e.g. pinned without popup): badge is cosmetic
  }
}

async function saveState() {
  await chrome.storage.session.set({
    capturing: session.capturing,
    tabId: session.tabId,
    ingested: session.ingested,
    failed: session.failed,
    skipped: session.skipped,
    lastError: session.lastError,
    queued: session.queue.length,
  });
}

// The worker is short-lived; restore the recording flag so a wake-up
// mid-session resumes capturing new requests instead of silently going
// deaf while the debugger is still attached. In-flight requests tracked
// by the previous incarnation are lost (their partials were memory-only).
async function hydrate() {
  try {
    const stored = await chrome.storage.session.get([
      "capturing",
      "tabId",
      "ingested",
      "failed",
      "skipped",
      "lastError",
    ]);
    if (stored.capturing && stored.tabId != null) {
      session.capturing = true;
      session.tabId = stored.tabId;
      session.ingested = stored.ingested || 0;
      session.failed = stored.failed || 0;
      session.skipped = stored.skipped || 0;
      session.lastError = stored.lastError || "";
      setBadge(true);
    }
  } catch (_) {
    // storage unavailable: start idle
  }
}
hydrate();

// Config shares the panel's storage.local keys (obsidraBase/obsidraToken)
// plus the capture target task and the privacy opt-ins. The include flags
// default to false — the storage.get default only ever turns them on when
// the operator explicitly ticked the popup checkboxes.
async function getConfig() {
  const v = await chrome.storage.local.get([
    "obsidraBase",
    "obsidraToken",
    "obsidraTaskId",
    "obsidraIncludeIdentity",
    "obsidraIncludeTokenParams",
  ]);
  return {
    base: String(v.obsidraBase || "")
      .trim()
      .replace(/\/+$/, ""),
    token: String(v.obsidraToken || "").trim(),
    taskId: String(v.obsidraTaskId || "").trim(),
    includeIdentity: v.obsidraIncludeIdentity === true,
    includeTokenParams: v.obsidraIncludeTokenParams === true,
  };
}

// Returns "" when capture may proceed, or the reason it may not. Base
// validation is lib.validateBaseUrl — the panel's https-only rule — so a
// token can never be sent to a plain-http non-localhost instance from
// either mode.
function configError(cfg) {
  if (!lib) return "capture library failed to load — lib.js missing from the extension package";
  const checked = lib.validateBaseUrl(cfg.base);
  if (!checked.ok) return checked.reason;
  if (!cfg.token) return "set the Obsidra access token first";
  if (!cfg.taskId) return "load tasks in the popup and pick the task this capture belongs to";
  return "";
}

async function getActiveTabId() {
  // Only tab.id is used, which chrome.tabs exposes without the "tabs"
  // permission; the manifest therefore needs no tabs permission.
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab ? tab.id : null;
}

async function start() {
  if (session.capturing) return { ok: true };
  const cfg = await getConfig();
  const err = configError(cfg);
  if (err) return { ok: false, error: err };
  const tabId = await getActiveTabId();
  if (tabId == null) return { ok: false, error: "No active tab." };
  try {
    await chrome.debugger.attach({ tabId }, "1.3");
  } catch (e) {
    return { ok: false, error: `attach failed: ${e.message}` };
  }
  await chrome.debugger.sendCommand({ tabId }, "Network.enable", {});
  session = {
    ...session,
    capturing: true,
    tabId,
    queue: [],
    requests: new Map(),
    ingested: 0,
    failed: 0,
    skipped: 0,
    lastError: "",
  };
  setBadge(true);
  await saveState();
  return { ok: true };
}

async function stop() {
  if (session.capturing && session.tabId != null) {
    await flush();
    const tabId = session.tabId;
    // Clear capturing before detaching so our own onDetach handler does
    // not overwrite the state (or report a spurious detach error).
    session.capturing = false;
    session.tabId = null;
    try {
      await chrome.debugger.sendCommand({ tabId }, "Network.disable", {});
      await chrome.debugger.detach({ tabId });
    } catch (_) {
      // tab may already be gone; nothing to do
    }
  }
  session.capturing = false;
  session.tabId = null;
  session.requests.clear();
  setBadge(false);
  await saveState();
  return { ok: true };
}

async function queueExchange(info, response) {
  if (!lib) {
    session.skipped++;
    session.lastError = "capture library failed to load — lib.js missing";
    await saveState();
    return;
  }
  const mime = lib.contentTypeOf(response.headers || {});
  let respBody = "";
  if (!lib.isSkippableMime(mime)) {
    try {
      const body = await chrome.debugger.sendCommand({ tabId: session.tabId }, "Network.getResponseBody", {
        requestId: info.requestId,
      });
      // base64Encoded bodies are binary payloads the CDP refused to hand
      // back as text; skip them even when the MIME type looked text-like.
      if (body && !body.base64Encoded) respBody = body.body || "";
    } catch (_) {
      // body already discarded by the browser; capture the pair without it
    }
  }

  // Sanitize before queuing: identity headers dropped and token params
  // stripped here, while the full bodies are still available to strip from
  // (truncate-after-strip happens inside sanitizeExchange). Only the
  // sanitized exchange ever waits in the queue or reaches the network.
  const cfg = await getConfig();
  const { exchange, reason } = lib.sanitizeExchange(
    {
      method: info.method,
      url: info.url,
      headers: info.headers || {},
      body: info.postData || "",
      status: response.status || 0,
      responseHeaders: response.headers || {},
      responseBody: respBody,
    },
    { includeIdentity: cfg.includeIdentity, includeTokenParams: cfg.includeTokenParams, maxBody: MAX_BODY },
  );
  if (!exchange) {
    session.skipped++;
    await saveState();
    return;
  }
  session.queue.push(exchange);
  if (session.queue.length >= FLUSH_AT) await flush();
}

function requeue(items) {
  session.queue = items.concat(session.queue).slice(0, MAX_QUEUED);
}

// POST one batch of queued exchanges, one import call each. A 400 means
// the server rejected that exchange's bytes: count it failed and move on
// so one bad exchange cannot poison the batch. Anything else (network
// error, 401/403/404/409/5xx) requeues the remainder — capped — and stops,
// so a config fix (task, token, server up) can flush again via Flush now.
async function flush() {
  if (flushing || session.queue.length === 0) return;
  flushing = true;
  try {
    const cfg = await getConfig();
    const err = configError(cfg);
    if (err) {
      session.lastError = err;
      await saveState();
      return;
    }
    const { base } = lib.validateBaseUrl(cfg.base);
    const batch = session.queue.splice(0, FLUSH_AT);
    for (let i = 0; i < batch.length; i++) {
      let res;
      try {
        res = await fetch(`${base}/api/traffic/import`, {
          method: "POST",
          headers: { Authorization: `Bearer ${cfg.token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ task_id: cfg.taskId, create_intent: false, exchange: batch[i] }),
        });
      } catch (e) {
        requeue(batch.slice(i));
        session.lastError = e.message;
        break;
      }
      if (res.ok) {
        session.ingested++;
        continue;
      }
      const text = await res.text().catch(() => "");
      let detail = `HTTP ${res.status}`;
      try {
        const data = JSON.parse(text);
        if (data.error) detail = `HTTP ${res.status}: ${data.error}`;
      } catch (_) {
        // non-JSON error body: status alone is the useful signal
      }
      session.lastError = detail.slice(0, 200);
      if (res.status === 400) {
        session.failed++;
        continue;
      }
      requeue(batch.slice(i));
      break;
    }
  } finally {
    flushing = false;
    await saveState();
  }
}

chrome.debugger.onEvent.addListener((source, method, params) => {
  if (!session.capturing || !source.tabId || source.tabId !== session.tabId) return;
  if (method === "Network.requestWillBeSent") {
    if (!session.requests.has(params.requestId) && session.requests.size >= MAX_TRACKED) {
      const oldest = session.requests.keys().next().value;
      session.requests.delete(oldest);
    }
    // postData is kept whole here on purpose: sanitizeExchange strips
    // token fields from the parseable JSON/form body and only then
    // truncates. The map is bounded by MAX_TRACKED entries.
    session.requests.set(params.requestId, {
      requestId: params.requestId,
      method: params.request.method,
      url: params.request.url,
      headers: params.request.headers,
      postData: params.request.postData || "",
    });
  } else if (method === "Network.responseReceived") {
    const info = session.requests.get(params.requestId);
    if (info) info.response = params.response;
  } else if (method === "Network.loadingFailed") {
    session.requests.delete(params.requestId);
  } else if (method === "Network.loadingFinished") {
    const info = session.requests.get(params.requestId);
    session.requests.delete(params.requestId);
    if (!info || !info.response) return;
    queueExchange(info, info.response).catch((e) => {
      session.lastError = e.message;
      saveState();
    });
  }
});

chrome.debugger.onDetach.addListener((source) => {
  if (session.capturing && source.tabId === session.tabId) {
    // DevTools opened, the tab closed, or it navigated somewhere
    // undebuggable: stop cleanly instead of silently dropping events.
    session.capturing = false;
    session.tabId = null;
    session.requests.clear();
    session.lastError = "debugger detached (DevTools opened, tab closed, or protected page)";
    setBadge(false);
    saveState();
  }
});

function stateSnapshot(configured) {
  return {
    capturing: session.capturing,
    tabId: session.tabId,
    ingested: session.ingested,
    failed: session.failed,
    skipped: session.skipped,
    queued: session.queue.length,
    lastError: session.lastError,
    configured,
  };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Only this extension's own pages (the popup) drive capture.
  if (sender.id && sender.id !== chrome.runtime.id) return;
  (async () => {
    switch (msg?.type) {
      case "getState": {
        const cfg = await getConfig();
        sendResponse(stateSnapshot(lib ? lib.validateBaseUrl(cfg.base).ok && !!cfg.token && !!cfg.taskId : false));
        return;
      }
      case "start":
        sendResponse(await start());
        return;
      case "stop":
        sendResponse(await stop());
        return;
      case "flushNow": {
        await flush();
        const cfg = await getConfig();
        sendResponse(stateSnapshot(lib ? lib.validateBaseUrl(cfg.base).ok && !!cfg.token && !!cfg.taskId : false));
        return;
      }
      default:
        sendResponse({ ok: false, error: "unknown message" });
    }
  })();
  return true; // async sendResponse
});
