// DevTools panel for Obsidra. It scrolls nothing on its own: it listens to the requests the
// Network panel already captured, lets the operator pick one, strips the headers that carry
// their identity by default, and posts the rest to the import endpoint. The request is never
// sent again from here: the capture is evidence, the worker decides what to test.

const MAX_REQUESTS = 200;
// Headers that carry the operator's own credentials (cookie, set-cookie,
// authorization, proxy-authorization, x-api-key, x-auth-token) are dropped
// from both sides by default — the canonical list and the drop itself live
// in lib.js (withoutIdentityHeaders) so the panel and continuous capture
// can never drift apart.

const el = (id) => document.getElementById(id);
const state = { requests: [], selected: -1 };

function setStatus(text) {
  el("status").textContent = text;
}

// Pure helpers from lib.js (loaded before this script): base-URL validation
// (https only, http for localhost) and token/access_token stripping (FE-13).
const lib = window.ObsidraCaptureLib;
if (!lib) setStatus("capture library failed to load — lib.js missing from the extension package");

function checkedBase() {
  if (!lib) return null;
  const result = lib.validateBaseUrl(el("base").value);
  if (!result.ok) {
    setStatus(result.reason);
    return null;
  }
  return result.base;
}

function refreshImportState() {
  const valid = lib ? lib.validateBaseUrl(el("base").value).ok : false;
  el("import").disabled = !valid || !el("task").value || state.selected < 0;
  el("load").disabled = !valid;
}

function headerValue(headers, name) {
  const wanted = name.toLowerCase();
  for (const [key, value] of Object.entries(headers || {})) {
    if (key.toLowerCase() === wanted) return value;
  }
  return "";
}

function headerMap(headers) {
  const out = {};
  for (const h of headers || []) {
    if (!h || !h.name) continue;
    // HTTP/2 pseudo headers are not part of a replayable request head.
    if (h.name.startsWith(":")) continue;
    out[h.name] = h.value ?? "";
  }
  return out;
}

// withoutIdentity(headers) is now lib.withoutIdentityHeaders (see lib.js);
// importSelected only runs when lib loaded (checkedBase fails closed), so
// reaching it without the library is impossible — and would fail loudly
// rather than send identity headers unstripped.

function bodyText(request) {
  const text = request?.postData?.text;
  return typeof text === "string" ? text : "";
}

function render() {
  el("count").textContent = String(state.requests.length);
  const list = el("requests");
  list.textContent = "";
  state.requests.forEach((entry, index) => {
    const option = document.createElement("div");
    option.setAttribute("role", "option");
    option.setAttribute("aria-selected", index === state.selected ? "true" : "false");
    // Roving tabindex (FE-13): the selected row (or the first) is tabbable;
    // arrow keys move selection + focus (see the list keydown handler below).
    const focusIndex = state.selected < 0 ? 0 : state.selected;
    option.tabIndex = index === focusIndex ? 0 : -1;
    const method = document.createElement("span");
    method.className = "method";
    method.textContent = entry.request?.method || "?";
    const url = document.createElement("span");
    url.className = "url";
    url.textContent = entry.request?.url || "";
    option.append(method, url);
    option.addEventListener("click", () => selectRequest(index, false));
    list.append(option);
  });
}

function selectRequest(index, focus) {
  if (index < 0 || index >= state.requests.length) return;
  state.selected = index;
  render();
  refreshImportState();
  const entry = state.requests[index];
  setStatus(`selected ${entry.request?.method} ${entry.request?.url}`);
  if (focus) {
    const row = document.querySelectorAll('#requests [role="option"]')[index];
    row?.focus();
  }
}

// Feed the list from the Network panel. onRequestFinished gives the request and, when the
// response was captured, its status and headers.
chrome.devtools.network.onRequestFinished.addListener((entry) => {
  const request = entry.request || {};
  if (!/^https?:/i.test(request.url || "")) return;
  const headers = headerMap(request.headers);
  const responseHeaders = headerMap(entry.response?.headers);
  const requestBody = bodyText(request);
  let responseBody = "";
  try {
    const content = entry.response?.content;
    if (content && typeof content.text === "string") responseBody = content.text;
  } catch {
    responseBody = "";
  }
  state.requests.push({
    request: { method: request.method, url: request.url, headers },
    response: { status: entry.response?.status, headers: responseHeaders, body: responseBody },
    requestBody,
  });
  if (state.requests.length > MAX_REQUESTS) state.requests.splice(0, state.requests.length - MAX_REQUESTS);
  render();
});

async function loadTasks() {
  const base = checkedBase();
  const token = el("token").value.trim();
  if (!base || !token) {
    if (base) setStatus("set the URL and token first");
    return;
  }
  setStatus("loading tasks...");
  try {
    const res = await fetch(`${base}/api/tasks`, { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const tasks = Array.isArray(data.tasks) ? data.tasks : [];
    const select = el("task");
    select.textContent = "";
    for (const task of tasks) {
      const option = document.createElement("option");
      option.value = String(task.id);
      option.textContent = task.name || task.description || task.id;
      select.append(option);
    }
    if (tasks.length === 0) {
      const option = document.createElement("option");
      option.value = "";
      option.textContent = "no tasks yet";
      select.append(option);
    }
    setStatus(`${tasks.length} task${tasks.length === 1 ? "" : "s"} loaded`);
  } catch (err) {
    setStatus(`could not load tasks: ${err.message}`);
  }
}

async function importSelected() {
  const index = state.selected;
  const entry = state.requests[index];
  const base = checkedBase();
  const token = el("token").value.trim();
  const taskId = el("task").value;
  if (!entry || !base || !token || !taskId) {
    if (base) setStatus("pick a request, a task and a connected instance first");
    return;
  }
  const includeIdentity = el("identity").checked;
  const requestHeaders = includeIdentity ? entry.request.headers : lib.withoutIdentityHeaders(entry.request.headers);
  const responseHeaders = includeIdentity ? entry.response.headers : lib.withoutIdentityHeaders(entry.response.headers);
  // Token-bearing URL/body params are stripped by default (FE-13) — the
  // checkbox is an explicit opt-in for the rare case the evidence needs them.
  let url = entry.request.url;
  let requestBody = entry.requestBody || undefined;
  if (!el("tokenparams").checked && lib) {
    url = lib.stripTokenParams(url);
    if (requestBody) requestBody = lib.stripTokenBody(requestBody, headerValue(entry.request.headers, "Content-Type"));
  }
  const body = {
    task_id: taskId,
    create_intent: true,
    exchange: {
      url,
      method: entry.request.method,
      headers: requestHeaders,
      body: requestBody,
      status: entry.response.status || undefined,
      response_headers: entry.response.status ? responseHeaders : undefined,
      response_body: entry.response.status ? entry.response.body || undefined : undefined,
    },
  };
  setStatus("importing...");
  try {
    const res = await fetch(`${base}/api/traffic/import`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    setStatus(
      data.new
        ? `imported ${data.traffic_id}${data.intent_id ? `, intent ${data.intent_id}` : ""}`
        : `already imported as ${data.traffic_id}`,
    );
  } catch (err) {
    setStatus(`import failed: ${err.message}`);
  }
}

function saveSettings() {
  if (!checkedBase()) return;
  chrome.storage.local.set({ obsidraBase: el("base").value.trim(), obsidraToken: el("token").value.trim() }, () =>
    setStatus("settings saved in this browser profile"),
  );
}

// Restore what this browser profile already knows. storage.local keeps the token out of
// network captures and out of the page context; it is still plain text on disk.
chrome.storage.local.get(["obsidraBase", "obsidraToken"], (stored) => {
  if (stored?.obsidraBase) el("base").value = stored.obsidraBase;
  if (stored?.obsidraToken) el("token").value = stored.obsidraToken;
  refreshImportState();
});

el("load").addEventListener("click", loadTasks);
el("save").addEventListener("click", saveSettings);
el("import").addEventListener("click", importSelected);
el("task").addEventListener("change", refreshImportState);
el("base").addEventListener("input", refreshImportState);

// Keyboard operation for the request list (FE-13): arrows move the
// selection (focus follows), Home/End jump to the ends.
el("requests").addEventListener("keydown", (event) => {
  const count = state.requests.length;
  if (!count) return;
  const current = state.selected < 0 ? 0 : state.selected;
  if (event.key === "ArrowDown") {
    event.preventDefault();
    selectRequest(Math.min(count - 1, current + 1), true);
  } else if (event.key === "ArrowUp") {
    event.preventDefault();
    selectRequest(Math.max(0, current - 1), true);
  } else if (event.key === "Home") {
    event.preventDefault();
    selectRequest(0, true);
  } else if (event.key === "End") {
    event.preventDefault();
    selectRequest(count - 1, true);
  }
});
render();
refreshImportState();
