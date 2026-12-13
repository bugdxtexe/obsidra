// Popup for continuous capture (background.js). Shares storage.local keys
// with the DevTools panel — obsidraBase / obsidraToken — plus the capture
// task (obsidraTaskId) and the two privacy opt-ins. Both opt-ins default
// off: identity headers dropped, token params stripped, exactly as in the
// panel. The checks live in the background worker too (it re-reads storage
// and re-validates the base URL), so the popup is presentation, not the
// enforcement point.

const $ = (id) => document.getElementById(id);
const lib = window.ObsidraCaptureLib;
if (!lib) $("error").textContent = "capture library failed to load — lib.js missing from the extension package";

function showError(text) {
  $("error").textContent = text || "";
}

async function refreshState() {
  let st;
  try {
    st = await chrome.runtime.sendMessage({ type: "getState" });
  } catch (_) {
    $("status").textContent = "background worker unavailable";
    return;
  }
  if (!st) return;
  const lines = [];
  lines.push(st.capturing ? `● Recording tab ${st.tabId}` : "○ Not recording");
  lines.push(`ingested: ${st.ingested} · queued: ${st.queued} · failed: ${st.failed} · skipped: ${st.skipped ?? 0}`);
  if (st.lastError) lines.push(st.lastError);
  $("status").textContent = lines.join("\n");
}

// Validate-then-save. Start capture goes through here too, so what the
// worker re-reads from storage is always what the operator sees on screen.
// Returns true when settings were stored.
function saveSettings() {
  if (!lib) return false;
  const checked = lib.validateBaseUrl($("base").value);
  if (!checked.ok) {
    showError(checked.reason);
    return false;
  }
  chrome.storage.local.set(
    {
      obsidraBase: checked.base,
      obsidraToken: $("token").value.trim(),
      obsidraTaskId: $("task").value,
      // Explicit opt-ins only: unchecked stays unchecked in storage, and
      // the worker treats anything but literal true as "strip/drop".
      obsidraIncludeIdentity: $("identity").checked,
      obsidraIncludeTokenParams: $("tokenparams").checked,
    },
    () => showError(""),
  );
  return true;
}

async function loadTasks() {
  if (!lib) return;
  const checked = lib.validateBaseUrl($("base").value);
  if (!checked.ok) {
    showError(checked.reason);
    return;
  }
  const token = $("token").value.trim();
  if (!token) {
    showError("set the access token first");
    return;
  }
  showError("");
  try {
    const res = await fetch(`${checked.base}/api/tasks`, { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const tasks = Array.isArray(data.tasks) ? data.tasks : [];
    const keep = $("task").value;
    const select = $("task");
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
    } else if (keep && [...select.options].some((o) => o.value === keep)) {
      select.value = keep;
    }
    showError(tasks.length ? "" : "no tasks yet — create one in Obsidra first");
    // Persist right away when the operator had to (re)pick after a reload.
    if (select.value) {
      chrome.storage.local.set({ obsidraTaskId: select.value, obsidraBase: checked.base, obsidraToken: token });
    }
  } catch (err) {
    showError(`could not load tasks: ${err.message}`);
  }
}

$("save").addEventListener("click", () => {
  if (!saveSettings()) return;
  const btn = $("save");
  const original = btn.textContent;
  btn.textContent = "Saved ✓";
  setTimeout(() => (btn.textContent = original), 1200);
});

$("load").addEventListener("click", loadTasks);

$("start").addEventListener("click", async () => {
  if (!saveSettings()) return;
  showError("");
  const out = await chrome.runtime.sendMessage({ type: "start" });
  if (out && out.ok === false) showError(out.error || "failed to start");
  await refreshState();
});

$("stop").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "stop" });
  await refreshState();
});

$("flush").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "flushNow" });
  await refreshState();
});

(async () => {
  const stored = await chrome.storage.local.get([
    "obsidraBase",
    "obsidraToken",
    "obsidraTaskId",
    "obsidraIncludeIdentity",
    "obsidraIncludeTokenParams",
  ]);
  if (stored.obsidraBase) $("base").value = stored.obsidraBase;
  if (stored.obsidraToken) $("token").value = stored.obsidraToken;
  $("identity").checked = stored.obsidraIncludeIdentity === true;
  $("tokenparams").checked = stored.obsidraIncludeTokenParams === true;
  if (stored.obsidraTaskId) {
    const option = document.createElement("option");
    option.value = String(stored.obsidraTaskId);
    option.textContent = `task ${stored.obsidraTaskId} (press Load tasks to refresh)`;
    $("task").append(option);
    $("task").value = String(stored.obsidraTaskId);
  }
  await refreshState();
  setInterval(refreshState, 1500);
})();
