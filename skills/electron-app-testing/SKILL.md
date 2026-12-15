---
name: electron-app-testing
category: tooling
description: Drive an Electron desktop target for authorized testing by attaching to its Chrome DevTools Protocol port, covering how to launch the app with remote debugging, connect a driver, snapshot and interact, and what to test in an Electron build beyond the web surface. Pairs with electron-desktop-security, which covers the vulnerability classes, and states the scope and consent limits of testing a desktop app.
depends_on: []
---

# Testing an Electron desktop target

Electron apps are Chromium plus a Node runtime, so the page inside them is testable with the same
snapshot and element-ref workflow as a web page, and the interesting findings are usually at the
seam: the preload bridge, IPC handlers, protocol handlers and the update channel. This skill covers
how to get a handle on the app; `electron-desktop-security` covers what to test once you have one.
The asar/main-renderer protocol and signing side belongs to **client-protocol-reversing**, and the
binary triage of the packaged app to **binary-client-reversing**.

## Consent comes first

A desktop app is not a web target. Testing one usually means running a build on your own machine,
under the program's rules for desktop or client software, and often with a test build the vendor
supplies. Confirm three things before attaching anything: the program lists the desktop app in
scope, the rules allow local instrumentation, and you are running a build you are permitted to
modify. If any of those is unclear, stop and ask rather than attach.

## 1. Launch with remote debugging

Chromium exposes a DevTools port, and Electron inherits it. The flag only takes effect at launch, so
quit a running instance first.

```bash
# macOS: pass arguments through the launcher
open -a "SomeApp" --args --remote-debugging-port=9222
# Linux
someapp --remote-debugging-port=9222
```

Then confirm the port answers before going further:

```bash
curl -s http://127.0.0.1:9222/json/version   # {"Browser": "...", "Protocol-Version": "1.3", ...}
curl -s http://127.0.0.1:9222/json/list      # the open windows, each with an id and a title
```

`/json/list` is how you enumerate windows and webviews instead of assuming the first target is the
app. If the port does not answer, the app was already running, the flag was swallowed by a wrapper,
or the build disabled the switch. Those are three different problems and the app's log tells you
which.

This procedure runs where a display exists. The task container has no GUI and no desktop apps, so
either the app runs on the operator's host with its debugging port reachable from the task, or the
operator supplies an already-attached CDP endpoint. Neither the container's browser engines nor
`playwright-cli` can launch a desktop application on their own.

## 2. Connect a driver

Our own browser engines attach to an operator-configured endpoint, so a CDP-capable engine has to be
pointed at the app's port before a task can drive it; an agent cannot register one itself. When no
such engine is configured, the external `agent-browser` CLI can attach directly
(`agent-browser connect 9222`) if it is installed, and this skill then only supplies the procedure.
Either way the traffic is not in the capture proxy unless the driver is pointed at it, so re-issue
the decisive request through `browser_session` when the finding needs recorded evidence.

## 3. Work the same loop

Snapshot to see the accessibility tree, act on refs, re-snapshot after any state change, and wait for
expected text rather than assuming a slow view is empty. Native menus, tray icons and OS dialogs are
outside the page, so they are not in the snapshot: those need the app's own UI automation, and a
finding that depends on them needs a different kind of proof.

## 4. What is different from a web target

- **Multiple windows and webviews.** Each window is its own target; enumerate them
  (`/json/list` on the debugging port) instead of assuming the first one is the app.
- **The preload bridge.** Look at what the preload script exposes to the renderer, and whether a
  renderer that is compromised or a page loaded in an app window can reach those APIs.
- **IPC surface.** Handlers that trust renderer input, or that pass through to the main process
  without validation, are the classic Electron finding.
- **Custom protocol handlers** and `file://` navigation reachable from a renderer.
- **The update channel**, which is often a separate HTTP endpoint with weaker review than the app.

`electron-desktop-security` has the class-by-class detail and proof bars for all of these.

## 5. Clean up

Quit the app, delete any profile or cache directory you created, and remove the debugging flag from
your notes before sharing them. A debugging port left open on a shared machine is a vulnerability
you introduced.
