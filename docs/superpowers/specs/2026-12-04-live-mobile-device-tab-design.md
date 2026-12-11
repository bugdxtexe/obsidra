# Live Mobile Device Tab (Replacing Report Tab in Task Detail)

Date: 2026-12-04  
Status: Approved (Option A — Split Co-Pilot)

## Intent & Why

Mobile pentests stall on interactive flows (logins, OTPs, PIN pads, permission dialogs, captchas) and suffer from opaque device state when agents run against remote cloud phones. Replacing the unused `Report` tab in Task Detail with an interactive **Device** tab lets operators watch the mobile agent's live screen and actions, click **Take Control** to drive the phone directly from the browser, and immediately see the correlated `:8788` proxy traffic fired by each tap — without leaving Obsidra or touching CLI tools.

## Goals

- Replace the `Report` tab in Task Detail (`… | Intercepts | Device | Files`) while keeping backend `/api/report` untouched.
- Support both **Watch** mode (live view + recent agent action feed) and **Take Control** mode (direct click-to-tap, drag-to-swipe, keyboard/text input, Back/Home/Recents hardware buttons, pausing/resuming the task cleanly on handoff).
- Zero-idle-cost streaming: reference-counted per-serial Go capture hub that starts only when a browser viewer opens the stream and stops immediately when the last viewer disconnects (0 B/s idle).
- Rootless & tamper-clean transport: uses built-in `adb exec-out screencap -p` transcoded in Go stdlib to downscaled JPEG (`multipart/x-mixed-replace` MJPEG, ~25–45 KB/frame) with instant wake-on-input and adaptive static-screen backoff — leaves zero binaries in `/data/local/tmp` (safe against RootBeer/Pay-Lite) and works identically across Firefox, Chrome, and Safari.
- Full 19-device cloud fleet control bar: switch/connect/release/sync pads, toggle proxy, snap screenshot, and save screenshot evidence directly into the task workspace.
- Correlated live `:8788` traffic side-pane filtered to the task's hosts with quick search and expandable exchange inspection.

## Non-Goals & Anti-Goals

- Do not push `scrcpy-server` or root binaries onto the phone just to view the screen (trips hardened apps).
- Do not allow arbitrary ADB command execution from the browser input API — strictly allowlisted serials and structured typed input actions only (`tap`, `swipe`, `text`, `keyevent`).
- Do not break existing `/api/report` or non-mobile tasks (non-mobile tasks simply show the fleet picker and idle state cleanly).

## Architecture

### Backend (`obsidra/server/mobile_stream.go` + `obsidra/server/mobile_cloud_api.go`)
- All endpoints sit behind Obsidra's standard JWT auth middleware (accepting `Authorization: Bearer` or `?token=` for `<img>`/`EventSource`, returning `401` when unauthenticated).
- Serial validation: every `serial` path/query parameter is verified against currently attached ADB devices (`adb devices`), preventing arbitrary argument injection.
- Endpoints:
  - `GET /api/mobile/devices/{serial}/info` — returns `{serial, width, height, foreground_package, http_proxy}` (`wm size` + active app).
  - `GET /api/mobile/devices/{serial}/stream` — reference-counted `multipart/x-mixed-replace` MJPEG stream (max 540px wide, JPEG Q=72), shared across concurrent viewers, stops immediately on last disconnect, wakes immediately on input events.
  - `GET /api/mobile/devices/{serial}/screenshot` — returns current single PNG/JPEG frame (`?format=png|jpeg`).
  - `POST /api/mobile/devices/{serial}/input` — structured input: `{action: "tap"|"swipe"|"text"|"key", x, y, x2, y2, duration_ms, text, keycode}` with coordinate bounds validation, waking the stream broadcaster immediately after execution.
  - `POST /api/mobile/devices/{serial}/save-evidence` — saves current screenshot PNG (and optional exchange reference) into the task's workspace files directory so it appears immediately in the `Files` tab.
  - `POST /api/mobile/cloud/ensure` — proxies `/ensure` to `device_agent` so the UI can attach/lease a cloud device for the current task (with `prefer`, `device_id`, `android_version`, `region`, `proxy_port=8788`) in one click.

### Frontend (`obsidra/web/src/app/(main)/function/tasks/detail/_tabs/device-tab.tsx` + `page.tsx` + `lib/api.ts`)
- Swap `{ value: "report", label: "Report" }` → `{ value: "device", label: "Device" }` in `tasks/detail/page.tsx` (also accept legacy `?tab=report` cleanly or fall back to default tab).
- Option A — Split Co-Pilot layout matching Obsidra's obsidian dark theme:
  - **Top Device Control Bar:** 19-device selector (leased-to-task / connected / available with Android version, region, SIM), Connect/Release/Sync buttons, proxy badge, Screenshot, Save to Task Files, and **Watch / Take Control** toggle (pausing/resuming the task on toggle with clear status banner).
  - **Left Pane (~38%):** Interactive phone viewport displaying the live MJPEG stream (`<img src={sseUrl(...)}>`), CSS-to-device coordinate mapping using `wm size` (`width × height`), click-to-tap and pointer-drag-to-swipe in Take Control mode with visual tap/swipe ripple feedback, inline text input bar, and hardware Back / Home / Recents buttons.
  - **Right Pane (~62%):** Live `:8788` Traffic stream (polling/refreshing `/api/traffic` filtered to task hosts + search box + expandable request/response preview) stacked above the recent mobile action/event timeline.
