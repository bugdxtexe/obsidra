---
name: mosaic-recon
category: tooling
aliases: ["mosaic", "recon-engine", "mosaic-recon"]
description: "Using the Mosaic recon engine (exposed as the Mosaic MCP data source) for verified subdomain enumeration with provenance: triggering quick/deep scans, reading host detail and source health, triaging juicy hosts, and syncing verified assets into companies/programs. States the scope discipline (map only saved targets, identify headers are built in), cost notes (deep scans are slow; the embedded bbot brute force dominates), and known-dead channels (certspotter 410, FOFA wallet, SecurityTrails quota)."
depends_on: []
---

# mosaic-recon (Mosaic MCP data source)

Mosaic is a scope-gated recon engine exposed to Obsidra as an MCP server
(named `Mosaic` in System → MCP). Its tools appear with the
`mcp__Mosaic__` prefix. The operator syncs its verified graph into
companies/programs/assets from **Asset Sync → Mosaic**; this skill covers
using the tools directly as an agent.

## Check before using it

1. Confirm the `Mosaic` MCP row exists, is enabled, and is bound to this
   agent (System → MCP / agent visibility). Unbound = tools invisible.
2. Confirm at least one target is saved (`mcp__Mosaic__list_targets`).
   No target → ask the operator to add one (Asset Sync → Mosaic → Add
   target, or `mcp__Mosaic__add_target` with explicit scope rules).
3. Never invent scope. Mosaic enforces its own gate (deny wins, wildcard
   rules exclude the apex); only program-authorized targets belong there.

## Tools

- `list_targets` / `target_detail` — saved targets, rules, program handle.
- `list_verified_hosts` — DNS-verified hostnames for a target with IPs,
  open ports, sources and probe attrs. **This is the asset list** — prefer
  it over raw DNS_NAME dumps; every entry round-trip-resolves.
- `host_detail` — one node's attrs, provenance events (which source found
  it, from which scan), and edges (resolves_to, cert co-hosts).
- `list_findings` — endpoint / open-port / param findings. Secret
  candidates are excluded unless `include_secrets=true`; treat any secret
  value as live credential material (validate before reporting).
- `source_health` — per-source counters; check here when a channel looks
  empty before assuming the target is small.
- `trigger_scan` + `scan_status` + `cancel_scan` — launch quick/deep
  scans; poll status; cancel terminates the whole process group.
  `service_status` / `service_control` manage the mosaic processes
  themselves (console/MCP) — use sparingly, never mid-incident without
  operator intent.

## Routing rule (program-wide scopes)

When the engagement scope is program-wide or a wildcard apex (the
`recon-asset-discovery` trigger), **mosaic is the enumeration engine**
for the subdomain and passive lanes:

1. `list_targets` — if a saved mosaic target matches the scope root,
   mosaic-first is mandatory: enumerate via `list_verified_hosts`
   (DNS-verified, provenance-attributed), triage with `host_detail`
   and juicy keywords, and read `scan_diff` for continuous deltas.
2. Shell enumeration (subfinder/amass/assetfinder) is gap-filling
   only: check `source_health` for dry channels first, and only run
   shell tools for lanes mosaic shows as empty.
3. Small or single-host scopes (one asset, already mapped) stay on
   shell tools — mosaic's value is the program-wide verified graph,
   and triggering scans there is wasted budget.

## Workflow

1. **Recon first, hands on later.** `trigger_scan` quick for a fresh
   target; deep only when passive coverage is thin (it runs the bbot
   brute force inside mosaic — budget 1–3 hours on large domains).
2. **Poll, don't pile on.** One scan at a time per target; check
   `scan_status` instead of launching duplicates.
3. **Triage by provenance + probe attrs.** `host_detail` shows *why* a
   host matters: source diversity, title/tech, open ports. Juicy names
   (admin/dev/internal/auth/staging in hostname or title) jump the queue.
4. **Sync before hunting.** Assets reach the planner when the operator
   (or the sync flow) imports them under the company/program; a scan
   alone changes nothing in Obsidra's graph.
5. **Re-scan beats re-guessing.** When coverage looks wrong, check
   `source_health` first — dead channels (certspotter returns 410,
   SecurityTrails quota, FOFA wallet) fail loud there, not silently.

## Failure modes worth knowing

- `certspotter` errors in health: that API is dead (410) — expected.
- `securitytrails` 429: account quota exhausted; history channel is dry
  until reset.
- Strong 403s from a target edge (Cloudflare bot walls) make crawl/probe
  yield ~0 — that is the environment, not a mosaic bug; use the browser
  tools for those hosts instead.
- A host with `verified: false` in detail may still be real (fresh
  passive find not yet resolution-checked) — confirm via DNS before
  spending hunt time on it.
