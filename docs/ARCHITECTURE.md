# Obsidra Architecture

Obsidra is a multi-agent autonomous black-box bug bounty hunting platform built as a single Go monolith (`module obsidra`) with an embedded Next.js console (`go:embed`), PostgreSQL for structured state, and a recording MITM proxy (`:8788`) with an embedded SQLite + blob traffic archive.

---

## 1. System & Network Topology

```mermaid
flowchart TB
  subgraph Client["Operator Console (Next.js Static Export via go:embed)"]
    UI["Dashboard · Tasks · Sessions · Structured Evidence · Findings · Assets · Traffic · Approvals · Skills (166) · Settings"]
  end

  subgraph Core["Obsidra Go Monolith (:8787)"]
    API["HTTP / REST / Cookie Session Auth / Immediate-Flush SSE"]
    MGR["Manager (Task Lifecycle, Policy Seeding, Failover)"]
    ENG["Event-Driven Engine (Planner Loop + N Parallel Workers)"]
    DISC["Traffic Discovery Loop (2m interval)"]
    JSMINE["jsanalysis + Auto JS/Chunk/Sourcemap Miner"]
    SYNTH["Primitive x Consumer Chain Synthesizer"]
    GUARD["Guard & Action Interceptor (OOS Exclusion Hard-Block)"]
  end

  subgraph Agents["obsidra-sdk Agents"]
    GO["Goal Decomposer"]
    PL["Planner (graph_overview + Wildcard Triage + Chain Board)"]
    WK["Workers xN (Auto-Routed Skills + Bash/Browser/Mobile + record_capability)"]
    TR["Triager & Escalation Verifier"]
    MA["Main Agent (Human-in-the-Loop Chat)"]
  end

  subgraph Net["Traffic & Egress Plane"]
    PROXY["Recording MITM Proxy (:8788)\nPer-Host Required Headers · Per-Host RPS · Upstream Fail-Closed"]
    GW["Rotating Egress Gateway (:18080)\nMulti-Exit http/https/SOCKS5 Pool · Token Required"]
    OOB["OOB Collaborator (HTTP + Optional DNS :53)"]
  end

  subgraph Data["Persistent Storage"]
    PG[("PostgreSQL (Schema v77)\nAsset Graph · Exploration Graph · Canonical Surface\nAuth Matrix · Scope Exclusions · Findings & Escalations")]
    TSQ[("Traffic SQLite + Content-Addressed Blobs\nFull Raw HTTP Exchanges & FTS5")]
  end

  UI <-->|HTTPS / SSE| API
  API --> MGR --> ENG
  API --> MA
  API --> GO
  ENG --> PL
  ENG --> WK
  ENG --> TR
  PL <--> PG
  WK <--> PG
  WK --> GUARD
  WK -->|"HTTP / Browser / CLI"| PROXY
  PROXY -->|"Health-checked upstream (fail-closed)"| GW
  PROXY --> TSQ
  DISC --> TSQ
  DISC --> JSMINE
  DISC --> PG
  JSMINE -->|"Scoped lazy chunk / .js.map fetch"| PROXY
  SYNTH --> PG
  PL --> SYNTH
  OOB --> PG
```

### Runtime Ports & Processes

| Component | Default Bind | Responsibility |
| --- | --- | --- |
| Console & API (`obsidra`) | published `127.0.0.1:8787` (binary `-addr` default `:8787` inside the container) | Embedded Next.js UI, REST `/api/*`, HttpOnly cookie session (`obsidra_token`; Bearer JWT still accepted for API clients; stream-only `?token=`/`?ticket=` remain for non-browser clients), cookie-authenticated SSE (`EventSource` with credentials; exact-origin credentialed CORS allowlist `OBSIDRA_CORS_ORIGINS`, dev defaults `http://localhost:5173`/`http://127.0.0.1:5173`; CSRF/Origin checks in `server/csrf.go`), same-origin SSE activity stream (flushes `: connected` immediately for Firefox `EventSource.onopen`). |
| Recording Proxy (`traffic`) | published `127.0.0.1:8788` (binary `-proxy` default `127.0.0.1:8788`; the image runs `-proxy :8788` in-container) | Full MITM traffic capture, per-host policy header injection (`X-HackerOne`, custom `User-Agent`), per-host token-bucket RPS pacing, and a health-checked upstream that **fails closed** — when a configured egress gateway is unreachable the request errors instead of dialing direct from the real IP (direct fallback only when no upstream is configured, or an explicit per-instance opt-in is set). In the production compose file `8788` is published before `8787` so OrbStack's bare hostname routes to the console. |
| Rotating Egress Gateway (`cmd/egressgw`) | `127.0.0.1:18080` | Optional standalone rotating HTTP proxy (not a compose service) forwarding across http/https/SOCKS5 exits with automatic failover. Requires `EGRESS_AUTH_TOKEN` as the `Proxy-Authorization` password and refuses to start without it; fails closed with `502` when every upstream is cooling down. |
| PostgreSQL | `5432` on the compose network only (no host port in `docker-compose.yml`) | Authoritative relational store for all graphs, scopes, exclusions, canonical routes/inputs, principals, observed objects, findings, and transcripts. Host access is loopback-only where a deployment asks for it: `127.0.0.1:5432` for the `install.sh` local PostgreSQL, `127.0.0.1:15432` in the bench compose file. |

---

## 2. Dual-Graph, Canonical Surface & Auth Matrix Data Model

Obsidra separates **target truth**, **canonical parameterized surface**, **authorization state**, and **per-task reasoning**:

```mermaid
flowchart LR
  subgraph AG["Asset Graph (Globally Shared)"]
    CO["companies"] --> TS["task_scope / task_scope_exclusion"]
    RD["root_domain"] --> SD["subdomain"] --> SV["service"] --> EP["endpoint"]
  end

  subgraph CS["Canonical Surface & Auth Matrix (Per Task)"]
    CR["canonical_routes\n(authority x method x path_template)"]
    CI["canonical_inputs\n(9 locations · is_object_id · tested_classes)"]
    TP["test_principals\n(role · tenant · fingerprint)"]
    OO["observed_objects\n(object_type · identifier · owner)"]
    AM["auth_matrix_cells\n(route x object x actor x relation -> verdict)"]
    CR --> CI
    CR --> AM
    TP --> OO --> AM
  end

  subgraph EG["Exploration Graph (Per Task)"]
    G["goal"] -->|spawns| I1["intent"]
    I1 -->|yields| F1["fact / capability"]
    I1 -->|proves| FD["finding"]
    FD --> FE["finding_escalations"]
    F1 -.->|"reopens on new verified capability"| FE
  end

  I1 -. anchor .-> EP
  EP -. normalized via TemplatePath .-> CR
```

Key normalization and scaling guarantees:
- **Path-template collapsing (`db/nkey.go:TemplatePath` + `db/canonical_hunting.go`):** Collapses numeric IDs (`{id}`), UUIDs (`{uuid}`), long hex (`{hex}`), long tokens (`{token}`), and prefixed SaaS/API resource identifiers (`WO_2da66aa2b7027d0a`, `AGR-d54f72a71b8a`, `cus_9s6XKzkNRiz8i3`, `round_c8fec161`, `user_01J8...` -> `{id}`) while keeping normal route words (`work-orders`, `api-credentials`) intact.
- **Zero open-cursor N+1 queries:** `ListTaskCanonicalSurface` closes `canonical_routes` cursors before running host authorization checks and fetches `canonical_inputs` with `route_id = ANY($2::bigint[])`.
- **Wildcard Host Triage (`ListWildcardHostTriage`):** On tasks with 3+ distinct hosts, ranks authorities by `untested_inputs*3 + object_id_inputs*5 + auth_routes*4 + total_routes + novelty_bonus` (flagging `staging`, `dev`, `sandbox`, `preprod`, `internal`, `admin`, `portal`, `console`, `api`, `graphql`, `auth`, `beta`, `uat`) and surfaces `wildcard_host_triage` directly in `graph_overview`.

---

## 3. Deterministic Policy, Scope Exclusion & Rate-Limit Enforcement

Program policy rules are enforced in Go at both the **tool guard** and **wire proxy** layers instead of relying solely on LLM prompt adherence:

```mermaid
flowchart LR
  DESC["Task Description +\ncompany_program_scope +\ntask_constraints"] --> PARSE["server/task_policy.go\n(Launch + Reload)"]
  PARSE --> EXCL["task_scope_exclusion\n(All !eligible_for_submission\n+ Out-of-scope assets)"]
  PARSE --> WIRE["traffic.SetHostPolicy\n(Required Headers + Strictest RPS)"]

  CALL["Worker Tool Call\n(Bash / Browser / HTTP)"] --> G1{"guard.exclusionCheck\nExplicit OOS?"}
  G1 -->|Yes| BLOCK["HARD BLOCK\n(Even in ScopeModeWarn)"]
  G1 -->|No| G2{"guard.scopeCheck\nOutside Scope?"}
  G2 -->|ScopeModeWarn default| WARN["Record Audit Warning + Allow"]
  G2 -->|ScopeModeBlock opt-in| BLOCK2["Block"]
  G2 -->|In Scope| PROXY["Proxy :8788 Requestheaders\n1. Token-Bucket waitHost(maxRPS)\n2. Inject Missing X-HackerOne / UA\n3. Record Exchange"]
  WARN --> PROXY
```

- **Explicit Exclusions Always Hard-Block:** `db/program_scope_import.go` writes every `!eligible_for_submission` program asset (not only open-scope programs) into `task_scope_exclusion`, and `server/task_policy.go` parses `Out-of-scope assets` from task descriptions. `guard.enforceScope` always hard-blocks excluded hosts even under the default `ScopeModeWarn`.
- **Wire-Level Mandatory Headers & Pacing:** `parseRequiredPolicyHeaders` resolves configured researcher handles (`X-HackerOne`, `X-HackerOne-Research`, `User-Agent: HackerOne/<handle>`) and never emits literal placeholders. `parsePolicyRateLimitRPS` extracts the strictest bound across RPS and RPM statements (`60 requests/min` -> `1.0 rps`) and registers it per host/wildcard suffix on `:8788`.

---

## 4. Autonomous Hunting, Skill Routing, JS Mining & Chain Synthesis

```mermaid
sequenceDiagram
  autonumber
  participant TD as Traffic Discovery (2m)
  participant JS as jsanalysis + Lazy Fetcher
  participant DB as PostgreSQL Ledgers
  participant SY as Chain Synthesizer
  participant PL as Planner
  participant WK as Worker + Auto Skill Router

  TD->>DB: Upsert endpoints, canonical routes, auth principals, observed objects, auth_matrix_cells
  TD->>JS: Export newly captured JS (SHA-256 deduped)
  JS->>JS: Scan bundles + recovered .js.map (secrets, postMessage, GraphQL, gRPC, S3/GCS/Blob, auth gates)
  JS->>DB: Promote endpoints -> canonical_routes + emit deduped mining hints
  JS-->>TD: Fetch up to 15 authorized uncached lazy chunks / .js.map via :8788 (16 candidates, per-hop host re-authorization)

  PL->>DB: Read graph_overview (wildcard_host_triage + recommended_untested_classes + auth_matrix_summary)
  PL->>SY: Synthesize top-8 EV 2-step chain_opportunities
  PL->>DB: Dispatch prioritized intent (anchored to routes/assets/chains)

  WK->>WK: Auto-route 1-2 matching SKILL.md digests from 166 retained skills
  WK->>DB: Execute probes via :8788 -> record_capability / propose_hypothesis / report_finding
  Note over WK,DB: New verified held capability wakes Planner AND reopens up to 3 non-critical not_escalatable findings
```

### Core Hunting Subsystems

| Subsystem | Code Location | What It Does |
| --- | --- | --- |
| **Auto Skill Router** | `agent/skill_router.go`, `agent/worker.go`, `server/assembly.go` | Maps intent `vuln_class` + summary tech signals (`oauth`, `graphql`, `grpc`, `electron`, `race`, `cache`, `waf`, `android`, `ios`, `saml`, `scim`) to retained capability/methodology `skills/*/SKILL.md` playbooks and injects bounded digests automatically. The per-class/past-report playbooks were removed on 2026-12-15. |
| **Signal-Driven Class Diversity** | `agent/skill_router.go:RecommendUntestedClasses`, `agent/tools.go` | Inspects observed routes to surface `recommended_untested_classes` (`oauth-oidc`, `race-condition`, `graphql`, `mass-assignment`, `cache-poisoning`, `file-upload`, `open-redirect`, `cors`, `request-smuggling`) whenever matching routes exist with `0` dispatched intents. |
| **Passive Auth Matrix & Object Extraction** | `traffic/auth_artifacts.go`, `db/auth_matrix_auto.go`, `server/traffic_discovery.go` | Extracts SHA-256 credential fingerprints, JWT/profile roles, and domain object IDs from 200/201 exchanges into `test_principals`, `observed_objects`, and `auth_matrix_cells` without exposing raw secrets. |
| **Deep JS, Chunk & Sourcemap Mining** | `jsanalysis/scan.go`, `jsanalysis/pipeline.go`, `server/js_tools.go` | Mines bundles and recovered `.js.map` source maps for modern secrets (AWS `AKIA`/`ASIA`, OpenAI, Anthropic, Stripe/webhook, Supabase, Mailgun, Basic-auth URLs), `postMessage` listeners/wildcards, GraphQL operations, gRPC services, cloud buckets, and client auth gates; fetches authorized lazy chunks and `.js.map` files through `:8788`. |
| **Worker Capability Ledger & Chain Synthesizer** | `agent/capability.go`, `agent/chain_synthesizer.go`, `db/escalation.go` | Workers and planner share `record_capability`; verified `held` capabilities wake the planner and reopen stale `not_escalatable` findings (`ReopenEscalationsForNewCapability`); `SynthesizeChainOpportunities` ranks top-8 2-step Primitive x Consumer chains in `graph_overview`. |

---

## 5. Finding Verification, Retest & Compaction Resilience

- **Finding Integrity Pipeline:** Blind classes require OOB collaborator hits before leaving quarantine; escalations are recorded as proposals (`proposed_severity` / `proposed_report`) until independently confirmed by the triager; operators can launch isolated `retester` sessions per finding.
- **Context Compaction Resilience (`agent/compaction.go`, constants in `agent/provider.go`):** Micro-compaction triggers at 85% window (`MicroKeepRecent=32`, `KeepRecent=24`); empty summarizer responses automatically retry with expanded token budgets (`1500 -> 4000`) and structured stop/usage diagnostics instead of silently stalling.
- **Structured Console UI (`web/src/components/content/`, `web/src/components/evidence/`):** Typed structured sections for tool calls, probe output viewer, step-by-step HTTP/JSON transcript parsing, interactive searchable `ScrollableJson`, animated vector brand/status glyphs, and live fleet/radar telemetry.
