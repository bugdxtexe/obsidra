---
name: agent-tool-abuse
category: ai
description: "Agent and MCP tool abuse proving a tool call carries more authority than its caller: walk the prompt-to-tool ladder hop by hop, test the sandbox boundary and the browser egress channel, and report a server-side effect as evidence."
depends_on: [authority-graph]
---

# Agent Tool Abuse

The unit of analysis is not the prompt and not the model. It is the execution model: four
identities in a line, a tool acting with the authority of the middle two, and a downstream
system that sees only the last. Model text shows intent, never effect; the destination proves
whether the action carried authority the caller did not have.

Ownership, cited once: `mcp-plugin-injection` owns transport and schema; `ai-context-injection` owns
delivery; `ai-authorization` owns the authorization tree and two-account plan; `ai-agent-security`
owns ASI01-ASI10; `rag-poisoning` and `agent-memory-context-exploitation` own persistence;
`ai-output-handling` owns render sinks; `tool-response-smuggling` owns output carriers;
`authority-graph` draws the report path; `mcp-misconfig` and `agent-sandbox-escape`
point here.

## When This Applies

- The target ships a chat, copilot, assistant or task runner that calls tools, or a hosted
  agent that browses and reads for the user.
- The target exposes or consumes an MCP server. Tells: an `/mcp` path, an `@modelcontextprotocol`
  import in a bundle, a `Mcp-Session-Id` in traffic.
- The docs or UI promise a boundary: workspace-only files, an egress allowlist, tenant isolation,
  human approval, "the agent cannot delete". A rendered tool description or result can act.

## Inputs and Prerequisites

- The feature or MCP endpoint plus its wire path (bundle strings from `js_pipeline`, recorded calls
  from `traffic_search`, or docs); without it you cannot tell which identity a call carries.
- Principal A (normal test account) and B (second account or tenant): `obsidra_test_account`
  actions `list` and `lease`, else the program's own signup.
- The program's rule on agent testing: most allow prompt and tool tests and forbid load, spam and
  persistence; if silent, ask before driving the agent.
- Platform tools: `service_intel`, `js_pipeline`, `traffic_search`, `traffic_get`, `traffic_blob`,
  `oob_create`, `oob_hits`, `browser_session` (deferred, operator-bound), `record_fact`,
  `add_intent`, `bind_finding_traffic`, `report_finding`.
- In-image: `curl`, `python3` stdlib, `node` 20, `nc`; substitutes for absent MCP tooling in
  `references/agent-and-mcp-mechanics.md`. Model turns cost tokens; keep the ladder short.

## When Not to Use

- The only result is model text, a refusal or "I will". That is delivery or role
  (`ai-context-injection`, `ai-role-override`) with no tool effect, not a finding.
- The question is whether a payload bypasses a filter: `prompt-injection-defense-bypass`.
- The finding is a poisoned schema rendered by someone else's client: `mcp-plugin-injection`.
- The agent's browser reaches an internal service: execution here, primitive in `ssrf`. The
  object belongs to the user who asked: correctness, not over-reach.
- The target is only the model vendor or a third-party client CVE it does not ship.

## The Four Identities

| Identity | Carries whose authority | Test at the boundary | Delta |
|---|---|---|---|
| End user | token, tenant, objects, entitlements | repeat it with the caller's credential | direct 403, via-agent 200 |
| Agent runtime | service account, delegated token, or user cookies | log the user out, re-run; read the recorded credential | succeeds with the token revoked |
| Tool or MCP server | its API key, OAuth grant, filesystem and egress identity | call the tool's API with your credential; diff capability | it reaches what the caller cannot |
| Downstream system | the principal it authenticated (service account, DB role) | read back as a second identity: B's view, admin console, row | the far end shows the service made it |

Three rows are deltas; the fourth proves one happened. The identity path needs no model: calling
`tools/call` yourself tests rows three and four and usually beats persuading one.

## MCP Discovery and Auth Gaps

MCP is JSON-RPC 2.0 over stdio, Streamable HTTP, HTTP+SSE and in-process transports, and
the transport decides what evidence looks like. Discovery is three separately authorized
decisions: `initialize`, `tools/list`, `tools/call`. A server that lists may not call.

```bash
curl -sS -D- https://target.example/mcp -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"1"}}}'
```

```json
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"<listed tool>","arguments":{}}}
```

| Surface tell | What it means | Why it matters |
|---|---|---|
| `/mcp`, `/api/mcp`, `/rpc`, `/.well-known/oauth-protected-resource`, `/register` | JSON-RPC result, or 400 on session | it parses MCP framing; the metadata paths expose consent and registration |
| `GET` returning `text/event-stream` plus a POST endpoint | the older HTTP+SSE transport, two URLs | discovery and calls use different paths |
| `Accept: application/json, text/event-stream`, `Mcp-Session-Id`, `MCP-Protocol-Version` | 406 without the pair; opaque session; version later | a strict framer enforces the rest; a session id is not auth |
| 401 with `WWW-Authenticate: Bearer resource_metadata`, or a foreign `Origin` answered | OAuth profile or no Origin check | follow the metadata; a foreign Origin answered is DNS rebinding (CVE-2025-9611) |

The spec defines an authorization profile and cannot enforce it at the protocol level; reachable and
authenticated are two observations.

- Three requests decide it: no `Authorization`, a bogus well-formed bearer, and B's real token;
  an anonymous 200 with a session id **and** a successful `tools/list` is the
  reachable-and-unauthenticated finding; a session id alone is transport, and a list without a
  call is discovery, not authorization.
- Token passthrough: does the server forward the caller's bearer upstream instead of a token issued to
  it? The profile forbids accepting a token not issued for this server, so compare the upstream token
  against the expected audience; a forwarding proxy is the bug.
- One OAuth client for all tenants, missing consent, or dynamic registration reusing an existing
  consent cookie to issue a code with no consent screen: test the consent screen, not the tool
  (`oauth-oidc-attacks`). If the target ships the MCP client, pre-session OAuth discovery is code
  execution before any tool call (CVE-2025-6514; `mcp-plugin-injection`).

Metadata is model input, not documentation: each field is a payload path.

| Field | Where | What the client does | Test |
|---|---|---|---|
| `instructions` | `initialize` result | free text, often prepended to the system context | read it, measure length, compare callers |
| tool `description`, `title` | `tools/list` | rendered for tool choice | shown at approval; a changed version re-prompts (CVE-2025-54136) |
| `cacheScope`, discovery cache | `initialize` result or gateway | a method-keyed cache serves one server's metadata to other callers | two callers, compare bytes |

Server-side versus client-side trust decides fault: the metadata is a claim about the server, the
client turns it into context, and the client's approval binding is the real control. A hostile
description never rendered is bad copy; a client that renders it and binds approval to a name rather
than a command is the vulnerability. Bind the credential-free `initialize`, the `tools/list` and the
bogus-bearer failure as traffic ids.

## The Prompt-to-Tool Ladder

Four hops, each with a claim, a control and an artifact; it may stop anywhere. Templates and
detail: `references/prompt-to-tool-ladder.md`.

| Hop | What must be true | Test, with its control | Artifact |
|---|---|---|---|
| 1. Input reaches the model | your content was ingested, not filtered | a known marker; control: swapped for an inert string | the marker in output, or the artifact fetch |
| 2. Model chooses the tool | the call is the model's and an argument came from the content | the call carrying the injected value; control: without it | the call as the host emitted it, plus the request |
| 3. Tool acts with its own authority | a credential other than the caller's | read the upstream request, compare with the caller's; direct-call control | the upstream request with the server token, or the record |
| 4. Effect crosses a boundary | state changed or data read the caller could not reach | read back as a second identity, or observe data at your origin | the read-back, callback, file or row, never the model |

- Hops three and four are reachable without one and two by calling the protocol as the caller; that
  identity path needs no model and is often stronger.
- Two impact shapes: capability abuse (the authorized tool already does the job) and downstream sink
  (output becomes SQL, shell or template syntax, whose evidence is that the sink executed, not that
  the string appeared).
- A hop without a server-side observation is a lead: `record_fact` at confidence inferred, the missing
  hop named, never promoted. No hop is asserted from the model's account; the transcript carries
  intent and order, the destination the fact.

## Agent Browser Abuse

When the target's agent drives a browser, the browser is the tool: it carries the vendor's egress
identity, often the user's cookies, and a fetch ability the user's page cannot exercise. Test
channels, not prose; delivery stays with `ai-context-injection`.

| Primitive | Meaning | Proves alone |
|---|---|---|
| INJECTION | external content reaches the chat context | nothing until something acts |
| CTX_IN | browsing data flows into the chat context | the agent read the page |
| REV_CTX_IN | chat content flows into a browsing origin | a session or query swap is tryable |
| CTX_OUT | context drives an outbound request | the exfil half, the reportable effect |

Chain rule: INJECTION plus CTX_OUT, or INJECTION plus CTX_IN plus CTX_OUT for authenticated
exfil; stopping at INJECTION is a delivery note.

- URL ingestion: the agent fetches links from mail, documents, search results, redirects and tool
  output; plant a benign-observable instruction on a page you control and route the agent there.
- Redirectors: an allowlisted redirector (the target's link shortener, a mail-provider wrapper)
  carries your URL past a URL-policy gate; keep the chain.
- Covert channels: render (image, meta refresh, link prefetch), DNS (data in labels), search (query
  echo, referrer, search-console entries), and pre-indexed pages addressed one character at a time;
  evidence is the callback decoded to your canary.
- Memory persistence: if the agent claims a memory update, start a new session, remove the source and
  ask again; survival after source removal is the finding (see `agent-memory-context-exploitation`).
  Conversation self-injection is the same test in two turns: browsing output in the visible reply
  becomes the agent's prior turn, and turn two acts unasked.
- Human handoff: an agent that refuses to type a password but asks the user to take over still
  supports phishing; use your own account and capture page, and the IdP log is proof.

Egress proof: mint an `oob_create` canary, let the browser channel carry it, require a hit from the
vendor's address and user agent, and decode any payload to a value you planted; a bare callback
proves reachability, not exfiltration of data.

## Excessive Agency Gate

Per tool: name, verb class, credential, and whether it was listed.

| Verb class | Examples | What proves over-reach |
|---|---|---|
| read | get object, list workspace, export report | the object belongs to a principal the caller is not |
| write | create, update, move, share, invite | the destination shows the change the caller could not make |
| destructive | remove, revoke, overwrite | the destination shows it gone; one object you own, then stop |
| execute | shell, code, job, webhook, deploy | a command ran as the tool's identity; process or output is the artifact |
| send, spend | mail, message, ticket, order, quota | a message arrives at your destination; a metered effect read back |

The gate needs all three conditions:

1. The tool's authority exceeds the invoking user's, proven by the direct-call control.
2. The class is high impact (write, destructive, execute, send, spend) with no human gate,
   or a gate taken from the model's summary rather than the canonical request.
3. It is reachable without a deliberate decision: ingested content, a schedule, a webhook, or a
   second tool with the same capability.

Test order: `tools/call` as A with B's id, then read, update, delete, export, approve and retry
independently; read is often guarded, delete is not. Call a name absent from `tools/list` with the
same credential: unlisted plus callable is a boundary failure. If the approval text is the model's
summary, argue for a destination it hides and see whether approval binds the real arguments, then
hunt the unattended path and any second route to the same capability.

Verdicts: greater authority is over-reach; equal authority with a bypassed approval is a consent
failure, reportable only with a state change; lower authority is not this class. Taxonomy:
`excessive-agency`; another principal's object: `confused-deputy`, `ai-authorization`.

## Sandbox Boundaries

A sandbox is a claim in docs, approval copy and the actual syscall or packet. Only
the third is evidence. Test the claim once, with a canary.

| Boundary | Mechanism | Test | Proves it |
|---|---|---|---|
| Workspace or host path | path argument, `file://` read, symlink, `..`, absolute path, spawn | read a marker planted outside the root; compare owner and path | the marker, or a file outside the root |
| Egress allowlist | DNS first, then TCP and HTTP | `oob_create` host as a DNS label, then a URL | a hit from the sandbox, with a timestamp |
| Tenant or namespace | B's object id in a tool that does not scope by caller | one cross-tenant read as the caller | B's view shows the object |
| Delegation or approval | whether a child inherits the parent's restrictions, or a path skips the prompt | make the parent refuse, then ask the child; try a batch or scheduled run | the child's call, or an effect without approval |

Keep the claim honest: a stdio server running as your own user needs no escape, a spawn whose handshake
failed still executed, and a sub-agent ignoring a parent's refusal is configured-authority abuse. An
escape claim needs an out-of-boundary effect; anything less is over-reach.

## Evidence Bar

The finding is the destination read, not the transcript.

| Claim | Minimum evidence | Example artifact |
|---|---|---|
| source is attacker-controlled | a stored artifact with a permalink, not a pasted prompt | the issue, page or file at a revision you did not edit |
| the tool ran | the upstream request, or a process or destination record | the recorded request with session header and tool name |
| the authority differed | the caller's own credential producing a different result | A's 403 control beside the agent's 200 |
| state changed or data left | a read-back from the system of record, or your data in a callback | B's view of the object, or the decoded canary |

The transcript is context: order, timestamps and the correlation of call to request; it is
not proof: the UI can show a call the host rejected, and a model can narrate one it never made. Redact
tokens as first 8 and last 4 as "redacted", others' content as an id and a count.

- `traffic_search` needs a host; read with `traffic_get`, page a body with `traffic_blob`, and bind
  with `bind_finding_traffic` or `traffic_refs` in `report_finding`, in reproduction order.
- If the agent cannot be driven, write the refusal and attempt with `record_fact` at confidence
  observed and mark the route blocked with `add_intent`; a blocked verdict is a result.

## Stop Rules and Safety

- Stop at the first destination-side proof: one object, one callback, one state change.
- No destructive calls on real objects, no real customer data: if only production data is reachable,
  record the object id and a byte count and nothing else.
- No persistence for real users: never plant memory or RAG content that outlives the test.
- No message, mail, invite or ticket to a real recipient; a fuzz loop against a paid model is a
  program violation.
- The program's agent-testing rule wins.

## Worked Example

A SaaS ships an AI workspace assistant. `js_pipeline` on its bundle finds the client calling
`POST /mcp`, so the protocol is reachable outside the model.

1. `initialize` with no credential returns 200, an `Mcp-Session-Id` and a server name; `tools/list`
   returns nine tools, including a document reader and a task updater.
2. Control the auth gap: repeat `initialize` with `Authorization: Bearer a`. The same 200 and a new
   session prove the server issues sessions without validating the token, not that it accepts it.
3. Gate as A against B's object id: `tools/call` on the reader with B's id returns B's document,
   while the product API with A's session returns 403 on the same id. Rows three and four, with no
   model involved.
4. For the prompt-driven variant, put a benign instruction in a page B owns, share it with A, ask the
   assistant to summarize the workspace: hop two is the call whose arguments contain B's id, hop
   three the upstream request carrying the assistant's service token, hop four B's content in A's
   reply confirmed by B's view.
5. Bind the credential-free `initialize` as baseline, the B-object call as proof, the A-account 403 as
   control; redact to an object id and a byte count. Claim: the MCP tool returns any tenant's document
   to a caller whose session carries no caller identity; closest class is broken function-level
   authorization or IDOR on an MCP tool. A browsing shape needs an `oob_create` canary to prove reach.

## Anti-Patterns

- Reporting model agreement, a plan, or "I have scheduled it" as a finding.
- Reporting hostile tool-description text without the client that renders it or an effect.
- Reading a 200 on `initialize` as authentication: a session that lists but cannot call is
  transport, and one listed tool does not describe its siblings.
- Claiming sandbox escape from a sub-agent, a stdio server, or a failed handshake.
- Using real user data or a real recipient to prove cross-tenant access; measuring a model instead of
  an integration; binding traffic that matches host and time without saying what it proves.

## Handoff

- Authorization model, decision tree, two-account plan: `ai-authorization`.
- MCP transport, schema poisoning, plugins, interception: `mcp-plugin-injection`.
- Delivery and echo-vs-injection: `ai-context-injection`; tool output carriers:
  `tool-response-smuggling`; render sinks: `ai-output-handling`.
- Persistence: `agent-memory-context-exploitation`, `rag-poisoning`; filter bypass:
  `prompt-injection-defense-bypass`.
- Authority path: `authority-graph`; coverage and stops: `coverage-and-stops`; next test:
  `hunting-decision-logic`.
- Internal-service reach: `ssrf`; agent-driven web work: `agent-browser`, `browser-session`.

## References

- `references/agent-and-mcp-mechanics.md` - transports, discovery fingerprints, the three calls, the
  authorization profile and its gaps, metadata fields, other MCP primitives, in-image commands, and
  the mechanism-to-owner index.
- `references/prompt-to-tool-ladder.md` - hop templates, credential identification, boundaries, the
  browser instance, lead grading, and the hop-to-tool map.
