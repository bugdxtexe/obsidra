---
name: micro-agent-and-skill-builder
description: "Use when building or fixing an AI agent, skill, scraper, fuzzer, or automation for security testing or research, or when agent or tool output is generic, expensive, or untrustworthy. Do NOT use when the model already does the task well in context (just prompt it), or for holistic synthesis — there the human integrates and agents only supply evidence."
category: methodology
depends_on: []
---

# Micro-Agent & Skill Builder

Don't ask one model to "hack this site". Decompose into narrow agents with
tiny input/output surfaces, grade them deterministically, keep a human in
the loop, and give every skill a fallback ladder so failure never stops the
run.

Fidelity: faithful core = Haddix Ep.102 decomposition/oracles + Ep.166
skill-ify test, fallback ladders, dual-track + Gardner per-target scripts.
Safety rules marked [pack rule] are analyst-prescribed and deliberately
reverse specific source practices (named at point of use). Quality is prompt
engineering and context at every step, not agentic architecture — rigid
structure, seeded class research, and behavioural forcing of tool use carry
the results. You **guide/equip** a model; you do not "train" it. Naming the
mechanism honestly is what makes it repeatable.

**Gate:** scope pointers loaded (step 6), owned accounts only, crown-jewel
stores excluded (step 6). If scope isn't loaded, expect drift — unguided
agents wander out of scope; that failure is the operator's, not the model's.

## When NOT to use

- The skill-ify test (step 1) says the model already does the task well in
  context → just prompt it. Building a skill/agent anyway is a cost with a
  tunnel-vision surcharge.
- Genuinely holistic synthesis (deciding what a pile of evidence *means*):
  keep the human as integrator; agents supply classified evidence only,
  with know/prove/suggest separation (step 3).
- One-keystroke operations you can do faster yourself (run the tool,
  dispatch the intent) — delegating them to an agent loop pays overhead
  for laziness you then have to supervise.

## Step 1 — Skill-ify test (run first, record the outcome)

Skill-ify **only** where the model lacks something. At least one must hold:

1. **Private facts it cannot infer** — your setup, hosts, note locations,
   per-target scope/policy pointers. Encode *pointers/references*, never
   secret values (step 6).
2. **Many valid methods exist and you need one specific auditable way** —
   e.g. force requests through the visible/captured-traffic path
   (`traffic_search` history retained) so a human can co-work, screenshot
   PoCs, and bind evidence later; or force a fixed recon pipeline so every
   run covers the same steps.
3. **Secret/gated knowledge** — personal gadget lists, non-public
   techniques, gated-tool access. What isn't online can't be web-searched
   into existence; if the knowledge is about *your* corpus, seed it.

If none holds — the model already does this well in context (canonical
example: writing a tailored lazy-JS scraper on the spot) — **just prompt
it**. A rigid skill distracts and tunnel-visions when its template doesn't
quite fit; poorly written skills actively lower output quality. "Prompt-only"
is a valid, recorded outcome of this test, not a failure to build.

Record per task: `skill-ify? yes/no — criterion (1/2/3/none) — evidence`.
Re-run when the model or task changes; yesterday's "none" expires.

## Step 2 — Narrow-task definition

Never prompt "hack this website" with raw traffic — output "comes out bad".

A micro task is specified as a card:

```
Task card
- Input surface: one request / one parameter / one stated restriction
  (e.g. "redirect domain is restricted to X")
- Output surface: one checkable signal
  (e.g. only the Location header matters; status == 403; marker present)
- Specialist prompt seeded with: class research, bypass repertoire,
  per-target parser/library facts (step 3 context)
- Tools: string/match-replace + HTTP send (proxy replay or browser
  automation — pick per reliability, benchmark locally)
- Grader: pre-declared trigger signature (step 4)
- Unique key: per generated request (step 4)
- Notes destination: declared funnel path (step 7)
```

Why narrow wins: context fed per-bot is more powerful, output is more
powerful, and cost is controllable (step 9) — full-traffic-to-top-model
loops are the expensive failure mode. Widen scope only after a narrow agent
is reliable on golden cases. Job wording as a job: "fuzz this in every way
you can figure out to make it hit a domain that is not this domain" — with
the single checkable signal named.

## Step 3 — Pipeline: parse → classify → specialist → judge → human

Canonical pipeline (three workflows, run separately — do not merge):

1. **Parse** — ingest traffic/site, enumerate inputs. Obsidra:
   `canonical_surface_matrix` (authoritative route/input inventory),
   `traffic_search`/`traffic_get` (captured history — check before
   re-firing), `js_inventory` (SPA bundles/APIs).
2. **Classify & route** — judge which vuln classes are statistically
   relevant per input; dispatch specialists per class. [transfer
   operationalisation: "statistically relevant" = input-type frequency in
   the traffic log — heat-mapping mechanised; bucket rules live in
   `developer-psychology-hunting`.] In Obsidra this routing is intents
   (`add_intent`); a sub-chore that is noisy and bounded goes to
   `spawn_subprobe` (step 9 caps), not into the main context.
3. **Specialist executes** — fires requests per its task card (step 2),
   seeded with dense class research (attention narrowing: world-class
   research docs and vocabulary in the system prompt steer output toward
   best-known technique, e.g. filter-bypass research for the exact class).
4. **Deterministic judge** — cheap parser grades responses (step 4). The
   generator never grades its own homework in-context unchecked.
5. **Human decides** — results go to the human for manual testing and sign-off.

Context injection is your job, every step: business purpose ("can't be
parsed from the HTML" — dictate it), backend parser/library facts to reuse
in every run of the class, prior reports on the target (your corpus:
retrieved via `kb_search`/`hunt_memory`/`recall_learnings` where bound, or
directly prompted — decide per item what is retrieved vs prompted).

Output discipline at every handoff: separate **what you know / what you can
prove / what you suggest**. The suggestion section, labelled as such, wins
surprisingly often — and must stay labelled.

## Step 4 — Deterministic grading (owned by this skill)

Other skills point here instead of restating machinery.

1. **Pre-declare the trigger signature** before generating volume: is it
   status 404? a slow response? a special error page? a WAF block page
   (status + icon + text + colours)? Write the signature down; signatures
   invented after seeing output grade nothing.
2. **Extract deterministically first**: status code, regex hits — or
   generated boolean-checker code run against the response ("true/false:
   is this the WAF page?"). Don't burn tokens re-reading whole bodies per
   request; full-response LLM judging per item is the last resort.
3. **Unique-key rule (critical):** every generated request carries a
   unique marker/hash — hash of the request or a unique payload string —
   so "request 72 worked" maps back to the exact generated attack string
   among hundreds.
4. **Escape-diff specimen**: send special/control character → observe
   reaction → resend escaped (escaping strips special meaning) → diff.
   Pre-declare the diff signature (step 1). Techniques in scope: encoding
   mixes, char-by-char isolation of the triggering character.
5. **Murky-match classes** (SSRF / path traversal / open redirect, where
   response matching is genuinely hard): hook an out-of-band collaborator
   to parse callbacks (`oob_create` to mint, `oob_hits` to read) instead of
   forcing a response-side oracle.
6. **Golden cases**: the grader must pass a known-positive and
   known-negative set before any live run. No golden cases, no "done".

Deterministic grading is also what makes the `developer-psychology-hunting`
S/S/W/L/R triage queue cheap: anomalies are graded here, queued there.

## Step 5 — Fallback ladder + mandatory creativity caveat

Every skill carries tiered fallbacks — a failed skill must never stop the run:

- **Tier A:** preferred path (your tooled route).
- **Tier B:** primitive/library path (invoke the underlying library/CLI
  directly; scripts may chain multiple actions).
- **Tier C:** direct API path (drive the underlying service yourself).

(The specific Caido/Kaido tier mapping in the source was a host observation
whose mechanism the guest disputed — suspected fine-tuning-on-traces — while
confirming the general A/B/C pattern in his own hard-problem skills. Teach
the pattern, not the mapping.)

Plus, at the end of **every skill spec** (source-recommended; made mandatory
here [pack rule]), verbatim in substance, bounded by scope/safety gates:

> Use your creativity as well; don't be cornered by this skill — if the
> skill is incomplete or fails, explore creatively and try harder.

Caveat the converse too: if a run reports "done", verify it actually did
the steps (an unwatched free agent may silently skip source maps or whole
workflow stages). Trust is a tried-list, not a claim.

## Step 6 — Scope-loaded context: pointers, never secrets

- Per-target context loads policy/scope on launch (Obsidra: the task's
  scope/constraints — `set_constraints`, task scope — plus pointers in the
  brief). Unguided agents drift out of scope; the operator's prior failure
  in the source was simply not handing the agent the policy. Load it.
- **Pointers only [pack safety rule — deliberately reversing the Ep.166
  source practice of embedding tool tokens in skills]:** inject scope-file
  paths, env/vault variable *names*, note-store paths, prior-report
  locations. A **local** runner resolves them. **Never secret values** in
  skills, prompts, or note stores.
- Assume anything sent to a cloud model leaks. Confirmed-vuln/PII content
  uses the redaction sandwich: local scrub (redact domain/cookies/PII to
  placeholders) → cloud draft → local restore from the local-only mapping →
  human review. (Thousands of failed requests are low-risk; the one true
  finding is not. Contract-isolated hosting under an existing agreement is
  the alternative where you already hold one.)
- Crown-jewel stores (email, password manager, credential vaults) are
  excluded from agent access entirely — even when permission prompts are
  skipped. Obsidra mirrors this structurally: `spawn_subprobe` runs on a
  read-tool allowlist that excludes `obsidra_test_account` (whose reveal
  discloses secrets) and every graph-write tool. Keep it that way; don't
  re-bind wider tools into subprobes.
- Provider-refusal note (practice as described in sources, terms change):
  own-API stacks can carry a CTF/student framing with a hardcoded
  affirmative first turn. Treat any such workaround as
  compliance-checked-per-provider, never as standing permission.

## Step 7 — Notes funnel + sceptical validator brief

**Funnel:** notes → leads → gadgets/primitives → findings → reports, in a
declared store, note-keeping from minute zero (both tracks, step 8 — notes
are the compaction insurance). Obsidra: exploration notes as graph facts
(`record_fact`), hypotheses as `upsert_hypothesis`, durable lessons via
`admit_learning`. "Always take notes, and say where" is pinned alongside
scope + non-destructiveness in every brief.

**Validator brief format (owned here; inline fields):**

```
Validator brief
- Posture: sceptical by default; you are not the finder; do not inflate.
- Known false-positive classes for this vuln class: <list, e.g. CORS often
  FP; WAF bypass alone is not a finding; blind XSS needs actual trigger
  output>
- Golden examples: ≥1 real example per severity band (what "medium" here
  actually looked like when paid/accepted)
- Exact report fields required: <field list, verbatim every time>
- Anti-inflation rules: one bug per report (no blending); impact stated at
  the proven level (paywall bypass ⇒ access to those features — not
  "complete degradation" via a convoluted chain); state plainly when
  registration is free/open so "privileges required" is not mis-scored
- Evidence demanded: reproducible PoC (baseline + proof), unique-key
  traceability (step 4)
- Verdict vocabulary: accept / reject / needs-evidence, with the missing
  evidence named
```

Validation runs as a **separate, isolated** agent briefed by this format —
never by the finder agent's enthusiasm. Seed report-writing with your best
hand-written reports and still human-check accuracy. One gate, two parts:
brief format is owned here, sign-off is owned by `cargo-cult-validation` —
no parallel validator.

## Step 8 — Dual-track testing protocol

For any new workflow, skill, or agent — run both tracks:

1. **Track A (deterministic):** hardcoded workflow — every step you would
   never skip (beautify, source maps, lazy chunks) — for guaranteed
   coverage. An unwatched free agent may silently miss steps and report
   "done"; Track A is the floor.
2. **Track B (free-roam):** separate run, almost no workflow ("try JWT
   attacks" → full repertoire). This is the discovery track; assumptions
   are what it exists to break.
3. **Notes from minute zero in both** (compaction may hit mid-run).
4. **Compare with context intact:** paste each track's tried-list +
   findings into the other; ask what each found/tried that the other
   didn't. Output-only summaries via a third reader are lossy — a third
   reader over both *context/note files* is the acceptable variant.
5. **Fold discoveries back** into the deterministic track, so next month
   inherits this month's luck.

Recovery aid: when a run dies or a topic is forgotten, search prior traces
instead of re-deriving (Obsidra: `search_all_worker_traces`,
`get_worker_trace`, `get_worker_output`). One-keystroke check first: if
you could do it in one keystroke, do it yourself ("When NOT to use").

## Step 9 — Cost discipline

- **Narrowness is the cost control.** Shrink the task surface before
  downgrading models. Route by job — analysis vs code/attack-string
  generation vs search — and **re-benchmark** locally; never route by
  reputation or one anecdote (including your own model prejudices).
- **Subagent caps, declared per-run in the brief.** Source range: 2–3
  generally, ≤2 for overnight runs. Obsidra structural caps
  (`spawn_subprobe`, verified in `agent/subprobe.go`): max 2 concurrent /
  6 total per run (standard workers 1 concurrent / 3 total), 1–4 minute
  timebox, summary ≤2500 chars, read-only allowlisted tools + confined Bash.
- **Compaction lockup warning:** 4+ parallel subagents can, on exiting
  compaction, hit the context limit before any step executes — nothing to
  roll back to, and overnight there is nobody to press escape. Cap below
  the lockup, instruct note-on-compact, and be able to start a fresh
  instance that reads the stuck one's notes/traces.
- Overnight persistence is a prompt, not a hack: tell the run no questions
  are needed, don't stop, keep going deeper — and pin steps 6–8 (scope,
  notes, caps) so depth doesn't become drift.

## Step 10 — Predict-the-fix regression battery (pattern)

Encode how developers *actually* fix your class — usually a regex/WAF
string-block, rarely a structural fix — and pre-build the bypass repertoire
at filing time, not after resolution:

1. At filing: write the predicted lazy fix + your bypass family
   (10–20 years of "how to break those very simple regexes" is the stated
   repertoire depth) as a battery: unique-keyed (step 4), deterministically
   graded, canonical cases first.
2. Wire the trigger: platform "resolved" notification (email/chat ping)
   starts the battery. Calendar-reminder rechecks decay; automate trigger
   + battery together.
3. On fix-land: replay mechanically; hand any hit to a human for the
   prepared variants. **Re-confirm the program permits retesting first**
   [pack safety addition] — replaying on "resolved" is only legitimate
   where retest is allowed.
4. Worked proof (paraphrased in sources): patched markdown-XSS CVE, no
   payload in the advisory. Fed CVE text + interpreter location + baked-in
   tricks, asked for 10 bypasses; two landed against the shipped product —
   NUL-split line reassembly past the separator regex, and Base64-encoded
   JS (the handler was the problem, not the payload content). Lesson: a
   regex fix to the original string means anything packing past that
   string works.

## Step 11 — Per-target script pattern (worked example: JS-diff watcher)

Per-target beats platform: structures differ, generic monitors lose. Build a
small helper library + an **individual script per target** (its login/chunk/
regex structure). The one automation that pays for itself is the JS-diff
watcher:

**Setup (deliberately per-target, not generic):**

1. Learn how *this* target defines endpoints in JS: bundle naming, lazy
   chunks (Obsidra: `js_inventory` first), GraphQL operation definitions,
   feature flags.
2. Helper library: fetch page → extract JS filename(s) → download →
   regex-extract endpoints/operations/flags → store extraction.
3. Per-target script on top: its login flow (owned test account only, via
   `obsidra_test_account` pointers), HTML→JS discovery, tailored regexes.

**Run loop:**

- Cron/host cadence: hourly default; 5–60 min when racing a release window;
  daily is enough for slow targets.
- Diff against previous extraction → alert on: new endpoints, new GraphQL
  operations, new flags, removed routes.
- Log alert timestamps: the deploy weekday/time pattern (e.g. "Thursdays
  ~18:00") is release-cycle intelligence — schedule active testing into
  the fresh-surface window and race the deploy.

**Pairing:** when you file a finding on a watched target, attach the step-10
regression battery to the same watcher; on "resolved", replay automatically
(where permitted) and hand hits to a human.

**Kill criterion:** if automation time exceeds hunting time, cut back to
this watcher + manual testing. Narrow beats general-purpose, always.

## Frontmatter trigger craft (writing the skills themselves)

- `description` = when-to-use symptoms and boundaries **only** ("Use
  when…" + "Do NOT use when…"). No process summary — agents shortcut from
  descriptions and skip bodies. Body = the process.
- Obsidra loader facts (verified): the skill index/search shows
  descriptions clipped at 500 chars, so front-load the trigger conditions;
  put the Do-NOT clause early. `depends_on` does **not** auto-load bodies —
  it appends one "load them as well" line (see `deep-reasoning-loop`); only
  declare dependencies that are unconditional prerequisites, never the full
  routing table.
- Name for discovery: hunters search the symptom ("stuck, no vectors"),
  not the taxonomy. Aliases exist for this; use them.
- Every skill ends with the step-5 fallback ladder + creativity caveat.
  A skill without them is a straightjacket with headers.

## Red flags

- Holistic mega-prompts ("hack this site" + raw traffic).
- Architecture worship over prompt/context quality; forcing a fancy
  framework when a rigid prompt + deterministic grader does the job.
- Full-response LLM judging per item; generator grading itself unchecked.
- Skill stuffing: rigid skills for tasks the model already does well;
  skills so long they corner the agent (missing step-5 caveat).
- Trusting "done" from an unwatched free-roam run.
- Secrets embedded in skills/prompts/"mission creds"; crown-jewel access
  granted to agents "temporarily".
- Blended/inflated reports (bug-blending, threat-model word salad);
  one-line impacts relying on PoC charisma — spell out free/open
  registration before a triager mis-scores "privileges required".
- Subagent sprawl past the caps; calendar-reminder regression testing.

## Output required

Per agent/skill built, all four artefacts or it is not done:

1. **Task card** (step 2) — input/output surfaces, grader signature.
2. **Deterministic grader + golden cases it passes** (step 4).
3. **Tried-list / notes file** in the declared funnel store (step 7).
4. **Sceptical validator verdict** per the step-7 brief, signed off via
   `cargo-cult-validation`.

**No artefact, no "done".**

## Fallback

If narrowing makes the task impossible — genuinely holistic reasoning is
required — keep the human as integrator: agents supply classified evidence
with know/prove/suggest separation (step 3), the human synthesises, and
record that re-scoping explicitly. A task honestly re-scoped to
prompt-only or human-integrator (step 1) is a successful outcome of this
skill, not a failed build.
