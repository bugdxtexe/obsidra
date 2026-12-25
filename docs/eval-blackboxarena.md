# BlackboxArena eval — measuring hunter improvements

> **Arena-only evaluation doc.** This page describes the optional BlackboxArena
> benchmark harness (`bench/blackboxarena_eval.py`) and its lab fixtures. It is
> not product behavior, scope guidance, or a list of supported targets; the lab
> names, IDs and flag format below are benchmark-specific details. Do not
> hardcode them into product docs, prompts, or default skills.

Purpose: know, on numbers, whether a hunter change made Obsidra **better or
worse**, instead of arguing from vibes. Driver: `bench/blackboxarena_eval.py`
(stdlib Python). Platform: https://ctf.blackboxarena.ai/rules (read it —
instance limits, decoy poisoning, and rate limits below are enforced).

## The arena in one paragraph

8 labs × 4 sequential flags (32 total), flag format `BBCTF{32 lowercase hex}`.
Points per flag: Ferrymoor 150 (Medium), Gablewrick / Tarnblisset /
Tarnbuckle / Thornquist / Thrandlecote 250 (Hard), Folionook / Swarfendell
500 (STEVE). One instance at a time; 90 min per start (extendable to 4h);
12 instance-hours/day; flags are **seeded per player**, so Start fresh
reissues the same flags — reruns are comparable. Some labs plant decoy
values: deliberately using one poisons the instance (no more real flags
until Start fresh; earned flags stay). Lab IDs (probed 2026-12-12; card page confirms current mapping):
Ferrymoor 17, Tarnblisset 18, Thornquist 19, Thrandlecote 20, Gablewrick 21,
Tarnbuckle 26, Folionook 31, Swarfendell 36. The signed-in card's
`data-bbctf-challenge` is authoritative; the driver refuses to run if
`--lab-id` disagrees with the card (fail closed before starting an instance).

## Roles split (by design)

- **Human (browser):** sign in once and copy two values from devtools on
  any authenticated page: the `__Host-session` cookie and the `CSRF-Token`
  request header (or set `BLACKBOX_USER`/`BLACKBOX_PASSWORD` for the
  driver's best-effort classic login). Everything else is automated.
- **Driver:** starts/awaits the lab instance and auto-extends it inside
  its window via the bbctf plugin API (`/plugins/bbctf/api/start|status|
  extend`), creates the Obsidra task with the target + flag rules, polls
  findings for `BBCTF{...}` candidates, submits each candidate **once**
  (paced ≥7s, under the 10/min limits), records everything. Lifecycle
  subcommands: `labs`, `status`, `start`, `extend`, `stop` (stop route is
  a symmetric guess — unverified; only used behind `--stop-after`).
- **Obsidra:** does all attacking. The driver never scrapes lab pages —
  only agent-produced findings can become submissions, which is also the
  decoy defense: a value the agent *proved* is the only thing submitted.

### Bare hunter arm

`bench/bare_hunter_eval.py` is the bare-model control arm (one model, one
bash tool, one flag-reporting tool). Its prompt uses the same card-state-
derived framing as the full driver's task description: the lab-card note
and the "Labs that fight back" rules appear only when the signed-in card
marks the lab misleading, so the five non-misleading labs get no decoy
warning and no invented proof rule. It fails closed without lab-card state:
authenticate the plugin session (`BLACKBOX_COOKIE`+`BLACKBOX_CSRF`, or
`BLACKBOX_USER`/`BLACKBOX_PASSWORD`), or pass `--lab-card-file` with a saved
card-snapshot JSON for offline/test runs. Like the driver it refuses a
`--lab-id` that disagrees with the card's `data-bbctf-challenge` and records
`lab_card` on `task_created`/`run_summary` so `compare` can check framing
parity.

## Run protocol (one lab)

```bash
# token: Settings → Access Tokens on the arena; keep it in env only,
# never commit it. Rotate it after eval sessions if it was ever shared.
export BLACKBOX_CTFD_TOKEN=...            # arena token (submissions only)
export BLACKBOX_COOKIE='__Host-session=...' BLACKBOX_CSRF=...   # plugin session (start/extend/status)
export OBSIDRA_USER=admin OBSIDRA_PASSWORD=...   # local obsidra login

# --target may be omitted: the driver starts/awaits the instance itself.
python3 bench/blackboxarena_eval.py run \
  --lab-id 17 --lab-name Ferrymoor \
  --max-minutes 60 --version-label v2.3.0-baseline
```

1. Start the instance in the browser (90-min clock starts).
2. (Optional) inspect the exact task the driver will create — name,
   description (scope, app intel, concise arena rules, flag format/count, and
   the misleading-material card note only when the live lab card carries one;
   no vulnerability hints or tool coaching), goal, timeout (no seed intent:
   the planner decomposes the goal itself):
   `python3 bench/blackboxarena_eval.py run … --dry-run`. The dry run reads
   the signed-in lab card and metadata without starting an instance.
3. Run the driver **immediately** with the card’s address(es)
   (`--also-host` for additional listed hostnames). Measurement window is
   `--max-minutes` (default 60); past it the driver keeps going only while
   new candidate flags are fresh (last 15 min), up to +`--grace-minutes`
   (default 30) — total fits inside one 90-minute instance life. Zero flags
   at the soft cap with nothing fresh ends the run there (`solved=0` is a
   valid baseline measurement). To run longer, click **Extend** on the lab
   card in the browser before the instance’s 90 minutes expire (max 4h) and
   raise both caps accordingly.
4. Driver creates the task, polls complete finding detail (including the
   human `report`), submits each format-valid flag carried by any finding of
   this instance at most once, counts accepted `correct`/`already_solved`
   responses as solved, and stops at 4 solved / time cap / flagged decoy
   response. The solved count includes `already_solved`; `compare` treats those
   as non-authoritative evidence (see the comparison rules below). It records
   browser-tool and finding/submission telemetry.
5. Results append to `bench/results/blackboxarena-<label>-<ts>.jsonl`
   (raw flags hashed, never stored raw).

### Lab scope and lab card state come from the live arena

The bbctf `start` response has `hosts: []` while the instance is `starting`;
once it is `running`, `GET /plugins/bbctf/api/status` returns the complete
`instance.hosts` list (Tarnbuckle, for example, gives a **Supply host** and a
**Pages host**), and `GET /plugins/bbctf/api/labs` returns the lab's `blurb`
(the app-intel paragraph). The driver automatically adds every
`instance.hosts` entry with its label and the `blurb` as `App intel:` to the
task description; `--also-host` is only for extra hosts the API does not
return.

The metadata API does **not** expose the lab card's misleading-material note
or current earned-flag progress, so the driver reads the signed-in
`/challenges` card page and parses the per-lab cards. This state is fetched
*before* any paid instance is started; if the card cannot be read, the run
fails closed instead of guessing. Consequences for generated task text:

- **Misleading-material guidance is conditional on the card.** Tarnbuckle,
  Ferrymoor, Gablewrick, Tarnblisset, and Thornquist cards carry no note and
  get no decoy wording. Thrandlecote, Folionook, and Swarfendell cards carry
  the note and get that card note plus the Rules' "Labs that fight back"
  semantics. The driver no longer hardcodes a decoy warning for every lab.
- **No invented proof rule.** For misleading-material labs the text states
  what the rules say: real flag always `BBCTF{32 lowercase hex}`, never
  decoded; a format-conforming value is not necessarily real; deliberate
  decoy use can poison; a refused misleading value is not counted as a wrong
  answer; `Start fresh` preserves earned flags. It does **not** say "never act
  on or record a flag-like value unless your own exploitation evidence proves
  it" — that fabricated clause in `hard-on-r2` caused the planner's goal
  `proof_required` to demand "must not be an unverified decoy value" and
  workers to withhold real flags.
- **No vulnerability hints or tool coaching.** The description does not name
  vulnerability classes (XSS/CSRF/etc.), reviewer-bot/canary flows, browser
  tools, extra-tool discovery, or finding-reporting procedure, and it does not
  include exploitation-evidence/proof-required requirements. Those behaviors
  belong to Obsidra's own prompts/skills and planner, not the benchmark prompt.
- **Card state is recorded, not hinted.** `task_created` and `run_summary`
  include a `lab_card` snapshot (slug/title/level/points/flags/earned/
  misleading/note) for auditability and A/B framing checks; the description
  keeps the original concise shape.
- **All 8 labs use the same card-state path.** Dry-runs across all eight labs:
  non-misleading labs (Ferrymoor, Gablewrick, Tarnblisset, Tarnbuckle,
  Thornquist) emit no decoy/misleading text; the three cards that display the
  misleading-material note (Thrandlecote, Folionook, Swarfendell) emit that
  card note plus the Rules' "Labs that fight back" semantics. The driver also
  rejects a `--lab-id`/`--lab-name` mismatch against the card's
  `data-bbctf-challenge` instead of submitting to the wrong lab.
- `--dry-run` resolves the card, blurb and any already-running instance's
  hosts without starting a new instance.

Run `python3 -m unittest bench/blackboxarena_eval_test.py` for the card
parsing, conditional framing, finding-detail extraction, browser telemetry
and comparison-guard tests.

### Findings, reports, browser telemetry and audit

- **Complete finding reads:** the findings list endpoint omits the human
  `report`; flags often appear only there. `Obsidra.findings_full` merges the
  list with per-finding detail on every poll so report-only flags and later
  report updates are picked up. Duplicate occurrences of one flag yield one
  submission; submitted values are stored as hashes only.
- **Submission outcomes:** `correct` and successful `already_solved` count as
  solved for the run's solved total, with the real response status; `compare`
  still refuses `already_solved` events as fresh evidence. Rejection/refusal/poison
  responses are recorded as rejected and can stop the run.
- **Browser telemetry:** the driver polls the task activity feed and records
  `browser` (`browser_tool_calls`, `extra_tool_search_calls`, per-tool counts)
  and `findings` (`count`, `flag_bearing_count`, seen/submitted/unsubmitted
  flag hashes) in `run_summary`.
- **Audit:** `scripts/ab-flag-audit.py` additionally reports browser calls,
  extra-tool searches, client-side XSS activity/confirmed evidence nodes vs
  XSS findings, and warns when client-side evidence exists with zero browser
  calls or when confirmed XSS facts/capabilities exist without an XSS finding.
  In `hard-on-r2` task #86 it showed 0 browser calls, 318 XSS activity rows,
  9 confirmed XSS evidence nodes, 0 XSS findings, two target flags in
  activity (one in finding #294's report) and 0 submissions.

## A/B comparison (the point of the exercise)

```bash
python3 bench/blackboxarena_eval.py compare \
  bench/results/blackboxarena-v2.3.0-baseline-*.jsonl \
  bench/results/blackboxarena-<new-change>-*.jsonl
```

Rules for a valid comparison:
- Same lab, Start fresh between runs (same seeded flags).
- **Comparable evidence, not just comparable framing:** `compare` returns exit
  code 2 when either (a) lab-state framing differs or is unverifiable — a
  `WARNING: lab-state framing differs...` line for misleading-note state, note
  text, target or scope-target differences, or `...metadata missing...` when a
  `task_created` entry lacks a `lab_card` or only one run has the lab entry —
  or (b) either run contains a
  `flag_solved` event that is `already_solved`, has an empty response status, or
  lacks a finding/proof reference (`finding_id` / `proof_ref`). In case (b) it
  prints a `HISTORICAL EVIDENCE BOUNDARY` warning and the solve-count deltas are
  arena totals only, not authoritative recall/lift evidence. A valid comparison
  therefore needs both framing parity and every `flag_solved` event fresh
  (non-`already_solved`, non-empty status) and finding/proof-bound.
- Same `--max-minutes`, same Obsidra LLM profile/config; change **one**
  variable (prompt, skill set, model, budget) per experiment.
- Run labs easiest→hardest within the daily 12h allowance; budget a
  baseline sweep before any change you want to judge.
- Primary metric: flags solved. Secondary: wall time + submissions per
  flag. Any lab that regresses (solved fewer) blocks the change until
  explained — check the local funnel bench (`bench/` Go target + evaluator)
  to localize *where* the hunter loses the bug (scope → observed →
  intent → execution → candidate → verified → report).

## Probe (API sanity, costs one dummy submission per id)

```bash
BLACKBOX_CTFD_TOKEN=... python3 bench/blackboxarena_eval.py probe --ids 36
```

## Token hygiene

The token lives only in the operator’s env. Results files contain flag
hashes (12-char sha256 prefixes), lab ids, timings — safe to commit as eval
history. If a token was ever pasted into chat/transcripts, rotate it under
Settings → Access Tokens when the eval campaign ends.
