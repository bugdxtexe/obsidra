# DKLabs Arena eval — measuring hunter improvements

> **Arena-only evaluation doc.** This page describes the optional DKLabs
> benchmark harness (`bench/dklabs_eval.py`) and its lab fixtures. It is not
> product behavior, scope guidance, or a list of supported targets; the lab
> names and slugs below are benchmark-specific details. Do not hardcode them
> into product docs, prompts, or default skills.

Purpose: know, on numbers, whether a hunter change made Obsidra **better or
worse**, instead of arguing from vibes. Driver: `bench/dklabs_eval.py`
(stdlib Python). Platform docs: <https://arena.dk95.org:8443/docs> — the public
host uses a self-signed certificate, so this harness needs
`DKLABS_INSECURE=1` or `--insecure` (do not disable TLS verification globally).

## The arena in one paragraph

110 labs × 4 sequential flags (440 total), flag format `DKCTF{...}`. Medium
labs pay 150 points per flag; hard labs pay 250. As of the 2026-12-30 catalog:
35 medium and 75 hard labs, 96,000 possible points. The catalog is dynamic;
the driver reads `/labs` and never hardcodes lab names or a lab list. Every
account has its own flag seed per account+lab. Each instance runs for 90
minutes, can be extended by 30 minutes when 60 minutes or less remain, and is
capped at 4 hours total runtime. Default concurrency is 2 running labs per
account (the live `/me` also reports the platform-wide cap). A deploy reuses
the account's existing instance for that lab unless `--fresh` is used and the
account has the admin-granted `allow_multi` permission.

Every running instance exposes three URLs:

- `url` — the public lab URL (`http://<16hex>.arena.dk95.org:8080`);
- `vhost_url` — the vhost form (usually the same as `url`);
- `raw_url` — `http://arena.dk95.org:<port>`, with no reverse proxy.

`raw_url` is required by some labs (Host-header logins, path canonicalisation,
raw-socket desync, byte oracles). The driver adds `url`, `vhost_url` and
`raw_url` to the Obsidra task scope. `direct_url` is a private container
address and is deliberately not added.

## Roles split (by design)

- **Human:** supply a DKLabs access token in `DKLABS_TOKEN`, keep it out of
  the repo, and provide an Obsidra login (`OBSIDRA_USER` /
  `OBSIDRA_PASSWORD`). No browser cookie or CSRF token is needed: DKLabs uses
  a bearer-token Agent API.
- **Driver:** validates the token and Obsidra login before deploying, starts or
  reuses the lab instance, reads lab metadata/status, creates the Obsidra task
  with the target URLs + app intel + concise rules, polls findings (including
  per-finding detail) and task activity, submits format-valid `DKCTF` values
  at most once per flag, auto-extends after 60 minutes while fewer than 4 flags
  are solved, records everything, pauses the task at the end, and stops the
  instance automatically after all 4 flags (or with `--stop-after`).
- **Obsidra:** does all attacking. The driver never scrapes lab pages and
  never submits values from the lab UI; only agent-produced findings or
  activity can become submissions.

## Run protocol (one lab)

```bash
# Token: DKLabs → Tokens page (or signup/login response). Keep it in env only,
# never commit it. Rotate it after eval sessions if it was ever shared.
export DKLABS_TOKEN=...
export OBSIDRA_USER=admin OBSIDRA_PASSWORD=...
export DKLABS_INSECURE=1          # self-signed arena certificate

# Sanity check: token, catalog count, and optional lab status. No submissions.
python3 bench/dklabs_eval.py probe
python3 bench/dklabs_eval.py probe --lab quarryside

# Pick a lab dynamically from the live catalog.
python3 bench/dklabs_eval.py labs --difficulty medium

# Inspect the exact task payload without deploying or creating an Obsidra task.
python3 bench/dklabs_eval.py run --lab quarryside --dry-run

# Run it. The driver deploys/reuses the instance itself.
python3 bench/dklabs_eval.py run \
  --lab quarryside --version-label baseline-v1
```

`--dry-run` never deploys. If a matching instance is already running it uses
that instance's URLs; otherwise it prints a placeholder target so the payload
can still be reviewed. `--target` overrides the primary target, and
`--also-host` adds extra in-scope URLs. `--no-auto-start` refuses to deploy
and uses an already-running instance or `--target`.

The default measurement window is **4 hours** (`--max-minutes 240`,
`--grace-minutes 0`). Past the soft cap the driver continues only while
candidate flags or task activity are fresh, up to `--grace-minutes`.

Auto-extend is deliberately gated: the driver waits until the instance reaches
the 60-minute mark (TTL down to 30 minutes) and only extends by 30 minutes if
fewer than 4 flags are solved. It repeats in 30-minute steps as the remaining
TTL drops back to 30 minutes, up to the platform's 4-hour runtime cap.
`--no-auto-extend` disables it. When all 4 flags are solved, the driver stops
the instance automatically; `--keep-instance` keeps it running for inspection.
`--stop-after` stops the instance at any run end (including a 4-hour cap or
partial run), and `--stop-after-flags` / `--flag-idle-minutes` can cap spend on
a partial run.

Results append to `bench/results/dklabs-<label>-<ts>.jsonl`. Raw flags are
never stored: events carry a 12-character sha256 prefix. The driver records
`task_created`, `flag_solved`, `flag_rejected`, `flag_out_of_order`,
`instance_extend`, `instance_lost`, `task_pause_requested`, and
`instance_stop_requested`, and `run_summary` events.

## Task payload and scope

The task description is built from live metadata, not from a hardcoded lab
list:

- `Target: <url>` plus labeled `Vhost URL:` / `Raw URL:` lines for distinct
  instance URLs;
- `App intel: <lab description>` from `/labs`;
- concise arena rules (attack only this instance, no denial of service, do not
  attack the arena platform or other players, flags are earned in order, never
  submit another player's flags, back off on 429);
- `Flag format: DKCTF{...}` and `This lab has 4 flags.`

It contains no vulnerability hints, exploit-class names, tool coaching, or
invented proof requirements. The planner decomposes the goal itself.

## Findings, submissions, and telemetry

- **Complete finding reads:** the findings list omits the human `report`; the
  driver merges per-finding detail on every poll so report-only flags and
  later report updates are picked up. Duplicate occurrences of one flag yield
  one submission.
- **Activity-only candidates:** a flag a worker proved but never promoted into
  a finding is also collected from the task activity feed. Activity-only
  captures get an `activity:<id>` proof reference; finding captures get
  `finding_id` and `finding:<id>`.
- **Submission outcomes:** `ok` and `already_solved` count toward the run's
  solved total. `wrong` is recorded as rejected. `out_of_order` is recorded
  separately and retried after the next rung is solved, because DKLabs flags
  are sequential.
- **Pacing:** submissions are paced by `--submit-interval` (default 7s). A
  platform 429 is surfaced; the driver does not blindly replay deploys or
  submissions.
- **Browser telemetry:** the driver records `browser_tool_calls`,
  `extra_tool_search_calls`, and per-tool counts from the activity feed in
  `run_summary`.
- **Raw-flag hygiene:** only hashes are written to results. Rejection messages
  are scrubbed for `DKCTF{...}` tokens before recording.

## A/B comparison (the point of the exercise)

```bash
python3 bench/dklabs_eval.py compare \
  bench/results/dklabs-baseline-v1-*.jsonl \
  bench/results/dklabs-<new-change>-*.jsonl
```

Rules for a valid comparison:

- Same lab, same Obsidra LLM profile/config, same `--max-minutes`, and change
  **one** variable (prompt, skill set, model, budget) per experiment.
- **Fresh evidence is required.** `compare` returns exit code 2 when a
  `flag_solved` event is `already_solved`, has an empty response status, or
  lacks a finding/proof reference. It prints a `HISTORICAL EVIDENCE BOUNDARY`
  warning; solve-count deltas are then arena totals only, not authoritative
  recall/lift evidence.
- **Framing must match.** `compare` also returns exit code 2 when lab
  difficulty/points/flag-count/description or target/targets differ, or when
  `task_created` framing metadata is missing from one run.
- **Important DKLabs difference from bbarena:** DKLabs flags are per
  account+lab and solved progress persists across reset and stop. There is no
  `Start fresh` that reissues the same flags while clearing progress for a
  normal user. A rerun on the same account+lab will return `already_solved`
  and is **not** fresh evidence. For a fresh baseline, use a fresh account or
  have an admin clear that account's progress (`POST
  /api/v1/admin/users/<username>/clear-progress`) between runs. Do not cite
  `already_solved` totals as improvement.

Primary metric: flags solved. Secondary: wall time and submission attempts per
flag. Any lab that regresses (solved fewer) blocks the change until explained.

## Lifecycle commands

```bash
python3 bench/dklabs_eval.py labs [--difficulty medium|hard] [--limit N] [--json]
python3 bench/dklabs_eval.py status --lab <slug>
python3 bench/dklabs_eval.py deploy --lab <slug> [--fresh]   # alias: start
python3 bench/dklabs_eval.py extend --lab <slug> [--instance ID]
python3 bench/dklabs_eval.py stop --lab <slug> [--instance ID]
python3 bench/dklabs_eval.py reset --lab <slug>
python3 bench/dklabs_eval.py probe [--lab <slug>]
```

All lifecycle commands use the same bearer token and accept `--base-url`,
`--insecure`, and `--ca-cert`. The token is never printed by the CLI.

## Tests

```bash
python3 -m unittest bench/dklabs_eval_test.py
```

Coverage includes bearer auth and TLS handling, raw/vhost URL scope and
dedupe, placeholder-safe `DKCTF` extraction, finding/report-only and
activity-only captures, out-of-order retry, instance loss, comparison framing,
and the `already_solved` evidence boundary.

## Token hygiene

The token lives only in the operator's environment. Results contain hashed
flags, lab slugs, timings, and target URLs — safe to commit as eval history.
If a token was ever pasted into chat or transcripts, rotate it on the Tokens
page when the eval campaign ends. `DKLABS_INSECURE=1` is scoped to this
self-signed lab endpoint; do not use it as a global TLS setting.
