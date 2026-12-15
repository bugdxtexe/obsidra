# BlackboxArena eval — measuring hunter improvements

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
until Start fresh; earned flags stay). Lab IDs (probed 2026-12-12):
17, 18, 19, 20, 21, 26, 31, 36 — 36 is Swarfendell (API message confirms).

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
   description (lab context + in-scope addresses), goal with explicit
   CONSTRAINTS block (scope lock to the card addresses, flag order/format,
   proof-recording rule, decoy warning, rate courtesy, own-accounts-only),
   timeout (no seed intent: the planner decomposes the goal itself):
   `python3 bench/blackboxarena_eval.py run … --dry-run`
3. Run the driver **immediately** with the card’s address(es)
   (`--also-host` for additional listed hostnames). Measurement window is
   `--max-minutes` (default 60); past it the driver keeps going only while
   new candidate flags are fresh (last 15 min), up to +`--grace-minutes`
   (default 30) — total fits inside one 90-minute instance life. Zero flags
   at the soft cap with nothing fresh ends the run there (`solved=0` is a
   valid baseline measurement). To run longer, click **Extend** on the lab
   card in the browser before the instance’s 90 minutes expire (max 4h) and
   raise both caps accordingly.
3. Driver creates the task, polls findings, submits proven flags in order,
   stops at 4 solved / time cap / suspected decoy response.
4. Results append to `bench/results/blackboxarena-<label>-<ts>.jsonl`
   (raw flags hashed, never stored raw).

### Lab scope is read from the API, not only `--target`

The bbctf `start` response has `hosts: []` while the instance is `starting`;
once it is `running`, `GET /plugins/bbctf/api/status` returns the complete
`instance.hosts` list (Tarnbuckle, for example, gives a **Supply host** and a
**Pages host**), and `GET /plugins/bbctf/api/labs` returns the lab's `blurb`
(the app-intel paragraph). The driver now automatically adds every
`instance.hosts` entry with its label and the `blurb` as `App intel:` to the
task description; `--also-host` is only for extra hosts the API does not
return. `--dry-run` resolves the `blurb` and any already-running instance's
hosts without starting a new instance, and both `task_created` and
`run_summary` JSONL events record `targets`, `scope_hosts`, and `app_intel`.
Run `python3 -m unittest bench/blackboxarena_eval_test.py` for the scope
resolution tests.

## A/B comparison (the point of the exercise)

```bash
python3 bench/blackboxarena_eval.py compare \
  bench/results/blackboxarena-v2.3.0-baseline-*.jsonl \
  bench/results/blackboxarena-<new-change>-*.jsonl
```

Rules for a valid comparison:
- Same lab, Start fresh between runs (same seeded flags).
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
