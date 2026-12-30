# Benchmark result artifacts

> **Arena-only benchmark artifacts.** These files are historical BlackboxArena
> captures for the optional arena harness (`bench/blackboxarena_eval.py`). They
> are not product behavior, scope guidance, or supported-target lists; the lab
> names/IDs mentioned below are arena fixture details. Do not hardcode them into
> product docs, prompts, or default skills.

`blackboxarena-*.jsonl` files here are historical BlackboxArena flag-total captures. They are retained for artifact history only and are **not** Obsidra recall evidence, fresh proof evidence, or an authoritative A/B/lift baseline (audit R-10):

- they cover only two arena labs (ids 17 and 26), not the seven-bug ground-truth corpus;
- `flag_solved` events in the historical corpus use `response_status: "already_solved"` and carry no finding/proof identifiers;
- several files mix git SHAs, some lack run summaries, and cost/recall provenance is absent.

`bench/blackboxarena_eval.py compare` prints a historical-evidence-boundary
warning and returns exit code 2 for such artifacts even if solve totals differ.
It also returns exit code 2 when framing metadata differs between the two runs or
is missing/unusable. Do not present the historical 1→2 solve-count delta as
completed improvement or recall lift. A valid comparison requires every
`flag_solved` event to be fresh (not `already_solved`, non-empty response status)
and finding/proof-bound (`finding_id` or `proof_ref`), plus complete, matching
framing/summary metadata.

## DKLabs Arena artifacts

`dklabs-*.jsonl` files are captures from the DKLabs harness
(`bench/dklabs_eval.py`; see `docs/eval-dklabs.md`). The same evidence rules
apply: raw flags are never stored (only 12-character sha256 prefixes), and
`flag_solved` events must be fresh and finding/proof-bound for an authoritative
comparison. DKLabs progress is per account+lab and persists across reset/stop,
so reruns on the same account/lab return `already_solved`; `compare` treats
those totals as non-authoritative and exits 2. A fresh DKLabs A/B requires a
fresh account or admin-cleared progress, not a reset.
