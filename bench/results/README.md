# Benchmark result artifacts

`blackboxarena-*.jsonl` files here are historical BlackboxArena flag-total captures. They are retained for artifact history only and are **not** Obsidra recall evidence, fresh proof evidence, or an authoritative A/B/lift baseline (audit R-10):

- they cover only Ferrymoor (lab 17) and Tarnbuckle (lab 26), not the seven-bug ground-truth corpus;
- `flag_solved` events in the historical corpus use `response_status: "already_solved"` and carry no finding/proof identifiers;
- several files mix git SHAs, some lack run summaries, and cost/recall provenance is absent.

`bench/blackboxarena_eval.py compare` prints a historical-evidence-boundary warning and returns non-zero for such artifacts even if solve totals differ. Do not present the historical 1→2 solve-count delta as completed improvement or recall lift. Fresh comparisons require a finding/proof-bound `flag_solved` event and complete framing/summary metadata.
