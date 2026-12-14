# CTBB playbooks (bug-bounty tips, recon, program/asset selection)

Distilled from the Critical Thinking – Bug Bounty Podcast corpus:

- **Corpus:** 206 catalog entries (episodes 1–203 + live specials); **168 full transcripts** read end-to-end (~2.29M words) plus **38 audio-only/show-notes-only** entries covered from show notes/metadata (no audio transcription).
- **Reader notes:** `/tmp/ctbb/notes/R1.md`–`R8.md` (~136k words; every transcript slice read sequentially).
- **Caveats:** episode/guest attribution follows the notes; quotes were not independently re-verified against raw transcripts; audio-only episodes are covered from show notes only.

## Playbooks

| File | Rules | Groups | Unique episodes cited |
|---|---:|---|---:|
| [tips.md](tips.md) | 55 | auth/session, access control/IDOR, logic/race/state, injection, chaining, validation/evidence/triage, reporting | 85 |
| [recon.md](recon.md) | 49 | surface discovery, JS/API mining, auth/session surfaces, hidden/legacy/cloud, prioritization, stop conditions | 96 |
| [prioritization.md](prioritization.md) | 42 | program selection, asset/surface selection, timeboxing/pivot/drop, portfolio, class→target pairing | 81 |

Union: **142 unique episodes** cited across the three playbooks; each file ends with "highest-leverage" lists, traps/time sinks, and gaps vs the retained Obsidra skills.

## How these are used

- Retained in the active skill library via the methodology/recon/prioritization skills (per-class playbooks were removed); these files are the source material for folding concrete CTBB rules into `hunting-decision-logic`, `recon-plan`, `asset-prioritization`, `program-intelligence`, and `program-portfolio-triage`.
- They also supply the substantive lens for Dreamer tuning: blindspots should target coverage / classes / identity / triage / goal-risk on the target, not record-integrity or bookkeeping meta.
