---
name: secondary-context-mapper
description: Use when an in-scope app's route may be reverse-proxied to a different internal service/auth context, a response leaks an internal call or key, or authorisation may check one parsed value while another is used — with owned accounts on both sides. Plain SSRF → hunt-ssrf; plain file-read → hunt-lfi; script execution → hunt-xss.
category: methodology
depends_on: []
---

# Secondary-Context Mapper

> **Legal banner (mandatory):** Legal risk is real and unresolved; **good faith is not a guaranteed shield and not a legal safe harbour**; laws differ by jurisdiction. Nothing here is legal advice or an instruction to test out-of-scope systems. In-scope, owned accounts only.

## Overview
Map front-end route → proxy hop → internal service → answering auth context, then test the seams where context changes. Includes not-self-call verification, leaked-internal-call recognition, checked-vs-used differentials, and a gadget ledger. Payload depth stays with `hunt-lfi` (traversal/file-read), `hunt-ssrf` (server-fetch/OOB proof), `hunt-xss` (script proof) — this skill owns only the context-mapping entry moves.
Fidelity: faithful core = Curry Ep.65 secondary-context method [73:06–113:37]; intuition bounds follow `developer-psychology-hunting` (recorded-and-scored predictions), with the episode's five-day hump [89:19] retained only as a reported heuristic in the fidelity note below.

## When NOT to use
- Out-of-scope/unowned assets, dev/non-prod not explicitly listed, or any test needing a third-party account — hard stop; ask the programme in writing or walk away.
- Programme forbids the probe class (e.g. brute-force discouraged): do not use this skill to rationalise it.
- No seam evidence (no proxy/service split indicated): there is no second context to map.
- Plain SSRF/LFI/XSS payload depth → hand off to `hunt-ssrf` / `hunt-lfi` / `hunt-xss`.

## Core procedure
1. **Gate:** written scope + own accounts (≥2 for differentials) + stop rules recorded; dev→prod checks only if *both* environments are in scope and both accounts are yours.
2. **Map contexts:** front-end route → proxy → internal service → auth context; mark seams. Seed guesses from front-end naming conventions (account vs account ID, casing, `v1/v2`) [81:12].
3. **Reproduce the documented flow** with your own account/keys until you know what the developer must be reading; identify the single trusted input [85:16–89:19].
4. **Replace one input with your own test data** (your JSON/URL/IDs); observe whether the app acts on it with its own authority. Own host first, supplied URL second (Vercel shape) [85:16–93:21].
5. **Probe the seam** (authorised endpoints, own accounts): plain probes first, then encoding enumeration where permitted/needed — payload tables live in `hunt-lfi`/`hunt-ssrf`; record which encodings were tried *at this seam* [105:31–113:37].
6. **Verify not-self-call:** prove the response is not your own normal API request condensed back — a different context/service is the finding [81:12]. Note any leaked internal call/key and what context it confers (own/org-internal material only; never use a third party's key) [77:08].
7. **Checked-vs-used differentials (own A/B accounts):** parseInt-prefix split, GET/POST placement split, signed-vs-fetched URL split; log checked value beside used value [93:21–105:31].
8. **Catalogue gadgets + disclose:** post anything interesting (route, JS, why-it-matters) to the searchable collaboration catalogue; route blockers to skill owners with one specific question, absorb, credit [52:46–56:50]. Harvest partial gadgets as payoffs/chain links [44:38]. Disclose immediately with fix guidance; money-movement primitives: stop at minimum proof on your own account, never withdraw, report and keep communicating [12:11].

## Red flags
- Celebrating a traversal that merely re-calls your own endpoint (skip step 6 = artefact risk)
- Treating a leaked key as a finding without proving the context switch it enables
- Testing dev→prod mapping where only one environment is in scope
- "Good intent" invoked as permission; brute-forcing against an explicit programme rule

## Output required
Context map (route→proxy→internal→auth, seams marked) · documented-flow note (trusted input replaced, own data only) · probe log (encodings tried at seam + responses) · not-self-call verification or honest negative · differential table (checked vs used; GET vs POST winner) · gadget-ledger entries · disclosure-ready report or written kill decision. No gadget ledger, no completion claim.

Fallback: blind seams (no leaked responses) → build a per-target mind map of conditionals from differential behavioural probing and log negatives [77:08]; encoding ladder plain → whitespace/tab → `%00–%FF` → interleavings → Unicode look-alikes, recording negatives. Intuition bound [pack rule]: trust seam guesses only where your predictions were repeatedly recorded and scored in this target's stable behaviour; the five-day hump [89:19] (chain: Curry relaying Justin quoting Frans Rosen) is a reported heuristic, not a threshold. Don't be cornered by this skill — depart explicitly, logged, inside the legal banner + Gate above.
