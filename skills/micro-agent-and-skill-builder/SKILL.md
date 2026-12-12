---
name: micro-agent-and-skill-builder
description: Use when building or fixing an AI agent, skill, scraper, fuzzer, or automation for security testing or research, or when agent or tool output is generic, expensive, or untrustworthy.
category: methodology
depends_on: []
---

# Micro-Agent & Skill Builder

## Overview
Don't ask one model to "hack this site". Decompose into narrow agents with tiny input/output surfaces, grade them deterministically, keep a human in the loop, and give every skill a fallback ladder so failure never stops the run.
Fidelity: faithful core = Haddix Ep.102 decomposition/oracles + Ep.166 skill-ify test/fallback ladders/dual-track + Gardner per-target scripts; safety rules below are analyst-prescribed applications of Ep.166's own guardrails.

## When NOT to use
When the Ep.166 test (below) says the model already does the task well in context — just prompt it; do not build an agent/skill. Also not for genuinely holistic synthesis: keep the human as integrator and use agents only for classified evidence supply.

## Skill-ify only when (Ep.166 test)
- Model lacks private facts (setup, scope/policy pointers, note destinations), OR
- Many valid methods exist and you need one specific auditable way (e.g. force visible proxy for co-hacking/screenshots), OR
- Knowledge is secret/gated (personal gadget lists, non-public techniques, tool *pointers* — see safety rule).
If the model already does it well in context, just prompt it — rigid skills tunnel-vision and can lower quality. You guide/equip models; you do not "train" them. "Prompt-only" is a valid, recorded outcome of this test.

## Architecture rules
1. **Narrow first:** one request/parameter/restriction in; one checkable signal out (a header, a status, a marker). Widen only after reliability.
2. **Pipeline:** parse inputs → classify (pack operationalisation [transfer] of "statistically relevant" classes: input-type frequency in proxy/traffic log) → specialist executes → cheap parser judges → human decides. Separate parse/fuzz/manual workflows.
3. **Deterministic grading (owned here):** pre-declared trigger signature; status/regex or generated boolean-checker code; unique key per generated request. Generator never grades itself unchecked. Other skills point here instead of restating machinery.
4. **Fallback ladder:** preferred path → primitive/library path → direct API (general A/B/C pattern confirmed in Ep.166; the specific Kaido tier mapping was a host observation whose mechanism the guest disputed — do not cite it as coded architecture). Plus closing caveat in every skill spec (source-recommended; this pack makes it mandatory [pack rule]): "don't be cornered by this skill; if it fails, explore creatively and try harder" — bounded by scope/safety gates.
5. **Frontmatter triggers:** description = when-to-use symptoms/boundaries only (no process summary agents will shortcut from); body = the process.
6. **Scope-loaded context — references only [pack safety rule, deliberately reversing Ep.166 source practice of embedding tool tokens in skills]:** inject *pointers* (scope-file paths, env/vault variable names, note-store paths, prior-report locations) that a **local** runner resolves. **Never secret values** in skills, prompts, notes stores, or cloud-model context. Assume anything sent to a cloud model leaks: redact (local) → draft (cloud) → restore (local-only mapping) for confirmed-vuln/PII content. Crown-jewel stores (email, password manager, credential vaults) excluded from agent access entirely.
7. **Notes funnel:** notes→leads→gadgets→findings→reports in a declared store, note-keeping from minute zero. Validator *brief* format is owned here (FP classes + golden examples, sceptical posture); validator *sign-off* is owned by `cargo-cult-validation` — one gate, two parts, no parallel validator.
8. **Dual-track test new workflows:** deterministic hardcoded run (coverage) vs free-roam run (discovery); compare tried-lists *with context intact*; fold discoveries back into the deterministic track.

## Cost & safety discipline
Narrowness is the cost control — shrink scope before downgrading models; route by job (analysis/code/search) and re-benchmark instead of trusting reputation. Cap parallel subagents **per-run in the brief** (pack defaults [transfer] within Ep.166's stated range: ≤3 short-running, ≤2 overnight — compaction lockup risk). Before replaying regression batteries on "resolved" fixes, re-confirm the program permits retesting [pack safety addition, not in Ep.102].

## Per-target over platform
Build a small helper library + individual script per target (its login/chunk/regex structure); generic platforms lose. Pair filing with a predicted-fix regression battery (lazy regex/WAF → pre-built bypass family, unique-keyed, deterministically graded, replayed on "resolved" where permitted).

## Red flags
Holistic mega-prompts · architecture worship over prompt/context quality · full-response LLM judging per item · skill stuffing · trusting "done" from an unwatched free-roam · blended/inflated reports (bug-blending, threat-model word salad) · secrets embedded in skills/prompts/"mission creds"

## Output required
Per agent: input/output contract · deterministic grader signature + golden cases it passes · tried-list/notes file · validator verdict (per `cargo-cult-validation`). **No artifact, no "done".**

Fallback: if narrowing makes the task impossible (genuinely holistic reasoning required), keep the human as integrator: agents supply classified evidence with know/prove/suggest separation; the human synthesises.
