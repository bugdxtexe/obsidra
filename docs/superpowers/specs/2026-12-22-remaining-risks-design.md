# Remaining risks: live effort=low proof, budget caps, other utility calls, drift persistence

Date: 2026-12-22. Follow-up to c6d9a74 / fbfe428.

## Evidence gathered (systematic-debugging Phase 1)

- Live cold-review call on finding #328 with the fixed reader (profile 379
  Fireworks, reasoning_effort max): `cold_validator` out 879 tokens
  (reasoning_tokens 648), stop end_turn, text 1091 chars -> verdict accept;
  `cold_owner` out 1006 (reasoning 862), text 655 chars -> accept;
  `cold_verified: true`. Before the fix the same call burned 1800/1600 tokens on
  reasoning with empty text. So the explicit `reasoning:{effort:"low"}` override
  works live on the Fireworks Responses wire.
- `/api/llm/test` for profile 379 passes: `agent.TestConnection` sends
  MaxTokens 8192, so 8192 is a verified-accepted output cap; 16000 was never
  verified against the provider's max-output limit.
- task 106 has two `task_scope` rows (target + estate host), so the traffic
  stats host filter is active there; without scope rows the old code counted
  every exchange since task start (other tasks' traffic included).

## Changes

- reviewer attempts: 6000 -> 8192 (within the verified cap), effort low.
- All other utility calls that used `Thinking:"disabled"` alone now also set
  `ReasoningEffort:"low"` (sidequestion summary, intercept judge, js_deep_re,
  program insights, rsi critic, task_goal_preview attempts + rules + rewrite,
  agent compaction, SDK compaction summarizer): on the Responses wire "disabled"
  only omits the field and the provider defaults to effort high.
- trafficTaskStats: return nil when the task has no scope hosts (omit the block
  instead of reporting unscoped numbers).
- agent trafficStats: persists a `state_drift` fact (subtype state_drift,
  signature + rows + summary) when the drift signature changes, so drift is
  durable beyond the graph_overview call; pure `driftSignature` tested.

## Not changed (data limitation)

- 404 share stays run-level: the activity feed carries no HTTP status and the
  traffic store has no intent attribution.
