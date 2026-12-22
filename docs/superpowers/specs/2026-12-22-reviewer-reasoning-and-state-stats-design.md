# Reviewer reasoning-effort override + per-intent/HTTP traffic stats + state drift

Date: 2026-12-22. Status: implemented (systematic-debugging follow-up to 6315b46).

## Root causes

1. **Reviewer reasoning burn.** `Thinking: "disabled"` in the OpenAI Responses
   provider only omits the `reasoning` field. Fireworks then defaults
   `reasoning.effort` to `high`: raw response of llm_records 75506 shows
   `reasoning:{effort:high}`, `output_tokens_details.reasoning_tokens: 5000`,
   `text_tokens: null`, 0 output items, `incomplete_details.reason= max_output_tokens`.
   The reviewer attempts were 5000 then 3000 tokens (retry LOWERED the budget),
   so every task-106 reviewer call ended with empty text. Same risk for the
   cold reader (fixed only by raising budgets to 3600 -> 8192).
2. **No per-intent effort stats** in graph_overview: the planner could not see
   that single intents burned 100-150 tool calls on enumeration.
3. **No automated state drift**: the traffic store holds every GET response,
   but nothing compared bodies over time, so workers' mutations were invisible
   to the planner until someone re-read a resource.

## Fixes

- `llm.CompletionRequest.ReasoningEffort` (per-request override):
  - openai-responses: sends `reasoning:{effort:<override>}` even when
    `Thinking:"disabled"` (override is more specific than the disable flag);
    without an override behaviour is unchanged (disabled omits, else config).
  - openai chat: `reasoning_effort` = override or config.
  - reviewer: `ReasoningEffort:"low"`, attempts 8000 -> 16000 (retry raises).
  - cold reader: `ReasoningEffort:"low"` on both attempts.
- `agent/intent_stats.go`: `summarizeIntentStats` (pure) + `intentActivityStats`
  (SQL over `activity`): per-intent tool calls (Bash / http_request / other),
  errors, tokens; `heavy_intents` (>= 80 calls). Injected as `intent_stats`.
- `server/traffic_stats.go`: `trafficTaskStats(pg, tr, taskID)` — run-level
  status counts (2xx/404/401-403/5xx, 404 share, distinct templates) and
  `state_drift` (`summarizeDrift`: GET 200 response bodies hashed per URL
  template; templates with >1 distinct body). Wired via the
  `SetTrafficStats`/`SetDefaultTrafficStats` seam next to the traffic URL
  resolver; injected as `http_traffic` in graph_overview.

## Tests

third_party/obsidra-sdk/llm/reasoning_effort_override_test.go (4 tests),
server/reviewer_test.go `TestReviewerAttemptsEscalateBudgetAndAskLowReasoningEffort`,
server/cold_review_test.go (asserts ReasoningEffort low),
agent/intent_stats_test.go, server/traffic_stats_test.go.
