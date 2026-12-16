# RSI edge classification

Status: **Slice 6 (US6) implemented** — schema v68 (`surface_access_state.edge_*` columns + `hypotheses.terminal_cause` extension).

`db.ClassifyEdge(EdgeInput{StatusCode, Headers, Body, Err, RetryAfter})` is deterministic and composes with the pre-existing `ClassifySurfaceAccess` (access state/challenge semantics are unchanged). `AssetStore.RecordSurfaceAccessEdge` persists the access state plus `edge_category`, `edge_cause`, `terminal_cause`, `next_action`, `rule_id`, `classified_at` in one upsert.

## Precedence and rules

| Observation | Category | Cause | Terminal cause | Next action | Rule id |
|---|---|---|---|---|---|
| HTTP 429 or any `Retry-After` header/value | `rate_limit` | `rate_limited` | `edge_rate_limited` | `backoff_retry` | `edge.rate_limit.http_429` / `edge.rate_limit.retry_after_header` |
| Timeout error text (`context deadline exceeded`, `i/o timeout`, `timeout`, `deadline exceeded`, `connection timed out`) or HTTP 408 | `timeout` | `timeout` | `edge_timeout` | `backoff_retry` | `edge.timeout.client_timeout` |
| Challenge/interstitial markers (`Just a moment`, `Attention Required`, `cf-chl`, `challenge-platform`, `captcha`, `verify you are human`, `checking your browser`, `ddos-guard`, `px-captcha`, `cf-mitigated: challenge`, `x-amzn-waf-action`) on 403/503/200 | `challenge` | `challenge_interstitial` | `edge_challenge` | `human_handoff` | `edge.challenge.interstitial_marker` |
| HTTP 403 with WAF block markers (`request blocked`, `access denied`, `web application firewall`, vendor names, `cf-ray`, `cf-mitigated`, `server: cloudflare`, `x-sucuri-id`) | `waf_block` | `waf_403_block` | `edge_waf_block` | `stop_or_recon` | `edge.waf.block_403` |
| HTTP 403 without markers | `ambiguous` | `unclassified_403` | `edge_ambiguous` | `manual_review` | `edge.ambiguous.403` (ambiguous=true) |
| HTTP 401 | `auth` | `auth_expired` | `auth_expired` | `reauthenticate` | `edge.auth.401` |
| HTTP 502/503/504 | `gateway_error` | `gateway_5xx` | `edge_gateway_error` | `retry_with_backoff` | `edge.gateway.5xx` |
| HTTP 2xx with soft-404/decoy markers (`page not found`, `404 not found`, `does not exist`, `cannot be found`, `404 error`, etc.) | `soft_404` | `decoy_soft_404` | `edge_soft_404` | `compare_control` | `edge.soft404.marker_200` |
| Other HTTP 2xx | `genuine` | `genuine_response` | `genuine` | `continue` | `edge.genuine.2xx` |
| Other 4xx / 5xx / unclassified | `ambiguous` | `unclassified_4xx` / `unclassified_5xx` / `unclassified` | `edge_ambiguous` | `manual_review` | `edge.ambiguous.*` (ambiguous=true) |

Ambiguity is explicit (`Ambiguous=true` + `ambiguous` category) rather than guessed into a decisive bucket.

## Terminal causes and hypothesis close paths

`hypotheses.terminal_cause` now accepts the edge terminal causes plus legacy values: `clean_negative`, `waf_filtered`, `auth_expired`, `rate_limited`, `tool_error`, `budget_exhausted`, `finding_filed`, `edge_rate_limited`, `edge_challenge`, `edge_soft_404`, `edge_waf_block`, `edge_gateway_error`, `edge_timeout`, `edge_ambiguous`, `genuine`. Blocking edge causes (`edge_rate_limited`, `edge_challenge`, `edge_soft_404`, `edge_waf_block`, `edge_gateway_error`, `edge_timeout`, `edge_ambiguous`) map to hypothesis state `blocked` (not `refuted`, so canonical coordinates are not marked tested); legacy `clean_negative` remains `refuted`. The planner `upsert_hypothesis` tool enum matches the widened set; unknown causes are refused.

## Operator API

`GET /api/rsi/edge/stats?task_id=&since=&limit=` returns `{"categories":[{"category","count","causes":{...},"next_actions":{...},"rule_ids":{...}}]}` newest-classified aggregates, task-scoped when `task_id` is provided.

## Compatibility

Existing `ClassifySurfaceAccess` results/states are preserved; legacy `surface_access_state` rows keep empty edge columns; existing `hypotheses.terminal_cause` values and close-state rules are unchanged. The classifier makes no network calls and is pure/deterministic.
