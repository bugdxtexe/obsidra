# RSI fixture suites

Synthetic, offline benchmark suites for shadow strategy evaluation (`001-rsi-remaining-backlog`, US2).

- `rsi-fixture-suite/manifest.json` declares `suite_key`, `suite_version`, `fixture_version`, positive/negative/control cases with expected outcomes and falsifiers, seeded bugs, evaluator defaults, and deterministic verdict thresholds.
- `rsi-fixture-suite/fixtures/` holds synthetic reference artifacts: `fixture-transcript.jsonl` (baseline/candidate outputs with structured proof evidence metadata), `sample-benchmark-report.json` (a canonical `obsidra.bench-report/1` envelope whose nested metrics are generated exactly from this suite's fixture-runner output and carry a placeholder subject digest until bound to a candidate), and reserved sentinel values for absence tests.
- Everything here is synthetic (`*.example.test`, placeholder tokens). Do **not** add live target traffic, real credentials, captured reports, or customer data. Fixture-runner results remain synthetic smoke diagnostics and cannot justify strategy promotion.
- Evaluations using this suite run offline with the fixture provider and must make no network requests to targets.
