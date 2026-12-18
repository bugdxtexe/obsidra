import { countFindingsBySeverity, filterConfirmedFindings, recentConfirmedFindings } from "./finding-summary.ts";
import assert from "node:assert/strict";
import test from "node:test";

const rows = [
  { id: "1", status: "confirmed", severity: "high", ts: "2026-12-18T10:00:00Z" },
  { id: "2", status: "needs_evidence", severity: "critical", ts: "2026-12-18T12:00:00Z" },
  { id: "3", status: "quarantined", severity: "medium", ts: "2026-12-18T11:00:00Z" },
  { id: "4", status: "confirmed", severity: "low", ts: "2026-12-18T09:00:00Z" },
  { id: "5", status: "confirmed", severity: "high", ts: "2026-12-18T13:00:00Z" },
];

test("confirmed filtering excludes pending, needs-evidence, quarantined and duplicate rows", () => {
  assert.deepEqual(
    filterConfirmedFindings(rows).map((row) => row.id),
    ["1", "4", "5"],
  );
});

test("severity counts follow the rows they are given", () => {
  assert.deepEqual(countFindingsBySeverity(filterConfirmedFindings(rows)), {
    critical: 0,
    high: 2,
    medium: 0,
    low: 1,
  });
});

test("recent confirmed findings sorts newest-first without mutating the source", () => {
  const before = rows.map((row) => row.id);
  assert.deepEqual(
    recentConfirmedFindings(rows, 2).map((row) => row.id),
    ["5", "1"],
  );
  assert.deepEqual(
    rows.map((row) => row.id),
    before,
  );
});
