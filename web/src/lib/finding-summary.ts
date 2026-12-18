export interface FindingSummaryRow {
  status?: string;
  severity?: string;
  ts?: string;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

/** Only triage-confirmed rows are "findings" in summary counts and feeds. */
export function filterConfirmedFindings<T extends { status?: string }>(rows: readonly T[]): T[] {
  return rows.filter((row) => row.status === "confirmed");
}

export function countFindingsBySeverity(rows: readonly { severity?: string }[]): SeverityCounts {
  const out: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const row of rows) {
    const key = row.severity as keyof SeverityCounts | undefined;
    if (key && key in out) out[key] += 1;
  }
  return out;
}

/** Confirmed findings sorted newest-first, capped for a summary panel. */
export function recentConfirmedFindings<T extends FindingSummaryRow>(rows: readonly T[], limit: number): T[] {
  return filterConfirmedFindings(rows)
    .sort((a, b) => Date.parse(b.ts ?? "") - Date.parse(a.ts ?? ""))
    .slice(0, Math.max(0, limit));
}
