import type { LogLine } from "./types";

/**
 * Log buffer merging against the server's own cursors (FE-7).
 *
 * The backend /api/logs/stream is seq-based and /api/logs/history pages by
 * db_id (before=<db_id>). Both cursors are server-assigned, so lines keep
 * their real seq/db_id end-to-end — the loader never renumbers rows (the old
 * code invented negative seqs for older pages, which broke dedup whenever a
 * live replay overlapped a history page).
 *
 * Identity: db_id when the server persisted the line, else seq. A reconnect
 * replay of the live ring therefore dedups against DB-restored rows.
 */
export function logLineKey(line: LogLine): string {
  return line.db_id ? `db:${line.db_id}` : `seq:${line.seq}`;
}

/** Smallest db_id in the buffer — the before= cursor for the next older page. 0 when unknown. */
export function oldestDbCursor(lines: readonly LogLine[]): number {
  let min = 0;
  for (const line of lines) {
    if (line.db_id && (min === 0 || line.db_id < min)) min = line.db_id;
  }
  return min;
}

function orderValue(line: LogLine): number {
  return line.db_id ?? line.seq;
}

/**
 * Append one live line. Returns the same array (referentially) when the
 * identity is already buffered, so replayed frames cause no re-render.
 */
export function appendLogLine(current: readonly LogLine[], line: LogLine, max = 3000): LogLine[] {
  const key = logLineKey(line);
  if (current.some((existing) => logLineKey(existing) === key)) return current as LogLine[];
  const next = [...current, line];
  return next.length > max ? next.slice(next.length - max) : next;
}

/**
 * Prepend one older history page (server order is not trusted; the page is
 * sorted ascending by db_id/seq first). Overlaps with lines already shown
 * are dropped. Server seqs/db_ids are preserved exactly as sent.
 */
export function prependLogPage(current: readonly LogLine[], page: readonly LogLine[], max = 5000): LogLine[] {
  if (page.length === 0) return current as LogLine[];
  const seen = new Set(current.map(logLineKey));
  const older = [...page].sort((a, b) => orderValue(a) - orderValue(b)).filter((line) => !seen.has(logLineKey(line)));
  const merged = [...older, ...current];
  return merged.length > max ? merged.slice(merged.length - max) : merged;
}
