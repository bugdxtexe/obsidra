"use client";

import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

export interface CapabilityTrendPoint {
  label: string;
  findings: number;
  tasks: number;
  lessons: number;
}

// T121: capability trend chart over recent snapshots. Purely presentational and
// advisory: callers pass already-mapped snapshot metrics; empty data renders an
// explicit empty state rather than a misleading zero line.
export default function EvolutionCapabilityTrend({ points }: { points: CapabilityTrendPoint[] }) {
  if (!points.length) {
    return <div className="text-muted-foreground text-xs">No capability snapshots yet (empty).</div>;
  }
  return (
    <div className="h-48 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={points} margin={{ top: 8, right: 12, bottom: 4, left: -16 }}>
          <CartesianGrid strokeDasharray="3 3" vertical={false} />
          <XAxis dataKey="label" tick={{ fontSize: 10 }} />
          <YAxis allowDecimals={false} tick={{ fontSize: 10 }} />
          <Tooltip />
          <Line type="monotone" dataKey="findings" name="Findings" stroke="#22c55e" strokeWidth={2} dot={false} />
          <Line type="monotone" dataKey="tasks" name="Tasks" stroke="#3b82f6" strokeWidth={2} dot={false} />
          <Line type="monotone" dataKey="lessons" name="Lessons" stroke="#f59e0b" strokeWidth={2} dot={false} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
