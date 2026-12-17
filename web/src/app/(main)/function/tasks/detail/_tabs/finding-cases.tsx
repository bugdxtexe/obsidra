"use client";

import * as React from "react";

import { LayersIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { FindingCase } from "@/lib/types";

// Consolidated cases: the same issue reported more than once is one row, so the
// findings list below stays the detail and this is the issue count.
export function FindingCasesSection({ taskId }: { taskId: string }) {
  const [cases, setCases] = React.useState<FindingCase[]>([]);

  React.useEffect(() => {
    let cancelled = false;
    void api
      .taskFindingCases(taskId)
      .then((value) => {
        if (!cancelled) setCases(value.cases ?? []);
      })
      .catch(() => {
        /* no cases is the normal state for a fresh task */
      });
    return () => {
      cancelled = true;
    };
  }, [taskId]);

  // Every reported finding opens (or joins) a case, so a clean run yields one singleton
  // case per finding. Rendering those here duplicated the findings list below AND claimed
  // they came "from duplicated findings" when no duplicates existed (task 1948: 18 cases,
  // 18 members, 0 duplicate roles). Only real consolidations belong in this card.
  const consolidated = cases.filter((c) => (c.members?.length ?? 0) > 1);
  const duplicateReports = consolidated.reduce(
    (total, c) => total + c.members.filter((m) => m.role === "duplicate").length,
    0,
  );
  if (consolidated.length === 0) return null;

  return (
    <Card className="py-0">
      <CardHeader className="border-b px-4 py-2">
        <CardTitle className="flex items-center gap-2 text-sm font-medium">
          <LayersIcon className="size-4 text-primary" /> Consolidated cases
          <span className="text-muted-foreground text-xs font-normal">
            {consolidated.length} consolidated issue{consolidated.length === 1 ? "" : "s"} · {duplicateReports}{" "}
            duplicate report{duplicateReports === 1 ? "" : "s"}
          </span>
        </CardTitle>
        <CardDescription className="sr-only">Findings grouped by issue</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col divide-y px-0">
        {consolidated.map((findingCase) => {
          const duplicates = findingCase.members.filter((m) => m.role === "duplicate").length;
          return (
            <div key={findingCase.id} className="flex items-center gap-2 px-4 py-2">
              <Badge variant="outline" className="font-mono text-[11px]">
                {findingCase.vulnclass || "uncategorized"}
              </Badge>
              <span className="min-w-0 flex-1 truncate text-sm">{findingCase.signature}</span>
              <span className="text-xs text-muted-foreground tabular-nums">
                #{findingCase.members[0]?.finding_id}
                {duplicates > 0 ? ` +${duplicates} duplicate${duplicates === 1 ? "" : "s"}` : ""}
              </span>
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}
