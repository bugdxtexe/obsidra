"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { api } from "@/lib/api";
import type { GoalProof } from "@/lib/types";

export function GoalProofBadge({ taskId, goalId }: { taskId: string; goalId: string }) {
  const [proofs, setProofs] = React.useState<GoalProof[] | null>(null);

  React.useEffect(() => {
    let live = true;
    api
      .taskGoalProofs(taskId, goalId)
      .then((res) => {
        if (live) setProofs(res.proofs);
      })
      .catch(() => {
        if (live) setProofs([]);
      });
    return () => {
      live = false;
    };
  }, [taskId, goalId]);

  if (proofs === null) return null;
  if (proofs.length === 0) {
    return (
      <Badge variant="outline" title="No goal_proofs record was found for this met goal.">
        no proof record
      </Badge>
    );
  }
  const verified = proofs.filter((p) => p.verified).length;
  const firstBad = proofs.find((p) => !p.verified);
  return (
    <Badge
      variant={verified === proofs.length ? "secondary" : "destructive"}
      title={firstBad ? firstBad.verify_detail : "Goal and evidence digests match the proof record."}
    >
      proof {verified}/{proofs.length}
    </Badge>
  );
}
