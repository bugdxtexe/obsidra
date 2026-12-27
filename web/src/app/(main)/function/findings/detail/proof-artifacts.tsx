"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { api } from "@/lib/api";
import type { FindingColdReview, FindingReceipt } from "@/lib/types";

export function FindingProofArtifacts({ findingId }: { findingId: string }) {
  const [receipts, setReceipts] = React.useState<FindingReceipt[] | null>(null);
  const [reviews, setReviews] = React.useState<FindingColdReview[] | null>(null);

  React.useEffect(() => {
    let live = true;
    Promise.allSettled([api.findingReceipts(findingId), api.findingColdReviews(findingId)]).then(([r, c]) => {
      if (!live) return;
      setReceipts(r.status === "fulfilled" ? r.value.receipts : []);
      setReviews(c.status === "fulfilled" ? c.value.reviews : []);
    });
    return () => {
      live = false;
    };
  }, [findingId]);

  if (receipts === null && reviews === null) return null;
  if ((receipts?.length ?? 0) === 0 && (reviews?.length ?? 0) === 0) return null;

  return (
    <div className="flex flex-col gap-2 py-2 text-xs">
      {(receipts?.length ?? 0) > 0 && (
        <details open>
          <summary className="cursor-pointer font-medium text-muted-foreground">
            Artifact receipts ({receipts?.length})
          </summary>
          <ul className="mt-1 space-y-1">
            {receipts?.map((receipt) => (
              <li key={receipt.id} className="rounded border px-2 py-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant={receipt.control_ok ? "secondary" : "destructive"}>
                    control {receipt.control_ok ? "ok" : "failed"}
                  </Badge>
                  <span className="font-mono text-[11px] text-muted-foreground">{receipt.output_digest}</span>
                </div>
                <div className="mt-0.5 break-words font-mono text-[11px]">{receipt.command}</div>
                {receipt.expected && <div className="text-muted-foreground">expected: {receipt.expected}</div>}
              </li>
            ))}
          </ul>
        </details>
      )}
      {(reviews?.length ?? 0) > 0 && (
        <details open>
          <summary className="cursor-pointer font-medium text-muted-foreground">
            Cold reviews ({reviews?.length})
          </summary>
          <ul className="mt-1 space-y-1">
            {reviews?.map((review) => (
              <li key={review.id} className="rounded border px-2 py-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant="outline">{review.role}</Badge>
                  <Badge variant={review.verdict === "confirmed" ? "secondary" : "outline"}>{review.verdict}</Badge>
                  {review.confidence && <span className="text-muted-foreground">confidence {review.confidence}</span>}
                </div>
                <div className="mt-0.5 break-words">{review.summary}</div>
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}
