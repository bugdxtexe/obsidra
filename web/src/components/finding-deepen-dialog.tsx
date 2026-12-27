"use client";

import * as React from "react";

import { FlaskConicalIcon, TrendingUpIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { FindingDeepenResponse } from "@/lib/types";

// Both modes create the same priority-10 follow-up Worker intent (POST .../deepen);
// "escalate" only frames the intent text so the worker proves a higher-impact chain
// and proposes an escalated severity/report. The canonical finding is unchanged until
// the triager confirms that proposal, matching the update_finding_escalation split.
export type FindingFollowUpMode = "deepen" | "escalate";

const MAX_RUNES = 4000;
const ESCALATE_PREFIX =
  "Escalate this finding: prove a higher-impact chain from it and propose the escalated severity/report (the triager confirms before the canonical severity changes). ";

interface FindingDeepenDialogProps {
  findingId: string;
  findingName?: string;
  taskId?: string;
  mode?: FindingFollowUpMode;
  onClose: () => void;
  onCreated?: (result: FindingDeepenResponse, mode: FindingFollowUpMode) => void;
}

// Mounted only while open; owns the description, submit lock, and toasts so the
// Findings Ledger and the task Retests tab share one deepen/escalate surface.
export function FindingDeepenDialog({
  findingId,
  findingName,
  taskId,
  mode = "deepen",
  onClose,
  onCreated,
}: FindingDeepenDialogProps) {
  const descriptionId = React.useId();
  const [description, setDescription] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);
  const submitLock = React.useRef(false);
  const escalate = mode === "escalate";
  const prefix = escalate ? ESCALATE_PREFIX : "";
  const maxInput = MAX_RUNES - prefix.length;
  const submittedText = `${prefix}${description.trim()}`;
  const length = [...submittedText].length;

  async function submit() {
    if (submitLock.current || !description.trim()) return;
    submitLock.current = true;
    setSubmitting(true);
    try {
      const result = await api.deepenFinding(findingId, submittedText, mode);
      toast.success(
        escalate
          ? result.queued
            ? `Escalation intent #${result.intent_id} queued`
            : `Created escalation intent #${result.intent_id}`
          : result.queued
            ? `Deepen intent #${result.intent_id} queued`
            : `Created high-priority Worker intent #${result.intent_id}`,
      );
      onCreated?.(result, mode);
      onClose();
    } catch (error) {
      toast.error(`Submit failed: ${(error as Error).message}`);
    } finally {
      submitLock.current = false;
      setSubmitting(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !submitLock.current && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{escalate ? "Escalate finding" : "Deepen finding"}</DialogTitle>
          <DialogDescription className="break-words">
            {escalate ? (
              <>
                Creates a priority-10 Worker intent in task #{taskId} to prove a higher-impact chain from this finding
                and propose an escalated severity/report; the canonical finding stays unchanged until the triager
                confirms the proposal:
              </>
            ) : (
              <>Creates a priority-10 Worker intent in task #{taskId} to re-verify this finding:</>
            )}{" "}
            {findingName}
          </DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <Field data-disabled={submitting}>
            <FieldLabel htmlFor={descriptionId}>Exploit description</FieldLabel>
            <Textarea
              id={descriptionId}
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              maxLength={maxInput}
              placeholder={
                escalate
                  ? "Describe the higher-impact chain to prove (e.g. leak -> token reuse -> account takeover), success oracles, and expected evidence"
                  : "Describe the exploit path to verify, edge cases, target, or expected evidence"
              }
              disabled={submitting}
            />
            <FieldDescription className="flex justify-between gap-3">
              <span>
                {escalate
                  ? "Framed as an escalation intent; it inherits this finding's asset anchor."
                  : "The new intent inherits this finding's asset anchor."}
              </span>
              <span className="shrink-0 tabular-nums">
                {length} / {MAX_RUNES}
              </span>
            </FieldDescription>
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" disabled={submitting} onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={submitting || !description.trim()} onClick={() => void submit()}>
            {submitting ? (
              <Spinner data-icon="inline-start" />
            ) : escalate ? (
              <TrendingUpIcon data-icon="inline-start" />
            ) : (
              <FlaskConicalIcon data-icon="inline-start" />
            )}
            {submitting ? "Creating..." : escalate ? "Create escalation intent" : "Create deepen intent"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
