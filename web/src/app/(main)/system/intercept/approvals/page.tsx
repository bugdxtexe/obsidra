import { ApprovalRecords } from "@/components/approval-records";
import { InterceptWorkspaceTabs } from "@/components/intercept-workspace-tabs";

export default function ApprovalsPage() {
  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4 p-4 sm:p-6">
      <InterceptWorkspaceTabs />
      <ApprovalRecords />
    </div>
  );
}
