// Type declarations for the pure Evolution Center model (the implementation
// is plain ESM so `node --test` can exercise it directly without a TS loader).

export interface Period {
  id: string;
  label: string;
  hours: number;
}

export interface PeriodWindow {
  id: string;
  label: string;
  from: string;
  to: string;
}

export interface KpiState {
  kind: "ok" | "partial" | "insufficient" | "empty" | "error" | "legacy";
  label: string;
  detail: string;
  value?: number | null;
  display?: string;
}

export interface ActionDescriptor {
  id: string;
  label: string;
  enabled: boolean;
  endpoint: string;
  confirm: boolean;
}

export interface StrategyTargetView {
  target: string;
  activeVersion: string;
  previousVersion: string;
}

export interface RollbackView {
  id: unknown;
  target: string;
  outcome: string;
  trigger: string;
  reason: string;
}

export interface TargetLearningView {
  id: unknown;
  scope: string;
  host: string;
  kind: string;
  line: string;
  status: string;
}

export interface LegislationProposalView {
  id: unknown;
  title: string;
  kind: string;
  description: string;
  basis: string;
  status: string;
}

export interface MetricDefinitionView {
  metricKey: string;
  label: string;
  definition: string;
  numerator: string;
  denominator: string;
  windowRule: string;
}

export interface SkillEffectivenessView {
  key: string;
  label: string;
  selected: string;
  score: string;
}

export interface MemoryProposalView {
  id: unknown;
  kind: string;
  summary: string;
}

export interface OperatorActionOptions {
  action: () => Promise<unknown>;
  okMessage: string;
  onMessage: (message: string) => void;
  reload?: (() => Promise<unknown>) | null;
}

export const PERIODS: Period[];
export function selectPeriod(periodId: string, now?: Date): PeriodWindow;
export function kpiState(kpi: unknown, error?: string | null): KpiState;
export function formatNumber(value: unknown, digits?: number): string;
export function mapStrategyTarget(row?: Record<string, unknown>): StrategyTargetView;
export function mapRollback(row?: Record<string, unknown>): RollbackView;
export function mapTargetLearning(row?: Record<string, unknown>): TargetLearningView;
export function mapLegislationProposal(row?: Record<string, unknown>): LegislationProposalView;
export function mapMetricDefinition(row?: Record<string, unknown>): MetricDefinitionView;
export function mapSkillEffectiveness(row?: Record<string, unknown>): SkillEffectivenessView;
export function mapMemoryProposal(row?: Record<string, unknown>): MemoryProposalView;
export function proposalActionDoneMessage(id: number, action: "approve" | "reject" | "withdraw"): string;
export function runOperatorAction(options: OperatorActionOptions): Promise<boolean>;
export function mapDashboard(raw: unknown, error?: string | null): Record<string, unknown>;
export function actionDescriptors(view: unknown): ActionDescriptor[];
