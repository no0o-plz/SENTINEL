import type { ReactNode } from "react";

import type {
  AnalystVerdict,
  CaseSeverity,
  CaseStatus,
  FindingConfidence,
  ReportValidationStatus,
} from "../api/types";
import { humanize } from "../lib/format";

export type BadgeTone =
  | "neutral"
  | "info"
  | "success"
  | "warning"
  | "danger"
  | "ai";

export function Badge({
  children,
  tone = "neutral",
}: {
  children: ReactNode;
  tone?: BadgeTone;
}) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}

const caseStatusTone: Record<CaseStatus, BadgeTone> = {
  open: "info",
  investigating: "warning",
  closed: "success",
};

const caseSeverityTone: Record<CaseSeverity, BadgeTone> = {
  low: "neutral",
  medium: "info",
  high: "warning",
  critical: "danger",
};

const confidenceTone: Record<FindingConfidence, BadgeTone> = {
  low: "neutral",
  medium: "info",
  high: "warning",
};

const reportStatusTone: Record<ReportValidationStatus, BadgeTone> = {
  validated: "success",
  rejected: "danger",
  failed: "danger",
};

const reportStatusLabel: Record<ReportValidationStatus, string> = {
  validated: "schema-valid",
  rejected: "rejected",
  failed: "failed",
};

const verdictTone: Record<AnalystVerdict, BadgeTone> = {
  confirmed: "success",
  disputed: "danger",
  inconclusive: "warning",
};

export function CaseStatusBadge({ status }: { status: CaseStatus }) {
  return <Badge tone={caseStatusTone[status]}>{humanize(status)}</Badge>;
}

export function SeverityBadge({ severity }: { severity: CaseSeverity }) {
  return <Badge tone={caseSeverityTone[severity]}>{humanize(severity)}</Badge>;
}

export function ConfidenceBadge({
  confidence,
}: {
  confidence: FindingConfidence;
}) {
  return (
    <Badge tone={confidenceTone[confidence]}>
      {humanize(confidence)} confidence
    </Badge>
  );
}

export function ReportStatusBadge({
  status,
}: {
  status: ReportValidationStatus;
}) {
  return (
    <Badge tone={reportStatusTone[status]}>{reportStatusLabel[status]}</Badge>
  );
}

export function VerdictBadge({ verdict }: { verdict: AnalystVerdict }) {
  return <Badge tone={verdictTone[verdict]}>{humanize(verdict)}</Badge>;
}
