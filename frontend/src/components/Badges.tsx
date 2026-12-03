import type { ConfidenceTier, FindingLifecycleState, Severity } from "../types/api";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge sev-${severity}`}>{severity}</span>;
}

export function LifecycleBadge({ status }: { status: FindingLifecycleState }) {
  const cls = status === "resolved" ? "status-resolved" : "status-badge";
  return <span className={`badge ${cls}`}>{status}</span>;
}

export function ConfidenceBadge({ tier }: { tier: ConfidenceTier }) {
  const labelMap: Record<ConfidenceTier, string> = {
    confirmed: "Confirmed",
    scanner_reported: "Scanner Reported",
    inferred: "Inferred",
    requires_validation: "Requires Validation",
  };
  return <span className="badge status-badge">{labelMap[tier]}</span>;
}
