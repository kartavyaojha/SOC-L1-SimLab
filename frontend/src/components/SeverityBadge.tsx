import type { Severity } from "../types/soc";

const CLASS_MAP: Record<string, string> = {
  Critical: "badge badge-critical",
  High: "badge badge-high",
  Medium: "badge badge-medium",
  Low: "badge badge-low",
};

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  return <span className={CLASS_MAP[severity] ?? "badge badge-neutral"}>{severity}</span>;
}
