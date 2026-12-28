export type BadgeTone = "neutral" | "info" | "success" | "warning" | "danger";

const TONE_CLASSES: Record<BadgeTone, string> = {
  neutral: "border-soc-border bg-soc-elevated text-soc-muted",
  info: "border-soc-cyan/40 bg-soc-cyan/10 text-soc-cyan",
  success: "border-soc-emerald/40 bg-soc-emerald/10 text-soc-emerald",
  warning: "border-soc-amber/40 bg-soc-amber/10 text-soc-amber",
  danger: "border-soc-danger/40 bg-soc-danger/10 text-soc-danger",
};

export function toneForStatus(status: string): BadgeTone {
  const s = status.toUpperCase();
  if (s === "COMPLETED" || s === "HEALTHY" || s === "APPROVED" || s === "RESOLVED" || s === "OK") {
    return "success";
  }
  if (s === "FAILED" || s === "CRITICAL" || s === "DEGRADED" || s === "REVOKED" || s === "CONFIRMED_RULE_MATCH") {
    return "danger";
  }
  if (
    s === "WARNING" ||
    s === "PROCESSING" ||
    s === "REJECTED" ||
    s === "INSUFFICIENT_EVIDENCE" ||
    s === "INSUFFICIENT_TRAINING_DATA" ||
    s === "ML_SUSPICIOUS_CLASSIFICATION" ||
    s === "INVESTIGATING" ||
    s === "HIGH" ||
    s === "MEDIUM"
  ) {
    return "warning";
  }
  if (s === "QUEUED" || s === "VALIDATING" || s === "ACTIVE" || s === "OPEN" || s === "ANOMALY_REQUIRES_INVESTIGATION") {
    return "info";
  }
  return "neutral";
}

export function StatusBadge({
  label,
  tone,
}: {
  label: string;
  tone?: BadgeTone;
}) {
  const resolved = tone ?? toneForStatus(label);
  return (
    <span
      className={`inline-block rounded border px-2 py-0.5 font-mono text-[10px] tracking-wide whitespace-nowrap ${TONE_CLASSES[resolved]}`}
    >
      {label}
    </span>
  );
}
