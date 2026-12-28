export function MetricCard({
  label,
  value,
  hint,
  accentClass = "text-soc-text",
}: {
  label: string;
  value: string | number;
  hint?: string;
  accentClass?: string;
}) {
  return (
    <div className="rounded-lg border border-soc-border bg-soc-surface p-3.5">
      <p className="text-[11px] text-soc-muted">{label}</p>
      <p className={`mt-1 font-mono text-lg font-semibold ${accentClass}`}>{value}</p>
      {hint && <p className="mt-0.5 text-[10px] text-soc-muted">{hint}</p>}
    </div>
  );
}
