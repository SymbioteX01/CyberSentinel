import { TrendingUp } from "lucide-react";
import { EmptyStatePanel } from "../components/EmptyStatePanel";

export function EscalationPage() {
  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold tracking-tight">
          Traffic &amp; Short-Horizon Escalation
        </h1>
        <p className="text-xs text-soc-muted mt-1">
          DuckDB-backed Parquet flow exploration and causal Markov/logistic behavioral escalation scores.
        </p>
      </header>

      <div className="rounded-lg border border-soc-amber/30 bg-soc-amber/5 p-4 text-xs text-soc-text">
        <strong className="text-soc-amber">Epistemic Notice:</strong> Escalation outputs are{" "}
        <span className="font-mono">PROBABILISTIC_FORECAST</span> scores over 15m/30m/60m windows—not
        guaranteed future attack predictions.
      </div>

      <EmptyStatePanel
        icon={<TrendingUp className="w-5 h-5" />}
        title="No Flow Partitions or Escalation Scores"
        description="Ingest flow telemetry in Phase 2 and enable the Phase 6 Markov escalation baseline to inspect causal entity windows and uncertainty bounds."
      />
    </div>
  );
}
