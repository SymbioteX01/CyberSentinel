import { ShieldAlert } from "lucide-react";
import { EmptyStatePanel } from "../components/EmptyStatePanel";

const EVIDENCE_TIERS = [
  {
    tier: "CONFIRMED_RULE_MATCH",
    color: "text-soc-danger border-soc-danger/40 bg-soc-danger/10",
    note: "Deterministic Suricata/Zeek signature match with preserved log/packet reference.",
  },
  {
    tier: "ML_SUSPICIOUS_CLASSIFICATION",
    color: "text-soc-amber border-soc-amber/40 bg-soc-amber/10",
    note: "Calibrated supervised prediction with SHAP attribution and missing-evidence list.",
  },
  {
    tier: "ANOMALY_REQUIRES_INVESTIGATION",
    color: "text-soc-cyan border-soc-cyan/40 bg-soc-cyan/10",
    note: "Unsupervised outlier detection. Never automatically labeled a confirmed attack.",
  },
  {
    tier: "PROBABILISTIC_FORECAST",
    color: "text-soc-muted border-soc-border bg-soc-elevated",
    note: "Short-horizon behavioral escalation score with uncertainty bounds.",
  },
  {
    tier: "OUT_OF_DISTRIBUTION",
    color: "text-soc-text border-soc-border bg-soc-bg",
    note: "Outside training support; rejected or marked uncertain to prevent silent errors.",
  },
];

export function TriagePage() {
  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold tracking-tight">Detection &amp; Evidence Triage</h1>
        <p className="text-xs text-soc-muted mt-1">
          Episode-correlated alerts categorized by five mutually exclusive epistemic tiers.
        </p>
      </header>

      <section className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
        {EVIDENCE_TIERS.map(({ tier, color, note }) => (
          <div key={tier} className="rounded-lg border border-soc-border bg-soc-surface p-3.5">
            <span className={`inline-block rounded border px-2 py-0.5 font-mono text-[10px] ${color}`}>
              {tier}
            </span>
            <p className="mt-2 text-xs text-soc-muted">{note}</p>
          </div>
        ))}
      </section>

      <EmptyStatePanel
        icon={<ShieldAlert className="w-5 h-5" />}
        title="No Episode Alerts Recorded"
        description="Once Phase 4 baseline models and host-window episode correlation are active, triaged alerts and async SHAP attributions will appear here."
      />
    </div>
  );
}
