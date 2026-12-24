import { Database } from "lucide-react";
import { EmptyStatePanel } from "../components/EmptyStatePanel";

const FEATURE_PROFILES = [
  {
    id: "cnes_v1_minimal",
    features: "14 features",
    scope: "Verified cross-source intersection (Zeek, Suricata, TON_IoT, UNSW-NB15, CICIDS2017).",
  },
  {
    id: "cnes_v1_unidir",
    features: "9 features",
    scope: "Strictly unidirectional subset (backward-flow counters omitted).",
  },
  {
    id: "cnes_v1_rich_pcap",
    features: "24 features",
    scope: "Packet/IAT/TCP-flag extensions (only when genuinely present; never zero-filled).",
  },
];

export function ModelsIntelAuditPage() {
  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold tracking-tight">
          Models, Threat Intelligence &amp; Audit
        </h1>
        <p className="text-xs text-soc-muted mt-1">
          Reproducible local experiment metrics, CNES v1 contracts, offline MITRE/Suricata bundles, and hash-chained audit logs.
        </p>
      </header>

      <section className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {FEATURE_PROFILES.map((p) => (
          <div key={p.id} className="rounded-lg border border-soc-border bg-soc-surface p-4">
            <div className="flex items-center justify-between">
              <span className="font-mono text-xs text-soc-cyan">{p.id}</span>
              <span className="text-[11px] text-soc-muted">{p.features}</span>
            </div>
            <p className="mt-2 text-xs text-soc-muted">{p.scope}</p>
          </div>
        ))}
      </section>

      <EmptyStatePanel
        icon={<Database className="w-5 h-5" />}
        title="No Model Evaluations or Bundles Loaded"
        description="Metrics displayed here come strictly from reproducible run manifests synced to PostgreSQL model_evaluations (Phase 4) and offline MITRE ATT&CK / Suricata bundles (Phase 5)."
      />
    </div>
  );
}
