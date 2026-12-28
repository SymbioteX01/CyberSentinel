import { useQuery } from "@tanstack/react-query";
import { RefreshCw, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { DetectionDetailDrawer } from "../components/DetectionDetailDrawer";
import { EmptyStatePanel } from "../components/EmptyStatePanel";
import { SearchBar } from "../components/SearchBar";
import { StatusBadge } from "../components/StatusBadge";
import { DetectionItem, fetchDetections } from "../lib/api";

const EVIDENCE_TIERS = [
  {
    tier: "CONFIRMED_RULE_MATCH",
    note: "Deterministic Suricata/Zeek signature match with preserved log/packet reference.",
  },
  {
    tier: "ML_SUSPICIOUS_CLASSIFICATION",
    note: "Calibrated supervised prediction with SHAP attribution and missing-evidence list.",
  },
  {
    tier: "ANOMALY_REQUIRES_INVESTIGATION",
    note: "Unsupervised outlier detection. Never automatically labeled a confirmed attack.",
  },
  {
    tier: "PROBABILISTIC_FORECAST",
    note: "Short-horizon behavioral escalation score with uncertainty bounds.",
  },
  {
    tier: "OUT_OF_DISTRIBUTION",
    note: "Outside training support; rejected or marked uncertain to prevent silent errors.",
  },
];

export function TriagePage() {
  const [search, setSearch] = useState("");
  const [tierFilter, setTierFilter] = useState("ALL");
  const [selectedDetection, setSelectedDetection] = useState<DetectionItem | null>(null);

  const detections = useQuery({
    queryKey: ["detections-list"],
    queryFn: () => fetchDetections(100),
    retry: false,
  });

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (detections.data ?? []).filter((d) => {
      if (tierFilter !== "ALL" && d.evidence_tier !== tierFilter) return false;
      if (!q) return true;
      return (
        d.id.toLowerCase().includes(q) ||
        d.predicted_label.toLowerCase().includes(q) ||
        d.evidence_tier.toLowerCase().includes(q)
      );
    });
  }, [detections.data, search, tierFilter]);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Detection &amp; Evidence Triage</h1>
          <p className="text-xs text-soc-muted mt-1">
            Authenticated ML and rule detections categorized by five mutually exclusive epistemic tiers.
          </p>
        </div>
        <button
          type="button"
          onClick={() => detections.refetch()}
          className="inline-flex items-center gap-1.5 rounded border border-soc-border bg-soc-surface px-3 py-1.5 text-xs text-soc-text hover:bg-soc-elevated"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${detections.isFetching ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </header>

      <section className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
        {EVIDENCE_TIERS.map(({ tier, note }) => (
          <div key={tier} className="rounded-lg border border-soc-border bg-soc-surface p-3.5">
            <StatusBadge label={tier} />
            <p className="mt-2 text-xs text-soc-muted">{note}</p>
          </div>
        ))}
      </section>

      <div className="flex flex-wrap items-center gap-3">
        <SearchBar
          value={search}
          onChange={setSearch}
          placeholder="Filter by ID, label, or tier…"
          ariaLabel="Filter detections"
        />
        <select
          aria-label="Filter by evidence tier"
          value={tierFilter}
          onChange={(e) => setTierFilter(e.target.value)}
          className="rounded border border-soc-border bg-soc-bg px-3 py-1.5 text-xs text-soc-text"
        >
          <option value="ALL">All tiers</option>
          {EVIDENCE_TIERS.map((t) => (
            <option key={t.tier} value={t.tier}>
              {t.tier.toLowerCase().replace(/_/g, " ")}
            </option>
          ))}
        </select>
      </div>

      {detections.isLoading && (
        <p className="text-xs text-soc-muted">Loading detections from /api/v1/detections…</p>
      )}

      {detections.isError && (
        <EmptyStatePanel
          icon={<ShieldAlert className="w-5 h-5" />}
          title="Detections Unavailable"
          description={`Unable to load /api/v1/detections (${
            detections.error instanceof Error ? detections.error.message : "error"
          }). Sign in or ensure the backend API is running.`}
        />
      )}

      {detections.data && filtered.length === 0 && (
        <EmptyStatePanel
          icon={<ShieldAlert className="w-5 h-5" />}
          title="No Matching Detections"
          description="No persisted detections match the current filter criteria. Model confidence is never fabricated."
        />
      )}

      {filtered.length > 0 && (
        <section className="rounded-lg border border-soc-border bg-soc-surface overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border text-soc-muted">
              <tr>
                <th className="px-4 py-2.5 font-medium">Detection ID</th>
                <th className="px-4 py-2.5 font-medium">Evidence Tier</th>
                <th className="px-4 py-2.5 font-medium">Label</th>
                <th className="px-4 py-2.5 font-medium">Confidence</th>
                <th className="px-4 py-2.5 font-medium">Model</th>
                <th className="px-4 py-2.5 font-medium">Profile</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {filtered.map((d) => (
                <tr
                  key={d.id}
                  onClick={() => setSelectedDetection(d)}
                  className="hover:bg-soc-elevated/40 cursor-pointer"
                >
                  <td className="px-4 py-2.5 font-mono text-soc-cyan underline-offset-2 hover:underline">
                    {d.id.slice(0, 8)}
                  </td>
                  <td className="px-4 py-2.5">
                    <StatusBadge label={d.evidence_tier} />
                  </td>
                  <td className="px-4 py-2.5 font-mono text-soc-text">{d.predicted_label}</td>
                  <td className="px-4 py-2.5 font-mono text-soc-cyan">
                    {d.calibrated_confidence != null
                      ? `${(d.calibrated_confidence * 100).toFixed(1)}%`
                      : "—"}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-soc-muted">
                    {d.model_version ?? "—"}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-soc-muted">
                    {d.feature_profile ?? "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      <DetectionDetailDrawer
        detection={selectedDetection}
        onClose={() => setSelectedDetection(null)}
      />
    </div>
  );
}
