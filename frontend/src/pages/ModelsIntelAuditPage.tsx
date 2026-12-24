import { useQuery } from "@tanstack/react-query";
import { Database } from "lucide-react";
import { EmptyStatePanel } from "../components/EmptyStatePanel";
import { fetchIngestionJobs } from "../lib/api";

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
  const jobs = useQuery({
    queryKey: ["ingestion-jobs"],
    queryFn: () => fetchIngestionJobs(50),
    retry: false,
  });
  const datasets = (jobs.data ?? []).filter((j) => j.dataset_ready);

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold tracking-tight">
          Models, Threat Intelligence &amp; Audit
        </h1>
        <p className="text-xs text-soc-muted mt-1">
          CNES v1 contracts, published dataset provenance, model availability, and hash-chained audit logs.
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

      {datasets.length > 0 ? (
        <section className="rounded-lg border border-soc-border bg-soc-surface overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border text-soc-muted">
              <tr>
                <th className="px-4 py-2.5 font-medium">Dataset</th>
                <th className="px-4 py-2.5 font-medium">Profile</th>
                <th className="px-4 py-2.5 font-medium">Rows</th>
                <th className="px-4 py-2.5 font-medium">Parquet SHA-256</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {datasets.map((d) => (
                <tr key={d.id}>
                  <td className="px-4 py-2.5 font-mono text-soc-text">
                    {d.original_filename_sanitized}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-soc-cyan">{d.feature_profile}</td>
                  <td className="px-4 py-2.5 font-mono text-soc-text">{d.parsed_records}</td>
                  <td className="px-4 py-2.5 font-mono text-soc-muted">
                    {d.parquet_sha256 ? `${d.parquet_sha256.slice(0, 16)}…` : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ) : (
        <EmptyStatePanel
          icon={<Database className="w-5 h-5" />}
          title="No Published Datasets or Model Evaluations Loaded"
          description="Model evaluations and offline MITRE ATT&CK / Suricata bundles will appear here in Phases 4–5."
        />
      )}
    </div>
  );
}
