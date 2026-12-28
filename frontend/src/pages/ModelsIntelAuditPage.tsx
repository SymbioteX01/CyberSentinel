import { useQuery } from "@tanstack/react-query";
import { Database } from "lucide-react";
import { EmptyStatePanel } from "../components/EmptyStatePanel";
import {
  fetchIngestionJobs,
  fetchModels,
  fetchMonitoringOverview,
  fetchThreatIntelPackages,
} from "../lib/api";
import { StatusBadge } from "../components/StatusBadge";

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
  const monitoring = useQuery({
    queryKey: ["forecast-monitoring-overview"],
    queryFn: fetchMonitoringOverview,
    retry: false,
  });
  const models = useQuery({
    queryKey: ["ml-models-registry"],
    queryFn: fetchModels,
    retry: false,
  });
  const intelPackages = useQuery({
    queryKey: ["threat-intel-packages"],
    queryFn: fetchThreatIntelPackages,
    retry: false,
  });
  const datasets = (jobs.data ?? []).filter((j) => j.dataset_ready);

  const badgeClass = (st: string) =>
    st === "HEALTHY"
      ? "text-soc-emerald border-soc-emerald/40"
      : st === "WARNING" || st === "INSUFFICIENT_EVIDENCE"
        ? "text-soc-amber border-soc-amber/40"
        : "text-soc-red border-soc-red/40";

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold tracking-tight">
          Models, Threat Intelligence &amp; Audit
        </h1>
        <p className="text-xs text-soc-muted mt-1">
          CNES v1 contracts, D4.3 predictive monitoring &amp; governance, dataset provenance, and hash-chained audit logs.
        </p>
      </header>

      <section className="rounded-lg border border-soc-border bg-soc-surface p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xs font-semibold text-soc-text">
            D4.3 Predictive Model Monitoring &amp; Governance
          </h2>
          <span
            className={`rounded border px-2 py-0.5 font-mono text-[11px] ${
              monitoring.data ? badgeClass(monitoring.data.overall_status) : "text-soc-muted border-soc-border"
            }`}
          >
            {monitoring.data?.overall_status ?? "MONITORING_UNAVAILABLE"}
          </span>
        </div>
        {monitoring.data ? (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            {[
              { label: "Calibration", val: monitoring.data.calibration_status },
              { label: "Feature Drift", val: monitoring.data.drift_status },
              { label: "Coverage", val: monitoring.data.coverage_status },
              { label: "Performance", val: monitoring.data.performance_status },
            ].map((item) => (
              <div key={item.label} className="rounded border border-soc-border bg-soc-bg p-2.5">
                <p className="text-soc-muted">{item.label}</p>
                <p className="mt-1 font-mono text-[11px] font-semibold text-soc-text">
                  {item.val}
                </p>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-xs text-soc-muted">
            Sign in to load live D4.3 monitoring state from{" "}
            <code className="font-mono">/api/v1/forecasts/monitoring/overview</code>.
          </p>
        )}
      </section>

      <section className="rounded-lg border border-soc-border bg-soc-surface p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold text-soc-text">Model Registry</h2>
          <span className="font-mono text-[11px] text-soc-muted">
            {models.data ? `${models.data.length} registered` : "Auth required"}
          </span>
        </div>
        {models.data && models.data.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-soc-border text-soc-muted">
                <tr>
                  <th className="py-2 pr-3 font-medium">Name</th>
                  <th className="py-2 pr-3 font-medium">Version</th>
                  <th className="py-2 pr-3 font-medium">Task</th>
                  <th className="py-2 pr-3 font-medium">Status</th>
                  <th className="py-2 pr-3 font-medium">Active</th>
                  <th className="py-2 font-medium">Artifact SHA-256</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {models.data.map((m) => (
                  <tr key={m.id}>
                    <td className="py-2 pr-3 font-mono text-soc-text">{m.name}</td>
                    <td className="py-2 pr-3 font-mono text-soc-cyan">{m.version}</td>
                    <td className="py-2 pr-3 font-mono text-soc-muted">{m.task_type}</td>
                    <td className="py-2 pr-3">
                      <StatusBadge label={m.approval_status} />
                    </td>
                    <td className="py-2 pr-3 font-mono">
                      {m.is_active ? "YES" : "NO"}
                    </td>
                    <td className="py-2 font-mono text-soc-muted">
                      {m.artifact_sha256.slice(0, 12)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-xs text-soc-muted">
            {models.isError
              ? "Sign in to inspect /api/v1/models."
              : "No ML models are registered in the active environment."}
          </p>
        )}
      </section>

      <section className="rounded-lg border border-soc-border bg-soc-surface p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold text-soc-text">
            Offline Threat Intelligence Packages
          </h2>
          <StatusBadge
            label={
              intelPackages.data && intelPackages.data.length > 0
                ? "INSTALLED"
                : intelPackages.isError
                  ? "UNAVAILABLE"
                  : "NOT_CONFIGURED"
            }
          />
        </div>
        {intelPackages.data && intelPackages.data.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-soc-border text-soc-muted">
                <tr>
                  <th className="py-2 pr-3 font-medium">Package ID</th>
                  <th className="py-2 pr-3 font-medium">Source</th>
                  <th className="py-2 pr-3 font-medium">Release</th>
                  <th className="py-2 pr-3 font-medium">Objects</th>
                  <th className="py-2 pr-3 font-medium">Integrity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {intelPackages.data.map((pkg) => (
                  <tr key={pkg.id}>
                    <td className="py-2 pr-3 font-mono text-soc-cyan">{pkg.package_id}</td>
                    <td className="py-2 pr-3 text-soc-text">{pkg.source_name}</td>
                    <td className="py-2 pr-3 font-mono text-soc-muted">{pkg.source_release}</td>
                    <td className="py-2 pr-3 font-mono">{pkg.object_count}</td>
                    <td className="py-2 pr-3">
                      <StatusBadge label={pkg.integrity_status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-xs text-soc-muted">
            No offline threat intelligence packages imported. Import a verified{" "}
            <code className="font-mono">cybersentinel_threat_intel_v1</code> bundle via{" "}
            <code className="font-mono">POST /api/v1/threat-intel/packages/import</code>.
          </p>
        )}
      </section>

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
