import { useQuery } from "@tanstack/react-query";
import { TrendingUp } from "lucide-react";
import { useState } from "react";
import { EmptyStatePanel } from "../components/EmptyStatePanel";
import {
  fetchFlowSummary,
  fetchIngestionJobs,
  fetchProtocolDistribution,
  fetchTopEndpoints,
} from "../lib/api";

export function EscalationPage() {
  const jobs = useQuery({
    queryKey: ["ingestion-jobs"],
    queryFn: () => fetchIngestionJobs(50),
    retry: false,
  });

  const completed = (jobs.data ?? []).filter((j) => j.dataset_ready);
  const [selectedId, setSelectedId] = useState<string>("");
  const activeId = selectedId || completed[0]?.id || "";

  const summary = useQuery({
    queryKey: ["analytics-summary", activeId],
    queryFn: () => fetchFlowSummary(activeId),
    enabled: Boolean(activeId),
    retry: false,
  });

  const protos = useQuery({
    queryKey: ["analytics-protocols", activeId],
    queryFn: () => fetchProtocolDistribution(activeId),
    enabled: Boolean(activeId),
    retry: false,
  });

  const endpoints = useQuery({
    queryKey: ["analytics-endpoints", activeId],
    queryFn: () => fetchTopEndpoints(activeId, "src"),
    enabled: Boolean(activeId),
    retry: false,
  });

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold tracking-tight">
          Traffic &amp; Short-Horizon Escalation
        </h1>
        <p className="text-xs text-soc-muted mt-1">
          Read-only DuckDB analytics over published Parquet datasets. Short-horizon escalation scoring is scheduled for Phase 6.
        </p>
      </header>

      <div className="rounded-lg border border-soc-amber/30 bg-soc-amber/5 p-4 text-xs text-soc-text">
        <strong className="text-soc-amber">Epistemic Notice:</strong> Analytics below reflect raw
        published flow telemetry only—no attack labels or forecasting models are applied yet.
      </div>

      {completed.length > 0 && (
        <div className="flex items-center gap-3 text-xs">
          <label htmlFor="dataset-select" className="text-soc-muted">
            Dataset:
          </label>
          <select
            id="dataset-select"
            value={activeId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="rounded border border-soc-border bg-soc-surface px-3 py-1.5 font-mono text-xs text-soc-text"
          >
            {completed.map((j) => (
              <option key={j.id} value={j.id}>
                {j.original_filename_sanitized} ({j.parsed_records} rows · {j.feature_profile})
              </option>
            ))}
          </select>
        </div>
      )}

      {!activeId && (
        <EmptyStatePanel
          icon={<TrendingUp className="w-5 h-5" />}
          title="No Completed Parquet Datasets"
          description="Upload, queue, and process a telemetry file to inspect real DuckDB protocol, volume, and endpoint summaries."
        />
      )}

      {summary.data && (
        <section className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
          <div className="rounded-lg border border-soc-border bg-soc-surface p-3.5">
            <p className="text-soc-muted">Total Flows</p>
            <p className="mt-1 font-mono text-lg font-semibold text-soc-text">
              {summary.data.data.total_flows}
            </p>
          </div>
          <div className="rounded-lg border border-soc-border bg-soc-surface p-3.5">
            <p className="text-soc-muted">Eligible (CNES)</p>
            <p className="mt-1 font-mono text-lg font-semibold text-soc-emerald">
              {summary.data.data.eligible_flows}
            </p>
          </div>
          <div className="rounded-lg border border-soc-border bg-soc-surface p-3.5">
            <p className="text-soc-muted">Forward Bytes</p>
            <p className="mt-1 font-mono text-lg font-semibold text-soc-cyan">
              {summary.data.data.total_fwd_bytes}
            </p>
          </div>
          <div className="rounded-lg border border-soc-border bg-soc-surface p-3.5">
            <p className="text-soc-muted">Missing bwd_bytes</p>
            <p className="mt-1 font-mono text-lg font-semibold text-soc-amber">
              {summary.data.data.missing_bwd_bytes_count ?? "N/A (unidir)"}
            </p>
          </div>
        </section>
      )}

      {(protos.data || endpoints.data) && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {protos.data && (
            <section className="rounded-lg border border-soc-border bg-soc-surface p-4">
              <h2 className="text-xs font-semibold text-soc-text mb-3">Protocol Distribution</h2>
              <ul className="space-y-2 text-xs">
                {protos.data.data.map((p) => (
                  <li key={p.protocol} className="flex items-center justify-between font-mono">
                    <span className="text-soc-cyan">{p.protocol}</span>
                    <span className="text-soc-text">{p.flow_count} flows</span>
                  </li>
                ))}
              </ul>
            </section>
          )}
          {endpoints.data && (
            <section className="rounded-lg border border-soc-border bg-soc-surface p-4">
              <h2 className="text-xs font-semibold text-soc-text mb-3">Top Source Endpoints</h2>
              <ul className="space-y-2 text-xs">
                {endpoints.data.data.map((ep) => (
                  <li key={ep.endpoint_ip} className="flex items-center justify-between font-mono">
                    <span className="text-soc-text">{ep.endpoint_ip}</span>
                    <span className="text-soc-muted">{ep.flow_count} flows</span>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      )}
    </div>
  );
}
