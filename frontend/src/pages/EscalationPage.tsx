import { useQuery } from "@tanstack/react-query";
import { TrendingUp } from "lucide-react";
import { useState } from "react";
import { EmptyStatePanel } from "../components/EmptyStatePanel";
import {
  fetchEpisodes,
  fetchFlowSummary,
  fetchForecastReadiness,
  fetchForecasts,
  fetchIngestionJobs,
  fetchProtocolDistribution,
  fetchTopEndpoints,
} from "../lib/api";
import { StatusBadge } from "../components/StatusBadge";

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

  const readiness = useQuery({
    queryKey: ["forecast-readiness"],
    queryFn: fetchForecastReadiness,
    retry: false,
  });

  const forecasts = useQuery({
    queryKey: ["forecasts-list"],
    queryFn: () => fetchForecasts(20),
    retry: false,
  });

  const episodes = useQuery({
    queryKey: ["episodes-list"],
    queryFn: () => fetchEpisodes(20),
    retry: false,
  });

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold tracking-tight">
          Traffic &amp; Short-Horizon Escalation
        </h1>
        <p className="text-xs text-soc-muted mt-1">
          Read-only DuckDB analytics over published Parquet datasets and D4.1 predictive escalation intelligence (15m / 30m / 60m advisory horizons).
        </p>
      </header>

      <div className="rounded-lg border border-soc-amber/30 bg-soc-amber/5 p-4 text-xs text-soc-text">
        <strong className="text-soc-amber">Epistemic Notice:</strong> Escalation forecasts are
        probabilistic advisory signals—never confirmed attacks or automated response triggers.
        Probabilities are withheld whenever training data, feature completeness, or OOD gates fail.
      </div>

      <section className="rounded-lg border border-soc-border bg-soc-surface p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xs font-semibold text-soc-text">
            D4.1 Predictive Escalation Readiness
          </h2>
          <span className="rounded border border-soc-border px-2 py-0.5 font-mono text-[11px] text-soc-amber">
            {readiness.data?.status ?? "UNAVAILABLE"}
          </span>
        </div>

        {readiness.data ? (
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <div className="rounded border border-soc-border bg-soc-bg p-2.5">
                <p className="text-soc-muted">Labeled Episodes</p>
                <p className="font-mono text-sm font-semibold text-soc-text">
                  {readiness.data.counts.distinct_labeled_episodes} /{" "}
                  {readiness.data.thresholds.min_total_episodes}
                </p>
              </div>
              <div className="rounded border border-soc-border bg-soc-bg p-2.5">
                <p className="text-soc-muted">Observed Escalation</p>
                <p className="font-mono text-sm font-semibold text-soc-text">
                  {readiness.data.counts.observed_escalation} /{" "}
                  {readiness.data.thresholds.min_positive_episodes}
                </p>
              </div>
              <div className="rounded border border-soc-border bg-soc-bg p-2.5">
                <p className="text-soc-muted">Approved Models</p>
                <p className="font-mono text-sm font-semibold text-soc-text">
                  {readiness.data.counts.approved_escalation_models}
                </p>
              </div>
              <div className="rounded border border-soc-border bg-soc-bg p-2.5">
                <p className="text-soc-muted">Embargo Policy</p>
                <p className="font-mono text-sm font-semibold text-soc-cyan">
                  {readiness.data.required_embargo_minutes} min
                </p>
              </div>
            </div>

            {readiness.data.blockers.length > 0 && (
              <div className="rounded border border-soc-amber/30 bg-soc-amber/5 p-3 text-[11px] text-soc-muted">
                <p className="font-semibold text-soc-amber mb-1">
                  Production Approval Blocked (No Fabricated Risk Scores):
                </p>
                <ul className="list-disc pl-4 space-y-0.5 font-mono">
                  {readiness.data.blockers.map((b) => (
                    <li key={b}>{b}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        ) : (
          <p className="text-xs text-soc-muted">
            Sign in to query live D4.1 dataset and model readiness from{" "}
            <code className="font-mono">/api/v1/forecasts/readiness</code>.
          </p>
        )}

        {forecasts.data && forecasts.data.items.length > 0 && (
          <div className="overflow-x-auto pt-2">
            <table className="w-full text-left text-xs font-mono">
              <thead className="text-soc-muted border-b border-soc-border">
                <tr>
                  <th className="py-1.5 pr-3">Episode</th>
                  <th className="py-1.5 pr-3">Status</th>
                  <th className="py-1.5 pr-3">15m</th>
                  <th className="py-1.5 pr-3">30m</th>
                  <th className="py-1.5 pr-3">60m</th>
                  <th className="py-1.5 pr-3">Completeness</th>
                  <th className="py-1.5">OOD</th>
                </tr>
              </thead>
              <tbody>
                {forecasts.data.items.map((f) => (
                  <tr key={f.id} className="border-b border-soc-border/40">
                    <td className="py-1.5 pr-3">{f.episode_id.slice(0, 8)}</td>
                    <td className="py-1.5 pr-3 text-soc-amber">{f.status}</td>
                    <td className="py-1.5 pr-3">{f.p_15m !== null ? `${(f.p_15m * 100).toFixed(1)}%` : "—"}</td>
                    <td className="py-1.5 pr-3">{f.p_30m !== null ? `${(f.p_30m * 100).toFixed(1)}%` : "—"}</td>
                    <td className="py-1.5 pr-3">{f.p_60m !== null ? `${(f.p_60m * 100).toFixed(1)}%` : "—"}</td>
                    <td className="py-1.5 pr-3">{(f.data_completeness * 100).toFixed(0)}%</td>
                    <td className="py-1.5">{f.ood_status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {episodes.data && episodes.data.length > 0 && (
        <section className="rounded-lg border border-soc-border bg-soc-surface p-4 space-y-3">
          <h2 className="text-xs font-semibold text-soc-text">
            Recent Correlated Episodes ({episodes.data.length})
          </h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="text-soc-muted border-b border-soc-border">
                <tr>
                  <th className="py-1.5 pr-3">Entity IP</th>
                  <th className="py-1.5 pr-3">Family</th>
                  <th className="py-1.5 pr-3">Status</th>
                  <th className="py-1.5 pr-3">Severity</th>
                  <th className="py-1.5 pr-3">Flows</th>
                  <th className="py-1.5">Detections</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border/40">
                {episodes.data.map((ep) => (
                  <tr key={ep.id}>
                    <td className="py-1.5 pr-3 text-soc-text">{ep.entity_ip}</td>
                    <td className="py-1.5 pr-3 text-soc-cyan">{ep.attack_family}</td>
                    <td className="py-1.5 pr-3">
                      <StatusBadge label={ep.status} />
                    </td>
                    <td className="py-1.5 pr-3">
                      <StatusBadge label={ep.severity} />
                    </td>
                    <td className="py-1.5 pr-3">{ep.flow_count}</td>
                    <td className="py-1.5">{ep.detection_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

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
