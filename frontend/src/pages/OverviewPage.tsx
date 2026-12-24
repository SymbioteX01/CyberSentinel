import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, CloudOff, Loader2, Upload } from "lucide-react";
import { fetchHealth } from "../lib/api";
import { EmptyStatePanel } from "../components/EmptyStatePanel";

export function OverviewPage() {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["system-health"],
    queryFn: fetchHealth,
    retry: 1,
    refetchInterval: 30_000,
  });

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold tracking-tight">Overview &amp; Ingestion Status</h1>
        <p className="text-xs text-soc-muted mt-1">
          Live backend health and offline ingestion pipeline status. No fabricated telemetry is displayed.
        </p>
      </header>

      <section className="rounded-lg border border-soc-border bg-soc-surface p-5">
        <div className="flex items-center justify-between gap-4 mb-3">
          <h2 className="text-sm font-medium text-soc-text">API &amp; Database Readiness</h2>
          {isLoading && (
            <span className="inline-flex items-center gap-1.5 text-xs text-soc-cyan">
              <Loader2 className="w-3.5 h-3.5 animate-spin" /> Checking
            </span>
          )}
          {!isLoading && isError && (
            <span className="inline-flex items-center gap-1.5 text-xs text-soc-amber">
              <CloudOff className="w-3.5 h-3.5" /> Offline / Unreachable
            </span>
          )}
          {data && data.status === "ok" && (
            <span className="inline-flex items-center gap-1.5 text-xs text-soc-emerald">
              <CheckCircle2 className="w-3.5 h-3.5" /> Healthy
            </span>
          )}
          {data && data.status === "degraded" && (
            <span className="inline-flex items-center gap-1.5 text-xs text-soc-amber">
              <AlertTriangle className="w-3.5 h-3.5" /> Degraded
            </span>
          )}
        </div>

        {isError ? (
          <p className="text-xs text-soc-muted">
            Backend API is unreachable ({error instanceof Error ? error.message : "network error"}).
            Start the FastAPI service when ready to inspect live state.
          </p>
        ) : data ? (
          <dl className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="rounded bg-soc-bg border border-soc-border p-3">
              <dt className="text-soc-muted">Version</dt>
              <dd className="mt-1 font-mono text-soc-text">{data.version}</dd>
            </div>
            <div className="rounded bg-soc-bg border border-soc-border p-3">
              <dt className="text-soc-muted">Resource Profile</dt>
              <dd className="mt-1 font-mono uppercase text-soc-cyan">{data.profile}</dd>
            </div>
            <div className="rounded bg-soc-bg border border-soc-border p-3">
              <dt className="text-soc-muted">Database</dt>
              <dd className="mt-1 font-mono text-soc-text">
                {data.database_ready ? "Connected" : "Unavailable"}
              </dd>
            </div>
            <div className="rounded bg-soc-bg border border-soc-border p-3">
              <dt className="text-soc-muted">Mode</dt>
              <dd className="mt-1 font-mono text-soc-emerald">
                {data.offline_mode ? "Offline-First" : "Online"}
              </dd>
            </div>
          </dl>
        ) : (
          <p className="text-xs text-soc-muted">Waiting for `/api/v1/health` response…</p>
        )}
      </section>

      <EmptyStatePanel
        icon={<Upload className="w-5 h-5" />}
        title="No Ingestion Jobs Yet"
        description="Quarantined PCAP, Zeek JSON, Suricata EVE JSON, and CSV ingestion endpoints are scheduled for Phase 2 (Issues #7–#9)."
      />
    </div>
  );
}
