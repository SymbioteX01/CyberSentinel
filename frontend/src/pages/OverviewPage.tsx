import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, CloudOff, Loader2, Upload } from "lucide-react";
import { EmptyStatePanel } from "../components/EmptyStatePanel";
import { fetchHealth, fetchIngestionJobs, IngestionJob, JobStatus } from "../lib/api";

const STATUS_BADGE: Record<JobStatus, string> = {
  QUARANTINED: "border-soc-border bg-soc-elevated text-soc-text",
  QUEUED: "border-soc-cyan/40 bg-soc-cyan/10 text-soc-cyan",
  VALIDATING: "border-soc-cyan/40 bg-soc-cyan/10 text-soc-cyan",
  PROCESSING: "border-soc-amber/40 bg-soc-amber/10 text-soc-amber",
  COMPLETED: "border-soc-emerald/40 bg-soc-emerald/10 text-soc-emerald",
  REJECTED: "border-soc-amber/40 bg-soc-amber/10 text-soc-amber",
  FAILED: "border-soc-danger/40 bg-soc-danger/10 text-soc-danger",
};

function countByStatus(jobs: IngestionJob[]) {
  const counts: Record<JobStatus, number> = {
    QUARANTINED: 0,
    QUEUED: 0,
    VALIDATING: 0,
    PROCESSING: 0,
    COMPLETED: 0,
    REJECTED: 0,
    FAILED: 0,
  };
  for (const job of jobs) {
    counts[job.status] += 1;
  }
  return counts;
}

export function OverviewPage() {
  const health = useQuery({
    queryKey: ["system-health"],
    queryFn: fetchHealth,
    retry: 1,
    refetchInterval: 30_000,
  });

  const jobs = useQuery({
    queryKey: ["ingestion-jobs"],
    queryFn: () => fetchIngestionJobs(50),
    retry: false,
    refetchInterval: 15_000,
  });

  const counts = jobs.data ? countByStatus(jobs.data) : null;

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold tracking-tight">Overview &amp; Ingestion Status</h1>
        <p className="text-xs text-soc-muted mt-1">
          Live backend health and actual ingestion pipeline state. Zero fabricated telemetry.
        </p>
      </header>

      <section className="rounded-lg border border-soc-border bg-soc-surface p-5">
        <div className="flex items-center justify-between gap-4 mb-3">
          <h2 className="text-sm font-medium text-soc-text">API &amp; Database Readiness</h2>
          {health.isLoading && (
            <span className="inline-flex items-center gap-1.5 text-xs text-soc-cyan">
              <Loader2 className="w-3.5 h-3.5 animate-spin" /> Checking
            </span>
          )}
          {!health.isLoading && health.isError && (
            <span className="inline-flex items-center gap-1.5 text-xs text-soc-amber">
              <CloudOff className="w-3.5 h-3.5" /> Offline / Unreachable
            </span>
          )}
          {health.data && health.data.status === "ok" && (
            <span className="inline-flex items-center gap-1.5 text-xs text-soc-emerald">
              <CheckCircle2 className="w-3.5 h-3.5" /> Healthy
            </span>
          )}
          {health.data && health.data.status === "degraded" && (
            <span className="inline-flex items-center gap-1.5 text-xs text-soc-amber">
              <AlertTriangle className="w-3.5 h-3.5" /> Degraded
            </span>
          )}
        </div>

        {health.isError ? (
          <p className="text-xs text-soc-muted">
            Backend API is unreachable (
            {health.error instanceof Error ? health.error.message : "network error"}). Start FastAPI
            to inspect live state.
          </p>
        ) : health.data ? (
          <dl className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="rounded bg-soc-bg border border-soc-border p-3">
              <dt className="text-soc-muted">Version</dt>
              <dd className="mt-1 font-mono text-soc-text">{health.data.version}</dd>
            </div>
            <div className="rounded bg-soc-bg border border-soc-border p-3">
              <dt className="text-soc-muted">Resource Profile</dt>
              <dd className="mt-1 font-mono uppercase text-soc-cyan">{health.data.profile}</dd>
            </div>
            <div className="rounded bg-soc-bg border border-soc-border p-3">
              <dt className="text-soc-muted">Database</dt>
              <dd className="mt-1 font-mono text-soc-text">
                {health.data.database_ready ? "Connected" : "Unavailable"}
              </dd>
            </div>
            <div className="rounded bg-soc-bg border border-soc-border p-3">
              <dt className="text-soc-muted">Mode</dt>
              <dd className="mt-1 font-mono text-soc-emerald">
                {health.data.offline_mode ? "Offline-First" : "Online"}
              </dd>
            </div>
          </dl>
        ) : (
          <p className="text-xs text-soc-muted">Waiting for `/api/v1/health` response…</p>
        )}
      </section>

      {counts && (
        <section className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 text-xs">
          {(
            [
              ["Quarantined", counts.QUARANTINED],
              ["Queued", counts.QUEUED],
              ["Processing", counts.VALIDATING + counts.PROCESSING],
              ["Completed", counts.COMPLETED],
              ["Rejected", counts.REJECTED],
              ["Failed", counts.FAILED],
            ] as const
          ).map(([label, value]) => (
            <div key={label} className="rounded-lg border border-soc-border bg-soc-surface p-3">
              <p className="text-soc-muted text-[11px]">{label}</p>
              <p className="mt-1 font-mono text-base font-semibold text-soc-text">{value}</p>
            </div>
          ))}
        </section>
      )}

      {jobs.isLoading && (
        <p className="text-xs text-soc-muted">Loading ingestion jobs from backend…</p>
      )}

      {jobs.isError && (
        <EmptyStatePanel
          icon={<Upload className="w-5 h-5" />}
          title="Ingestion Jobs Unavailable"
          description={`Unable to load /api/v1/ingestion/uploads (${
            jobs.error instanceof Error ? jobs.error.message : "error"
          }). Authenticate or ensure the backend API is running.`}
        />
      )}

      {jobs.data && jobs.data.length === 0 && (
        <EmptyStatePanel
          icon={<Upload className="w-5 h-5" />}
          title="No Ingestion Jobs Yet"
          description="Upload a Zeek JSON, Suricata EVE JSON, CSV flow file, or PCAP via the authenticated API to begin processing."
        />
      )}

      {jobs.data && jobs.data.length > 0 && (
        <section className="rounded-lg border border-soc-border bg-soc-surface overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border text-soc-muted">
              <tr>
                <th className="px-4 py-2.5 font-medium">File</th>
                <th className="px-4 py-2.5 font-medium">Format</th>
                <th className="px-4 py-2.5 font-medium">Engine</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium">Accepted</th>
                <th className="px-4 py-2.5 font-medium">Rejected</th>
                <th className="px-4 py-2.5 font-medium">Profile</th>
                <th className="px-4 py-2.5 font-medium">SHA-256</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {jobs.data.map((job) => (
                <tr key={job.id} className="hover:bg-soc-elevated/40">
                  <td className="px-4 py-2.5 font-mono text-soc-text">
                    {job.original_filename_sanitized}
                  </td>
                  <td className="px-4 py-2.5 text-soc-muted">
                    {job.capture_format ?? job.source_format}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-soc-muted">
                    {job.processing_engine ?? "—"}
                  </td>
                  <td className="px-4 py-2.5">
                    <span
                      className={`inline-block rounded border px-2 py-0.5 font-mono text-[10px] ${STATUS_BADGE[job.status]}`}
                    >
                      {job.status}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-soc-text">{job.parsed_records}</td>
                  <td className="px-4 py-2.5 font-mono text-soc-text">{job.malformed_records}</td>
                  <td className="px-4 py-2.5 font-mono text-soc-cyan">
                    {job.feature_profile ?? "—"}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-soc-muted">
                    {job.file_sha256.slice(0, 12)}…
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}
