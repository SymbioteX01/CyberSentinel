import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, CloudOff, Loader2, RefreshCw, Upload } from "lucide-react";
import { useMemo, useState } from "react";
import { EmptyStatePanel } from "../components/EmptyStatePanel";
import { SearchBar } from "../components/SearchBar";
import { StatusBadge } from "../components/StatusBadge";
import { fetchHealth, fetchIngestionJobs, IngestionJob, JobStatus, uploadTelemetryFile } from "../lib/api";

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

  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<"ALL" | JobStatus>("ALL");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [uploadNotice, setUploadNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  async function handleUpload() {
    if (!selectedFile) return;
    setUploading(true);
    setUploadNotice(null);
    try {
      const job = await uploadTelemetryFile(selectedFile);
      setUploadNotice({
        kind: "ok",
        text: job.duplicate
          ? `Duplicate detected — existing job ${job.id.slice(0, 8)} (${job.status}) reused.`
          : `Uploaded & quarantined ${job.original_filename_sanitized} (SHA-256 ${job.file_sha256.slice(0, 12)}…, status ${job.status}).`,
      });
      setSelectedFile(null);
      await jobs.refetch();
    } catch (err) {
      setUploadNotice({
        kind: "err",
        text: err instanceof Error ? err.message : "Upload failed",
      });
    } finally {
      setUploading(false);
    }
  }

  const counts = jobs.data ? countByStatus(jobs.data) : null;
  const filteredJobs = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (jobs.data ?? []).filter((job) => {
      if (statusFilter !== "ALL" && job.status !== statusFilter) return false;
      if (!q) return true;
      return (
        job.original_filename_sanitized.toLowerCase().includes(q) ||
        job.id.toLowerCase().includes(q) ||
        (job.processing_engine ?? "").toLowerCase().includes(q)
      );
    });
  }, [jobs.data, search, statusFilter]);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Overview &amp; Ingestion Status</h1>
          <p className="text-xs text-soc-muted mt-1">
            Live backend health and actual ingestion pipeline state. Zero fabricated telemetry.
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            void health.refetch();
            void jobs.refetch();
          }}
          className="inline-flex items-center gap-1.5 rounded border border-soc-border bg-soc-surface px-3 py-1.5 text-xs text-soc-text hover:bg-soc-elevated"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${jobs.isFetching ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </header>

      <section className="rounded-lg border border-soc-border bg-soc-surface p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-2">
          <div>
            <h2 className="text-sm font-medium text-soc-text">Manual Telemetry Upload</h2>
            <p className="text-xs text-soc-muted mt-0.5">
              Upload authorised Zeek JSON, Suricata EVE JSON, CSV flows, or PCAP/PCAPNG captures (requires Sign In).
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="file"
              accept=".json,.jsonl,.log,.csv,.pcap,.pcapng"
              onChange={(e) => {
                setSelectedFile(e.target.files?.[0] ?? null);
                setUploadNotice(null);
              }}
              className="text-xs text-soc-muted file:mr-2 file:rounded file:border file:border-soc-border file:bg-soc-elevated file:px-2.5 file:py-1 file:text-xs file:text-soc-text hover:file:bg-soc-bg"
              aria-label="Select telemetry file to upload"
            />
            <button
              type="button"
              disabled={!selectedFile || uploading}
              onClick={() => void handleUpload()}
              className="inline-flex items-center gap-1.5 rounded border border-soc-emerald/40 bg-soc-emerald/15 px-3 py-1.5 text-xs font-medium text-soc-emerald hover:bg-soc-emerald/25 disabled:opacity-50"
            >
              {uploading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Upload className="w-3.5 h-3.5" />}
              {uploading ? "Uploading…" : "Upload"}
            </button>
          </div>
        </div>
        {uploadNotice && (
          <p
            className={`mt-2 text-xs rounded border px-3 py-1.5 ${
              uploadNotice.kind === "ok"
                ? "border-soc-emerald/40 bg-soc-emerald/10 text-soc-emerald"
                : "border-red-900/60 bg-red-950/40 text-red-400"
            }`}
          >
            {uploadNotice.text}
          </p>
        )}
      </section>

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
        <div className="flex flex-wrap items-center gap-3">
          <SearchBar
            value={search}
            onChange={setSearch}
            placeholder="Search filename, job ID, or engine…"
            ariaLabel="Search ingestion jobs"
          />
          <select
            aria-label="Filter ingestion status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as "ALL" | JobStatus)}
            className="rounded border border-soc-border bg-soc-bg px-3 py-1.5 text-xs text-soc-text"
          >
            <option value="ALL">All statuses</option>
            <option value="QUARANTINED">Quarantined</option>
            <option value="QUEUED">Queued</option>
            <option value="VALIDATING">Validating</option>
            <option value="PROCESSING">Processing</option>
            <option value="COMPLETED">Completed</option>
            <option value="REJECTED">Rejected</option>
            <option value="FAILED">Failed</option>
          </select>
        </div>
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
              {filteredJobs.map((job) => (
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
                    <StatusBadge label={job.status} />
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
