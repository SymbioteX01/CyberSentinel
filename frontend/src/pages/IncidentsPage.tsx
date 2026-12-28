import { useQuery } from "@tanstack/react-query";
import { FileWarning, RefreshCw } from "lucide-react";
import { useMemo, useState } from "react";
import { EmptyStatePanel } from "../components/EmptyStatePanel";
import { IncidentDetailDrawer } from "../components/IncidentDetailDrawer";
import { MetricCard } from "../components/MetricCard";
import { SearchBar } from "../components/SearchBar";
import { StatusBadge } from "../components/StatusBadge";
import { fetchIncidents, IncidentItem } from "../lib/api";

export function IncidentsPage() {
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [selectedIncident, setSelectedIncident] = useState<IncidentItem | null>(null);

  const incidents = useQuery({
    queryKey: ["incidents-list"],
    queryFn: () => fetchIncidents(100),
    retry: false,
  });

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (incidents.data ?? []).filter((inc) => {
      if (statusFilter !== "ALL" && inc.status !== statusFilter) return false;
      if (!q) return true;
      return (
        inc.case_number.toLowerCase().includes(q) ||
        inc.title.toLowerCase().includes(q) ||
        inc.severity.toLowerCase().includes(q)
      );
    });
  }, [incidents.data, search, statusFilter]);

  const counts = useMemo(() => {
    const list = incidents.data ?? [];
    return {
      total: list.length,
      open: list.filter((i) => i.status === "open").length,
      investigating: list.filter((i) => i.status === "investigating").length,
      contained: list.filter((i) => i.status === "contained").length,
    };
  }, [incidents.data]);

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Incidents &amp; Decisions</h1>
          <p className="text-xs text-soc-muted mt-1">
            Case management, evidence linking, append-only notes, and human-approved response recommendations.
          </p>
        </div>
        <button
          type="button"
          onClick={() => incidents.refetch()}
          className="inline-flex items-center gap-1.5 rounded border border-soc-border bg-soc-surface px-3 py-1.5 text-xs text-soc-text hover:bg-soc-elevated"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${incidents.isFetching ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </header>

      <div className="rounded-lg border border-soc-emerald/30 bg-soc-emerald/5 p-4 text-xs text-soc-text">
        <strong className="text-soc-emerald">Human-in-the-Loop Policy:</strong> CyberSentinel Edge
        never executes autonomous blocking or isolation. All recommendations remain{" "}
        <span className="font-mono">proposed</span> until explicitly approved by an authenticated analyst.
      </div>

      {incidents.data && (
        <section className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          <MetricCard label="Total Cases" value={counts.total} />
          <MetricCard label="Open" value={counts.open} accentClass="text-soc-cyan" />
          <MetricCard label="Investigating" value={counts.investigating} accentClass="text-soc-amber" />
          <MetricCard label="Contained" value={counts.contained} accentClass="text-soc-emerald" />
        </section>
      )}

      <div className="flex flex-wrap items-center gap-3">
        <SearchBar
          value={search}
          onChange={setSearch}
          placeholder="Search case number, title, severity…"
          ariaLabel="Search incidents"
        />
        <select
          aria-label="Filter by incident status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded border border-soc-border bg-soc-bg px-3 py-1.5 text-xs text-soc-text"
        >
          <option value="ALL">All statuses</option>
          <option value="open">open</option>
          <option value="investigating">investigating</option>
          <option value="contained">contained</option>
          <option value="resolved">resolved</option>
          <option value="closed">closed</option>
        </select>
      </div>

      {incidents.isLoading && (
        <p className="text-xs text-soc-muted">Loading incidents from /api/v1/incidents…</p>
      )}

      {incidents.isError && (
        <EmptyStatePanel
          icon={<FileWarning className="w-5 h-5" />}
          title="Incidents Unavailable"
          description={`Unable to load /api/v1/incidents (${
            incidents.error instanceof Error ? incidents.error.message : "error"
          }). Sign in or ensure the backend API is running.`}
        />
      )}

      {incidents.data && filtered.length === 0 && (
        <EmptyStatePanel
          icon={<FileWarning className="w-5 h-5" />}
          title="No Matching Incidents"
          description="Promote correlated episode alerts or create an authorised case via /api/v1/incidents."
        />
      )}

      {filtered.length > 0 && (
        <section className="rounded-lg border border-soc-border bg-soc-surface overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-soc-border text-soc-muted">
              <tr>
                <th className="px-4 py-2.5 font-medium">Case</th>
                <th className="px-4 py-2.5 font-medium">Title</th>
                <th className="px-4 py-2.5 font-medium">Severity</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium">Confidence</th>
                <th className="px-4 py-2.5 font-medium">Created</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {filtered.map((inc) => (
                <tr
                  key={inc.id}
                  onClick={() => setSelectedIncident(inc)}
                  className="hover:bg-soc-elevated/40 cursor-pointer"
                >
                  <td className="px-4 py-2.5 font-mono text-soc-cyan hover:underline">
                    {inc.case_number}
                  </td>
                  <td className="px-4 py-2.5 text-soc-text">{inc.title}</td>
                  <td className="px-4 py-2.5">
                    <StatusBadge label={inc.severity} />
                  </td>
                  <td className="px-4 py-2.5">
                    <StatusBadge label={inc.status} />
                  </td>
                  <td className="px-4 py-2.5 font-mono text-soc-muted">
                    {inc.confidence != null ? `${(inc.confidence * 100).toFixed(1)}%` : "—"}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-soc-muted">
                    {inc.created_at.slice(0, 19).replace("T", " ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      <IncidentDetailDrawer
        incident={selectedIncident}
        onClose={() => setSelectedIncident(null)}
      />
    </div>
  );
}
