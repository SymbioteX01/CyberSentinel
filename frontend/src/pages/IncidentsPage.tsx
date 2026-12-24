import { FileWarning } from "lucide-react";
import { EmptyStatePanel } from "../components/EmptyStatePanel";

export function IncidentsPage() {
  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold tracking-tight">Incidents &amp; Decisions</h1>
        <p className="text-xs text-soc-muted mt-1">
          Case management, analyst notes, human-approval response gate, and sanitized JSON/HTML dossier exports.
        </p>
      </header>

      <div className="rounded-lg border border-soc-emerald/30 bg-soc-emerald/5 p-4 text-xs text-soc-text">
        <strong className="text-soc-emerald">Human-in-the-Loop Policy:</strong> CyberSentinel Edge
        never executes autonomous blocking or isolation. All recommendations remain{" "}
        <span className="font-mono">proposed</span> until explicitly approved by an authenticated analyst.
      </div>

      <EmptyStatePanel
        icon={<FileWarning className="w-5 h-5" />}
        title="No Open Incidents"
        description="Escalate correlated episode alerts to create an incident case and export XSS/CSV-injection-safe JSON or printable HTML dossiers."
      />
    </div>
  );
}
