import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, X } from "lucide-react";
import {
  DetectionItem,
  fetchDetectionEnrichment,
  fetchDetectionEvidence,
  runDetectionEnrichment,
} from "../lib/api";
import { StatusBadge } from "./StatusBadge";

export function DetectionDetailDrawer({
  detection,
  onClose,
}: {
  detection: DetectionItem | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const evidence = useQuery({
    queryKey: ["detection-evidence", detection?.id],
    queryFn: () => fetchDetectionEvidence(detection!.id),
    enabled: Boolean(detection),
    retry: false,
  });
  const enrichment = useQuery({
    queryKey: ["detection-enrichment", detection?.id],
    queryFn: () => fetchDetectionEnrichment(detection!.id),
    enabled: Boolean(detection),
    retry: false,
  });
  const enrichMut = useMutation({
    mutationFn: () => runDetectionEnrichment(detection!.id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["detection-enrichment", detection?.id] });
    },
  });

  if (!detection) return null;

  return (
    <div
      className="fixed inset-0 z-40 flex justify-end bg-black/60"
      role="dialog"
      aria-modal="true"
      aria-label="Detection evidence detail"
    >
      <div className="w-full max-w-xl h-full overflow-y-auto border-l border-soc-border bg-soc-surface p-5 space-y-5">
        <div className="flex items-start justify-between gap-3 border-b border-soc-border pb-3">
          <div>
            <p className="text-[11px] font-mono text-soc-muted">Detection {detection.id}</p>
            <h2 className="mt-1 text-base font-semibold text-soc-text">
              {detection.predicted_label}
            </h2>
            <div className="mt-2">
              <StatusBadge label={detection.evidence_tier} />
            </div>
          </div>
          <button
            type="button"
            aria-label="Close detection details"
            onClick={onClose}
            className="rounded border border-soc-border p-1.5 text-soc-muted hover:text-soc-text"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <section className="grid grid-cols-2 gap-3 text-xs">
          <div className="rounded border border-soc-border bg-soc-bg p-3">
            <p className="text-soc-muted">Confidence</p>
            <p className="mt-1 font-mono text-soc-cyan">
              {detection.calibrated_confidence != null
                ? `${(detection.calibrated_confidence * 100).toFixed(1)}%`
                : "Unavailable"}
            </p>
          </div>
          <div className="rounded border border-soc-border bg-soc-bg p-3">
            <p className="text-soc-muted">Model Version</p>
            <p className="mt-1 font-mono text-soc-text">{detection.model_version ?? "—"}</p>
          </div>
        </section>

        <div className="rounded border border-soc-amber/30 bg-soc-amber/5 p-3 text-[11px] text-soc-muted">
          <strong className="text-soc-amber">Immutable Evidence:</strong> Detection provenance is
          read-only. Analyst disposition/notes APIs for standalone detections are not yet exposed on
          the backend; promote or link to an incident for persistent investigation notes.
        </div>

        {evidence.isLoading && (
          <p className="inline-flex items-center gap-2 text-xs text-soc-cyan">
            <Loader2 className="w-3.5 h-3.5 animate-spin" /> Loading flow evidence…
          </p>
        )}

        {evidence.isError && (
          <p className="text-xs text-soc-danger">
            Failed to load evidence:{" "}
            {evidence.error instanceof Error ? evidence.error.message : "error"}
          </p>
        )}

        {evidence.data?.flagged_event && (
          <section className="space-y-2 text-xs">
            <h3 className="font-semibold text-soc-text">Flow Context &amp; Provenance</h3>
            <dl className="grid grid-cols-2 gap-2 rounded border border-soc-border bg-soc-bg p-3 font-mono text-[11px]">
              <div>
                <dt className="text-soc-muted">Source</dt>
                <dd className="text-soc-text">
                  {evidence.data.flagged_event.src_ip ?? "—"}:
                  {evidence.data.flagged_event.src_port ?? "—"}
                </dd>
              </div>
              <div>
                <dt className="text-soc-muted">Destination</dt>
                <dd className="text-soc-text">
                  {evidence.data.flagged_event.dst_ip ?? "—"}:
                  {evidence.data.flagged_event.dst_port ?? "—"}
                </dd>
              </div>
              <div>
                <dt className="text-soc-muted">Protocol</dt>
                <dd className="text-soc-cyan">{evidence.data.flagged_event.protocol ?? "—"}</dd>
              </div>
              <div>
                <dt className="text-soc-muted">Record Ref</dt>
                <dd className="text-soc-text">{evidence.data.flagged_event.source_record_ref}</dd>
              </div>
              <div className="col-span-2">
                <dt className="text-soc-muted">Event Time (UTC)</dt>
                <dd className="text-soc-text">{evidence.data.flagged_event.ts_start_utc ?? "—"}</dd>
              </div>
            </dl>
            {evidence.data.flagged_event.missing_features &&
              evidence.data.flagged_event.missing_features.length > 0 && (
                <p className="text-[11px] text-soc-amber font-mono">
                  Missing features (never zero-filled):{" "}
                  {evidence.data.flagged_event.missing_features.join(", ")}
                </p>
              )}
          </section>
        )}

        {evidence.data?.ingestion_provenance && (
          <section className="space-y-1.5 text-xs">
            <h3 className="font-semibold text-soc-text">Ingestion Provenance</h3>
            <div className="rounded border border-soc-border bg-soc-bg p-3 font-mono text-[11px] space-y-1">
              <p>Job: {evidence.data.ingestion_provenance.ingestion_job_id}</p>
              <p>Format: {evidence.data.ingestion_provenance.source_format}</p>
              <p>File SHA-256: {evidence.data.ingestion_provenance.file_sha256.slice(0, 24)}…</p>
            </div>
          </section>
        )}

        {evidence.data && (
          <section className="space-y-1.5 text-xs">
            <h3 className="font-semibold text-soc-text">
              Linked Incidents ({evidence.data.linked_incidents.length})
            </h3>
            {evidence.data.linked_incidents.length === 0 ? (
              <p className="text-soc-muted">No incidents linked to this ingestion job yet.</p>
            ) : (
              <ul className="space-y-1.5 font-mono text-[11px]">
                {evidence.data.linked_incidents.map((l) => (
                  <li key={l.id} className="rounded border border-soc-border bg-soc-bg p-2">
                    Incident {l.incident_id.slice(0, 8)} · {l.description || "Evidence link"}
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}

        {enrichment.data && (
          <section className="space-y-1.5 text-xs border-t border-soc-border pt-3">
            <div className="flex items-center justify-between gap-2">
              <h3 className="font-semibold text-soc-text">
                Threat Intelligence Enrichment ({enrichment.data.matches.length})
              </h3>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={enrichMut.isPending}
                  onClick={() => enrichMut.mutate()}
                  className="rounded border border-soc-cyan/40 bg-soc-cyan/10 px-2 py-0.5 text-[10px] text-soc-cyan disabled:opacity-40"
                >
                  {enrichMut.isPending ? "Matching…" : "Run Intel Match"}
                </button>
                <StatusBadge label={enrichment.data.status} />
              </div>
            </div>
            <p className="text-[11px] text-soc-muted">{enrichment.data.note}</p>
            {enrichment.data.matches.length > 0 && (
              <ul className="space-y-1.5 font-mono text-[11px]">
                {enrichment.data.matches.map((m) => (
                  <li key={m.indicator_id} className="rounded border border-soc-border bg-soc-bg p-2">
                    <span className="text-soc-amber">{m.ioc_type}:</span> {m.indicator_value} ·{" "}
                    {m.corroboration_status}
                    {m.attack_technique_ids.length > 0 && (
                      <span className="text-soc-cyan"> · {m.attack_technique_ids.join(", ")}</span>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}
      </div>
    </div>
  );
}
