import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, ShieldAlert, X } from "lucide-react";
import { useState } from "react";
import {
  addIncidentNote,
  decideIncidentRecommendation,
  fetchIncidentAudit,
  fetchIncidentNotes,
  fetchIncidentRecommendations,
  fetchIncidentTimeline,
  IncidentItem,
  Recommendation,
  updateIncidentStatus,
} from "../lib/api";
import { ConfirmationDialog } from "./ConfirmationDialog";
import { StatusBadge } from "./StatusBadge";

const TRANSITIONS: Record<string, string[]> = {
  open: ["investigating", "contained", "resolved", "closed"],
  investigating: ["contained", "resolved", "closed"],
  contained: ["investigating", "resolved", "closed"],
  resolved: ["closed", "investigating"],
  closed: ["open"],
};

export function IncidentDetailDrawer({
  incident,
  onClose,
}: {
  incident: IncidentItem | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [noteText, setNoteText] = useState("");
  const [statusReason, setStatusReason] = useState("");
  const [nextStatus, setNextStatus] = useState("");
  const [decisionComment, setDecisionComment] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);
  const [pendingDecision, setPendingDecision] = useState<{
    rec: Recommendation;
    decision: "approve" | "reject";
  } | null>(null);

  const id = incident?.id ?? "";
  const notes = useQuery({
    queryKey: ["incident-notes", id],
    queryFn: () => fetchIncidentNotes(id),
    enabled: Boolean(id),
    retry: false,
  });
  const recs = useQuery({
    queryKey: ["incident-recs", id],
    queryFn: () => fetchIncidentRecommendations(id),
    enabled: Boolean(id),
    retry: false,
  });
  const timeline = useQuery({
    queryKey: ["incident-timeline", id],
    queryFn: () => fetchIncidentTimeline(id),
    enabled: Boolean(id),
    retry: false,
  });
  const audit = useQuery({
    queryKey: ["incident-audit", id],
    queryFn: () => fetchIncidentAudit(id),
    enabled: Boolean(id),
    retry: false,
  });

  const invalidateAll = () => {
    void qc.invalidateQueries({ queryKey: ["incidents-list"] });
    void qc.invalidateQueries({ queryKey: ["incident-notes", id] });
    void qc.invalidateQueries({ queryKey: ["incident-recs", id] });
    void qc.invalidateQueries({ queryKey: ["incident-timeline", id] });
    void qc.invalidateQueries({ queryKey: ["incident-audit", id] });
  };

  const noteMut = useMutation({
    mutationFn: () => addIncidentNote(id, noteText.trim()),
    onSuccess: () => {
      setNoteText("");
      setActionError(null);
      invalidateAll();
    },
    onError: (err) => setActionError(err instanceof Error ? err.message : "Failed to add note"),
  });

  const statusMut = useMutation({
    mutationFn: () => updateIncidentStatus(id, nextStatus, statusReason.trim()),
    onSuccess: () => {
      setNextStatus("");
      setStatusReason("");
      setActionError(null);
      invalidateAll();
    },
    onError: (err) => setActionError(err instanceof Error ? err.message : "Status update failed"),
  });

  const decisionMut = useMutation({
    mutationFn: (arg: { recId: string; decision: "approve" | "reject"; comment: string }) =>
      decideIncidentRecommendation(id, arg.recId, arg.decision, arg.comment),
    onSuccess: () => {
      setPendingDecision(null);
      setDecisionComment("");
      setActionError(null);
      invalidateAll();
    },
    onError: (err) => {
      setPendingDecision(null);
      setActionError(err instanceof Error ? err.message : "Decision failed");
    },
  });

  if (!incident) return null;
  const allowedNext = TRANSITIONS[incident.status] ?? [];

  return (
    <div
      className="fixed inset-0 z-40 flex justify-end bg-black/60"
      role="dialog"
      aria-modal="true"
      aria-label="Incident workflow detail"
    >
      <div className="w-full max-w-2xl h-full overflow-y-auto border-l border-soc-border bg-soc-surface p-5 space-y-5">
        <div className="flex items-start justify-between gap-3 border-b border-soc-border pb-3">
          <div>
            <p className="font-mono text-[11px] text-soc-cyan">{incident.case_number}</p>
            <h2 className="mt-1 text-base font-semibold text-soc-text">{incident.title}</h2>
            <div className="mt-2 flex gap-2">
              <StatusBadge label={incident.severity} />
              <StatusBadge label={incident.status} />
            </div>
          </div>
          <button
            type="button"
            aria-label="Close incident details"
            onClick={onClose}
            className="rounded border border-soc-border p-1.5 text-soc-muted hover:text-soc-text"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {actionError && (
          <div className="rounded border border-soc-danger/40 bg-soc-danger/10 p-3 text-xs text-soc-danger">
            {actionError}
          </div>
        )}

        {/* Status Transition */}
        <section className="rounded border border-soc-border bg-soc-bg p-3.5 space-y-2.5 text-xs">
          <h3 className="font-semibold text-soc-text">Transition Incident Status</h3>
          <div className="flex flex-wrap gap-2">
            <select
              aria-label="Target incident status"
              value={nextStatus}
              onChange={(e) => setNextStatus(e.target.value)}
              className="rounded border border-soc-border bg-soc-surface px-2.5 py-1.5 text-xs text-soc-text"
            >
              <option value="">Select target status…</option>
              {allowedNext.map((st) => (
                <option key={st} value={st}>
                  {st}
                </option>
              ))}
            </select>
            <input
              type="text"
              aria-label="Status transition reason"
              value={statusReason}
              onChange={(e) => setStatusReason(e.target.value)}
              placeholder="Reason (required to close/reopen)"
              className="flex-1 min-w-[180px] rounded border border-soc-border bg-soc-surface px-2.5 py-1.5 text-xs text-soc-text"
            />
            <button
              type="button"
              disabled={!nextStatus || statusMut.isPending}
              onClick={() => statusMut.mutate()}
              className="rounded border border-soc-cyan/40 bg-soc-cyan/10 px-3 py-1.5 text-xs text-soc-cyan disabled:opacity-40"
            >
              Apply
            </button>
          </div>
        </section>

        {/* Human-Approved Response Recommendations */}
        <section className="space-y-2.5 text-xs">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold text-soc-text">Response Recommendations</h3>
            <span className="text-[10px] text-soc-emerald font-mono">
              Decision record only — no auto-execution
            </span>
          </div>
          {recs.data && recs.data.length > 0 ? (
            <div className="space-y-2">
              {recs.data.map((rec) => (
                <div key={rec.id} className="rounded border border-soc-border bg-soc-bg p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-soc-text">
                      {rec.action_type} → {rec.target_ref}
                    </span>
                    <StatusBadge label={rec.status} />
                  </div>
                  <p className="text-soc-muted">{rec.rationale}</p>
                  {rec.approval_comment && (
                    <p className="text-[11px] font-mono text-soc-muted">
                      Decision note: {rec.approval_comment}
                    </p>
                  )}
                  {rec.status === "proposed" && (
                    <div className="flex flex-wrap gap-2 pt-1">
                      <input
                        type="text"
                        aria-label="Decision rationale"
                        value={decisionComment}
                        onChange={(e) => setDecisionComment(e.target.value)}
                        placeholder="Decision reason (required to reject)"
                        className="flex-1 min-w-[160px] rounded border border-soc-border bg-soc-surface px-2.5 py-1 text-[11px] text-soc-text"
                      />
                      <button
                        type="button"
                        onClick={() => setPendingDecision({ rec, decision: "approve" })}
                        className="rounded border border-soc-emerald/40 bg-soc-emerald/10 px-2.5 py-1 text-[11px] text-soc-emerald"
                      >
                        Approve
                      </button>
                      <button
                        type="button"
                        onClick={() => setPendingDecision({ rec, decision: "reject" })}
                        className="rounded border border-soc-danger/40 bg-soc-danger/10 px-2.5 py-1 text-[11px] text-soc-danger"
                      >
                        Reject
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <p className="text-soc-muted">No response recommendations recorded for this incident.</p>
          )}
        </section>

        {/* Append-Only Analyst Notes */}
        <section className="space-y-2.5 text-xs">
          <h3 className="font-semibold text-soc-text">Analyst Investigation Notes (Append-Only)</h3>
          <div className="flex gap-2">
            <input
              type="text"
              aria-label="New analyst note"
              value={noteText}
              onChange={(e) => setNoteText(e.target.value)}
              placeholder="Add investigation finding…"
              className="flex-1 rounded border border-soc-border bg-soc-bg px-3 py-1.5 text-xs text-soc-text"
            />
            <button
              type="button"
              disabled={noteText.trim().length < 2 || noteMut.isPending}
              onClick={() => noteMut.mutate()}
              className="rounded border border-soc-border bg-soc-elevated px-3 py-1.5 text-xs text-soc-text disabled:opacity-40"
            >
              Add Note
            </button>
          </div>
          {notes.data && notes.data.length > 0 && (
            <ul className="space-y-1.5">
              {notes.data.map((n) => (
                <li key={n.id} className="rounded border border-soc-border bg-soc-bg p-2.5">
                  <p className="text-soc-text">{n.note_markdown}</p>
                  <p className="mt-1 font-mono text-[10px] text-soc-muted">
                    {n.created_at.slice(0, 19).replace("T", " ")} · actor {n.author_id.slice(0, 8)}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* Timeline */}
        {timeline.data && timeline.data.length > 0 && (
          <section className="space-y-2 text-xs">
            <h3 className="font-semibold text-soc-text">Incident Timeline</h3>
            <ol className="space-y-1.5 border-l border-soc-border pl-3">
              {timeline.data.map((ev, i) => (
                <li key={`${ev.type}-${i}`} className="text-[11px]">
                  <span className="font-mono text-soc-cyan">{ev.type}</span>{" "}
                  <span className="text-soc-muted">
                    ({ev.timestamp.slice(0, 19).replace("T", " ")})
                  </span>
                  <p className="text-soc-text">{ev.summary}</p>
                </li>
              ))}
            </ol>
          </section>
        )}

        {/* Hash-Chained Audit Verification */}
        <section className="space-y-2 text-xs border-t border-soc-border pt-3">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold text-soc-text">Audit Chain Verification</h3>
            {audit.data ? (
              audit.data.chain_valid ? (
                <span className="inline-flex items-center gap-1 font-mono text-[11px] text-soc-emerald">
                  <CheckCircle2 className="w-3.5 h-3.5" /> VERIFIED ({audit.data.total_chain_entries} entries)
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 font-mono text-[11px] text-soc-danger">
                  <ShieldAlert className="w-3.5 h-3.5" /> VERIFICATION FAILED
                </span>
              )
            ) : (
              <span className="font-mono text-[11px] text-soc-muted">
                {audit.isError ? "UNAVAILABLE (admin/auditor role required)" : "Not yet verified"}
              </span>
            )}
          </div>
          {audit.data && audit.data.items.length > 0 && (
            <ul className="space-y-1 font-mono text-[10px] text-soc-muted">
              {audit.data.items.slice(0, 10).map((a) => (
                <li key={a.id} className="rounded border border-soc-border bg-soc-bg px-2.5 py-1.5">
                  #{a.id} · {a.action} · {a.outcome} · {a.entry_hash.slice(0, 12)}…
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <ConfirmationDialog
        open={Boolean(pendingDecision)}
        title={
          pendingDecision?.decision === "approve"
            ? "Approve Response Recommendation"
            : "Reject Response Recommendation"
        }
        description="This records an immutable, audited human decision only. CyberSentinel Edge does NOT automatically block hosts or alter firewalls."
        confirmLabel={pendingDecision?.decision === "approve" ? "Confirm Approval" : "Confirm Rejection"}
        confirmTone={pendingDecision?.decision === "approve" ? "emerald" : "danger"}
        busy={decisionMut.isPending}
        onCancel={() => setPendingDecision(null)}
        onConfirm={() => {
          if (!pendingDecision) return;
          decisionMut.mutate({
            recId: pendingDecision.rec.id,
            decision: pendingDecision.decision,
            comment: decisionComment.trim(),
          });
        }}
      />
    </div>
  );
}
