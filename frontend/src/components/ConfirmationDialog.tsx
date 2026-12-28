import { X } from "lucide-react";

export function ConfirmationDialog({
  open,
  title,
  description,
  confirmLabel = "Confirm",
  confirmTone = "neutral",
  busy = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  confirmTone?: "neutral" | "danger" | "emerald";
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  if (!open) return null;

  const btnCls =
    confirmTone === "danger"
      ? "bg-soc-danger/20 border-soc-danger/50 text-soc-danger hover:bg-soc-danger/30"
      : confirmTone === "emerald"
        ? "bg-soc-emerald/20 border-soc-emerald/50 text-soc-emerald hover:bg-soc-emerald/30"
        : "bg-soc-elevated border-soc-border text-soc-text hover:bg-soc-bg";

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
    >
      <div className="w-full max-w-md rounded-lg border border-soc-border bg-soc-surface p-5 space-y-4 shadow-xl">
        <div className="flex items-start justify-between gap-3">
          <h2 id="confirm-dialog-title" className="text-sm font-semibold text-soc-text">
            {title}
          </h2>
          <button
            type="button"
            aria-label="Close dialog"
            onClick={onCancel}
            className="text-soc-muted hover:text-soc-text"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <p className="text-xs text-soc-muted leading-relaxed">{description}</p>
        <div className="flex justify-end gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={onCancel}
            className="rounded border border-soc-border bg-soc-bg px-3 py-1.5 text-xs text-soc-text hover:bg-soc-elevated disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={onConfirm}
            className={`rounded border px-3 py-1.5 text-xs font-medium disabled:opacity-50 ${btnCls}`}
          >
            {busy ? "Working…" : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
