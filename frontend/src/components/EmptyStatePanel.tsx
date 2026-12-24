import { ReactNode } from "react";

export function EmptyStatePanel({
  title,
  description,
  icon,
}: {
  title: string;
  description: string;
  icon: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-dashed border-soc-border bg-soc-surface p-8 text-center">
      <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-full bg-soc-elevated text-soc-cyan">
        {icon}
      </div>
      <h2 className="text-sm font-semibold text-soc-text">{title}</h2>
      <p className="mt-1 text-xs text-soc-muted max-w-md mx-auto">{description}</p>
    </div>
  );
}
