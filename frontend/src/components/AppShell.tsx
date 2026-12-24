import { ReactNode } from "react";
import { NavLink } from "react-router-dom";
import {
  Activity,
  Database,
  FileWarning,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
} from "lucide-react";

const NAV_ITEMS = [
  { to: "/", label: "Overview & Ingestion", icon: Activity, end: true },
  { to: "/triage", label: "Detection & Triage", icon: ShieldAlert, end: false },
  { to: "/escalation", label: "Traffic & Escalation", icon: TrendingUp, end: false },
  { to: "/incidents", label: "Incidents & Decisions", icon: FileWarning, end: false },
  { to: "/models", label: "Models, Intel & Audit", icon: Database, end: false },
];

export function AppShell({ children }: { children: ReactNode }) {
  return (
    <div className="min-h-screen bg-soc-bg text-soc-text flex flex-col md:flex-row">
      <aside className="w-full md:w-64 shrink-0 border-b md:border-b-0 md:border-r border-soc-border bg-soc-surface flex flex-col">
        <div className="px-5 py-4 border-b border-soc-border flex items-center gap-2.5">
          <ShieldCheck className="w-6 h-6 text-soc-emerald shrink-0" />
          <div>
            <p className="font-semibold tracking-tight text-sm leading-tight">
              CyberSentinel Edge
            </p>
            <p className="text-[11px] text-soc-muted">v2.0 · Offline-First SOC</p>
          </div>
        </div>

        <nav
          aria-label="Primary navigation"
          className="p-3 flex md:flex-col gap-1 overflow-x-auto"
        >
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                [
                  "flex items-center gap-2.5 px-3 py-2 rounded-md text-xs font-medium whitespace-nowrap transition-colors",
                  isActive
                    ? "bg-soc-elevated text-soc-emerald border border-soc-emerald/30"
                    : "text-soc-muted hover:text-soc-text hover:bg-soc-elevated/60 border border-transparent",
                ].join(" ")
              }
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="mt-auto p-4 border-t border-soc-border hidden md:block">
          <div className="rounded border border-soc-border bg-soc-bg px-3 py-2 text-[11px] text-soc-muted">
            <p className="font-medium text-soc-text mb-0.5">Epistemic Standard</p>
            <p>Human approval required for all response actions. Zero fabricated metrics.</p>
          </div>
        </div>
      </aside>

      <main className="flex-1 min-w-0 p-5 md:p-8 max-w-6xl">{children}</main>
    </div>
  );
}
