import { FormEvent, ReactNode, useState } from "react";
import { NavLink } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  Database,
  FileWarning,
  LogIn,
  LogOut,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
} from "lucide-react";
import {
  AuthUserSummary,
  getStoredUser,
  loginWithPassword,
  logoutSession,
} from "../lib/api";

const NAV_ITEMS = [
  { to: "/", label: "Overview & Ingestion", icon: Activity, end: true },
  { to: "/triage", label: "Detection & Triage", icon: ShieldAlert, end: false },
  { to: "/escalation", label: "Traffic & Escalation", icon: TrendingUp, end: false },
  { to: "/incidents", label: "Incidents & Decisions", icon: FileWarning, end: false },
  { to: "/models", label: "Models, Intel & Audit", icon: Database, end: false },
];

export function AppShell({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [user, setUser] = useState<AuthUserSummary | null>(() => getStoredUser());
  const [loginOpen, setLoginOpen] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    setAuthError(null);
    setSubmitting(true);
    try {
      const signedIn = await loginWithPassword(username.trim(), password);
      setUser(signedIn);
      setUsername("");
      setPassword("");
      setLoginOpen(false);
      await queryClient.invalidateQueries();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Sign-in failed");
    } finally {
      setSubmitting(false);
    }
  }

  function handleLogout() {
    logoutSession();
    setUser(null);
    void queryClient.invalidateQueries();
  }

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

        <div className="mt-auto p-4 border-t border-soc-border space-y-2.5">
          {user ? (
            <div className="rounded border border-soc-border bg-soc-bg px-3 py-2 text-[11px] flex items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="font-medium text-soc-text truncate">{user.username}</p>
                <p className="text-soc-muted uppercase tracking-wide text-[10px]">{user.role}</p>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                className="text-soc-muted hover:text-soc-text p-1 rounded"
                title="Sign out"
                aria-label="Sign out"
              >
                <LogOut className="w-3.5 h-3.5" />
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setLoginOpen(true)}
              className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-md text-xs font-medium bg-soc-elevated text-soc-emerald border border-soc-emerald/30 hover:bg-soc-elevated/80 transition-colors"
            >
              <LogIn className="w-3.5 h-3.5" />
              <span>Sign In</span>
            </button>
          )}
          <div className="hidden md:block rounded border border-soc-border bg-soc-bg px-3 py-2 text-[11px] text-soc-muted">
            <p className="font-medium text-soc-text mb-0.5">Epistemic Standard</p>
            <p>Human approval required for all response actions. Zero fabricated metrics.</p>
          </div>
        </div>
      </aside>

      <main className="flex-1 min-w-0 p-5 md:p-8 max-w-6xl">{children}</main>

      {loginOpen && (
        <div
          className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Sign in to CyberSentinel Edge"
        >
          <form
            onSubmit={handleLogin}
            className="w-full max-w-sm rounded-lg border border-soc-border bg-soc-surface p-5 space-y-4"
          >
            <div>
              <h2 className="text-sm font-semibold text-soc-text">Sign in to CyberSentinel Edge</h2>
              <p className="text-[11px] text-soc-muted mt-0.5">
                Authenticate to load protected detections, incidents, and audit data.
              </p>
            </div>
            {authError && (
              <p className="text-xs text-red-400 bg-red-950/40 border border-red-900/60 rounded px-2.5 py-1.5">
                {authError}
              </p>
            )}
            <label className="block space-y-1 text-xs">
              <span className="text-soc-muted">Username</span>
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full rounded border border-soc-border bg-soc-bg px-2.5 py-1.5 text-soc-text text-xs focus:outline-none focus:border-soc-emerald"
                autoComplete="username"
              />
            </label>
            <label className="block space-y-1 text-xs">
              <span className="text-soc-muted">Password</span>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded border border-soc-border bg-soc-bg px-2.5 py-1.5 text-soc-text text-xs focus:outline-none focus:border-soc-emerald"
                autoComplete="current-password"
              />
            </label>
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => {
                  setLoginOpen(false);
                  setAuthError(null);
                }}
                className="px-3 py-1.5 rounded text-xs text-soc-muted hover:text-soc-text border border-soc-border"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="px-3 py-1.5 rounded text-xs font-medium bg-soc-emerald/20 text-soc-emerald border border-soc-emerald/40 hover:bg-soc-emerald/30 disabled:opacity-50"
              >
                {submitting ? "Signing in…" : "Sign In"}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
