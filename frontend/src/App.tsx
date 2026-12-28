import { lazy, Suspense } from "react";
import { Route, Routes } from "react-router-dom";
import { AppShell } from "./components/AppShell";

const OverviewPage = lazy(() =>
  import("./pages/OverviewPage").then((m) => ({ default: m.OverviewPage }))
);
const TriagePage = lazy(() =>
  import("./pages/TriagePage").then((m) => ({ default: m.TriagePage }))
);
const EscalationPage = lazy(() =>
  import("./pages/EscalationPage").then((m) => ({ default: m.EscalationPage }))
);
const IncidentsPage = lazy(() =>
  import("./pages/IncidentsPage").then((m) => ({ default: m.IncidentsPage }))
);
const ModelsIntelAuditPage = lazy(() =>
  import("./pages/ModelsIntelAuditPage").then((m) => ({ default: m.ModelsIntelAuditPage }))
);

function RouteLoading() {
  return (
    <p className="text-xs text-soc-muted py-6" role="status">
      Loading SOC view…
    </p>
  );
}

export function App() {
  return (
    <AppShell>
      <Suspense fallback={<RouteLoading />}>
        <Routes>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/triage" element={<TriagePage />} />
          <Route path="/escalation" element={<EscalationPage />} />
          <Route path="/incidents" element={<IncidentsPage />} />
          <Route path="/models" element={<ModelsIntelAuditPage />} />
        </Routes>
      </Suspense>
    </AppShell>
  );
}
