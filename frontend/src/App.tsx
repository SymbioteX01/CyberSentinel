import { Route, Routes } from "react-router-dom";
import { AppShell } from "./components/AppShell";
import { EscalationPage } from "./pages/EscalationPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { ModelsIntelAuditPage } from "./pages/ModelsIntelAuditPage";
import { OverviewPage } from "./pages/OverviewPage";
import { TriagePage } from "./pages/TriagePage";

export function App() {
  return (
    <AppShell>
      <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/triage" element={<TriagePage />} />
        <Route path="/escalation" element={<EscalationPage />} />
        <Route path="/incidents" element={<IncidentsPage />} />
        <Route path="/models" element={<ModelsIntelAuditPage />} />
      </Routes>
    </AppShell>
  );
}
