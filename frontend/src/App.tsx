import { Route, Routes } from "react-router-dom";

import { AppShell } from "./components/AppShell";
import { AlertsPage } from "./pages/AlertsPage";
import { CaseEvidencePage } from "./pages/CaseEvidencePage";
import { CaseLayout } from "./pages/CaseLayout";
import { CaseOverviewPage } from "./pages/CaseOverviewPage";
import { CaseReportPage } from "./pages/CaseReportPage";
import { CaseTimelinePage } from "./pages/CaseTimelinePage";
import { CasesPage } from "./pages/CasesPage";
import { EndpointsPage } from "./pages/EndpointsPage";
import { KnowledgePage } from "./pages/KnowledgePage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ReportsPage } from "./pages/ReportsPage";

export function App() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<OverviewPage />} />
        <Route path="endpoints" element={<EndpointsPage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="cases" element={<CasesPage />} />
        <Route path="cases/:caseId" element={<CaseLayout />}>
          <Route index element={<CaseOverviewPage />} />
          <Route path="timeline" element={<CaseTimelinePage />} />
          <Route path="evidence" element={<CaseEvidencePage />} />
          <Route path="report" element={<CaseReportPage />} />
        </Route>
        <Route path="knowledge" element={<KnowledgePage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
