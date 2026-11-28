import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AppLayout } from "./components/AppLayout";
import { SocProvider } from "./context/SocContext";
import { ApprovalsPage } from "./pages/ApprovalsPage";
import { DashboardPage } from "./pages/DashboardPage";
import { EnvironmentPage } from "./pages/EnvironmentPage";
import { InvestigationDetailPage } from "./pages/InvestigationDetailPage";
import { InvestigationsPage } from "./pages/InvestigationsPage";

export default function App() {
  return (
    <BrowserRouter>
      <SocProvider>
        <AppLayout>
          <Routes>
            <Route path="/" element={<DashboardPage />} />
            <Route path="/investigations" element={<InvestigationsPage />} />
            <Route
              path="/investigations/:investigationId"
              element={<InvestigationDetailPage />}
            />
            <Route path="/approvals" element={<ApprovalsPage />} />
            <Route path="/environment" element={<EnvironmentPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </AppLayout>
      </SocProvider>
    </BrowserRouter>
  );
}
