import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { SystemProvider } from "./lib/SystemContext";
import { ThemeProvider } from "./lib/ThemeContext";
import AtlasPage from "./pages/AtlasPage";
import AnalystPage from "./pages/AnalystPage";
import TriagePage from "./pages/TriagePage";
import EnrichPage from "./pages/EnrichPage";
import BrowsePage from "./pages/BrowsePage";
import ClassPage from "./pages/ClassPage";
import ProgramPage from "./pages/ProgramPage";
import ReportPage from "./pages/ReportPage";
import BypassesPage from "./pages/BypassesPage";
import BypassTagPage from "./pages/BypassTagPage";
import PayloadsPage from "./pages/PayloadsPage";
import PayloadTopicPage from "./pages/PayloadTopicPage";
import CvesPage from "./pages/CvesPage";
import CveDetailPage from "./pages/CveDetailPage";
import SystemPage from "./pages/SystemPage";

export default function App() {
  return (
    <ThemeProvider>
      <SystemProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/" element={<AtlasPage />} />
            <Route path="/analyst" element={<AnalystPage />} />
            <Route path="/triage" element={<TriagePage />} />
            <Route path="/enrich" element={<EnrichPage />} />
            <Route path="/browse" element={<BrowsePage />} />
            <Route path="/class/:id" element={<ClassPage />} />
            <Route path="/program/:name" element={<ProgramPage />} />
            <Route path="/report/:id" element={<ReportPage />} />
            <Route path="/bypasses" element={<BypassesPage />} />
            <Route path="/bypasses/:tag" element={<BypassTagPage />} />
            <Route path="/payloads" element={<PayloadsPage />} />
            <Route path="/payloads/*" element={<PayloadTopicPage />} />
            <Route path="/cves" element={<CvesPage />} />
            <Route path="/cve/:id" element={<CveDetailPage />} />
            <Route path="/system" element={<SystemPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </SystemProvider>
    </ThemeProvider>
  );
}
