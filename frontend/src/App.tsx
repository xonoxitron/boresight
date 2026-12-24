import { lazy, Suspense } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import ErrorBoundary from "./components/ErrorBoundary";
import { SystemProvider, useSystemHealth } from "./lib/SystemContext";
import { ThemeProvider } from "./lib/ThemeContext";
import AtlasPage from "./pages/AtlasPage";

const AnalystPage = lazy(() => import("./pages/AnalystPage"));
const TriagePage = lazy(() => import("./pages/TriagePage"));
const EnrichPage = lazy(() => import("./pages/EnrichPage"));
const WorkspacePage = lazy(() => import("./pages/WorkspacePage"));
const BrowsePage = lazy(() => import("./pages/BrowsePage"));
const ClassPage = lazy(() => import("./pages/ClassPage"));
const ProgramPage = lazy(() => import("./pages/ProgramPage"));
const ReportPage = lazy(() => import("./pages/ReportPage"));
const BypassesPage = lazy(() => import("./pages/BypassesPage"));
const BypassTagPage = lazy(() => import("./pages/BypassTagPage"));
const PayloadsPage = lazy(() => import("./pages/PayloadsPage"));
const PayloadTopicPage = lazy(() => import("./pages/PayloadTopicPage"));
const CvesPage = lazy(() => import("./pages/CvesPage"));
const CveDetailPage = lazy(() => import("./pages/CveDetailPage"));
const SystemPage = lazy(() => import("./pages/SystemPage"));

function RouteFallback() {
  return (
    <div
      role="status"
      aria-live="polite"
      style={{
        minHeight: "100vh",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        background: "var(--bg)",
        color: "var(--dim)",
        fontSize: "0.82rem",
        fontVariationSettings: '"MONO" 0.6',
      }}
    >
      Loading local Boresight view...
    </div>
  );
}

function AuthKeyedRoutes() {
  const { authVersion } = useSystemHealth();
  return (
    <ErrorBoundary key={authVersion} name="Boresight Application">
      <Suspense fallback={<RouteFallback />}>
        <Routes>
          <Route path="/" element={<AtlasPage />} />
          <Route path="/analyst" element={<AnalystPage />} />
          <Route path="/triage" element={<TriagePage />} />
          <Route path="/enrich" element={<EnrichPage />} />
          <Route path="/workspace" element={<WorkspacePage />} />
          <Route path="/workspace/:slug" element={<WorkspacePage />} />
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
      </Suspense>
    </ErrorBoundary>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <SystemProvider>
        <BrowserRouter>
          <AuthKeyedRoutes />
        </BrowserRouter>
      </SystemProvider>
    </ThemeProvider>
  );
}
