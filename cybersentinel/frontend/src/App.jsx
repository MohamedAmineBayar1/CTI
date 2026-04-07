import { AnimatePresence, motion } from "framer-motion";
import { BrowserRouter, Route, Routes, useLocation } from "react-router-dom";
import CyberFrame from "./components/CyberFrame";
import NavBar from "./components/NavBar";
import useSOCData from "./hooks/useSOCData";
import Dashboard from "./pages/Dashboard";
import ThreatMap from "./pages/ThreatMap";
import IncidentLab from "./pages/IncidentLab";
import ModelIntelligence from "./pages/ModelIntelligence";
import KPIDashboard from "./pages/KPIDashboard";
import ForensicTimeline from "./pages/ForensicTimeline";
import ReportExport from "./components/ReportExport";
import ReportAnalyzer from "./pages/ReportAnalyzer";

function PageOutlet({ socData }) {
  // Selects which page to render based on the current route.
  const location = useLocation();
  const offline = socData.offline || !!socData.error;
  const online = !offline;
  const criticalCount = (Array.isArray(socData.threats) ? socData.threats : []).filter((t) => t && t.priority === "CRITICAL").length;

  if (!online) {
    return (
      <CyberFrame title="SOC STATUS" status="offline">
        <div className="mono" style={{ fontSize: 18, marginTop: 10 }}>
          <span className="offline-pulse">SYSTEM OFFLINE — Reconnecting...</span>
        </div>
      </CyberFrame>
    );
  }

  return (
    <>
      <NavBar criticalCount={criticalCount} online={online} />
      <AnimatePresence mode="wait">
        <motion.div
          key={location.pathname}
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: 20 }}
          transition={{ duration: 0.5 }}
        >
          <Routes location={location}>
            <Route path="/" element={<Dashboard socData={socData} />} />
            <Route path="/map" element={<ThreatMap socData={socData} />} />
            <Route path="/lab" element={<IncidentLab socData={socData} />} />
            <Route path="/models" element={<ModelIntelligence socData={socData} />} />
            <Route path="/kpis" element={<KPIDashboard socData={socData} />} />
            <Route path="/forensics" element={<ForensicTimeline socData={socData} />} />
            <Route path="/report-analyzer" element={<ReportAnalyzer />} />
          </Routes>
        </motion.div>
      </AnimatePresence>
    </>
  );
}

export default function App() {
  // Wires the application together and fetches SOC data.
  const socData = useSOCData();
  return (
    <BrowserRouter>
      <div className="page-shell">
        <PageOutlet socData={socData} />
        <ReportExport />
      </div>
    </BrowserRouter>
  );
}

