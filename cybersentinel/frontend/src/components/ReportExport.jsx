import { useState } from "react";
import axios from "axios";
import toast from "react-hot-toast";
import jsPDF from "jspdf";
import "jspdf-autotable";

const API_BASE = "http://localhost:3001";

function titleCase(s) {
  // Converts a key to a more readable label.
  return String(s || "")
    .replace(/_/g, " ")
    .replace(/\b\w/g, (m) => m.toUpperCase());
}

async function fetchReport() {
  // Fetches /api/report from the Node backend.
  const res = await axios.get(`${API_BASE}/api/report`, { timeout: 10000 });
  if (!res.data || (res.data.success === false && res.data.error)) throw new Error(res.data.error || "Backend returned failure.");
  return res.data.data || res.data;
}

export default function ReportExport() {
  // Renders a floating PDF export button that generates a report from /api/report.
  const [busy, setBusy] = useState(false);

  async function onExport() {
    // Generates and downloads a PDF report.
    if (busy) return;
    setBusy(true);
    try {
      const report = await fetchReport();
      const doc = new jsPDF({ orientation: "portrait", unit: "pt", format: "a4" });

      const cover = report.cover || {};
      const genAt = cover.generatedAt || new Date().toISOString();
      const classification = cover.classification || "CONFIDENTIAL";
      const platform = cover.platform || "CYBERSENTINEL";

      doc.setFont("helvetica", "bold");
      doc.setFontSize(20);
      doc.setTextColor(0, 245, 255);
      doc.text(platform, 40, 80);
      doc.setFontSize(12);
      doc.setTextColor(232, 244, 253);
      doc.text("BANKING CTI SOC Platform", 40, 105);
      doc.setTextColor(191, 0, 255);
      doc.setFontSize(12);
      doc.text(`CLASSIFICATION: ${classification}`, 40, 130);
      doc.setTextColor(136, 153, 170);
      doc.setFontSize(11);
      doc.text(`Generated at: ${String(genAt).slice(0, 19).replace("T", " ")}`, 40, 154);

      doc.setDrawColor(0, 245, 255);
      doc.setLineWidth(1);
      doc.line(40, 170, 555, 170);

      doc.setFontSize(13);
      doc.setFont("helvetica", "bold");
      doc.setTextColor(232, 244, 253);
      doc.text("Executive Summary", 40, 220);

      const exec = report.executiveSummary || {};
      doc.setFont("helvetica", "normal");
      doc.setTextColor(136, 153, 170);
      doc.setFontSize(11);
      const summaryLines = [
        `Total Alerts: ${exec.totalAlerts ?? "-"}`,
        `Critical Threats: ${exec.criticalCount ?? "-"}`,
        `Detection Rate: ${typeof exec.detectionRate === "number" ? `${Math.round(exec.detectionRate * 100)}%` : "-"}`,
        `MTTR (minutes): ${exec.mttrMinutes ?? "-"}`,
      ];
      let y = 240;
      summaryLines.forEach((ln) => {
        doc.text(ln, 40, y);
        y += 16;
      });

      doc.addPage();
      doc.setFont("helvetica", "bold");
      doc.setFontSize(13);
      doc.setTextColor(232, 244, 253);
      doc.text("Top 10 Threats", 40, 60);

      const topThreats = Array.isArray(report.topThreats) ? report.topThreats : [];
      if (topThreats.length > 0) {
        const keys = Object.keys(topThreats[0]);
        const tableColumns = keys.map((k) => ({ header: titleCase(k), dataKey: k }));
        const tableBody = topThreats.map((row) => keys.map((k) => row[k] ?? ""));
        doc.autoTable({
          startY: 80,
          head: [tableColumns.map((c) => c.header)],
          body: tableBody,
          theme: "grid",
          styles: { font: "helvetica", fontSize: 7, textColor: [232, 244, 253] },
          headStyles: { fillColor: [0, 245, 255], textColor: [0, 12, 26] },
          margin: { left: 40, right: 40 },
          didDrawPage: (data) => {
            // Footer handled later.
          },
        });
      } else {
        doc.setFont("helvetica", "normal");
        doc.setTextColor(136, 153, 170);
        doc.text("No threat data available.", 40, 90);
      }

      doc.addPage();
      doc.setFont("helvetica", "bold");
      doc.setFontSize(13);
      doc.setTextColor(232, 244, 253);
      doc.text("Model Performance Comparison", 40, 60);

      const modelPerf = report.modelPerformance || {};
      const modelKeys = Object.keys(modelPerf);
      const perfRows = [];
      const fields = ["accuracy", "f1", "precision", "recall", "auc", "train_time_seconds"];
      modelKeys.forEach((mk) => {
        const m = modelPerf[mk] || {};
        perfRows.push([
          mk,
          m.accuracy ?? "",
          m.f1 ?? "",
          m.precision ?? "",
          m.recall ?? "",
          m.auc ?? "",
          m.train_time_seconds ?? "",
        ]);
      });

      doc.autoTable({
        startY: 80,
        head: [["Model", ...fields.map(titleCase)]],
        body: perfRows,
        theme: "grid",
        styles: { font: "helvetica", fontSize: 8, textColor: [232, 244, 253] },
        headStyles: { fillColor: [191, 0, 255], textColor: [0, 12, 26] },
        margin: { left: 40, right: 40 },
      });

      doc.addPage();
      doc.setFont("helvetica", "bold");
      doc.setFontSize(13);
      doc.setTextColor(232, 244, 253);
      doc.text("KPI Scorecard", 40, 60);

      const scorecard = report.kpiScorecard || {};
      const kpiRows = Object.keys(scorecard).map((k) => {
        const v = scorecard[k] || {};
        return [k, v.current ?? "-", v.target ?? "-", v.status ?? "-", v.trend ?? "-"];
      });

      doc.autoTable({
        startY: 80,
        head: [["KPI Name", "Current Value", "Target", "Status", "Trend"]],
        body: kpiRows,
        theme: "grid",
        styles: { font: "helvetica", fontSize: 9, textColor: [232, 244, 253] },
        headStyles: { fillColor: [0, 245, 255], textColor: [0, 12, 26] },
        margin: { left: 40, right: 40 },
      });

      doc.addPage();
      doc.setFont("helvetica", "bold");
      doc.setFontSize(13);
      doc.setTextColor(232, 244, 253);
      doc.text("Top Attacking Countries & Recommendations", 40, 60);

      const topCountries = report.topAttackingCountries || {};
      const countriesLines = Array.isArray(Object.entries(topCountries)) ? Object.entries(topCountries) : [];
      doc.setFont("helvetica", "normal");
      doc.setFontSize(11);
      doc.setTextColor(136, 153, 170);
      let cy = 80;
      doc.text("Top Attacking Countries:", 40, cy);
      cy += 16;
      countriesLines.slice(0, 10).forEach(([c, n]) => {
        doc.text(`- ${c}: ${n}`, 55, cy);
        cy += 14;
      });

      const recs = Array.isArray(report.recommendations) ? report.recommendations : [];
      cy += 6;
      doc.setTextColor(232, 244, 253);
      doc.setFontSize(12);
      doc.setFont("helvetica", "bold");
      doc.text("Recommendations:", 40, cy);
      cy += 16;
      doc.setFont("helvetica", "normal");
      doc.setFontSize(10);
      doc.setTextColor(136, 153, 170);
      recs.slice(0, 7).forEach((r) => {
        const lines = doc.splitTextToSize(String(r), 500);
        lines.forEach((ln) => {
          doc.text(40, cy, ln);
          cy += 12;
        });
        cy += 6;
      });

      // Footer with page numbers.
      const pageCount = doc.getNumberOfPages();
      doc.setFontSize(9);
      for (let i = 1; i <= pageCount; i++) {
        doc.setPage(i);
        doc.setTextColor(136, 153, 170);
        doc.text(`Page ${i} of ${pageCount}`, 40, 820);
      }

      const filename = `CyberSentinel_Report_${new Date().toISOString().slice(0, 10)}.pdf`;
      doc.save(filename);
      toast.success("PDF report generated");
    } catch (err) {
      toast.error(`Report export failed: ${err.message || String(err)}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <button
      onClick={onExport}
      disabled={busy}
      style={{
        position: "fixed",
        right: 18,
        bottom: 18,
        zIndex: 60,
        width: 56,
        height: 56,
        borderRadius: 16,
        border: "1px solid rgba(0,245,255,0.25)",
        background: "rgba(10,14,26,0.65)",
        backdropFilter: "blur(12px) saturate(180%)",
        cursor: busy ? "not-allowed" : "pointer",
        boxShadow: busy ? "none" : "0 0 30px rgba(0,245,255,0.20)",
        color: "var(--neon-cyan)",
      }}
      aria-label="Export PDF report"
      title="Export PDF report"
    >
      <div style={{ display: "flex", alignItems: "center", justifyContent: "center", fontSize: 20 }}>
        {busy ? "..." : "⎙"}
      </div>
    </button>
  );
}

