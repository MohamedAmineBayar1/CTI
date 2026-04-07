import { motion } from "framer-motion";
import { NavLink, useLocation } from "react-router-dom";
import { useEffect, useMemo, useState } from "react";
import { Icon } from "@iconify/react";

function formatClock(d) {
  // Formats a real-time clock string for the navigation bar.
  return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export default function NavBar({ criticalCount, online }) {
  // Renders the top navigation with links, live clock, and critical alert badge.
  const location = useLocation();
  const [now, setNow] = useState(new Date());

  useEffect(() => {
    // Updates the clock once per second.
    const id = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(id);
  }, []);

  const clockText = useMemo(() => formatClock(now), [now]);

  const links = useMemo(
    () => [
      { to: "/", label: "Dashboard" },
      { to: "/map", label: "Threat Map" },
      { to: "/lab", label: "Incident Lab" },
      { to: "/models", label: "Models" },
      { to: "/kpis", label: "KPIs" },
      { to: "/forensics", label: "Forensics" },
      { to: "/report-analyzer", label: "Report Analysis" },
    ],
    []
  );

  return (
    <motion.header className="navbar glass-panel" initial={{ opacity: 0, y: -10 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.5 }}>
      <motion.div className="nav-left" initial={false} animate={{}} transition={{ staggerChildren: 0.05 }}>
        <div className="nav-logo glitch-hover">
          <Icon icon="mdi:shield-account" className="nav-shield" />
          <div className="nav-brand-text">
            <div className="nav-brand-title">FALCONS</div>
            <div className="nav-brand-subtitle">BANKING CTI</div>
          </div>
        </div>
      </motion.div>

      <div className="nav-right">
        <div className="nav-clock mono">{clockText}</div>
        <div className="nav-critical" title="CRITICAL threats">
          <span className="critical-badge mono">{criticalCount}</span>
        </div>
        <nav className="nav-links" aria-label="Primary">
          {links.map((l) => (
            <motion.div key={l.to} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.35 }}>
              <NavLink
                to={l.to}
                className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}
                end={l.to === "/"}
              >
                {l.label}
              </NavLink>
            </motion.div>
          ))}
        </nav>
        <div className="nav-status-mini">
          <span className={`status-dot ${online ? "online" : ""}`} />
        </div>
      </div>
    </motion.header>
  );
}

