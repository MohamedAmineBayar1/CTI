import { motion } from "framer-motion";
import { useEffect, useState } from "react";
import "../styles/cyberframe.css";

function CyberFrame({ title, status, children }) {
  // Renders the CyberFrame wrapper with scanning line, neon brackets, and status.
  const [glitch, setGlitch] = useState(false);

  useEffect(() => {
    // Triggers a subtle glitch skew animation on mount.
    setGlitch(true);
    const t = setTimeout(() => setGlitch(false), 120);
    return () => clearTimeout(t);
  }, []);

  return (
    <motion.div
      className={`cyberframe glass-panel ${glitch ? "cyberframe-glitch" : ""}`}
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0, skewX: 0 }}
      transition={{ duration: 0.6 }}
    >
      <div className="cyberframe-scanline" />
      <div className="cyberframe-header">
        <div className="cyberframe-title">{title}</div>
        <div className="cyberframe-status">
          <span className={`status-dot ${status === "online" ? "online" : ""}`} />
          <span className="mono">{status === "online" ? "ONLINE" : "OFFLINE"}</span>
        </div>
      </div>
      <div className="cyberframe-body">{children}</div>
    </motion.div>
  );
}

export default CyberFrame;

