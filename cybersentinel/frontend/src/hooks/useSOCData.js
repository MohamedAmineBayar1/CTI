import { useEffect, useMemo, useRef, useState } from "react";
import axios from "axios";
import toast from "react-hot-toast";

const API_BASE = ""; // Vite proxy routes /api/* to localhost:3001
const ENDPOINTS = ["summary", "threats", "models", "kpis", "timeline"];

function createApiClient() {
  // Creates an axios client with a fixed timeout.
  return axios.create({ baseURL: API_BASE, timeout: 10000 });
}

async function fetchJsonWithRetry(api, path) {
  // Fetches an endpoint with 3 retries and exponential backoff.
  let lastErr = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const res = await api.get(path);
      if (!res || !res.data) throw new Error("Empty response from backend.");
      return res.data;
    } catch (err) {
      lastErr = err;
      const backoffMs = 350 * Math.pow(2, attempt);
      await new Promise((r) => setTimeout(r, backoffMs));
    }
  }
  throw lastErr;
}

export default function useSOCData() {
  // Fetches all SOC data endpoints and refreshes every 5 seconds.
  const api = useMemo(() => createApiClient(), []);
  const [summary, setSummary] = useState(null);
  const [threats, setThreats] = useState([]);
  const [models, setModels] = useState(null);
  const [kpis, setKpis] = useState(null);
  const [timeline, setTimeline] = useState([]);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [error, setError] = useState(null);
  const [offline, setOffline] = useState(false);
  const [loading, setLoading] = useState({ summary: false, threats: false, models: false, kpis: false, timeline: false });

  const firstRunRef = useRef(true);

  useEffect(() => {
    let cancelled = false;

    async function refreshOnce() {
      // Runs one refresh cycle for all endpoints.
      const cycleStart = Date.now();
      const nextLoading = {};
      ENDPOINTS.forEach((k) => (nextLoading[k] = true));
      if (!cancelled) setLoading((prev) => ({ ...prev, ...nextLoading }));
      if (!cancelled) setError(null);

      const results = {};
      let successCount = 0;
      let lastErr = null;
      let anyEndpointError = false;

      for (const endpoint of ENDPOINTS) {
        if (cancelled) return;
        try {
          // Add t=TIMESTAMP to bypass any browser or proxy cache
          const envelope = await fetchJsonWithRetry(api, `/api/${endpoint}?t=${Date.now()}`);
          if (envelope && envelope.data !== undefined && envelope.data !== null) {
            results[endpoint] = envelope.data;
          } else {
            throw new Error(envelope && envelope.error ? envelope.error : `Empty backend response for ${endpoint}.`);
          }
          if (envelope && envelope.success) {
            successCount++;
          } else {
            anyEndpointError = true;
            lastErr = new Error(envelope && envelope.error ? envelope.error : `Backend error for ${endpoint}.`);
          }
        } catch (err) {
          results[endpoint] = null;
          anyEndpointError = true;
          lastErr = err;
        } finally {
          if (!cancelled) setLoading((prev) => ({ ...prev, [endpoint]: false }));
        }
      }

      if (cancelled) return;

      const anySuccess = successCount > 0;
      const allFailed = successCount === 0;
      setOffline(allFailed);
      if (!anySuccess) setError(lastErr || new Error("Backend offline."));
      else if (anyEndpointError) setError(lastErr);
      else setError(null);

      if (anySuccess) {
        setSummary(results.summary ?? null);
        setThreats(Array.isArray(results.threats) ? results.threats : []);
        setModels(results.models ?? null);
        setKpis(results.kpis ?? null);
        setTimeline(Array.isArray(results.timeline) ? results.timeline : []);
      }

      const updatedAt = new Date(cycleStart).toISOString();
      setLastUpdated(updatedAt);

      if (!firstRunRef.current) {
        toast.success("SOC data refreshed");
      } else {
        firstRunRef.current = false;
      }
    }

    refreshOnce();
    const interval = setInterval(refreshOnce, 5000);

    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [api]);

  return {
    summary,
    threats,
    models,
    kpis,
    timeline,
    loading,
    error,
    offline,
    lastUpdated,
  };
}

