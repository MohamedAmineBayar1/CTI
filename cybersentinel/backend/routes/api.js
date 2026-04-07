const express = require("express");
const NodeCache = require("node-cache");
const fetch = require("node-fetch");

const PY_BASE = process.env.PY_BASE || "http://localhost:5001";
const CACHE_TTL_SECONDS = 5;
const TIMEOUT_MS = 60000;

const cache = new NodeCache({ stdTTL: CACHE_TTL_SECONDS, checkperiod: 2 });
const router = express.Router();

function nowIso() {
  // Returns current UTC timestamp in ISO-8601.
  return new Date().toISOString();
}

function envelope(success, data, error) {
  // Wraps responses in the required { success, data, timestamp, error } shape.
  return { success, data, timestamp: nowIso(), error: error || null };
}

function endpointFromReq(req) {
  // Extracts python endpoint path without the `/api` prefix.
  return req.path.replace(/^\/+/, "");
}

function makeFallbackData(endpoint) {
  // Builds minimal fallback data so the frontend can render shapes offline.
  const t = Date.now();
  const rand = (min, max) => Math.floor(min + ((t % 997) / 997) * (max - min));

  if (endpoint === "summary") {
    return {
      kpis: { mttr_minutes: 60, false_positive_rate: 0.02, detection_rate: 0.9, alerts_per_hour_avg: 12, top_countries: {}, top_rule_groups: {} },
      model_performance: {},
      alert_counts_by_category: {},
    };
  }

  if (endpoint === "threats") {
    const items = [];
    for (let i = 0; i < 20; i++) {
      const threat_score = 100 - i * 3 - rand(0, 6);
      items.push({
        timestamp: new Date(Date.now() - i * 60000).toISOString(),
        src_ip: `192.0.2.${rand(1, 220)}`,
        dst_ip: `198.51.100.${rand(1, 220)}`,
        rule_id: rand(1000, 9999),
        rule_level: rand(1, 5),
        rule_group: i % 5 === 0 ? "data_exfiltration" : i % 5 === 1 ? "brute_force" : i % 5 === 2 ? "privilege_escalation" : i % 5 === 3 ? "lateral_movement" : "reconnaissance",
        agent_name: "SIEM",
        failed_attempts: rand(0, 80),
        bytes_sent: rand(500, 200000),
        process_name: "bash",
        user_name: "banking_app",
        country: ["CN", "RU", "KP", "IR", "US"][i % 5],
        hour_of_day: new Date(Date.now() - i * 60000).getUTCHours(),
        is_after_hours: 1,
        prev_alerts_24h: rand(0, 10),
        threat_score: Math.max(0, Math.min(100, threat_score)),
        label: threat_score > 70 ? 2 : threat_score > 35 ? 1 : 0,
        description: "Fallback threat event",
        priority: threat_score >= 85 ? "CRITICAL" : threat_score >= 65 ? "HIGH" : threat_score >= 35 ? "MEDIUM" : "LOW",
      });
    }
    return items;
  }

  if (endpoint === "models") {
    return { confusion_matrices: {}, xgb_feature_importance: { failed_attempts: 0.2, bytes_sent: 0.25, rule_level: 0.2, is_after_hours: 0.15, prev_alerts_24h: 0.2 }, random_forest: {}, xgboost: {}, svm: {}, ann: {} };
  }

  if (endpoint === "timeline") {
    const items = [];
    for (let i = 0; i < 20; i++) {
      items.push({
        timestamp: new Date(Date.now() - i * 60000).toISOString(),
        src_ip: `192.0.2.${rand(1, 220)}`,
        dst_ip: `198.51.100.${rand(1, 220)}`,
        rule_id: rand(1000, 9999),
        rule_level: rand(1, 5),
        rule_group: "reconnaissance",
        agent_name: "SIEM",
        failed_attempts: rand(0, 80),
        bytes_sent: rand(500, 200000),
        process_name: "python",
        user_name: "svc_payments",
        country: "CN",
        hour_of_day: new Date(Date.now() - i * 60000).getUTCHours(),
        is_after_hours: 1,
        prev_alerts_24h: rand(0, 10),
        threat_score: rand(0, 100),
        label: rand(0, 2),
        priority: "LOW",
        description: "Fallback timeline event",
      });
    }
    return items;
  }

  if (endpoint === "kpis") {
    return { mttr_minutes: 60, false_positive_rate: 0.02, detection_rate: 0.9, alerts_per_hour_avg: 12, top_countries: {}, top_rule_groups: {} };
  }

  if (endpoint === "report") {
    return { cover: { classification: "CONFIDENTIAL" }, executiveSummary: {}, modelPerformance: {}, kpiScorecard: {}, topAttackingCountries: {}, recommendations: [] };
  }

  if (endpoint === "predict") {
    return { verdict: "SUSPICIOUS", predicted_label: 1, threat_score: 55, priority: "MEDIUM", confidence_pct: 70, recommended_action: "Fallback action", model_votes: {}, model_avg_probabilities: {} };
  }

  if (endpoint === "analyze-report") {
    return {
      reportSummary: { totalAlerts: 0, maliciousCount: 0, falsePositiveCount: 0, suspiciousCount: 0, avgThreatScore: 0, generatedAt: new Date().toISOString() },
      verdictCounts: { MALICIOUS: 0, FALSE_POSITIVE: 0, SUSPICIOUS: 0 },
      results: [],
      recommendations: ["AI engine offline: retry when service is available."],
    };
  }

  return null;
}

async function proxyToPython(req, res) {
  // Proxies the request to the Python Flask API and wraps its response.
  const endpoint = endpointFromReq(req);
  const queryIndex = req.originalUrl.indexOf("?");
  const queryString = queryIndex >= 0 ? req.originalUrl.slice(queryIndex) : "";
  const url = `${PY_BASE}/api/${endpoint}${queryString}`;

  const cacheKey = `${req.method}:${endpoint}:${JSON.stringify(req.query || {})}`;
  if (req.method === "GET") {
    const cached = cache.get(cacheKey);
    if (cached) {
      res.json(cached);
      return;
    }
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), TIMEOUT_MS);

  try {
    const pyRes = await fetch(url, {
      method: req.method,
      headers: { "content-type": "application/json" },
      body: req.method === "POST" ? JSON.stringify(req.body || {}) : undefined,
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    const text = await pyRes.text();
    let parsed = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch (e) {
      parsed = { raw: text };
    }

    if (!pyRes.ok) {
      const fallback = makeFallbackData(endpoint);
      const wrapped = envelope(false, fallback, (parsed && parsed.error) || `AI engine error (HTTP ${pyRes.status})`);
      if (req.method === "GET") cache.set(cacheKey, wrapped);
      // Always return HTTP 200 so the frontend can reliably consume envelope.data.
      res.status(200).json(wrapped);
      return;
    }

    const wrapped = envelope(true, parsed, null);
    if (req.method === "GET") cache.set(cacheKey, wrapped);
    res.json(wrapped);
  } catch (err) {
    clearTimeout(timeoutId);
    const fallback = makeFallbackData(endpoint);
    const wrapped = envelope(false, fallback, `AI engine offline or timed out: ${err.message || String(err)}`);
    if (req.method === "GET") cache.set(cacheKey, wrapped);
    res.status(200).json(wrapped);
  }
}

router.all("/*", async (req, res) => {
  // Handles all /api/* calls with proxying, caching, and error wrapping.
  await proxyToPython(req, res);
});

module.exports = router;

