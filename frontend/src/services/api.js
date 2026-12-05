const API_BASE = (import.meta.env.VITE_API_URL || "http://localhost:8000").replace(/\/$/, "");

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, options);
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (typeof data?.detail === "string") {
        message = data.detail;
      } else if (Array.isArray(data?.detail)) {
        message = data.detail.map((d) => d.msg || JSON.stringify(d)).join("; ");
      }
    } catch {
      // ignore non-JSON error bodies
    }
    throw new Error(message);
  }
  return res.json();
}

export function uploadScanFile(file) {
  const form = new FormData();
  form.append("file", file);
  return request("/api/scans", { method: "POST", body: form });
}

export function scanPastedText(text, filename = "pasted_log.txt") {
  return request("/api/scans", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text, filename }),
  });
}

export function listScans() {
  return request("/api/scans");
}

export function getScan(scanId) {
  return request(`/api/scans/${scanId}`);
}

export function getScanAlerts(scanId, params = {}) {
  const qs = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
  });
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return request(`/api/scans/${scanId}/alerts${suffix}`);
}

export function getScanTrace(scanId, ruleId, ip) {
  const qs = new URLSearchParams({ rule: ruleId, ip });
  return request(`/api/scans/${scanId}/trace?${qs.toString()}`);
}

export function getExportUrl(scanId, format) {
  return `${API_BASE}/api/scans/${scanId}/export?format=${encodeURIComponent(format)}`;
}

export function listRules() {
  return request("/api/rules");
}

export function createRule(payload) {
  return request("/api/rules", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function updateRule(ruleId, payload) {
  return request(`/api/rules/${encodeURIComponent(ruleId)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function deleteRule(ruleId) {
  return request(`/api/rules/${encodeURIComponent(ruleId)}`, { method: "DELETE" });
}

export function getRuleAutomaton(ruleId) {
  return request(`/api/rules/${encodeURIComponent(ruleId)}/automaton`);
}

export function simulateRule(ruleId, symbols) {
  return request("/api/simulate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ rule_id: ruleId, symbols }),
  });
}

export function getBenchmarks() {
  return request("/api/benchmarks");
}

export function getSettings() {
  return request("/api/settings");
}

export function saveAllowlist(allowlist) {
  return request("/api/settings/allowlist", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(allowlist),
  });
}

export function getBlocklistUrl(params = {}) {
  const query = new URLSearchParams(params);
  return `${API_BASE}/api/blocklist/export?${query.toString()}`;
}
