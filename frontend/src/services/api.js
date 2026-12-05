const API_BASE = (import.meta.env.VITE_API_URL || "http://localhost:8000").replace(/\/$/, "");

async function request(path, options = {}) {
  const headers = new Headers(options.headers || {});
  const token = sessionStorage.getItem("crupa-api-token");
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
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

export async function getAuthStatus() {
  return request("/api/auth/status");
}

export async function verifyApiToken(token) {
  const headers = new Headers({ Authorization: `Bearer ${token}` });
  const res = await fetch(`${API_BASE}/api/auth/verify`, { headers });
  if (!res.ok) throw new Error("That API token was not accepted.");
  return res.json();
}

export async function downloadFile(path, filename) {
  const headers = new Headers();
  const token = sessionStorage.getItem("crupa-api-token");
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const response = await fetch(`${API_BASE}${path}`, { headers });
  if (!response.ok) throw new Error(`Download failed (${response.status})`);
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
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
  return `/api/scans/${scanId}/export?format=${encodeURIComponent(format)}`;
}

export function listRules() {
  return request("/api/rules");
}

export function getRuleAudit() { return request("/api/rules/audit?limit=30"); }
export function importRules(rules) { return request("/api/rules/import", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ rules }) }); }
export function testRuleFixtures(ruleId, lines, format = "auto") { return request(`/api/rules/${encodeURIComponent(ruleId)}/test`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ lines, format }) }); }
export function exportRules() { return request("/api/rules/export"); }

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
  return `/api/blocklist/export?${query.toString()}`;
}
