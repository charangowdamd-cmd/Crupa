import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { downloadFile, getBlocklistUrl, getExportUrl, getScanAlerts, listScans } from "../services/api";
import SeverityBadge from "../components/SeverityBadge";
import { EmptyState, ErrorState, LoadingState } from "../components/StateViews";

const PAGE_SIZE = 20;

export default function DetectionResultsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();

  const [scans, setScans] = useState([]);
  const [scanId, setScanId] = useState(searchParams.get("scanId") || "");
  const [severity, setSeverity] = useState("");
  const [ipFilter, setIpFilter] = useState("");
  const [ruleFilter, setRuleFilter] = useState("");
  const [offset, setOffset] = useState(0);

  const [alerts, setAlerts] = useState([]);
  const [total, setTotal] = useState(0);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function download(path, filename) {
    try { await downloadFile(path, filename); }
    catch (err) { setError(err.message || "Download failed"); }
  }

  useEffect(() => {
    listScans()
      .then((list) => {
        setScans(list);
        if (!scanId && list.length > 0) {
          const latest = String(list[0].id);
          setScanId(latest);
          setSearchParams({ scanId: latest }, { replace: true });
        }
        if (list.length === 0) setLoading(false);
      })
      .catch((err) => {
        setError(err.message || "Failed to load scans");
        setLoading(false);
      });
  }, []);

  async function fetchAlerts() {
    if (!scanId) return;
    setLoading(true);
    setError("");
    try {
      const res = await getScanAlerts(scanId, {
        severity,
        ip: ipFilter.trim(),
        rule: ruleFilter.trim(),
        limit: PAGE_SIZE,
        offset,
      });
      setAlerts(res.items || []);
      setTotal(res.total || 0);
      setSelected(null);
    } catch (err) {
      setError(err.message || "Failed to load alerts");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    fetchAlerts();
  }, [scanId, severity, ipFilter, ruleFilter, offset]);

  if (!loading && scans.length === 0) {
    return (
      <div className="space-y-4">
        <h2 className="text-xl font-bold text-white">Detection Results</h2>
        <EmptyState
          title="No scans available"
          description="Run a scan in Log Analyzer first."
          action={
            <Link to="/analyze" className="rounded-md bg-sky-600 px-4 py-2 text-xs font-medium text-white">
              Go to Log Analyzer
            </Link>
          }
        />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-xl font-bold text-white">Detection Results</h2>
        {scanId && (
          <div className="flex gap-2">
            <button
              type="button" onClick={() => download(getExportUrl(scanId, "csv"), `crupa-scan-${scanId}.csv`)}
              className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              Export CSV
            </button>
            <button
              type="button" onClick={() => download(getExportUrl(scanId, "pdf"), `crupa-scan-${scanId}.pdf`)}
              className="rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              Export PDF
            </button>
            <button type="button" onClick={() => download(getBlocklistUrl({ min_severity: "High", format: "nginx" }), `crupa-blocklist-${scanId}.conf`)} className="rounded border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-xs font-medium text-emerald-800" title="Generate nginx deny directives for review">Export blocklist</button>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 rounded-lg border border-slate-800 bg-slate-900/70 p-4 text-xs">
        <div>
          <label htmlFor="scan-select" className="block text-slate-400 mb-1">Scan</label>
          <select
            id="scan-select"
            value={scanId}
            onChange={(e) => {
              setScanId(e.target.value);
              setOffset(0);
              setSearchParams({ scanId: e.target.value });
            }}
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          >
            {scans.map((s) => (
              <option key={s.id} value={s.id}>
                #{s.id} — {s.filename} ({s.alert_count} alerts)
              </option>
            ))}
          </select>
        </div>

        <div>
          <label htmlFor="sev-filter" className="block text-slate-400 mb-1">Severity</label>
          <select
            id="sev-filter"
            value={severity}
            onChange={(e) => { setSeverity(e.target.value); setOffset(0); }}
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          >
            <option value="">All severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
        </div>

        <div>
          <label htmlFor="ip-filter" className="block text-slate-400 mb-1">Source IP</label>
          <input
            id="ip-filter"
            type="text"
            value={ipFilter}
            onChange={(e) => { setIpFilter(e.target.value); setOffset(0); }}
            placeholder="e.g. 192.168.1.10"
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
        </div>

        <div>
          <label htmlFor="rule-filter" className="block text-slate-400 mb-1">Rule ID</label>
          <input
            id="rule-filter"
            type="text"
            value={ruleFilter}
            onChange={(e) => { setRuleFilter(e.target.value); setOffset(0); }}
            placeholder="e.g. R1"
            className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
        </div>
      </div>

      {loading && <LoadingState message="Loading alerts..." />}
      {error && <ErrorState message={error} onRetry={fetchAlerts} />}

      {!loading && !error && alerts.length === 0 && (
        <EmptyState title="No matching alerts" description="Try clearing filters or selecting another scan." />
      )}

      {!loading && !error && alerts.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 rounded-lg border border-slate-800 bg-slate-900/70 overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-900 text-slate-400">
                  <tr>
                    <th className="p-3">Severity</th>
                    <th className="p-3">Rule</th>
                    <th className="p-3">Source IP</th>
                    <th className="p-3">Symbols</th>
                    <th className="p-3">Lines</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {alerts.map((a) => (
                    <tr
                      key={a.id}
                      onClick={() => setSelected(a)}
                      className={`cursor-pointer hover:bg-slate-800/60 ${
                        selected?.id === a.id ? "bg-sky-950/40" : ""
                      }`}
                    >
                      <td className="p-3"><SeverityBadge severity={a.severity} /></td>
                      <td className="p-3 font-medium text-slate-100">{a.rule_id} — {a.rule_name}</td>
                      <td className="p-3 font-mono text-slate-300">{a.source_ip}</td>
                      <td className="p-3 font-mono text-sky-300">{a.symbol_sequence}</td>
                      <td className="p-3 font-mono text-slate-400">{a.line_numbers.join(", ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="flex items-center justify-between border-t border-slate-800 px-4 py-2.5 text-xs text-slate-400">
              <span>
                Showing {offset + 1}–{Math.min(offset + PAGE_SIZE, total)} of {total}
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={offset === 0}
                  onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                  className="rounded border border-slate-700 px-2.5 py-1 disabled:opacity-40 hover:bg-slate-800"
                >
                  Prev
                </button>
                <button
                  type="button"
                  disabled={offset + PAGE_SIZE >= total}
                  onClick={() => setOffset(offset + PAGE_SIZE)}
                  className="rounded border border-slate-700 px-2.5 py-1 disabled:opacity-40 hover:bg-slate-800"
                >
                  Next
                </button>
              </div>
            </div>
          </div>

          <aside className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-4">
            {!selected ? (
              <p className="text-xs text-slate-400">Click any alert row to inspect its trace and raw log lines.</p>
            ) : (
              <>
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-sm font-bold text-white">{selected.rule_id}: {selected.rule_name}</div>
                    <div className="text-xs text-slate-400 mt-0.5">{selected.description}</div>
                    {selected.tags?.length > 0 && <div className="mt-2 flex flex-wrap gap-1">{selected.tags.map((tag) => <span key={tag} className="rounded bg-violet-100 px-1.5 py-0.5 text-[10px] font-medium text-violet-700">MITRE {tag}</span>)}</div>}
                  </div>
                  <SeverityBadge severity={selected.severity} />
                </div>

                <div className="text-xs space-y-1">
                  <div><span className="text-slate-400">Source IP:</span> <span className="font-mono text-slate-100">{selected.source_ip}</span></div>
                  <div><span className="text-slate-400">Matched Symbols:</span> <span className="font-mono text-sky-300">{selected.symbol_sequence}</span></div>
                  {selected.geoip && <div><span className="text-slate-400">GeoIP:</span> <span className="text-slate-100">{[selected.geoip.city, selected.geoip.country_name, selected.geoip.country].filter(Boolean).join(", ")}</span></div>}
                  <div>
                    <span className="text-slate-400">State Trace:</span>{" "}
                    <span className="font-mono text-emerald-300">
                      {(selected.trace?.length ? selected.trace.map((step) => step.step ? `step ${step.step} · L${step.line_no}` : `${Array.isArray(step.state) ? `{${step.state.join(",")}}` : step.state} · L${step.line_no}`) : selected.state_trace.map((st) => (Array.isArray(st) ? `{${st.join(",")}}` : st))).join(" → ")}
                    </span>
                  </div>
                </div>

                <div>
                  <div className="text-xs font-semibold text-slate-300 mb-1">Offending Log Lines</div>
                  <div className="max-h-56 overflow-y-auto rounded border border-slate-800 bg-slate-950 p-2 font-mono text-xs space-y-1">
                    {selected.raw_lines.map((raw, idx) => (
                      <div key={idx} className="text-slate-200 break-all">
                        <span className="text-slate-500 mr-2">L{selected.line_numbers[idx]}:</span>
                        {raw}
                      </div>
                    ))}
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() =>
                    navigate(
                      `/lab?scanId=${scanId}&rule=${encodeURIComponent(selected.rule_id)}&ip=${encodeURIComponent(selected.source_ip)}`
                    )
                  }
                  className="w-full rounded-md bg-sky-600 px-3 py-2 text-xs font-semibold text-white hover:bg-sky-500"
                >
                  Open in Automata Lab →
                </button>
              </>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
