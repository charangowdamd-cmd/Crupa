import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { getBenchmarks, listScans } from "../services/api";
import { EmptyState, ErrorState, LoadingState } from "../components/StateViews";

export default function HistoryComparisonPage() {
  const [scans, setScans] = useState([]);
  const [benchmarks, setBenchmarks] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function load() {
    setLoading(true);
    setError("");
    try {
      const [s, b] = await Promise.all([listScans(), getBenchmarks()]);
      setScans(s);
      setBenchmarks(b);
    } catch (err) {
      setError(err.message || "Failed to load history and benchmarks");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  if (loading) return <LoadingState message="Loading scan history and benchmarks..." />;
  if (error) return <ErrorState message={error} onRetry={load} />;

  const benchRows = benchmarks?.results || [];

  return (
    <div className="space-y-6">
      <h2 className="text-xl font-bold text-white">History & Comparison</h2>

      <section className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <h3 className="text-sm font-semibold text-slate-200">Scan History</h3>
        {scans.length === 0 ? (
          <EmptyState
            title="No scans recorded"
            description="Upload a log in Log Analyzer to populate scan history."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-4">ID</th>
                  <th className="py-2 pr-4">Filename</th>
                  <th className="py-2 pr-4">Uploaded</th>
                  <th className="py-2 pr-4">Lines</th>
                  <th className="py-2 pr-4">Malformed</th>
                  <th className="py-2 pr-4">Alerts</th>
                  <th className="py-2 pr-4">Duration</th>
                  <th className="py-2">Links</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {scans.map((s) => (
                  <tr key={s.id}>
                    <td className="py-2 pr-4 font-mono">#{s.id}</td>
                    <td className="py-2 pr-4 font-mono text-slate-200">{s.filename}</td>
                    <td className="py-2 pr-4 text-slate-400">{s.uploaded_at}</td>
                    <td className="py-2 pr-4">{s.total_lines}</td>
                    <td className="py-2 pr-4">{s.malformed_lines}</td>
                    <td className="py-2 pr-4">{s.alert_count}</td>
                    <td className="py-2 pr-4">{s.duration_ms} ms</td>
                    <td className="py-2 space-x-3">
                      <Link to={`/results?scanId=${s.id}`} className="text-sky-400 hover:underline">
                        Alerts
                      </Link>
                      <Link to={`/lab?scanId=${s.id}`} className="text-emerald-400 hover:underline">
                        Automata Lab
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <h3 className="text-sm font-semibold text-slate-200">DFA vs NFA Comparison</h3>
        {benchRows.length === 0 ? (
          <EmptyState
            title="No benchmark results yet"
            description={
              benchmarks?.message ||
              "Run the benchmark script (Stage 6) to populate backend/benchmarks.json."
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Rule</th>
                  <th className="py-2 pr-4">Machine</th>
                  <th className="py-2 pr-4">States</th>
                  <th className="py-2 pr-4">Transitions</th>
                  <th className="py-2 pr-4">Build Time</th>
                  <th className="py-2 pr-4">Scan Time (100k)</th>
                  <th className="py-2">Alerts</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {benchRows.map((row, idx) => (
                  <tr key={idx}>
                    <td className="py-2 pr-4 font-mono">{row.rule_id}</td>
                    <td className="py-2 pr-4">{row.machine}</td>
                    <td className="py-2 pr-4">{row.states}</td>
                    <td className="py-2 pr-4">{row.transitions}</td>
                    <td className="py-2 pr-4">{row.build_ms} ms</td>
                    <td className="py-2 pr-4">{row.scan_ms} ms</td>
                    <td className="py-2">{row.alerts}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
