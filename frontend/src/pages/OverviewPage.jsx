import { Suspense, lazy, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { getScan, listScans } from "../services/api";
import { EmptyState, ErrorState, LoadingState } from "../components/StateViews";
import MagicBento, { BentoCard } from "../components/reactbits/MagicBento";

const LineWaves = lazy(() => import("../components/reactbits/LineWaves"));

const SEV_COLORS = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#f59e0b",
  Low: "#38bdf8",
};

export default function OverviewPage() {
  const [scans, setScans] = useState([]);
  const [latestSummary, setLatestSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function load() {
    setLoading(true);
    setError("");
    try {
      const history = await listScans();
      setScans(history);
      if (history.length > 0) {
        const summary = await getScan(history[0].id);
        setLatestSummary(summary);
      } else {
        setLatestSummary(null);
      }
    } catch (err) {
      setError(err.message || "Failed to load overview");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  if (loading) return <LoadingState message="Loading dashboard overview..." />;
  if (error) return <ErrorState message={error} onRetry={load} />;

  if (!latestSummary) {
    return (
      <div className="relative min-h-[70vh] space-y-4">
        <Suspense fallback={null}>
          <LineWaves className="fixed inset-0 z-0 opacity-25" />
        </Suspense>
        <div className="relative z-10 space-y-4">
          <h2 className="text-xl font-bold text-white">Overview</h2>
          <EmptyState
            title="No scans yet"
            description="Upload or paste a log file in Log Analyzer to see detection metrics."
            action={
              <Link
                to="/analyze"
                className="inline-block rounded-md bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500"
              >
                Go to Log Analyzer
              </Link>
            }
          />
        </div>
      </div>
    );
  }

  const totalAlerts = Object.values(latestSummary.alerts_by_severity || {}).reduce(
    (acc, n) => acc + n,
    0
  );
  const chartData = ["Critical", "High", "Medium", "Low"].map((sev) => ({
    severity: sev,
    count: latestSummary.alerts_by_severity?.[sev] || 0,
  }));

  return (
    <div className="relative space-y-6">
      <Suspense fallback={null}>
        <LineWaves className="fixed inset-0 z-0 opacity-25" />
      </Suspense>

      <div className="relative z-10 space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-xl font-bold text-white">Overview</h2>
            <p className="text-xs text-slate-300">
              Latest scan: <span className="font-mono text-white">{latestSummary.filename}</span> (#{latestSummary.scan_id})
            </p>
          </div>
          <Link
            to={`/results?scanId=${latestSummary.scan_id}`}
            className="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 active:bg-sky-700"
          >
            View Detection Results
          </Link>
        </div>

        <MagicBento>
          {[
            { label: "Lines Scanned", value: latestSummary.total_lines },
            { label: "Malformed Lines", value: latestSummary.malformed_lines },
            { label: "Suspicious Events", value: latestSummary.suspicious_events },
            { label: "Total Alerts", value: totalAlerts },
          ].map((card) => (
            <BentoCard key={card.label} className="p-4">
              <div className="text-xs text-slate-400">{card.label}</div>
              <div className="mt-1 text-2xl font-bold text-white">{card.value}</div>
            </BentoCard>
          ))}

          <BentoCard className="p-4 md:col-span-2">
            <h3 className="text-sm font-semibold text-slate-100 mb-4">Alerts by Severity</h3>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <XAxis dataKey="severity" stroke="#94a3b8" fontSize={12} />
                  <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", color: "#f8fafc" }}
                  />
                  <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                    {chartData.map((entry) => (
                      <Cell key={entry.severity} fill={SEV_COLORS[entry.severity]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </BentoCard>

          <BentoCard className="p-4 md:col-span-2">
            <h3 className="text-sm font-semibold text-slate-100 mb-3">Top Source IPs</h3>
            {latestSummary.top_source_ips?.length ? (
              <ul className="divide-y divide-slate-800 text-sm">
                {latestSummary.top_source_ips.map((item) => (
                  <li key={item.source_ip} className="flex items-center justify-between py-2">
                    <span className="font-mono text-slate-200">{item.source_ip}</span>
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-200">
                      {item.alert_count} alerts
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-slate-400">No offending IPs in this scan.</p>
            )}
          </BentoCard>

          <BentoCard className="p-4 md:col-span-2 lg:col-span-4">
            <h3 className="text-sm font-semibold text-slate-100 mb-3">Recent Scans</h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-4">ID</th>
                    <th className="py-2 pr-4">Filename</th>
                    <th className="py-2 pr-4">Lines</th>
                    <th className="py-2 pr-4">Malformed</th>
                    <th className="py-2 pr-4">Alerts</th>
                    <th className="py-2">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {scans.slice(0, 5).map((s) => (
                    <tr key={s.id}>
                      <td className="py-2 pr-4 font-mono">#{s.id}</td>
                      <td className="py-2 pr-4 font-mono text-slate-200">{s.filename}</td>
                      <td className="py-2 pr-4">{s.total_lines}</td>
                      <td className="py-2 pr-4">{s.malformed_lines}</td>
                      <td className="py-2 pr-4">{s.alert_count}</td>
                      <td className="py-2">
                        <Link
                          to={`/results?scanId=${s.id}`}
                          className="text-sky-400 hover:text-sky-300 underline"
                        >
                          Inspect
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </BentoCard>
        </MagicBento>
      </div>
    </div>
  );
}
