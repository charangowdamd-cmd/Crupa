import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { getScan, listScans } from "../services/api";
import { ErrorState, LoadingState } from "../components/StateViews";

export default function OverviewPage() {
  const [scans, setScans] = useState([]);
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function load() {
    setLoading(true); setError("");
    try {
      const history = await listScans(); setScans(history);
      setSummary(history.length ? await getScan(history[0].id) : null);
    } catch (err) { setError(err.message || "Could not connect to the CLPD API"); }
    finally { setLoading(false); }
  }
  useEffect(() => { load(); }, []);

  const totalAlerts = useMemo(() => Object.values(summary?.alerts_by_severity || {}).reduce((n, value) => n + value, 0), [summary]);
  const severities = ["Critical", "High", "Medium", "Low"];
  const allSeverityCounts = severities.map((severity) => ({ severity, count: summary?.alerts_by_severity?.[severity] || 0 }));
  const maxSeverity = Math.max(1, ...allSeverityCounts.map((entry) => entry.count));
  const activity = useMemo(() => {
    const days = new Map();
    for (const scan of scans) {
      const key = new Date(scan.uploaded_at).toLocaleDateString(undefined, { month: "short", day: "numeric" });
      const item = days.get(key) || { time: key, requests: 0, alerts: 0 };
      item.requests += scan.total_lines || 0;
      item.alerts += scan.alert_count || 0;
      days.set(key, item);
    }
    return [...days.values()].reverse().slice(-14);
  }, [scans]);
  if (loading) return <LoadingState message="Loading threat center…" />;
  if (error) return <div className="space-y-4"><PageHeading /><ErrorState message={error} onRetry={load} /></div>;

  return <div className="dashboard-stack">
    <PageHeading />
    <section className="welcome-strip"><div><div className="eyebrow"><i className="status-dot" /> LOCAL DETECTION WORKSPACE</div><h2>{summary ? "Your latest security picture" : "Your security workspace is ready"}</h2><p>{summary ? `${summary.filename} · scan #${summary.scan_id} · ${summary.total_lines.toLocaleString()} log lines reviewed` : "Start with a sample log or bring your own. CLPD turns raw events into explainable, inspectable detections."}</p></div><Link className="button button-dark" to="/analyze">{summary ? "Run another scan" : "＋ Start your first scan"}<span>→</span></Link></section>
    <div className="metric-grid">
      <Metric icon="⌁" label="Threat signals" value={summary ? totalAlerts.toLocaleString() : "—"} note={summary ? "From latest scan" : "Appears after your first scan"} tone="mint" />
      <Metric icon="▤" label="Events reviewed" value={summary ? summary.total_lines.toLocaleString() : "—"} note={summary ? `${summary.malformed_lines} malformed lines` : "Upload .log or .txt"} tone="blue" />
      <Metric icon="◈" label="Detection rules" value="29" note="Built-in rules · add your own" tone="violet" />
      <Metric icon="◎" label="Scans in workspace" value={scans.length.toLocaleString()} note="Stored in local SQLite" tone="amber" />
      <Metric icon="⊘" label="Alerts suppressed" value={(summary?.suppressed_count || 0).toLocaleString()} note="Matched your allowlist" tone="mint" />
    </div>
    <div className="dashboard-grid">
      <section className="panel activity-panel"><div className="panel-heading"><div><div className="eyebrow">ACTIVITY</div><h3>Scan activity over time</h3></div><span className="soft-pill">{activity.length ? `${activity.length} recent dates` : "No scan history"}</span></div><div className="chart-legend"><span><i className="legend-blue" />Log lines reviewed</span><span><i className="legend-teal" />Alerts</span></div>{activity.length ? <><div className="activity-chart"><ResponsiveContainer width="100%" height="100%"><AreaChart data={activity} margin={{ top: 8, right: 6, left: -22, bottom: 0 }}><defs><linearGradient id="eventFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#5bb7c5" stopOpacity={0.23} /><stop offset="95%" stopColor="#5bb7c5" stopOpacity={0} /></linearGradient><linearGradient id="alertFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#67d8b3" stopOpacity={0.19} /><stop offset="95%" stopColor="#67d8b3" stopOpacity={0} /></linearGradient></defs><CartesianGrid stroke="#e9efee" vertical={false} /><XAxis dataKey="time" axisLine={false} tickLine={false} tick={{ fill: "#8a9899", fontSize: 11 }} /><YAxis axisLine={false} tickLine={false} tick={{ fill: "#a0acad", fontSize: 10 }} /><Tooltip contentStyle={{ border: "1px solid #e6edeb", borderRadius: 12, fontSize: 12 }} /><Area type="monotone" dataKey="requests" name="Log lines" stroke="#55aebd" strokeWidth={2} fill="url(#eventFill)" /><Area type="monotone" dataKey="alerts" name="Alerts" stroke="#55c8a2" strokeWidth={2} fill="url(#alertFill)" /></AreaChart></ResponsiveContainer></div><div className="chart-footnote">Grouped by scan date from your saved scan history.</div></> : <div className="empty-table">Run a scan to see timestamp-based activity.</div>}</section>
      <section className="panel severity-panel"><div className="panel-heading"><div><div className="eyebrow">RISK OVERVIEW</div><h3>Signals by severity</h3></div><Link to="/results" className="text-link">View all →</Link></div><div className="severity-list">{allSeverityCounts.map(({ severity, count }) => <div key={severity} className="severity-row"><div className="severity-label"><span className={`severity-dot severity-${severity.toLowerCase()}`} />{severity}<strong>{count}</strong></div><div className="severity-track"><span className={`severity-fill fill-${severity.toLowerCase()}`} style={{ width: `${count ? Math.max(7, count / maxSeverity * 100) : 0}%` }} /></div></div>)}</div><div className="severity-note">{summary ? "Severity reflects configured rule weights." : "Your scan results will be grouped by severity here."}</div><Link to="/rules" className="rule-link">◈ <span>Review detection rules</span> <b>→</b></Link></section>
      <section className="panel events-panel"><div className="panel-heading"><div><div className="eyebrow">INVESTIGATE</div><h3>Recent scans</h3></div><Link to="/history" className="text-link">Scan history →</Link></div>{scans.length ? <div className="table-wrap"><table className="events-table"><thead><tr><th>SCAN / SOURCE</th><th>LOG LINES</th><th>ALERTS</th><th>STATUS</th><th /></tr></thead><tbody>{scans.slice(0, 5).map((scan) => <tr key={scan.id}><td><Link to={`/results?scanId=${scan.id}`} className="scan-name">{scan.filename}</Link><small>Scan #{scan.id}</small></td><td>{scan.total_lines.toLocaleString()}</td><td><strong className="alert-number">{scan.alert_count}</strong></td><td><span className={`scan-status ${scan.alert_count ? "has-alerts" : "clean"}`}>{scan.alert_count ? "Review" : "Clear"}</span></td><td><Link to={`/results?scanId=${scan.id}`} className="row-arrow" aria-label={`Inspect scan ${scan.id}`}>↗</Link></td></tr>)}</tbody></table></div> : <div className="empty-table"><span className="empty-icon">⌕</span><strong>No scans yet</strong><p>Analyze a log file to populate your threat center.</p><Link className="text-link" to="/analyze">Open log analyzer →</Link></div>}</section>
      <section className="panel quick-panel"><div className="eyebrow">QUICK ACCESS</div><h3>Built for investigation</h3><p>Follow an alert from its source line through the rule’s automaton.</p><div className="quick-links"><Link to="/analyze"><span className="quick-icon quick-mint">⌕</span><span><b>Analyze logs</b><small>Upload or paste events</small></span><i>→</i></Link><Link to="/lab"><span className="quick-icon quick-blue">◎</span><span><b>Explore automata</b><small>Step through detection</small></span><i>→</i></Link><Link to="/history"><span className="quick-icon quick-violet">▤</span><span><b>Compare performance</b><small>Review scan benchmarks</small></span><i>→</i></Link></div></section>
    </div>
  </div>;
}

function PageHeading() { return <div className="page-heading"><div><div className="eyebrow">SECURITY OVERVIEW</div><h1>Threat Center</h1><p>See what your logs reveal and decide where to investigate.</p></div><Link to="/analyze" className="button button-primary">＋ <span>New analysis</span></Link></div>; }
function Metric({ icon, label, value, note, tone }) { return <article className="metric-card"><span className={`metric-icon metric-${tone}`}>{icon}</span><div className="metric-copy"><span>{label}</span><strong>{value}</strong><small>{note}</small></div><span className="metric-spark" aria-hidden="true">⌁</span></article>; }
