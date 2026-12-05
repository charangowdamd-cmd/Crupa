import { useEffect, useState } from "react";
import { getSettings, saveAllowlist } from "../services/api";

const FIELDS = [
  ["ips", "IP addresses", "One IP per line"],
  ["cidrs", "CIDR ranges", "One network per line, e.g. 192.0.2.0/24"],
  ["users", "Users", "One username per line"],
  ["paths", "Paths", "One path substring per line"],
];

export default function SettingsPage() {
  const [values, setValues] = useState({ ips: [], cidrs: [], users: [], paths: [] });
  const [sinks, setSinks] = useState({});
  const [status, setStatus] = useState("");
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    getSettings().then((data) => { setValues({ ...values, ...data.allowlist }); setSinks(data.sinks || {}); }).catch((error) => setStatus(error.message)).finally(() => setLoading(false));
  }, []);
  function edit(field, value) { setValues((current) => ({ ...current, [field]: value.split(/\r?\n/).map((item) => item.trim()).filter(Boolean) })); }
  async function save(event) { event.preventDefault(); setStatus("Saving…"); try { const data = await saveAllowlist(values); setValues(data.allowlist); setStatus("Allowlist saved. New scans will apply these exclusions."); } catch (error) { setStatus(error.message); } }
  return <div className="dashboard-stack"><div className="page-heading"><div><div className="eyebrow">RESPONSE CONTROLS</div><h1>Response settings</h1><p>Manage alert exclusions and check configured delivery sinks.</p></div></div><div className="dashboard-grid"><section className="panel activity-panel"><div className="panel-heading"><div><div className="eyebrow">SUPPRESSION POLICY</div><h3>Allowlist</h3></div></div><p className="text-slate-500 text-xs mt-2">Matching alerts are suppressed during detection and counted in scan summaries.</p><form onSubmit={save} className="grid gap-4 mt-4">{FIELDS.map(([field, label, hint]) => <label key={field} className="grid gap-1.5"><span className="text-xs font-semibold text-slate-700">{label}</span><textarea rows="3" placeholder={hint} value={(values[field] || []).join("\n")} onChange={(event) => edit(field, event.target.value)} className="w-full rounded-lg border border-slate-200 bg-white p-2.5 text-xs text-slate-800" /></label>)}<button className="button button-primary justify-self-start" type="submit" disabled={loading}>Save allowlist</button>{status && <p role="status" className="text-xs text-slate-600">{status}</p>}</form></section><section className="panel severity-panel"><div className="eyebrow">DELIVERY</div><h3 className="mt-1">Alert sink status</h3><p className="text-slate-500 text-xs mt-2">Secrets stay in environment variables and are never displayed here.</p><div className="grid gap-2 mt-4">{["slack", "discord", "telegram", "jsonl"].map((name) => <div key={name} className="flex items-center justify-between rounded-lg border border-slate-100 p-3"><span className="capitalize text-xs font-semibold text-slate-700">{name === "jsonl" ? "Rotating JSONL file" : name}</span><span className={`rounded-full px-2 py-1 text-[10px] ${sinks[name] ? "bg-emerald-50 text-emerald-700" : "bg-slate-100 text-slate-500"}`}>{sinks[name] ? "Configured" : "Not configured"}</span></div>)}</div><p className="text-[10px] text-slate-400 mt-3">Set CRUPA_SLACK_WEBHOOK, CRUPA_DISCORD_WEBHOOK, or Telegram bot token and chat ID environment variables.</p></section></div></div>;
}
